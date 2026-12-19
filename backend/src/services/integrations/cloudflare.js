/**
 * Cloudflare read-only adapter (API v4).
 *
 * Scope in this build: prove the zone exists and read the configuration that
 * decides whether traffic actually reaches Cloudflare before it reaches the
 * origin. It does not change a setting. Temporary mitigation actions are declared
 * unsupported rather than half implemented, because an action adapter without
 * read-back and rollback would be a button that claims enforcement.
 *
 * Endpoints used, all documented under https://developers.cloudflare.com/api/:
 *   GET /zones                      zone discovery for the token
 *   GET /zones/{id}                 zone status and plan
 *   GET /zones/{id}/dns_records     proxied state, which is the origin-exposure signal
 *   GET /zones/{id}/rulesets        WAF availability and phases
 *   GET /zones/{id}/rate_limits     legacy rate-limit rules where the plan exposes them
 *
 * Plan and token scope decide which of these answer. A 403 is recorded as a
 * blocked capability, not as a failure of the whole integration.
 */
import {
  CapabilityStatus, EvidenceKind, IntegrationState, capability, classifyFailure, evidence, summarizeState,
} from './contract.js';

const DEFAULT_BASE = 'https://api.cloudflare.com/client/v4';
const REQUIRED_PERMISSIONS = ['Zone:Read', 'Zone WAF:Read', 'DNS:Read'];

function splitList(value) {
  return String(value ?? '')
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

export function createCloudflareAdapter({
  token = process.env.SF_CLOUDFLARE_API_TOKEN,
  zoneNames = splitList(process.env.SF_CLOUDFLARE_ZONE_NAMES),
  baseUrl = process.env.SF_CLOUDFLARE_API_BASE || DEFAULT_BASE,
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
  maxZones = 20,
} = {}) {
  const configured = Boolean(token && zoneNames.length);
  const limitations = [
    'Read only: this adapter never changes a DNS record, ruleset or rate limit.',
    'Availability of rulesets and rate limits depends on the zone plan and the token scope; a 403 or 404 is reported as a blocked or unsupported capability.',
    'Proxied DNS is evidence of intent, not proof that the origin is unreachable. Origin ingress must be verified separately.',
  ];

  async function request(path) {
    const response = await fetchImpl(`${baseUrl}${path}`, {
      method: 'GET',
      headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await response.text();
    let payload = null;
    try { payload = text ? JSON.parse(text) : null; } catch { payload = null; }

    if (!response.ok) {
      const error = new Error(payload?.errors?.[0]?.message ?? `HTTP ${response.status}`);
      error.status = response.status;
      throw error;
    }
    if (payload === null) {
      const error = new Error('response body was not JSON');
      error.malformed = true;
      throw error;
    }
    if (payload.success === false) {
      const error = new Error(payload.errors?.[0]?.message ?? 'provider reported success=false');
      error.status = payload.errors?.[0]?.code === 10000 ? 404 : 400;
      throw error;
    }
    return payload.result;
  }

  function blockedCapability(zoneName, key, label, diagnosis) {
    // A missing plan feature is not a failure. A refused or throttled read is a gap
    // in coverage and degrades the integration. Everything else is a real error.
    const status = diagnosis.code === 'NOT_SUPPORTED'
      ? CapabilityStatus.UNSUPPORTED
      : ['PERMISSION_DENIED', 'RATE_LIMITED', 'AUTHENTICATION_FAILED'].includes(diagnosis.code)
        ? CapabilityStatus.BLOCKED
        : CapabilityStatus.ERROR;
    return capability({
      key: `${key}:${zoneName}`,
      label: `${label} (${zoneName})`,
      status,
      blocker: diagnosis.detail,
    });
  }

  async function zoneCapabilities(zoneName) {
    const capabilities = [];
    let zone = null;

    try {
      const found = await request(`/zones?name=${encodeURIComponent(zoneName)}`);
      zone = Array.isArray(found) ? found.find((item) => String(item?.name).toLowerCase() === zoneName) ?? null : null;
      if (!zone) {
        capabilities.push(capability({
          key: `zone_metadata:${zoneName}`,
          label: `Zone metadata (${zoneName})`,
          status: CapabilityStatus.BLOCKED,
          blocker: 'This token cannot see the zone. Check zone membership and the Zone:Read scope.',
        }));
        return { capabilities, zone: null };
      }
      capabilities.push(capability({
        key: `zone_metadata:${zoneName}`,
        label: `Zone metadata (${zoneName})`,
        evidenceKind: EvidenceKind.READ_BACK,
        evidence: evidence({
          detail: `status=${zone.status ?? 'unknown'} plan=${zone.plan?.name ?? 'unknown'} paused=${Boolean(zone.paused)} type=${zone.type ?? 'unknown'}`,
          source: 'GET /zones',
        }),
      }));
    } catch (error) {
      const diagnosis = classifyFailure(error);
      const blocker = diagnosis.code === 'AUTHENTICATION_FAILED'
        ? `${diagnosis.detail} A zone read needs: ${REQUIRED_PERMISSIONS.join(', ')}.`
        : diagnosis.detail;
      capabilities.push(capability({
        key: `zone_metadata:${zoneName}`,
        label: `Zone metadata (${zoneName})`,
        status: CapabilityStatus.BLOCKED,
        blocker,
      }));
      return { capabilities, zone: null, authFailure: diagnosis.code === 'AUTHENTICATION_FAILED' ? diagnosis : null };
    }

    try {
      const records = await request(`/zones/${zone.id}/dns_records?per_page=100`);
      const rows = Array.isArray(records) ? records : [];
      const proxiable = rows.filter((row) => ['A', 'AAAA', 'CNAME'].includes(row.type));
      const proxied = proxiable.filter((row) => row.proxied === true);
      const exposed = proxiable.filter((row) => row.proxied !== true);
      capabilities.push(capability({
        key: `dns_proxy_state:${zoneName}`,
        label: `DNS proxied state (${zoneName})`,
        evidence: evidence({
          detail: `${proxied.length} of ${proxiable.length} proxiable records are proxied; names reading as origin-exposed: ${exposed.slice(0, 5).map((row) => row.name).join(', ') || 'none in the first page'}`,
          source: 'GET /zones/{id}/dns_records',
        }),
      }));
    } catch (error) {
      capabilities.push(blockedCapability(zoneName, 'dns_proxy_state', 'DNS proxied state', classifyFailure(error)));
    }

    try {
      const rulesets = await request(`/zones/${zone.id}/rulesets`);
      const rows = Array.isArray(rulesets) ? rulesets : [];
      const phases = [...new Set(rows.map((row) => row.phase).filter(Boolean))];
      capabilities.push(capability({
        key: `waf_rulesets:${zoneName}`,
        label: `WAF rulesets (${zoneName})`,
        evidence: evidence({
          detail: `${rows.length} ruleset(s); phases: ${phases.join(', ') || 'none declared'}`,
          source: 'GET /zones/{id}/rulesets',
        }),
      }));
    } catch (error) {
      capabilities.push(blockedCapability(zoneName, 'waf_rulesets', 'WAF rulesets', classifyFailure(error)));
    }

    try {
      const limits = await request(`/zones/${zone.id}/rate_limits`);
      const rows = Array.isArray(limits) ? limits : [];
      capabilities.push(capability({
        key: `rate_limits:${zoneName}`,
        label: `Rate limiting (${zoneName})`,
        evidence: evidence({
          detail: `${rows.length} rate limit rule(s) readable`,
          source: 'GET /zones/{id}/rate_limits',
        }),
      }));
    } catch (error) {
      capabilities.push(blockedCapability(zoneName, 'rate_limits', 'Rate limiting', classifyFailure(error)));
    }

    return { capabilities, zone };
  }

  async function collect() {
    if (!configured) {
      return { capabilities: [], zones: [], limitations: [...limitations, 'SF_CLOUDFLARE_API_TOKEN or SF_CLOUDFLARE_ZONE_NAMES is not set.'] };
    }
    const zoneList = zoneNames.slice(0, maxZones);
    const results = [];
    for (const zoneName of zoneList) {
      // Sequential on purpose: a 20 zone account must not open 80 sockets at once.
      results.push(await zoneCapabilities(zoneName));
    }
    return {
      capabilities: results.flatMap((item) => item.capabilities),
      zones: results.map((item) => item.zone).filter(Boolean),
      limitations: zoneNames.length > maxZones
        ? [...limitations, `Only the first ${maxZones} of ${zoneNames.length} configured zones were checked.`]
        : limitations,
    };
  }

  return {
    key: 'cloudflare',
    provider: 'Cloudflare',
    product: 'Rulesets, DNS and rate limiting',
    adapterVersion: '1.0.0',
    supportedApiVersions: ['v4'],
    requiredPermissions: REQUIRED_PERMISSIONS,
    supportedActionTypes: [],
    configured,
    limitations,

    async testConnection() {
      if (!configured) {
        return { ok: false, configured: false, diagnosis: classifyFailure({ status: 0, message: 'not configured' }) };
      }
      const started = Date.now();
      try {
        const zones = await request('/zones?per_page=1');
        return { ok: true, configured: true, latencyMs: Date.now() - started, zoneCountVisible: Array.isArray(zones) ? zones.length : 0 };
      } catch (error) {
        return { ok: false, configured: true, latencyMs: Date.now() - started, diagnosis: classifyFailure(error) };
      }
    },

    async discoverCapabilities() {
      const { capabilities: caps, limitations: notes } = await collect();
      return { capabilities: caps, limitations: notes };
    },

    async readConfiguration() {
      const { capabilities: caps, zones, limitations: notes } = await collect();
      return {
        limitations: notes,
        zones: zones.map((zone) => ({
          id: zone.id,
          name: zone.name,
          status: zone.status ?? null,
          paused: Boolean(zone.paused),
          plan: zone.plan?.name ?? null,
          type: zone.type ?? null,
        })),
        capabilities: caps,
      };
    },

    /** Full record for the operator plane: state derived from evidence, never assumed. */
    async describe() {
      const checkedAt = new Date().toISOString();
      if (!configured) {
        return {
          key: 'cloudflare', provider: 'Cloudflare', configured: false,
          state: IntegrationState.NOT_CONFIGURED, checkedAt,
          capabilities: [], limitations: [...limitations, 'Set SF_CLOUDFLARE_API_TOKEN and SF_CLOUDFLARE_ZONE_NAMES.'],
        };
      }
      const connection = await this.testConnection();
      const { capabilities: caps, limitations: notes } = await collect();
      const transportDown = connection.diagnosis && connection.diagnosis.state === IntegrationState.UNAVAILABLE;
      return {
        key: 'cloudflare',
        provider: 'Cloudflare',
        configured: true,
        // A transport failure is reported as UNAVAILABLE, not ERROR: the credential
        // may be fine and the network may not be. Both are distinct to an operator.
        state: transportDown
          ? IntegrationState.UNAVAILABLE
          : summarizeState({
            configured: true,
            authFailure: connection.diagnosis?.code === 'AUTHENTICATION_FAILED' ? connection.diagnosis : null,
            capabilities: caps,
          }),
        latencyMs: connection.latencyMs ?? null,
        checkedAt,
        capabilities: caps,
        limitations: notes,
      };
    },
  };
}
