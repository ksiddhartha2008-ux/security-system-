/**
 * Suricata adapter.
 *
 * The only thing that separates an IDS from an IPS is where the packets go. EVE
 * JSON proves that a sensor observed traffic; it does not prove that anything was
 * dropped. This adapter therefore refuses to report prevention unless the operator
 * has declared an inline deployment *and* confirmed the traffic path, and it keeps
 * the two capabilities separate so a healthy sensor is never mistaken for active
 * blocking.
 */
import {
  CapabilityStatus, EvidenceKind, IntegrationState, capability, evidence, summarizeState,
} from './contract.js';

export const SURICATA_MODE = Object.freeze({ IDS: 'ids', IPS: 'ips' });

export function createSuricataAdapter({
  listCollectors = () => [],
  latestEventAt = () => null,
  mode = String(process.env.SF_SURICATA_MODE ?? '').toLowerCase() || SURICATA_MODE.IDS,
  inlineVerified = process.env.SF_SURICATA_INLINE_VERIFIED === 'true',
  staleAfterMs = 15 * 60_000,
  now = () => Date.now(),
} = {}) {
  const effectiveMode = mode === SURICATA_MODE.IPS ? SURICATA_MODE.IPS : SURICATA_MODE.IDS;
  const limitations = [
    'Telemetry only. This adapter reads EVE JSON that a collector forwards; it does not touch the sensor.',
    'Inline prevention needs an inline traffic path and a documented failure policy, which this product does not deploy.',
  ];

  function collectors() {
    try {
      return Array.isArray(listCollectors()) ? listCollectors() : [];
    } catch {
      return [];
    }
  }

  function lastSeen() {
    try {
      const value = latestEventAt();
      const at = value ? Date.parse(value) : NaN;
      return Number.isFinite(at) ? at : null;
    } catch {
      return null;
    }
  }

  return {
    key: 'suricata',
    provider: 'OISF',
    product: 'Suricata EVE JSON',
    adapterVersion: '1.0.0',
    supportedApiVersions: ['eve-json'],
    requiredPermissions: ['A collector token issued by this application', 'Outbound HTTPS from the sensor to this API'],
    supportedActionTypes: [],
    configured: collectors().length > 0,
    mode: effectiveMode,
    limitations,

    async testConnection() {
      const active = collectors();
      if (active.length === 0) {
        return { ok: false, configured: false, mode: effectiveMode, detail: 'No Suricata collector exists.' };
      }
      const seen = lastSeen();
      const ageMs = seen === null ? null : now() - seen;
      const fresh = ageMs !== null && ageMs <= staleAfterMs;
      return {
        ok: fresh,
        configured: true,
        mode: effectiveMode,
        collectors: active.length,
        lastEventAt: seen === null ? null : new Date(seen).toISOString(),
        ageMs,
        detail: fresh ? 'Recent EVE events received.' : 'No EVE event inside the freshness window; the sensor may be down or the tailer stopped.',
      };
    },

    async discoverCapabilities() {
      const active = collectors();
      const capabilities = [];
      const seen = lastSeen();

      if (active.length === 0) {
        capabilities.push(capability({
          key: 'eve_telemetry',
          label: 'EVE telemetry',
          evidenceKind: EvidenceKind.TELEMETRY,
          status: CapabilityStatus.BLOCKED,
          blocker: 'No collector configured. Create one and run scripts/trishield-eve-tail.mjs on the sensor.',
        }));
      } else if (seen !== null && now() - seen <= staleAfterMs) {
        capabilities.push(capability({
          key: 'eve_telemetry',
          label: 'EVE telemetry',
          evidenceKind: EvidenceKind.TELEMETRY,
          evidence: evidence({
            kind: EvidenceKind.TELEMETRY,
            detail: `${active.length} collector(s); last event at ${new Date(seen).toISOString()}`,
            source: 'collector heartbeat',
          }),
        }));
      } else {
        capabilities.push(capability({
          key: 'eve_telemetry',
          label: 'EVE telemetry',
          evidenceKind: EvidenceKind.TELEMETRY,
          status: CapabilityStatus.BLOCKED,
          blocker: active.length === 0
            ? 'No collector configured.'
            : 'A collector exists but no EVE event arrived inside the freshness window; a silent sensor is not a healthy one.',
        }));
      }

      const inline = effectiveMode === SURICATA_MODE.IPS && inlineVerified;
      capabilities.push(capability({
        key: 'prevention_inline',
        label: 'Inline prevention',
        evidenceKind: EvidenceKind.TRAFFIC_PATH,
        status: inline ? CapabilityStatus.SUPPORTED : CapabilityStatus.UNSUPPORTED,
        blocker: inline
          ? null
          : effectiveMode === SURICATA_MODE.IPS
            ? 'Declared inline, but the traffic path has not been verified on this deployment.'
            : 'Deployment is passive IDS. EVE events prove observation, not prevention.',
        evidence: inline
          ? evidence({
            kind: EvidenceKind.TRAFFIC_PATH,
            detail: 'Operator declared inline mode and confirmed the traffic path.',
            source: 'SF_SURICATA_MODE=ips with SF_SURICATA_INLINE_VERIFIED=true',
          })
          : null,
      }));

      return { capabilities, limitations };
    },

    async readConfiguration() {
      return {
        mode: effectiveMode,
        inlineVerified,
        collectors: collectors().map((item) => ({
          id: item?.id ?? null,
          name: item?.name ?? null,
          createdAt: item?.createdAt ?? item?.created_at ?? null,
        })),
        lastEventAt: (() => {
          const seen = lastSeen();
          return seen === null ? null : new Date(seen).toISOString();
        })(),
        limitations,
      };
    },

    async describe() {
      const checkedAt = new Date().toISOString();
      const { capabilities: caps, limitations: notes } = await this.discoverCapabilities();
      return {
        key: 'suricata',
        provider: 'OISF',
        product: 'Suricata EVE JSON',
        configured: collectors().length > 0,
        mode: effectiveMode,
        state: summarizeState({ configured: collectors().length > 0, capabilities: caps }),
        checkedAt,
        capabilities: caps,
        limitations: notes,
      };
    },
  };
}
