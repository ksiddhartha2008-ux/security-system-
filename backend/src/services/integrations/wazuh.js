/**
 * Wazuh adapter.
 *
 * Manager health and endpoint coverage are two different facts and are reported
 * separately: a healthy manager with no fresh agent heartbeat protects nothing.
 * An agent that has not checked in inside the window is counted as stale, never as
 * covered.
 *
 * File-integrity and vulnerability findings need indexer access, which this build
 * does not implement. Saying so is part of the contract.
 */
import { createWazuhClient, wazuhConfig } from '../../lib/wazuh.js';
import {
  CapabilityStatus, EvidenceKind, IntegrationState, capability, evidence, summarizeState,
} from './contract.js';

const STALE_AGENT_MS = 24 * 60 * 60 * 1000;

export function createWazuhAdapter({
  client = createWazuhClient(wazuhConfig()),
  now = () => Date.now(),
  staleAgentMs = STALE_AGENT_MS,
  agentLimit = 100,
} = {}) {
  const limitations = [
    'Read only: manager info and agent status, no active response and no policy push.',
    'File integrity and vulnerability findings require indexer access, which this build does not implement.',
    'An agent that has not checked in inside the stale window is reported as stale, not as covered.',
  ];

  async function agentCoverage() {
    const agents = await client.agents({ limit: agentLimit });
    const stale = [];
    let online = 0;
    for (const agent of agents) {
      const keepAlive = agent.lastKeepAlive ? Date.parse(agent.lastKeepAlive) : NaN;
      const fresh = Number.isFinite(keepAlive) && now() - keepAlive <= staleAgentMs;
      if (agent.status === 'active' && fresh) online += 1;
      else stale.push({ id: agent.id, name: agent.name, status: agent.status, lastKeepAlive: agent.lastKeepAlive ?? null });
    }
    return { total: agents.length, online, stale };
  }

  return {
    key: 'wazuh',
    provider: 'Wazuh',
    product: 'Manager API v4',
    adapterVersion: '1.0.0',
    supportedApiVersions: ['v4'],
    requiredPermissions: ['Read only API user on the manager', 'Outbound HTTPS from this API host to the manager'],
    supportedActionTypes: [],
    configured: Boolean(client.configured),
    limitations,

    async testConnection() {
      const health = await client.health();
      return {
        ok: Boolean(health.ok),
        configured: Boolean(client.configured),
        latencyMs: health.latencyMs ?? null,
        version: health.version ?? null,
        detail: health.detail ?? null,
      };
    },

    async discoverCapabilities() {
      const capabilities = [];
      if (!client.configured) {
        capabilities.push(capability({
          key: 'manager_api',
          label: 'Manager API',
          status: CapabilityStatus.BLOCKED,
          blocker: 'WAZUH_API_URL and credentials are not configured.',
        }));
        capabilities.push(capability({
          key: 'agent_coverage',
          label: 'Agent coverage',
          status: CapabilityStatus.BLOCKED,
          blocker: 'Agent inventory requires the manager API.',
        }));
        return { capabilities, limitations };
      }

      const health = await client.health();
      if (health.ok) {
        capabilities.push(capability({
          key: 'manager_api',
          label: 'Manager API',
          evidence: evidence({
            detail: `manager answered in ${health.latencyMs} ms${health.version ? `, version ${health.version}` : ''}`,
            source: 'GET /manager/info',
          }),
        }));
      } else {
        capabilities.push(capability({
          key: 'manager_api',
          label: 'Manager API',
          status: CapabilityStatus.ERROR,
          blocker: String(health.detail ?? 'manager did not answer').slice(0, 200),
        }));
      }

      try {
        const coverage = await agentCoverage();
        if (coverage.total === 0) {
          capabilities.push(capability({
            key: 'agent_coverage',
            label: 'Agent coverage',
            evidenceKind: EvidenceKind.TELEMETRY,
            status: CapabilityStatus.BLOCKED,
            blocker: 'The manager reports no enrolled agents, so nothing is covered.',
          }));
        } else if (coverage.online === 0) {
          capabilities.push(capability({
            key: 'agent_coverage',
            label: 'Agent coverage',
            evidenceKind: EvidenceKind.TELEMETRY,
            status: CapabilityStatus.BLOCKED,
            blocker: `${coverage.total} agent(s) enrolled but none has a heartbeat inside 24h; an installed agent is not a covered host.`,
          }));
        } else {
          capabilities.push(capability({
            key: 'agent_coverage',
            label: 'Agent coverage',
            evidenceKind: EvidenceKind.TELEMETRY,
            evidence: evidence({
              kind: EvidenceKind.TELEMETRY,
              detail: `${coverage.online} of ${coverage.total} agents active with a heartbeat inside 24h; ${coverage.stale.length} stale`,
              source: 'GET /agents',
            }),
            detail: coverage.stale.length
              ? `stale: ${coverage.stale.slice(0, 5).map((agent) => agent.name || agent.id).join(', ')}`
              : null,
          }));
        }
      } catch (error) {
        capabilities.push(capability({
          key: 'agent_coverage',
          label: 'Agent coverage',
          evidenceKind: EvidenceKind.TELEMETRY,
          status: CapabilityStatus.ERROR,
          blocker: String(error.message ?? 'agent listing failed').slice(0, 200),
        }));
      }

      return { capabilities, limitations };
    },

    async readConfiguration() {
      if (!client.configured) return { configured: false, limitations };
      const health = await client.health();
      let coverage = null;
      try { coverage = await agentCoverage(); } catch { coverage = null; }
      return {
        configured: true,
        manager: { ok: Boolean(health.ok), version: health.version ?? null, latencyMs: health.latencyMs ?? null },
        agents: coverage,
        limitations,
      };
    },

    async describe() {
      const checkedAt = new Date().toISOString();
      const { capabilities: caps, limitations: notes } = await this.discoverCapabilities();
      return {
        key: 'wazuh',
        provider: 'Wazuh',
        product: 'Manager API v4',
        configured: Boolean(client.configured),
        state: summarizeState({ configured: Boolean(client.configured), capabilities: caps }),
        checkedAt,
        capabilities: caps,
        limitations: notes,
      };
    },
  };
}
