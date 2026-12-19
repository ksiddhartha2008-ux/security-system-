import test from 'node:test';
import assert from 'node:assert/strict';
import { IntegrationState } from '../src/services/integrations/contract.js';
import { createSuricataAdapter } from '../src/services/integrations/suricata.js';
import { createWazuhAdapter } from '../src/services/integrations/wazuh.js';

const NOW = Date.parse('2026-12-09T10:00:00.000Z');
const iso = (minutesAgo) => new Date(NOW - minutesAgo * 60_000).toISOString();

function suricata(options = {}) {
  return createSuricataAdapter({ now: () => NOW, ...options });
}

/* ------------------------------- Suricata -------------------------------- */

test('suricata with no collector is not configured and claims no prevention', async () => {
  const result = await suricata({ listCollectors: () => [], latestEventAt: () => null }).describe();
  assert.equal(result.state, IntegrationState.NOT_CONFIGURED);
  const prevention = result.capabilities.find((item) => item.key === 'prevention_inline');
  assert.equal(prevention.status, 'UNSUPPORTED');
  assert.match(prevention.blocker, /passive IDS/i);
});

test('recent EVE events prove telemetry and nothing else', async () => {
  const result = await suricata({
    listCollectors: () => [{ id: 'col-1', name: 'edge sensor' }],
    latestEventAt: () => iso(2),
  }).describe();
  assert.equal(result.state, IntegrationState.VERIFIED);
  const telemetry = result.capabilities.find((item) => item.key === 'eve_telemetry');
  assert.ok(telemetry.evidence?.observedAt);
  assert.match(telemetry.evidence.detail, /last event at/);
  assert.equal(result.capabilities.find((item) => item.key === 'prevention_inline').status, 'UNSUPPORTED');
});

test('a silent sensor degrades telemetry instead of counting as healthy', async () => {
  const result = await suricata({
    listCollectors: () => [{ id: 'col-1', name: 'edge sensor' }],
    latestEventAt: () => iso(90),
  }).describe();
  assert.equal(result.state, IntegrationState.DEGRADED);
  const telemetry = result.capabilities.find((item) => item.key === 'eve_telemetry');
  assert.equal(telemetry.status, 'BLOCKED');
  assert.match(telemetry.blocker, /freshness window/i);
});

test('declared inline mode alone never becomes a prevention claim', async () => {
  const result = await suricata({
    listCollectors: () => [{ id: 'col-1' }],
    latestEventAt: () => iso(1),
    mode: 'ips',
    inlineVerified: false,
  }).describe();
  const prevention = result.capabilities.find((item) => item.key === 'prevention_inline');
  assert.equal(prevention.status, 'UNSUPPORTED');
  assert.match(prevention.blocker, /traffic path has not been verified/i);
});

test('inline prevention needs both the declared mode and a verified traffic path', async () => {
  const result = await suricata({
    listCollectors: () => [{ id: 'col-1' }],
    latestEventAt: () => iso(1),
    mode: 'ips',
    inlineVerified: true,
  }).describe();
  const prevention = result.capabilities.find((item) => item.key === 'prevention_inline');
  assert.equal(prevention.status, 'SUPPORTED');
  assert.equal(prevention.evidence.kind, 'TRAFFIC_PATH');
  assert.equal(result.state, IntegrationState.VERIFIED);
});

test('an unknown mode falls back to passive rather than assuming inline', async () => {
  const result = await suricata({
    listCollectors: () => [{ id: 'col-1' }],
    latestEventAt: () => iso(1),
    mode: 'inline-ish',
    inlineVerified: true,
  }).describe();
  assert.equal(result.mode, 'ids');
  assert.equal(result.capabilities.find((item) => item.key === 'prevention_inline').status, 'UNSUPPORTED');
});

/* --------------------------------- Wazuh --------------------------------- */

function wazuhClient(overrides = {}) {
  return {
    configured: true,
    health: async () => ({ ok: true, latencyMs: 12, version: '4.9.0', detail: 'ok' }),
    agents: async () => ([
      { id: '001', name: 'web-01', status: 'active', lastKeepAlive: iso(1) },
      { id: '002', name: 'web-02', status: 'active', lastKeepAlive: iso(2) },
    ]),
    ...overrides,
  };
}

function wazuh(client) {
  return createWazuhAdapter({ client, now: () => NOW });
}

test('an unconfigured wazuh integration blocks both capabilities', async () => {
  const result = await wazuh(wazuhClient({ configured: false })).describe();
  assert.equal(result.state, IntegrationState.NOT_CONFIGURED);
  assert.equal(result.capabilities.length, 2);
  for (const item of result.capabilities) assert.equal(item.status, 'BLOCKED');
});

test('a healthy manager with fresh agents is verified', async () => {
  const result = await wazuh(wazuhClient()).describe();
  assert.equal(result.state, IntegrationState.VERIFIED);
  const coverage = result.capabilities.find((item) => item.key === 'agent_coverage');
  assert.match(coverage.evidence.detail, /2 of 2 agents active/);
});

test('agents with no fresh heartbeat are not covered', async () => {
  const stale = wazuhClient({
    agents: async () => ([
      { id: '001', name: 'web-01', status: 'active', lastKeepAlive: iso(60 * 40) },
      { id: '002', name: 'web-02', status: 'disconnected', lastKeepAlive: iso(60 * 48) },
    ]),
  });
  const result = await wazuh(stale).describe();
  const coverage = result.capabilities.find((item) => item.key === 'agent_coverage');
  assert.equal(coverage.status, 'BLOCKED');
  assert.match(coverage.blocker, /not a covered host/);
  assert.equal(result.state, IntegrationState.DEGRADED);
});

test('a manager that will not answer is an error state with the reason kept', async () => {
  const down = wazuhClient({ health: async () => ({ ok: false, latencyMs: 4, detail: 'Wazuh HTTP 503: unavailable' }) });
  const result = await wazuh(down).describe();
  assert.equal(result.state, IntegrationState.ERROR);
  const manager = result.capabilities.find((item) => item.key === 'manager_api');
  assert.match(manager.blocker, /503/);
});

test('agent listing failure does not hide a working manager', async () => {
  const partial = wazuhClient({ agents: async () => { throw new Error('HTTP 403: forbidden'); } });
  const result = await wazuh(partial).describe();
  assert.equal(result.state, IntegrationState.ERROR);
  const manager = result.capabilities.find((item) => item.key === 'manager_api');
  assert.ok(manager.evidence, 'the manager result stays visible');
  assert.equal(result.capabilities.find((item) => item.key === 'agent_coverage').status, 'ERROR');
});
