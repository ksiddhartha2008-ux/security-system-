import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startServer, login, DEMO } from './helpers.mjs';

/**
 * The adapters are exercised with no provider credentials on purpose. A build that
 * cannot reach a provider must say NOT_CONFIGURED; the failure mode this test
 * guards against is a dashboard that reports protection because a key existed.
 */
let server;
before(async () => {
  server = await startServer({
    SF_CLOUDFLARE_API_TOKEN: '',
    SF_CLOUDFLARE_ZONE_NAMES: '',
    WAZUH_API_URL: '',
    WAZUH_API_USER: '',
    WAZUH_API_PASSWORD: '',
    WAZUH_API_TOKEN: '',
  });
}, { timeout: 60_000 });
after(() => server?.stop());

test('the catalog declares adapters without claiming any control is verified', async () => {
  const admin = await login(server.base, ...DEMO.admin);
  const res = await admin.get('/trishield/integrations');
  assert.equal(res.status, 200);
  const adapters = res.body.data.adapters;
  assert.deepEqual(adapters.map((item) => item.key).sort(), ['cloudflare', 'suricata', 'wazuh']);
  for (const adapter of adapters) {
    assert.equal(adapter.configured, false, `${adapter.key} must not claim configuration`);
    assert.ok(Array.isArray(adapter.supportedActionTypes), `${adapter.key} must declare action types`);
    assert.ok(adapter.requiredPermissions.length > 0, `${adapter.key} must declare required permissions`);
    assert.ok(adapter.adapterVersion, `${adapter.key} must declare an adapter version`);
  }
  assert.match(res.body.data.note, /not a verified control/i);
});

test('probing an unconfigured adapter returns NOT_CONFIGURED, never a success state', async () => {
  const admin = await login(server.base, ...DEMO.admin);
  const res = await admin.get('/trishield/integrations/cloudflare');
  assert.equal(res.status, 200);
  const integration = res.body.data.integration;
  assert.equal(integration.state, 'NOT_CONFIGURED');
  assert.equal(integration.capabilities.length, 0);
  assert.ok(integration.limitations.length > 0, 'an unconfigured adapter explains what is missing');
});

test('suricata with no collector is not configured and does not claim prevention', async () => {
  const admin = await login(server.base, ...DEMO.admin);
  const res = await admin.get('/trishield/integrations/suricata');
  assert.equal(res.status, 200);
  const integration = res.body.data.integration;
  assert.equal(integration.state, 'NOT_CONFIGURED');
  const prevention = integration.capabilities.find((item) => item.key === 'prevention_inline');
  assert.equal(prevention.status, 'UNSUPPORTED');
});

test('an analyst can read the catalog but cannot trigger a provider probe', async () => {
  const analyst = await login(server.base, ...DEMO.analyst);
  const catalog = await analyst.get('/trishield/integrations');
  assert.equal(catalog.status, 200);
  const probe = await analyst.get('/trishield/integrations/cloudflare');
  assert.equal(probe.status, 403);
});

test('an unknown adapter is a 404 rather than an empty success', async () => {
  const admin = await login(server.base, ...DEMO.admin);
  const res = await admin.get('/trishield/integrations/no-such-provider');
  assert.equal(res.status, 404);
});
