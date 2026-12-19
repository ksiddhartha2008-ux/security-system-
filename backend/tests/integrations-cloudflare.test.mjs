import test from 'node:test';
import assert from 'node:assert/strict';
import { IntegrationState } from '../src/services/integrations/contract.js';
import { createCloudflareAdapter } from '../src/services/integrations/cloudflare.js';

const ZONE = { id: 'zone-1', name: 'college.example', status: 'active', paused: false, plan: { name: 'Pro' }, type: 'full' };

function respond(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
  };
}

const ROUTES = {
  zones: () => respond(200, { success: true, result: [ZONE] }),
  dns: () => respond(200, {
    success: true,
    result: [
      { type: 'A', name: 'college.example', proxied: true },
      { type: 'A', name: 'origin.college.example', proxied: false },
    ],
  }),
  rulesets: () => respond(200, { success: true, result: [{ id: 'rs-1', phase: 'http_request_firewall_managed' }] }),
  rateLimits: () => respond(200, { success: true, result: [{ id: 'rl-1' }] }),
};

/** One stub per endpoint, matching on the path rather than the whole URL. */
function stub(overrides = {}) {
  const calls = [];
  const impl = async (url) => {
    calls.push(url);
    const path = new URL(url).pathname;
    if (path.endsWith('/dns_records')) return (overrides.dns ?? ROUTES.dns)(url);
    if (path.endsWith('/rulesets')) return (overrides.rulesets ?? ROUTES.rulesets)(url);
    if (path.endsWith('/rate_limits')) return (overrides.rateLimits ?? ROUTES.rateLimits)(url);
    if (path.endsWith('/zones')) return (overrides.zones ?? ROUTES.zones)(url);
    throw new Error(`unexpected request: ${url}`);
  };
  impl.calls = calls;
  return impl;
}

function adapter(fetchImpl, extra = {}) {
  return createCloudflareAdapter({
    token: 'test-token',
    zoneNames: ['college.example'],
    fetchImpl,
    baseUrl: 'https://api.cloudflare.com/client/v4',
    ...extra,
  });
}

test('an unconfigured adapter reports NOT_CONFIGURED and never calls the provider', async () => {
  const fetchImpl = stub();
  const result = await createCloudflareAdapter({ token: '', zoneNames: [], fetchImpl }).describe();
  assert.equal(result.state, IntegrationState.NOT_CONFIGURED);
  assert.equal(result.capabilities.length, 0);
  assert.equal(fetchImpl.calls.length, 0, 'no request may leave the process without a credential');
});

test('a fully readable zone is verified, with evidence on every capability', async () => {
  const result = await adapter(stub()).describe();
  assert.equal(result.state, IntegrationState.VERIFIED);
  assert.equal(result.capabilities.length, 4);
  for (const item of result.capabilities) {
    assert.equal(item.status, 'SUPPORTED', `${item.key} should be supported`);
    assert.ok(item.evidence?.observedAt, `${item.key} must carry a timestamp`);
    assert.equal(item.evidence.kind, 'READ_BACK');
  }
  const dns = result.capabilities.find((item) => item.key.startsWith('dns_proxy_state'));
  assert.match(dns.evidence.detail, /1 of 2 proxiable records are proxied/);
  assert.match(dns.evidence.detail, /origin\.college\.example/, 'an unproxied origin host must be named');
});

test('a rejected token is an error state and never a verified one', async () => {
  const result = await adapter(stub({
    zones: () => respond(401, { success: false, errors: [{ message: 'Invalid API Token' }] }),
  })).describe();
  assert.equal(result.state, IntegrationState.ERROR);
  const metadata = result.capabilities.find((item) => item.key.startsWith('zone_metadata'));
  assert.equal(metadata.status, 'BLOCKED');
  assert.match(metadata.blocker, /Zone:Read/);
});

test('a token that can read DNS but not rulesets degrades one capability only', async () => {
  const result = await adapter(stub({
    rulesets: () => respond(403, { success: false, errors: [{ message: 'Authentication error' }] }),
  })).describe();
  assert.equal(result.state, IntegrationState.DEGRADED);
  const rulesets = result.capabilities.find((item) => item.key.startsWith('waf_rulesets'));
  assert.equal(rulesets.status, 'BLOCKED');
  assert.ok(result.capabilities.find((item) => item.key.startsWith('dns_proxy_state')).evidence);
});

test('a plan without the rate limit endpoint is reported unsupported, not failed', async () => {
  const result = await adapter(stub({
    rateLimits: () => respond(404, { success: false, errors: [{ message: 'not found' }] }),
  })).describe();
  const limits = result.capabilities.find((item) => item.key.startsWith('rate_limits'));
  assert.equal(limits.status, 'UNSUPPORTED');
  // Everything this adapter does claim is still proven, so the state stays verified.
  assert.equal(result.state, IntegrationState.VERIFIED);
});

test('rate limiting by the provider is a degraded capability with a retry hint', async () => {
  const result = await adapter(stub({
    dns: () => respond(429, { success: false, errors: [{ message: 'too many requests' }] }),
  })).describe();
  assert.equal(result.state, IntegrationState.DEGRADED);
  const dns = result.capabilities.find((item) => item.key.startsWith('dns_proxy_state'));
  assert.equal(dns.status, 'BLOCKED');
  assert.match(dns.blocker, /rate limited/i);
});

test('a non JSON body is an error, never an empty success', async () => {
  const result = await adapter(stub({
    rulesets: () => respond(200, '<html>gateway</html>'),
  })).describe();
  assert.equal(result.state, IntegrationState.ERROR);
  const rulesets = result.capabilities.find((item) => item.key.startsWith('waf_rulesets'));
  assert.equal(rulesets.status, 'ERROR');
});

test('a provider outage is unavailable rather than a credential problem', async () => {
  const result = await adapter(stub({
    zones: () => respond(503, { success: false, errors: [{ message: 'service unavailable' }] }),
  })).describe();
  assert.equal(result.state, IntegrationState.UNAVAILABLE);
  assert.match(result.capabilities[0].blocker, /server error/i);
});

test('a timeout is unavailable and says so', async () => {
  const fetchImpl = async () => {
    const error = new Error('The operation was aborted due to timeout');
    error.name = 'TimeoutError';
    throw error;
  };
  const result = await adapter(fetchImpl).describe();
  assert.equal(result.state, IntegrationState.UNAVAILABLE);
  assert.match(result.capabilities[0].blocker, /timeout/i);
});

test('declares no action types while it is read only', async () => {
  const cloudflare = adapter(stub());
  assert.deepEqual(cloudflare.supportedActionTypes, []);
  assert.equal(typeof cloudflare.executeAction, 'undefined');
  assert.ok(cloudflare.limitations.some((line) => /Read only/.test(line)));
});
