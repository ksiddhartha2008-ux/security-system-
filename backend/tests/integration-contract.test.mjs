import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CapabilityStatus, EvidenceKind, FailureCode, IntegrationState, assertAdapter, capability, classifyFailure,
  evidence, summarizeState,
} from '../src/services/integrations/contract.js';

const proven = (key) => capability({
  key,
  label: key,
  evidence: evidence({ detail: `${key} read back`, source: 'GET /probe' }),
});

test('a capability cannot be supported and blocked at the same time', () => {
  assert.throws(() => capability({ key: 'a', label: 'A', blocker: 'nope' }), /supported and blocked/);
  assert.throws(() => capability({ key: 'b' }), /requires a label/);
});

test('evidence without a timestamp is rejected, because it cannot be aged', () => {
  assert.throws(
    () => capability({ key: 'a', label: 'A', evidence: { kind: EvidenceKind.READ_BACK, detail: 'x' } }),
    /observedAt/,
  );
});

test('configuration alone is never a verified state', () => {
  assert.equal(summarizeState({ configured: false }), IntegrationState.NOT_CONFIGURED);
  assert.equal(summarizeState({ configured: true, capabilities: [] }), IntegrationState.CONFIGURED);
  assert.equal(
    summarizeState({ configured: true, capabilities: [capability({ key: 'a', label: 'A' })] }),
    IntegrationState.CONNECTED,
  );
});

test('every supported capability carrying evidence is the only path to verified', () => {
  assert.equal(
    summarizeState({ configured: true, capabilities: [proven('a'), proven('b')] }),
    IntegrationState.VERIFIED,
  );
  assert.equal(
    summarizeState({ configured: true, capabilities: [proven('a'), capability({ key: 'b', label: 'B' })] }),
    IntegrationState.DEGRADED,
  );
});

test('one capability in error outranks a partial success', () => {
  const failed = capability({ key: 'b', label: 'B', status: CapabilityStatus.ERROR, blocker: 'malformed response' });
  assert.equal(summarizeState({ configured: true, capabilities: [proven('a'), failed] }), IntegrationState.ERROR);
});

test('an authentication failure is an error state, not a degraded one', () => {
  const diagnosis = classifyFailure({ status: 401 });
  assert.equal(
    summarizeState({ configured: true, authFailure: diagnosis, capabilities: [proven('a')] }),
    IntegrationState.ERROR,
  );
});

test('a plan feature the provider does not offer does not downgrade the integration', () => {
  const unsupported = capability({ key: 'b', label: 'B', status: CapabilityStatus.UNSUPPORTED, blocker: 'plan' });
  assert.equal(
    summarizeState({ configured: true, capabilities: [proven('a'), unsupported] }),
    IntegrationState.VERIFIED,
  );
});

test('a control that was meant to be read and was refused degrades the integration', () => {
  const blocked = capability({ key: 'c', label: 'C', status: CapabilityStatus.BLOCKED, blocker: 'scope' });
  assert.equal(
    summarizeState({ configured: true, capabilities: [proven('a'), blocked] }),
    IntegrationState.DEGRADED,
  );
  assert.equal(
    summarizeState({ configured: true, capabilities: [blocked] }),
    IntegrationState.DEGRADED,
    'an integration whose only capability is blocked is degraded, not configured',
  );
});

test('provider failures keep their code so an operator can tell a token from an outage', () => {
  assert.equal(classifyFailure({ status: 401 }).code, FailureCode.AUTHENTICATION_FAILED);
  assert.equal(classifyFailure({ status: 401 }).state, IntegrationState.ERROR);
  assert.equal(classifyFailure({ status: 403 }).code, FailureCode.PERMISSION_DENIED);
  assert.equal(classifyFailure({ status: 403 }).state, IntegrationState.DEGRADED);
  assert.equal(classifyFailure({ status: 404 }).code, FailureCode.NOT_SUPPORTED);
  assert.equal(classifyFailure({ status: 429 }).code, FailureCode.RATE_LIMITED);
  assert.equal(classifyFailure({ status: 429 }).retryable, true);
  assert.equal(classifyFailure({ status: 503 }).state, IntegrationState.UNAVAILABLE);
  assert.equal(classifyFailure({ name: 'TimeoutError' }).code, FailureCode.TIMEOUT);
  assert.equal(classifyFailure({ name: 'TimeoutError' }).state, IntegrationState.UNAVAILABLE);
  assert.equal(classifyFailure({ name: 'SyntaxError' }).code, FailureCode.MALFORMED_RESPONSE);
  assert.equal(classifyFailure({ name: 'TypeError', message: 'fetch failed' }).code, FailureCode.NETWORK_ERROR);
});

test('the failure record never carries the request or the credential', () => {
  const diagnosis = classifyFailure({ status: 401, message: 'Bearer sfk_live_should_not_leak' });
  assert.equal(diagnosis.detail.includes('sfk_live'), false);
  assert.equal(JSON.stringify(diagnosis).includes('Bearer'), false);
});

test('an adapter without the contract surface is rejected at registration', () => {
  const base = {
    key: 'x', provider: 'P', product: 'Q', adapterVersion: '1', supportedApiVersions: ['v1'],
    requiredPermissions: [], supportedActionTypes: [],
    testConnection: async () => ({ ok: true }), discoverCapabilities: async () => ({ capabilities: [] }),
    readConfiguration: async () => ({}),
  };
  assert.equal(assertAdapter(base), base);
  assert.throws(() => assertAdapter({ ...base, discoverCapabilities: undefined }), /discoverCapabilities/);
  assert.throws(() => assertAdapter({ ...base, supportedActionTypes: undefined }), /supportedActionTypes/);
  assert.throws(
    () => assertAdapter({ ...base, executeAction: async () => ({}), supportedActionTypes: ['block_ip'] }),
    /without a verifyAction/,
  );
});
