/**
 * Provider-neutral integration contract.
 *
 * SecureFlow orchestrates infrastructure it does not own. Every provider therefore
 * declares what it can do, what it was asked to do, and what it actually proved.
 * Three rules follow from that and are enforced here rather than in the UI:
 *
 * 1. A configuration value is never a capability. `CONFIGURED` means "the operator
 *    supplied what the adapter needs", nothing more.
 * 2. `VERIFIED` requires evidence produced by the provider or by the traffic path.
 *    No adapter may return it from a configuration read.
 * 3. A failed probe degrades one capability, not the whole product, and the failure
 *    keeps its provider error code so an operator can tell a bad token from an
 *    outage.
 */

export const IntegrationState = Object.freeze({
  NOT_CONFIGURED: 'NOT_CONFIGURED',
  CONFIGURED: 'CONFIGURED',
  CONNECTED: 'CONNECTED',
  HEALTHY: 'HEALTHY',
  DEGRADED: 'DEGRADED',
  ERROR: 'ERROR',
  UNAVAILABLE: 'UNAVAILABLE',
  BLOCKED: 'BLOCKED',
  VERIFIED: 'VERIFIED',
});

/** How a capability was demonstrated. Ordered from weakest to strongest. */
export const EvidenceKind = Object.freeze({
  CONFIGURATION: 'CONFIGURATION',
  TELEMETRY: 'TELEMETRY',
  READ_BACK: 'READ_BACK',
  TRAFFIC_PATH: 'TRAFFIC_PATH',
});

export const CapabilityStatus = Object.freeze({
  SUPPORTED: 'SUPPORTED',
  UNSUPPORTED: 'UNSUPPORTED',
  BLOCKED: 'BLOCKED',
  ERROR: 'ERROR',
});

export const FailureCode = Object.freeze({
  AUTHENTICATION_FAILED: 'AUTHENTICATION_FAILED',
  PERMISSION_DENIED: 'PERMISSION_DENIED',
  NOT_SUPPORTED: 'NOT_SUPPORTED',
  RATE_LIMITED: 'RATE_LIMITED',
  PROVIDER_ERROR: 'PROVIDER_ERROR',
  TIMEOUT: 'TIMEOUT',
  NETWORK_ERROR: 'NETWORK_ERROR',
  MALFORMED_RESPONSE: 'MALFORMED_RESPONSE',
  NOT_CONFIGURED: 'NOT_CONFIGURED',
});

const FAILURE_STATE = {
  [FailureCode.AUTHENTICATION_FAILED]: IntegrationState.ERROR,
  [FailureCode.PERMISSION_DENIED]: IntegrationState.DEGRADED,
  [FailureCode.NOT_SUPPORTED]: IntegrationState.DEGRADED,
  [FailureCode.RATE_LIMITED]: IntegrationState.DEGRADED,
  [FailureCode.PROVIDER_ERROR]: IntegrationState.UNAVAILABLE,
  [FailureCode.TIMEOUT]: IntegrationState.UNAVAILABLE,
  [FailureCode.NETWORK_ERROR]: IntegrationState.UNAVAILABLE,
  [FailureCode.MALFORMED_RESPONSE]: IntegrationState.ERROR,
  [FailureCode.NOT_CONFIGURED]: IntegrationState.NOT_CONFIGURED,
};

/**
 * Turn anything an adapter throws or receives into one failure record. Never
 * includes the request, the credentials or a response body: an operator gets the
 * status, the provider message where it is safe, and the code.
 */
export function classifyFailure(errorOrStatus) {
  const input = errorOrStatus;
  const status = typeof input === 'number' ? input : Number(input?.status ?? input?.statusCode ?? 0);
  const name = typeof input === 'object' && input !== null ? String(input.name ?? '') : '';
  const message = typeof input === 'object' && input !== null ? String(input.message ?? '') : '';

  if (status === 401) return failure(FailureCode.AUTHENTICATION_FAILED, 'The provider rejected the credential.', 401);
  if (status === 403) return failure(FailureCode.PERMISSION_DENIED, 'The credential lacks the permission this capability needs.', 403);
  if (status === 404) return failure(FailureCode.NOT_SUPPORTED, 'The provider has no such resource for this account or plan.', 404);
  if (status === 429) return failure(FailureCode.RATE_LIMITED, 'The provider rate limited the request; retry with backoff.', 429, true);
  if (status >= 500) return failure(FailureCode.PROVIDER_ERROR, 'The provider reported a server error.', status, true);
  if (name === 'TimeoutError' || name === 'AbortError' || /timed out|timeout/i.test(message)) {
    return failure(FailureCode.TIMEOUT, 'The provider did not answer inside the timeout.', null, true);
  }
  if (name === 'SyntaxError' || input?.malformed === true) {
    return failure(FailureCode.MALFORMED_RESPONSE, 'The provider answered with a body that is not the documented JSON shape.', status);
  }
  if (name === 'TypeError' || /fetch failed|ENOTFOUND|ECONNREFUSED|EAI_AGAIN|certificate/i.test(message)) {
    return failure(FailureCode.NETWORK_ERROR, 'The provider could not be reached from this host.', null, true);
  }
  if (status >= 400) return failure(FailureCode.PROVIDER_ERROR, 'The provider refused the request.', status);
  return failure(FailureCode.PROVIDER_ERROR, message ? message.slice(0, 180) : 'The check failed for an unclassified reason.', status || null);
}

function failure(code, detail, status = null, retryable = false) {
  return { code, detail, status, retryable, state: FAILURE_STATE[code] ?? IntegrationState.ERROR };
}

/** A capability is a claim with evidence attached, or it is not a claim. */
export function capability({
  key,
  label,
  evidenceKind = EvidenceKind.READ_BACK,
  status = CapabilityStatus.SUPPORTED,
  evidence = null,
  blocker = null,
  detail = null,
}) {
  if (!key) throw new TypeError('capability requires a key');
  if (!label) throw new TypeError(`capability ${key} requires a label`);
  if (evidence && !evidence.observedAt) throw new TypeError(`capability ${key} evidence requires observedAt`);
  if (status === CapabilityStatus.SUPPORTED && blocker) throw new TypeError(`capability ${key} cannot be supported and blocked at once`);
  return { key, label, evidenceKind, status, evidence, blocker, detail };
}

export function evidence({ kind = EvidenceKind.READ_BACK, observedAt = new Date().toISOString(), detail = null, source = null }) {
  return { kind, observedAt, detail, source };
}

/**
 * Derive the integration state from the capabilities the adapter just probed.
 *
 * VERIFIED requires that every supported capability carries evidence. One silent
 * gap is enough to drop the whole integration to DEGRADED: a control plane that
 * says "verified" while one control is unproven is lying about the others too.
 */
export function summarizeState({ configured, authFailure = null, capabilities = [] }) {
  if (!configured) return IntegrationState.NOT_CONFIGURED;
  if (authFailure) return authFailure.state ?? IntegrationState.ERROR;
  // A capability that could not be read at all outranks a partial result: the
  // integration is in an error state until every probed capability answers.
  if (capabilities.some((item) => item.status === CapabilityStatus.ERROR)) return IntegrationState.ERROR;

  const supported = capabilities.filter((item) => item.status === CapabilityStatus.SUPPORTED);

  // A capability we meant to read but could not is an unproven control. This is
  // checked before the "nothing supported" case, because an integration whose only
  // capability is blocked is degraded, not merely configured. UNSUPPORTED is
  // different: the plan does not offer it, so nothing was claimed for it.
  if (capabilities.some((item) => item.status === CapabilityStatus.BLOCKED)) return IntegrationState.DEGRADED;
  if (supported.length === 0) return IntegrationState.CONFIGURED;

  const withEvidence = supported.filter((item) => item.evidence?.observedAt);
  if (withEvidence.length === supported.length) return IntegrationState.VERIFIED;
  if (withEvidence.length > 0) return IntegrationState.DEGRADED;

  // Every capability answered but none produced evidence: the connection works.
  return IntegrationState.CONNECTED;
}

/** Reject an adapter that does not implement the surface the registry promises. */
export function assertAdapter(adapter) {
  const required = ['key', 'provider', 'product', 'adapterVersion', 'supportedApiVersions', 'requiredPermissions'];
  for (const field of required) {
    if (adapter?.[field] === undefined || adapter?.[field] === null) {
      throw new TypeError(`adapter is missing ${field}`);
    }
  }
  for (const method of ['testConnection', 'discoverCapabilities', 'readConfiguration']) {
    if (typeof adapter[method] !== 'function') {
      throw new TypeError(`adapter ${adapter.key} is missing ${method}()`);
    }
  }
  if (adapter.executeAction && typeof adapter.verifyAction !== 'function') {
    throw new TypeError(`adapter ${adapter.key} executes actions without a verifyAction()`);
  }
  if (!Array.isArray(adapter.supportedActionTypes)) {
    throw new TypeError(`adapter ${adapter.key} must declare supportedActionTypes, empty when read only`);
  }
  return adapter;
}

/**
 * Run one probe and keep its outcome local to a single capability, so a 403 on
 * the rate-limit endpoint does not turn a working WAF read into a failed
 * integration.
 */
export async function probe(run, { capability: cap, onFailure }) {
  try {
    const result = await run();
    return result;
  } catch (error) {
    const diagnosis = classifyFailure(error);
    if (onFailure) onFailure(diagnosis);
    if (!cap) return { ok: false, error: diagnosis };
    return {
      ok: false,
      error: diagnosis,
      capability: capability({
        key: cap.key,
        label: cap.label,
        evidenceKind: cap.evidenceKind,
        status: diagnosis.code === FailureCode.NOT_SUPPORTED ? CapabilityStatus.UNSUPPORTED
          : diagnosis.code === FailureCode.PERMISSION_DENIED ? CapabilityStatus.BLOCKED
            : CapabilityStatus.ERROR,
        blocker: diagnosis.detail,
      }),
    };
  }
}
