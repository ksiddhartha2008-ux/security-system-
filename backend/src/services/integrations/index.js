/**
 * Integration registry.
 *
 * One place that knows which adapters exist, what they claim, and what they last
 * proved. Routes and the operator plane ask the registry; no route talks to a
 * provider directly.
 */
import { IntegrationState, assertAdapter, classifyFailure } from './contract.js';
import { createCloudflareAdapter } from './cloudflare.js';
import { createSuricataAdapter } from './suricata.js';
import { createWazuhAdapter } from './wazuh.js';

export function createIntegrationRegistry({ adapters = [], logger = console } = {}) {
  const map = new Map();

  const registry = {
    register(adapter) {
      assertAdapter(adapter);
      if (map.has(adapter.key)) throw new TypeError(`adapter ${adapter.key} is already registered`);
      map.set(adapter.key, adapter);
      return adapter;
    },

    get(key) {
      return map.get(key) ?? null;
    },

    /** Static description only: no provider call, safe for a page render. */
    catalog() {
      return [...map.values()].map((adapter) => ({
        key: adapter.key,
        provider: adapter.provider,
        product: adapter.product,
        adapterVersion: adapter.adapterVersion,
        supportedApiVersions: adapter.supportedApiVersions,
        requiredPermissions: adapter.requiredPermissions,
        supportedActionTypes: adapter.supportedActionTypes,
        configured: Boolean(adapter.configured),
        limitations: adapter.limitations ?? [],
      }));
    },

    /**
     * Probe every adapter. One adapter failing must not hide the state of the
     * others, so a thrown describe() becomes an ERROR record for that key.
     */
    async describeAll({ only = null } = {}) {
      const keys = only ? only.filter((key) => map.has(key)) : [...map.keys()];
      const results = [];
      for (const key of keys) {
        const adapter = map.get(key);
        try {
          if (typeof adapter.describe === 'function') {
            results.push(await adapter.describe());
          } else {
            const discovered = await adapter.discoverCapabilities();
            results.push({
              key: adapter.key,
              provider: adapter.provider,
              configured: Boolean(adapter.configured),
              state: IntegrationState.CONNECTED,
              checkedAt: new Date().toISOString(),
              capabilities: discovered?.capabilities ?? [],
              limitations: discovered?.limitations ?? adapter.limitations ?? [],
            });
          }
        } catch (error) {
          const diagnosis = classifyFailure(error);
          results.push({
            key: adapter.key,
            provider: adapter.provider,
            configured: Boolean(adapter.configured),
            state: diagnosis.state,
            checkedAt: new Date().toISOString(),
            capabilities: [],
            error: { code: diagnosis.code, detail: diagnosis.detail },
            limitations: adapter.limitations ?? [],
          });
          logger.warn?.(`[integrations] ${key} describe failed: ${diagnosis.code}`);
        }
      }
      return results;
    },
  };

  for (const adapter of adapters) registry.register(adapter);
  return registry;
}

/**
 * Wire the adapters this build ships. Credentials and collectors are injected so
 * tests never touch the environment or the database.
 */
export function createDefaultRegistry({
  env = process.env,
  fetchImpl,
  collectors,
  latestEventAt,
  wazuhClient,
  now,
} = {}) {
  return createIntegrationRegistry({
    adapters: [
      createCloudflareAdapter({ fetchImpl, token: env.SF_CLOUDFLARE_API_TOKEN, zoneNames: String(env.SF_CLOUDFLARE_ZONE_NAMES ?? '').split(',').map((v) => v.trim()).filter(Boolean) }),
      createSuricataAdapter({ listCollectors: collectors, latestEventAt, now }),
      createWazuhAdapter({ client: wazuhClient, now }),
    ],
  });
}

export { createCloudflareAdapter } from './cloudflare.js';
export { createSuricataAdapter } from './suricata.js';
export { createWazuhAdapter } from './wazuh.js';
