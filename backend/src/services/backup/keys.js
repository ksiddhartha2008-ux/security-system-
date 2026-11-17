import { Buffer } from 'node:buffer';
import { readFileSync, statSync } from 'node:fs';

/**
 * Backup encryption keys.
 *
 * A key never comes from the database, the backup directory, a user password or a
 * machine identifier. The keyring is read from the environment or from a key file
 * outside both the database and the backup directory. The keyring is versioned so
 * a backup records which key it needs and rotation never orphans old artifacts.
 */
export const KEY_BYTES = 32;
const ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

export class BackupKeyError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'BackupKeyError';
    this.code = code;
  }
}

function decodeKey(value, id) {
  const raw = String(value ?? '').trim();
  if (!raw) throw new BackupKeyError('backup_key_invalid', `The key for "${id}" is empty.`);
  let bytes;
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    bytes = Buffer.from(raw, 'hex');
  } else {
    // Accept base64 and base64url, padded or not. Anything that does not decode to
    // exactly 32 bytes is rejected rather than stretched or hashed into shape.
    bytes = Buffer.from(raw.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  }
  if (bytes.length !== KEY_BYTES) {
    throw new BackupKeyError('backup_key_invalid', `The key for "${id}" must decode to ${KEY_BYTES} bytes, got ${bytes.length}.`);
  }
  return bytes;
}

function readKeyFile(path) {
  let stats;
  try {
    stats = statSync(path);
  } catch {
    throw new BackupKeyError('backup_key_file_missing', `The backup key file does not exist: ${path}`);
  }
  if (!stats.isFile()) throw new BackupKeyError('backup_key_file_invalid', 'The backup key path is not a file.');
  // A key file that other accounts can read is a deployment mistake, not a fatal
  // error on platforms without POSIX modes. Recorded as a warning, never a secret.
  const worldReadable = process.platform !== 'win32' && (stats.mode & 0o077) !== 0;
  let payload;
  try {
    payload = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new BackupKeyError('backup_key_file_invalid', 'The backup key file is not valid JSON.');
  }
  return { payload, worldReadable };
}

/** Build a keyring from an explicit map. Used by tests and by the CLI. */
export function createKeyring({ keys, activeId }) {
  const entries = new Map();
  for (const [id, value] of Object.entries(keys ?? {})) {
    if (!ID_PATTERN.test(id)) throw new BackupKeyError('backup_key_id_invalid', `Invalid key identifier: ${id}`);
    entries.set(id, decodeKey(value, id));
  }
  const resolvedActive = activeId ?? [...entries.keys()][0] ?? null;
  if (resolvedActive && !entries.has(resolvedActive)) {
    throw new BackupKeyError('backup_key_missing', `The active key "${resolvedActive}" is not in the keyring.`);
  }
  return {
    activeId: resolvedActive,
    ids: [...entries.keys()],
    has: (id) => entries.has(id),
    key: (id) => entries.get(id) ?? null,
    warnings: [],
  };
}

/**
 * Read the keyring from the environment or a key file.
 *
 * Supported shapes:
 *   BACKUP_ENCRYPTION_KEY + BACKUP_ENCRYPTION_KEY_ID       single active key
 *   BACKUP_ENCRYPTION_KEYS='{"v1":"<base64>","v2":"..."}'  versioned map
 *   BACKUP_KEY_FILE=/run/secrets/sf-backup-keys.json       same shapes from a file
 * The file form may also be a single raw key.
 */
export function loadKeyring(env = process.env) {
  const activeIdRaw = String(env.BACKUP_ENCRYPTION_KEY_ID ?? 'v1').trim();
  if (!ID_PATTERN.test(activeIdRaw)) {
    throw new BackupKeyError('backup_key_id_invalid', 'BACKUP_ENCRYPTION_KEY_ID must be 1 to 64 characters of A-Z, a-z, 0-9, dot, dash or underscore.');
  }

  const warnings = [];
  const filePath = String(env.BACKUP_KEY_FILE ?? '').trim();
  let payload = null;
  let source = 'environment';

  if (filePath) {
    const file = readKeyFile(filePath);
    payload = file.payload;
    source = `file:${filePath}`;
    if (file.worldReadable) {
      warnings.push('The backup key file is readable by other accounts. Restrict it to the service account (chmod 600).');
    }
  } else if (String(env.BACKUP_ENCRYPTION_KEYS ?? '').trim()) {
    try {
      payload = JSON.parse(env.BACKUP_ENCRYPTION_KEYS);
    } catch {
      throw new BackupKeyError('backup_key_invalid', 'BACKUP_ENCRYPTION_KEYS is not valid JSON.');
    }
  }

  // Structured form: { active, keys: { id: value } }. Flat map: { id: value }.
  let map = null;
  let activeId = activeIdRaw;
  if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
    if (payload.keys && typeof payload.keys === 'object') {
      map = payload.keys;
      if (payload.active) activeId = String(payload.active);
    } else {
      map = payload;
      if (map.active) {
        activeId = String(map.active);
        delete map.active;
      }
    }
  }

  if (map) {
    const entries = new Map();
    for (const [id, value] of Object.entries(map)) {
      if (!ID_PATTERN.test(id)) throw new BackupKeyError('backup_key_id_invalid', `Invalid key identifier: ${id}`);
      if (typeof value !== 'string') throw new BackupKeyError('backup_key_invalid', `The key for "${id}" must be a string.`);
      entries.set(id, decodeKey(value, id));
    }
    if (entries.size === 0) throw new BackupKeyError('backup_key_missing', 'The backup keyring is empty.');
    if (!entries.has(activeId)) {
      throw new BackupKeyError('backup_key_missing', `The active key "${activeId}" is not in the keyring. Configured ids: ${[...entries.keys()].join(', ')}.`);
    }
    return {
      activeId,
      ids: [...entries.keys()],
      has: (id) => entries.has(id),
      key: (id) => entries.get(id) ?? null,
      warnings,
      source,
    };
  }

  const single = String(env.BACKUP_ENCRYPTION_KEY ?? '').trim();
  if (!single) {
    throw new BackupKeyError(
      'backup_key_missing',
      'No backup encryption key is configured. Set BACKUP_ENCRYPTION_KEY (32 random bytes, base64) or BACKUP_KEY_FILE. Backups are never written unencrypted.',
    );
  }
  const entries = new Map([[activeId, decodeKey(single, activeId)]]);
  return {
    activeId,
    ids: [activeId],
    has: (id) => entries.has(id),
    key: (id) => entries.get(id) ?? null,
    warnings,
    source,
  };
}
