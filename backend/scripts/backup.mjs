/**
 * Encrypted backup CLI.
 *
 *   node backend/scripts/backup.mjs --source <db> --out-dir <dir> --label nightly --keep 7
 *   node backend/scripts/backup.mjs --verify --backup <file.sfbk>
 *   node backend/scripts/backup.mjs --inspect --backup <file.sfbk>
 *   node backend/scripts/backup.mjs --restore --backup <file.sfbk> --target <db> [--force] [--allow-live]
 *
 * The key comes from BACKUP_ENCRYPTION_KEY / BACKUP_ENCRYPTION_KEYS /
 * BACKUP_KEY_FILE. There is no unencrypted creation mode: without a key the
 * command fails instead of writing a plaintext copy.
 */
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import '../src/lib/loadEnv.js';
import { inspectBackup } from '../src/services/backup/encryption.js';
import { loadKeyring } from '../src/services/backup/keys.js';
import { createBackup, pruneBackups, restoreBackup, verifyBackup } from '../src/services/backup/service.js';

export { createBackup, verifyBackup, restoreBackup, pruneBackups };

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--source') args.source = argv[++i];
    else if (token === '--out-dir') args.outDir = argv[++i];
    else if (token === '--label') args.label = argv[++i];
    else if (token === '--keep') args.keep = Number(argv[++i]);
    else if (token === '--backup') args.backup = argv[++i];
    else if (token === '--target') args.target = argv[++i];
    else if (token === '--force') args.force = true;
    else if (token === '--allow-live') args.allowLive = true;
    else if (token === '--verify') args.verify = true;
    else if (token === '--inspect') args.inspect = true;
    else if (token === '--prune-only') args.pruneOnly = true;
  }
  return args;
}

function keyringFromEnv() {
  return loadKeyring(process.env);
}

const isDirectRun = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const args = parseArgs(process.argv.slice(2));
  const print = (value, code = 0) => {
    console.log(JSON.stringify(value, null, 2));
    process.exit(code);
  };
  try {
    const keyring = keyringFromEnv();
    if (args.inspect) {
      if (!args.backup) print({ error: 'Pass --backup <file>' }, 2);
      print(await inspectBackup(args.backup));
    }
    if (args.verify) {
      if (!args.backup) print({ error: 'Pass --backup <file>' }, 2);
      const result = await verifyBackup({ path: args.backup, keyring });
      print(result, result.ok ? 0 : 1);
    }
    if (args.pruneOnly) {
      const outDir = resolve(args.outDir ?? process.env.BACKUP_DIR ?? join(process.cwd(), 'backups'));
      const base = args.source ? resolve(args.source) : null;
      if (!base) print({ error: 'Pass --source so the retention pattern is known' }, 2);
      print(await pruneBackups({ outDir, base: base.split(/[\\/]/).pop().replace(/\.db$/i, '').toLowerCase(), keep: args.keep ?? Number(process.env.BACKUP_KEEP ?? 7) }));
    }
    if (args.backup && args.target) {
      const result = await restoreBackup({
        backup: args.backup,
        target: args.target,
        force: args.force,
        keyring,
        allowLive: args.allowLive,
      });
      print(result);
    }
    const source = resolve(args.source ?? join(process.cwd(), 'backend', 'data', 'secureflow.db'));
    if (!existsSync(source)) print({ error: `Database not found: ${source}` }, 2);
    const result = await createBackup({
      source,
      outDir: resolve(args.outDir ?? process.env.BACKUP_DIR ?? join(process.cwd(), 'backups')),
      label: args.label ?? 'manual',
      keep: args.keep ?? Number(process.env.BACKUP_KEEP ?? 7),
      keyring,
    });
    print(result);
  } catch (error) {
    console.error(`Backup command failed (${error.code ?? 'error'}): ${error.message}`);
    process.exit(1);
  }
}
