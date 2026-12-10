import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

export function deploy(env = process.env, run = spawnSync) {
  const names = ['PAYOS_CLIENT_ID', 'PAYOS_API_KEY', 'PAYOS_CHECKSUM_KEY'];
  const supplied = names.filter((name) => env[name]?.trim());
  if (supplied.length && supplied.length !== names.length) {
    throw new Error(`Missing build secrets: ${names.filter((name) => !env[name]?.trim()).join(', ')}`);
  }
  let directory;
  try {
    const args = ['exec', 'wrangler', 'deploy'];
    if (supplied.length) {
      directory = mkdtempSync(join(tmpdir(), 'pay-personal-deploy-'));
      const file = join(directory, 'secrets.json');
      writeFileSync(file, JSON.stringify(Object.fromEntries(names.map((name) => [name, env[name]]))), { mode: 0o600 });
      args.push('--secrets-file', file);
    }
    const result = run('pnpm', args, { stdio: 'inherit', env });
    if (result.error) throw result.error;
    if (result.signal) throw new Error(`Deployment terminated: ${result.signal}`);
    return result.status ?? 1;
  } finally {
    if (directory) rmSync(directory, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    process.exitCode = deploy();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
