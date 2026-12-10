import assert from 'node:assert/strict';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { deploy } from './deploy.mjs';

const secrets = { PAYOS_CLIENT_ID: 'test-client', PAYOS_API_KEY: 'test-api', PAYOS_CHECKSUM_KEY: 'test-checksum' };
let file;
const run = (status) => (command, args) => {
  assert.equal(command, 'pnpm');
  assert.deepEqual(args.slice(0, 3), ['exec', 'wrangler', 'deploy']);
  assert.equal(args[3], '--secrets-file');
  file = args[4];
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), secrets);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  return { status };
};
assert.equal(deploy(secrets, run(0)), 0);
assert.equal(existsSync(file), false);
assert.equal(deploy(secrets, run(7)), 7);
assert.equal(existsSync(file), false);
assert.throws(() => deploy(secrets, (...args) => { run(0)(...args); throw new Error('network failure'); }), /network failure/);
assert.equal(existsSync(file), false);
assert.throws(() => deploy({ PAYOS_CLIENT_ID: 'test' }, () => assert.fail('must not deploy')), /PAYOS_API_KEY, PAYOS_CHECKSUM_KEY/);
assert.throws(() => deploy({ ...secrets, PAYOS_API_KEY: '   ' }, () => assert.fail('must not deploy')), /PAYOS_API_KEY/);
assert.equal(deploy({}, (command, args) => {
  assert.deepEqual(args, ['exec', 'wrangler', 'deploy']);
  return { status: 0 };
}), 0);
console.log('PASS: build secret forwarding, permissions, cleanup on success/failure, partial rejection, runtime inheritance');
