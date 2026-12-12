// drive.js against a real bDriveX server: sign in from brecordx.com, save records, list and open them again.
//   BDX_API=/path/to/bdrivex-api SDK=/path/to/@bsv/sdk/dist/esm/mod.js node test/drive.test.mjs
// Starts bdrivex-api on a free port in a temp folder; nothing touches files.bdrivex.com.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const API = process.env.BDX_API;
if (!API) { console.log('skip: set BDX_API to a bdrivex-api checkout to run this test'); process.exit(0); }
const { PrivateKey, ProtoWallet } = await import(process.env.SDK || '@bsv/sdk');
globalThis.window = globalThis;
new Function(readFileSync(fileURLToPath(new URL('../record.js', import.meta.url)), 'utf8'))();
const R = globalThis.bRecordX;
const D = await import('../drive.js');

// The browser sends Origin; Node's fetch doesn't. Send brecordx.com's, as the page would.
const ORIGIN = 'https://brecordx.com';
const realFetch = globalThis.fetch;
globalThis.fetch = (url, o = {}) => realFetch(url, { ...o, headers: { ...(o.headers || {}), origin: ORIGIN } });

const PORT = 8791, BASE = `http://127.0.0.1:${PORT}`, data = mkdtempSync(join(tmpdir(), 'brx-bdx-'));
const srv = spawn(process.execPath, [join(API, 'src/server.js')], {
  env: { ...process.env, PORT: String(PORT), DATA_DIR: data, ALLOWED_ORIGINS: ORIGIN, SESSION_SECRET: randomBytes(32).toString('hex') },
  stdio: ['ignore', 'ignore', 'inherit'],
});
for (let i = 0; ; i++) { try { await realFetch(BASE + '/health'); break; } catch { if (i > 50) throw new Error('bdrivex-api did not start'); await new Promise((r) => setTimeout(r, 100)); } }

try {
  const me = new ProtoWallet(PrivateKey.fromRandom());
  const other = new ProtoWallet(PrivateKey.fromRandom());
  const { publicKey: myKey } = await me.getPublicKey({ identityKey: true });
  const { publicKey: otherKey } = await other.getPublicKey({ identityKey: true });

  const s = await D.signInDrive(BASE, me, myKey);
  assert.ok(s.token && s.identityKey === myKey, 'signs in to bDriveX from brecordx.com with one signature');

  const a = await R.seal(me, myKey, { tool: 'Claude', asked: 'First?', answered: 'One.' }, new Date('2026-12-12T10:00:00Z'));
  const b = await R.seal(me, myKey, { tool: 'Cursor', asked: 'Second?', answered: 'Two.' }, new Date('2026-12-12T10:05:00Z'));
  const saved = await D.saveRecord({ base: BASE, token: s.token, wallet: me, env: a });
  assert.equal(saved.name, D.nameOf(a));
  assert.ok(saved.name.startsWith('brecordx-2026-12-12-') && saved.name.endsWith('.brx.json'));
  await D.saveRecord({ base: BASE, token: s.token, wallet: me, env: b });
  await D.saveRecord({ base: BASE, token: s.token, wallet: me, env: a }); // the same record twice

  // A file that isn't a record, saved the way bdrivex.com would: listed, but left alone.
  const { uploadFile, saveKeyWrap } = await import('../bdx/bdx-client.js');
  const photo = randomBytes(5000);
  const up = await uploadFile({ base: BASE, token: s.token, name: 'holiday.jpg', type: 'image/jpeg', source: { size: photo.length, read: async (x, y) => new Uint8Array(photo.subarray(x, y)) } });
  await saveKeyWrap({ base: BASE, token: s.token, wallet: me, hash: up.hash, key: up.key });

  const raw = await (await realFetch(BASE + '/v1/files', { headers: { authorization: `Bearer ${s.token}` } })).json();
  assert.equal(raw.files.length, 4, 'bDriveX holds four files');
  assert.ok(raw.files.every((f) => !JSON.stringify(f).includes('First?')), 'and none of them shows the words');

  const { records, skipped } = await D.listRecords({ base: BASE, token: s.token, wallet: me, check: R.check });
  assert.equal(skipped, 0);
  assert.deepEqual(records.map((r) => r.env.keyID).sort(), [a.keyID, b.keyID].sort(), 'lists the two records once each, not the photo');
  const opened = await Promise.all(records.map((r) => R.open(me, r.env)));
  assert.deepEqual(opened.map((x) => x.asked).sort(), ['First?', 'Second?'], 'and the wallet opens them');

  // Another wallet's account is its own: it sees none of these.
  const s2 = await D.signInDrive(BASE, other, otherKey);
  assert.equal((await D.listRecords({ base: BASE, token: s2.token, wallet: other, check: R.check })).records.length, 0, 'another wallet sees none of them');

  // A refusal from the wallet stops the listing instead of being skipped quietly.
  const refusing = { decrypt: async () => { throw new Error('User denied the request'); } };
  await assert.rejects(D.listRecords({ base: BASE, token: s.token, wallet: refusing, check: R.check }), /denied/);

  console.log('drive.test: all passed');
} finally {
  srv.kill();
  rmSync(data, { recursive: true, force: true });
}
