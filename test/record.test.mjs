// Round trip of record.js against a real BRC-100 ProtoWallet (@bsv/sdk): seal, open, and refuse the wrong wallet.
//   SDK=/path/to/node_modules/@bsv/sdk/dist/esm/mod.js node test/record.test.mjs   (or have @bsv/sdk resolvable)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const { PrivateKey, ProtoWallet } = await import(process.env.SDK || '@bsv/sdk');
globalThis.window = globalThis;
new Function(readFileSync(fileURLToPath(new URL('../record.js', import.meta.url)), 'utf8'))();
const R = globalThis.bRecordX;

const me = new ProtoWallet(PrivateKey.fromRandom());
const other = new ProtoWallet(PrivateKey.fromRandom());
const { publicKey } = await me.getPublicKey({ identityKey: true });
const rec = { tool: 'Claude', asked: 'What is 2+2? ✓ ünïcödé', answered: 'Four.\nSecond line.' };

const env = await R.seal(me, publicKey, rec);
assert.equal(env.brecordx, 1);
assert.deepEqual(env.protocolID, [2, 'brecordx']);
assert.equal(env.owner, publicKey);
assert.equal(R.check(env), null);
assert.ok(!Buffer.from(env.ciphertext, 'base64').toString('utf8').includes('2+2'), 'ciphertext must not hold the words');

// Survives a save to file and back.
const back = await R.open(me, JSON.parse(JSON.stringify(env)));
assert.equal(back.asked, rec.asked);
assert.equal(back.answered, rec.answered);
assert.equal(back.tool, 'Claude');

// Another wallet cannot open it.
await assert.rejects(R.open(other, env));
// Each record gets its own key.
const env2 = await R.seal(me, publicKey, rec);
assert.notEqual(env2.keyID, env.keyID);
// Refusals.
await assert.rejects(R.seal(me, publicKey, { tool: 'x', asked: ' ', answered: '' }), /Paste/);
await assert.rejects(R.seal(me, publicKey, { asked: 'a'.repeat(R.MAX_BYTES + 1) }), /too long/);
assert.match(R.check({ brecordx: 1, protocolID: [2, 'other'], keyID: 'k', ciphertext: 'AA==' }), /different protocol/);
assert.match(R.check({}), /not a bRecordX/);
console.log('record.js: all checks passed');
