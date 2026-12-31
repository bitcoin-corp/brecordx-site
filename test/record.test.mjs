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
// Switched accounts since Connect: the page still remembers the old key, but the owner is the key the wallet seals to now.
const { publicKey: oldKey } = await other.getPublicKey({ identityKey: true });
const switched = await R.seal(me, oldKey, rec);
assert.equal(switched.owner, publicKey, 'owner must be asked of the wallet, not taken from what Connect remembered');
assert.equal((await R.open(me, switched)).asked, rec.asked);
// Refusals.
await assert.rejects(R.seal(me, publicKey, { tool: 'x', asked: ' ', answered: '' }), /Paste/);
await assert.rejects(R.seal(me, publicKey, { asked: 'a'.repeat(R.MAX_BYTES + 1) }), /too long/);
assert.match(R.check({ brecordx: 1, protocolID: [2, 'other'], keyID: 'k', ciphertext: 'AA==' }), /different protocol/);
assert.match(R.check({}), /not a bRecordX/);

// Records from the bwalletx CLI recorder: sealed TO the owner's identity key by a one-time sender key
// (same as bwalletx src/record/seal.ts). They carry `sender`; the owner opens them with counterparty = sender.
const sender = PrivateKey.fromRandom();
const body = { v: 1, tool: 'Claude Code', asked: 'yes build it', answered: 'Built.', at: new Date().toISOString(), model: 'claude-opus-5-5' };
const { ciphertext } = await new ProtoWallet(sender).encrypt({
  plaintext: Array.from(new TextEncoder().encode(JSON.stringify(body))),
  protocolID: [2, 'brecordx'],
  keyID: 'cli-1',
  counterparty: publicKey,
});
const cliEnv = {
  brecordx: 1, protocolID: [2, 'brecordx'], keyID: 'cli-1', owner: publicKey,
  sender: sender.toPublicKey().toString(), sealedAt: body.at, ciphertext: Buffer.from(ciphertext).toString('base64'),
};
assert.equal(R.check(cliEnv), null);
const opened = await R.open(me, cliEnv);
assert.equal(opened.asked, 'yes build it');
assert.equal(opened.model, 'claude-opus-5-5');
await assert.rejects(R.open(other, cliEnv));
// Without `sender` the owner's wallet would try 'self' and fail: the field matters.
await assert.rejects(R.open(me, { ...cliEnv, sender: undefined }));
assert.match(R.check({ ...cliEnv, sender: 'not-a-key' }), /damaged/);
assert.match(R.check({ ...cliEnv, sender: '04' + 'a'.repeat(64) }), /damaged/);

// Share: my wallet seals a copy for someone else; only they can open it, and it says it came from me.
const friend = new ProtoWallet(PrivateKey.fromRandom());
const { publicKey: friendKey } = await friend.getPublicKey({ identityKey: true });
const shared = await R.share(me, publicKey, friendKey, back);
assert.equal(shared.owner, friendKey);
assert.equal(shared.sender, publicKey);
assert.equal(R.check(JSON.parse(JSON.stringify(shared))), null);
assert.equal((await R.open(friend, JSON.parse(JSON.stringify(shared)))).asked, rec.asked);
await assert.rejects(R.open(me, shared)); // my wallet would try counterparty = me: this copy is theirs
await assert.rejects(R.open(other, shared));
await assert.rejects(R.share(me, publicKey, publicKey, back), /your own key/);
await assert.rejects(R.share(me, publicKey, 'nope', back), /not an identity key/);
// A shared CLI record keeps its tool/model.
assert.equal((await R.open(friend, await R.share(me, publicKey, friendKey, opened))).model, 'claude-opus-5-5');

// A real envelope from the CLI's own seal(), when a built bwalletx is at hand (CLI_SEAL=/path/to/dist/record/seal.js).
if (process.env.CLI_SEAL) {
  const { seal: cliSeal } = await import(process.env.CLI_SEAL);
  const real = await cliSeal(publicKey, { v: 1, tool: 'Claude Code', asked: 'from the CLI', answered: 'ok', at: new Date().toISOString() });
  assert.equal(R.check(real), null);
  assert.equal((await R.open(me, JSON.parse(JSON.stringify(real)))).asked, 'from the CLI');
  await assert.rejects(R.open(other, real));
  console.log('record.js: opened a real CLI envelope');
}
console.log('record.js: all checks passed');
