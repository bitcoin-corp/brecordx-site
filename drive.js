/* bRecordX x bDriveX: keep sealed records in your bDriveX, and read them all back.

   One account on every b*X site (owner, 12 Dec 2026): brecordx.com signs your bWalletX in to the same bDriveX account
   you use on bdrivex.com. A record is saved the way bdrivex.com saves any file (sealed again in this browser with a
   fresh file key, that key wrapped by your wallet), so it also shows on bdrivex.com as brecordx-….brx.json. bDriveX
   only ever holds ciphertext of ciphertext: it can't read the file, its name, or the record inside.

   The exported functions need no page, so test/drive.test.mjs runs them against a real bDriveX server. */
import { api, signIn, uploadFile, saveKeyWrap, unwrapKey } from './bdx/bdx-client.js';
import { HEADER, SEG, TAG, checkHeader, importKey, openMeta, openSegment, plainSizeOf, segmentCount, unb64u } from './bdx/bdx-crypto.js';

export const DRIVE = 'https://files.bdrivex.com';
const SUFFIX = '.brx.json';
const MAX_LIST = 1000;
const enc = new TextEncoder();
const dec = new TextDecoder();

/** Sign in to bDriveX with the wallet: one signature, no password. Resolves with { token, identityKey, expiresAt }. */
export async function signInDrive(base, wallet, identityKey) {
  return signIn(base, {
    identityKey,
    signChallenge: async (ch) => {
      const { signature } = await wallet.createSignature({
        protocolID: ch.protocolID, keyID: ch.keyID, counterparty: 'anyone', data: Array.from(enc.encode(ch.message)),
      });
      return { signature: Array.from(signature) };
    },
  });
}

/** The file name a record is kept under: its key ID is unique, so the name is too. */
export const nameOf = (env) => 'brecordx-' + String(env.sealedAt || '').slice(0, 10) + '-' + env.keyID + SUFFIX;

/** Save one sealed record (the .brx.json envelope) to bDriveX. Resolves with { hash, name }. */
export async function saveRecord({ base, token, wallet, env }) {
  const bytes = enc.encode(JSON.stringify(env));
  const name = nameOf(env);
  const up = await uploadFile({
    base, token, name, type: 'application/json',
    source: { size: bytes.length, read: async (s, e) => bytes.subarray(s, e) },
  });
  await saveKeyWrap({ base, token, wallet, hash: up.hash, key: up.key });
  return { hash: up.hash, name };
}

/** Open a whole BDX1 blob that is already in memory (records are small: one segment). */
async function openBlob(ck, sealed) {
  const header = sealed.subarray(0, HEADER);
  checkHeader(header);
  const plainSize = plainSizeOf(sealed.length);
  const n = segmentCount(plainSize);
  const out = new Uint8Array(plainSize);
  let at = HEADER;
  for (let i = 0; i < n; i++) {
    const last = i === n - 1;
    const len = (last ? plainSize - i * SEG : SEG) + TAG;
    out.set(await openSegment(ck, header, i, last, sealed.subarray(at, at + len)), i * SEG);
    at += len;
  }
  return out;
}

/**
 * Every bRecordX record in this bDriveX account, as envelopes ready for bRecordX.open. Files that are not records
 * are left alone (their names are read, never their contents). Resolves with { records, skipped }, where skipped
 * counts records that could not be read back.
 */
export async function listRecords({ base, token, wallet, check, onProgress }) {
  const a = api(base, token);
  const { files } = await a.get('/v1/files');
  const records = [];
  const seen = new Set();
  let skipped = 0;
  const list = files.filter((f) => f.keyWrap).slice(0, MAX_LIST);
  for (let i = 0; i < list.length; i++) {
    const f = list[i];
    onProgress?.({ done: i, total: list.length });
    let ck;
    try {
      ck = await importKey(unb64u(await unwrapKey(wallet, f.hash, f.keyWrap)));
      const { meta } = await openMeta(ck, f.meta);
      if (!meta || typeof meta.name !== 'string' || !meta.name.endsWith(SUFFIX)) continue;
    } catch (e) {
      if (/denied|reject|cancel|declin|not allowed|permission/i.test(String(e && e.message))) throw e;
      continue; // a file this wallet can't open, or one made some other way: not ours to judge
    }
    try {
      const r = await a.call('GET', `/v1/blobs/${f.hash}`);
      const env = JSON.parse(dec.decode(await openBlob(ck, new Uint8Array(await r.arrayBuffer()))));
      if (check && check(env)) { skipped++; continue; }
      if (seen.has(env.keyID)) continue; // the same record saved twice
      seen.add(env.keyID);
      records.push({ env, hash: f.hash, savedAt: f.createdAt });
    } catch {
      skipped++;
    }
  }
  onProgress?.({ done: list.length, total: list.length });
  return { records, skipped };
}

/* ---------- the page ---------- */
if (typeof document !== 'undefined' && document.getElementById('rec')) {
  const $ = (id) => document.getElementById(id);
  const page = () => window.bRecordXPage;
  const STORE = 'brecordx.bdrivex';
  const savedKeys = new Set(JSON.parse(localStorage.getItem(STORE + '.saved') || '[]'));
  const remember = (keyID) => {
    savedKeys.add(keyID);
    localStorage.setItem(STORE + '.saved', JSON.stringify([...savedKeys].slice(-5000)));
  };

  const say = (el, text, kind) => {
    el.textContent = text || '';
    el.hidden = !text;
    el.className = 'msg' + (kind ? ' ' + kind : '');
  };
  const why = (e) => {
    const m = String((e && e.message) || e || '');
    if (/denied|reject|cancel|declin|not allowed|permission/i.test(m)) return 'Your wallet said no, so nothing changed.';
    if (e && e.status === 413) return 'Your bDriveX is full.';
    if (/fetch|network/i.test(m)) return 'Could not reach bDriveX. Check your connection and try again.';
    return m || 'Something went wrong. Try again.';
  };

  /** A bDriveX session for the connected wallet: reuse a saved one, else sign in (one wallet signature). */
  const session = async (fresh = false) => {
    const p = page();
    const wallet = await p.needWallet();
    const key = p.key();
    let s = null;
    try { s = JSON.parse(localStorage.getItem(STORE) || 'null'); } catch {}
    if (!fresh && s && s.identityKey === key && s.token && Number(s.expiresAt) > Date.now() + 60_000) return { wallet, token: s.token };
    s = await signInDrive(DRIVE, wallet, key);
    localStorage.setItem(STORE, JSON.stringify({ token: s.token, identityKey: s.identityKey, expiresAt: s.expiresAt }));
    return { wallet, token: s.token };
  };
  /** Run `fn` with a session; if bDriveX has forgotten the saved one, sign in again once. */
  const withDrive = async (fn) => {
    try { return await fn(await session()); } catch (e) {
      if (e && e.status === 401) return fn(await session(true));
      throw e;
    }
  };
  document.addEventListener('bwalletx:disconnected', () => localStorage.removeItem(STORE));

  const saveAll = async (envs, btn, msg) => {
    const todo = envs.filter((env) => !savedKeys.has(env.keyID));
    say(msg, '');
    if (!todo.length) return say(msg, envs.length > 1 ? 'These are already in your bDriveX.' : 'This one is already in your bDriveX.', 'ok');
    const label = btn.textContent;
    btn.disabled = true;
    try {
      let n = 0;
      await withDrive(async ({ wallet, token }) => {
        for (const env of todo) {
          btn.textContent = todo.length > 1 ? `Saving ${n + 1} of ${todo.length}…` : 'Saving…';
          await saveRecord({ base: DRIVE, token, wallet, env });
          remember(env.keyID);
          n++;
        }
      });
      say(msg, (n > 1 ? `Saved ${n} records` : 'Saved') + ' to your bDriveX. Open them from any device with "Show my records", or see them on bdrivex.com.', 'ok');
    } catch (e) {
      say(msg, why(e));
    } finally {
      btn.disabled = false;
      btn.textContent = label;
    }
  };

  let lastSealed = null;
  document.addEventListener('brecordx:sealed', (e) => {
    lastSealed = e.detail.env;
    say($('driveMsg'), '');
  });
  $('saveDrive').addEventListener('click', () => lastSealed && saveAll([lastSealed], $('saveDrive'), $('driveMsg')));

  let lastOpened = [];
  document.addEventListener('brecordx:opened', (e) => {
    lastOpened = e.detail.fromDrive ? [] : e.detail.envs;
    $('openedActs').hidden = !lastOpened.length;
    say($('openedDriveMsg'), '');
    $('saveOpened').textContent = lastOpened.length > 1 ? 'Save these to my bDriveX' : 'Save it to my bDriveX';
  });
  $('saveOpened').addEventListener('click', () => lastOpened.length && saveAll(lastOpened, $('saveOpened'), $('openedDriveMsg')));

  $('myRecords').addEventListener('click', async () => {
    const btn = $('myRecords');
    const msg = $('openMsg');
    const p = page();
    say(msg, '');
    btn.disabled = true;
    btn.textContent = 'Opening your bDriveX…';
    try {
      const { records, skipped } = await withDrive(({ wallet, token }) =>
        listRecords({
          base: DRIVE, token, wallet, check: window.bRecordX.check,
          onProgress: ({ done, total }) => total > 3 && (btn.textContent = `Reading your bDriveX… ${done} of ${total}`),
        }));
      records.forEach((r) => remember(r.env.keyID));
      if (!records.length) {
        say(msg, 'No records in your bDriveX yet. Seal one above and press "Save to my bDriveX".', 'ok');
        return;
      }
      btn.textContent = 'Opening ' + records.length + (records.length > 1 ? ' records…' : ' record…');
      const { bodies, notes } = await p.openEnvelopes(records.map((r) => r.env), { fromDrive: true });
      notes.unshift(`Opened ${bodies.length} of ${records.length} from your bDriveX.`);
      if (skipped) notes.push(`${skipped} could not be read back.`);
      say(msg, notes.slice(0, 4).join(' '), bodies.length ? 'ok' : '');
    } catch (e) {
      say(msg, why(e));
    } finally {
      btn.disabled = false;
      btn.textContent = 'Show my records from bDriveX';
    }
  });
}
