/* bRecordX recorder (client only, no server). Seals one AI exchange (what you asked, what it answered) with your
   bWalletX keys over BRC-100 encrypt, and opens it again with decrypt. Nothing is uploaded: the sealed record stays
   on this page until you save it as a file.

   Keys: BRC-42/43 protocol [2, 'brecordx'], counterparty 'self', a fresh keyID per record, so every record has its
   own key and only the wallet that sealed it can open it. Your wallet asks before any site uses this protocol.

   The pure parts (envelope, checks) are exported as window.bRecordX for tests: test/record.test.mjs. */
(() => {
  const PROTOCOL = [2, 'brecordx'];
  const MAX_BYTES = 200 * 1024;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const b64 = (bytes) => {
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.slice(i, i + 0x8000));
    return btoa(s);
  };
  const unb64 = (s) => Array.from(atob(s), (c) => c.charCodeAt(0));
  const newKeyID = () => {
    const r = new Uint8Array(8);
    crypto.getRandomValues(r);
    return 'r' + Date.now().toString(36) + '-' + Array.from(r, (b) => b.toString(16).padStart(2, '0')).join('');
  };

  /** Seal { tool, asked, answered } with `wallet`. Resolves with the envelope to keep. */
  async function seal(wallet, identityKey, rec, now = new Date()) {
    const body = {
      v: 1,
      tool: String(rec.tool || '').slice(0, 60),
      asked: String(rec.asked || ''),
      answered: String(rec.answered || ''),
      at: now.toISOString(),
    };
    if (!body.asked.trim() && !body.answered.trim()) throw new Error('Paste what you asked or what it answered first.');
    const plaintext = Array.from(enc.encode(JSON.stringify(body)));
    if (plaintext.length > MAX_BYTES) throw new Error('That is too long for one record (200 KB at most). Split it in two.');
    const keyID = newKeyID();
    const { ciphertext } = await wallet.encrypt({ plaintext, protocolID: PROTOCOL, keyID, counterparty: 'self' });
    return {
      brecordx: 1,
      protocolID: PROTOCOL,
      keyID,
      owner: identityKey,
      sealedAt: body.at,
      ciphertext: b64(ciphertext),
    };
  }

  /** Is `x` a sealed record this page can open? Returns an error message or null. */
  function check(x) {
    if (!x || typeof x !== 'object' || x.brecordx !== 1) return 'This is not a bRecordX record.';
    if (!Array.isArray(x.protocolID) || x.protocolID[0] !== PROTOCOL[0] || x.protocolID[1] !== PROTOCOL[1])
      return 'This record uses a different protocol.';
    if (typeof x.keyID !== 'string' || !x.keyID || x.keyID.length > 200) return 'This record has no key ID.';
    if (typeof x.ciphertext !== 'string' || !/^[A-Za-z0-9+/]+=*$/.test(x.ciphertext)) return 'This record is damaged.';
    return null;
  }

  /** Open a sealed record with `wallet`. Resolves with { tool, asked, answered, at }. */
  async function open(wallet, x) {
    const bad = check(x);
    if (bad) throw new Error(bad);
    const { plaintext } = await wallet.decrypt({
      ciphertext: unb64(x.ciphertext),
      protocolID: PROTOCOL,
      keyID: x.keyID,
      counterparty: 'self',
    });
    const body = JSON.parse(dec.decode(new Uint8Array(plaintext)));
    if (!body || body.v !== 1) throw new Error('This record is damaged.');
    return body;
  }

  window.bRecordX = { seal, open, check, PROTOCOL, MAX_BYTES };
  if (typeof document === 'undefined' || !document.getElementById('rec')) return;

  /* ---------- the page ---------- */
  const $ = (id) => document.getElementById(id);
  let wallet = null;
  let key = null;
  let sealed = null;

  const say = (el, text, kind) => {
    el.textContent = text || '';
    el.hidden = !text;
    el.className = 'msg' + (kind ? ' ' + kind : '');
  };
  const short = (k) => (k ? k.slice(0, 6) + '…' + k.slice(-4) : '');
  const kb = (n) => (n < 1024 ? n + ' bytes' : (n / 1024).toFixed(1) + ' KB');

  document.addEventListener('bwalletx:connected', (e) => {
    wallet = e.detail && e.detail.wallet;
    key = e.detail && e.detail.identityKey;
    $('who').textContent = key ? 'Sealing with ' + short(key) : '';
  });
  document.addEventListener('bwalletx:disconnected', () => {
    wallet = null;
    key = null;
    $('who').textContent = '';
  });

  /** Make sure a wallet is connected: click the Connect button and wait for it. */
  const needWallet = () =>
    wallet
      ? Promise.resolve(wallet)
      : new Promise((resolve, reject) => {
          const btn = document.querySelector('.bwxc');
          if (!btn) return reject(new Error('Connect bWalletX first.'));
          const ok = (e) => (cleanup(), resolve(e.detail.wallet));
          const t = setTimeout(() => (cleanup(), reject(new Error('Connect bWalletX first, then try again.'))), 180000);
          const cleanup = () => (clearTimeout(t), document.removeEventListener('bwalletx:connected', ok));
          document.addEventListener('bwalletx:connected', ok);
          btn.click();
        });

  const why = (e) => {
    const m = String((e && e.message) || e || '');
    if (/denied|reject|cancel|declin|not allowed|permission/i.test(m)) return 'Your wallet said no, so nothing was sealed.';
    return m || 'Something went wrong. Try again.';
  };

  $('rec').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const go = $('seal');
    say($('recMsg'), '');
    go.disabled = true;
    go.textContent = 'Waiting for your wallet…';
    try {
      const w = await needWallet();
      sealed = await seal(w, key, { tool: $('tool').value, asked: $('asked').value, answered: $('answered').value });
      $('sKey').textContent = sealed.keyID;
      $('sSize').textContent = kb(atob(sealed.ciphertext).length);
      $('sOwner').textContent = short(sealed.owner);
      $('sBytes').textContent = sealed.ciphertext.slice(0, 220) + (sealed.ciphertext.length > 220 ? '…' : '');
      $('sealedBox').hidden = false;
      $('opened').hidden = true;
      $('sealedBox').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (e) {
      say($('recMsg'), why(e));
    } finally {
      go.disabled = false;
      go.textContent = 'Seal it with my bWalletX';
    }
  });

  const show = (body) => {
    $('oTool').textContent = body.tool || 'AI';
    $('oAt').textContent = new Date(body.at).toLocaleString();
    $('oAsked').textContent = body.asked || '(nothing)';
    $('oAnswered').textContent = body.answered || '(nothing)';
    $('opened').hidden = false;
    $('opened').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };

  $('openNow').addEventListener('click', async () => {
    if (!sealed) return;
    try {
      show(await open(await needWallet(), sealed));
    } catch (e) {
      say($('recMsg'), why(e));
    }
  });

  $('save').addEventListener('click', () => {
    if (!sealed) return;
    const blob = new Blob([JSON.stringify(sealed, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'brecordx-' + sealed.sealedAt.slice(0, 10) + '-' + sealed.keyID.slice(-6) + '.brx.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  });

  const openFile = async (file) => {
    say($('openMsg'), '');
    if (!file) return;
    if (file.size > MAX_BYTES * 2) return say($('openMsg'), 'That file is too big to be a bRecordX record.');
    let x;
    try {
      x = JSON.parse(await file.text());
    } catch {
      return say($('openMsg'), 'This is not a bRecordX record.');
    }
    const bad = check(x);
    if (bad) return say($('openMsg'), bad);
    try {
      const w = await needWallet();
      if (x.owner && key && x.owner !== key)
        return say($('openMsg'), 'This record was sealed by another wallet (' + short(x.owner) + '). Only that wallet can open it.');
      show(await open(w, x));
    } catch (e) {
      say($('openMsg'), why(e).replace('sealed', 'opened'));
    }
  };
  $('file').addEventListener('change', (e) => openFile(e.target.files && e.target.files[0]));
  const drop = $('drop');
  ['dragenter', 'dragover'].forEach((t) => drop.addEventListener(t, (e) => (e.preventDefault(), drop.classList.add('over'))));
  ['dragleave', 'drop'].forEach((t) => drop.addEventListener(t, () => drop.classList.remove('over')));
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    openFile(e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]);
  });
})();
