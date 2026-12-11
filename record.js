/* bRecordX recorder (client only, no server). Seals one AI exchange (what you asked, what it answered) with your
   bWalletX keys over BRC-100 encrypt, and opens it again with decrypt. Nothing is uploaded: the sealed record stays
   on this page until you save it as a file.

   Keys: BRC-42/43 protocol [2, 'brecordx'], a fresh keyID per record, so every record has its own key. Records
   sealed here use counterparty 'self'. Records from the bwalletx CLI recorder (Claude Code) are sealed TO your
   identity key by a one-time sender key, so the recorder never holds your private key; they carry `sender`, and
   your wallet opens them with counterparty = sender. Either way only your wallet can open them, and it asks first.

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

  const isKey = (k) => typeof k === 'string' && /^0[23][0-9a-fA-F]{64}$/.test(k);

  /** Is `x` a sealed record this page can open? Returns an error message or null. */
  function check(x) {
    if (!x || typeof x !== 'object' || x.brecordx !== 1) return 'This is not a bRecordX record.';
    if (!Array.isArray(x.protocolID) || x.protocolID[0] !== PROTOCOL[0] || x.protocolID[1] !== PROTOCOL[1])
      return 'This record uses a different protocol.';
    if (typeof x.keyID !== 'string' || !x.keyID || x.keyID.length > 200) return 'This record has no key ID.';
    if (typeof x.ciphertext !== 'string' || !/^[A-Za-z0-9+/]+=*$/.test(x.ciphertext)) return 'This record is damaged.';
    if (x.sender !== undefined && !isKey(x.sender)) return 'This record is damaged.';
    return null;
  }

  /** Open a sealed record with `wallet`. Resolves with { tool, asked, answered, at, model?, project? }. */
  async function open(wallet, x) {
    const bad = check(x);
    if (bad) throw new Error(bad);
    const { plaintext } = await wallet.decrypt({
      ciphertext: unb64(x.ciphertext),
      protocolID: PROTOCOL,
      keyID: x.keyID,
      counterparty: x.sender || 'self',
    });
    const body = JSON.parse(dec.decode(new Uint8Array(plaintext)));
    if (!body || body.v !== 1) throw new Error('This record is damaged.');
    return body;
  }

  window.bRecordX = { seal, open, check, isKey, PROTOCOL, MAX_BYTES };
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
    setupLine();
  });
  document.addEventListener('bwalletx:disconnected', () => {
    wallet = null;
    key = null;
    $('who').textContent = '';
    setupLine();
  });

  /* The one-line Claude Code setup, with the connected wallet's identity key filled in. */
  const setupLine = () => {
    const el = $('setupKey');
    if (!el) return;
    el.textContent = isKey(key) ? key : '<your identity key>';
    $('setupHint').textContent = isKey(key)
      ? 'That is your bWalletX identity key. It is public: records are sealed to it, and only your wallet can open them.'
      : 'Connect bWalletX above and your identity key fills in here.';
  };
  setupLine();
  const copy = $('copySetup');
  if (copy)
    copy.addEventListener('click', async () => {
      const text = $('setupCmd').textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = 'Copied';
      } catch {
        copy.textContent = 'Select and copy';
      }
      setTimeout(() => (copy.textContent = 'Copy'), 1800);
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

  /** Show opened records, oldest first (a session reads top to bottom). */
  const show = (bodies) => {
    const box = $('opened');
    box.textContent = '';
    bodies
      .slice()
      .sort((a, b) => String(a.at).localeCompare(String(b.at)))
      .forEach((body) => {
        const item = document.createElement('article');
        item.className = 'rec';
        const meta = document.createElement('p');
        meta.className = 'meta';
        const at = new Date(body.at);
        meta.textContent = [body.tool || 'AI', body.model, body.project, isNaN(at) ? '' : at.toLocaleString()]
          .filter(Boolean)
          .map((t) => String(t).slice(0, 80))
          .join(' · ');
        item.appendChild(meta);
        [['You asked', body.asked, ''], ['It answered', body.answered, ' a']].forEach(([label, text, cls]) => {
          const line = document.createElement('div');
          line.className = 'line' + cls;
          const small = document.createElement('small');
          small.textContent = label;
          const span = document.createElement('span');
          span.textContent = text || '(nothing)';
          line.append(small, span);
          item.appendChild(line);
        });
        if (body.redacted) {
          const r = document.createElement('p');
          r.className = 'red';
          r.textContent = 'Some secrets (keys, passwords) were blanked out before this was sealed.';
          item.appendChild(r);
        }
        box.appendChild(item);
      });
    box.hidden = !bodies.length;
    if (bodies.length) box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };

  $('openNow').addEventListener('click', async () => {
    if (!sealed) return;
    try {
      show([await open(await needWallet(), sealed)]);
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

  const MAX_FILES = 200;
  /** Open one or many saved .brx.json files. Your wallet asks first; a refusal stops the rest. */
  const openFiles = async (list) => {
    say($('openMsg'), '');
    const files = Array.from(list || []);
    if (!files.length) return;
    if (files.length > MAX_FILES) return say($('openMsg'), 'Open at most ' + MAX_FILES + ' records at a time.');
    const records = [];
    const notes = [];
    for (const file of files) {
      if (file.size > MAX_BYTES * 2) {
        notes.push(file.name + ': too big to be a bRecordX record.');
        continue;
      }
      try {
        const x = JSON.parse(await file.text());
        const bad = check(x);
        if (bad) notes.push(file.name + ': ' + bad);
        else records.push(x);
      } catch {
        notes.push(file.name + ': not a bRecordX record.');
      }
    }
    const bodies = [];
    if (records.length) {
      try {
        const w = await needWallet();
        for (const x of records) {
          if (x.owner && key && x.owner !== key) {
            notes.push('One record was sealed for another wallet (' + short(x.owner) + '). Only that wallet can open it.');
            continue;
          }
          bodies.push(await open(w, x));
        }
      } catch (e) {
        notes.push(why(e).replace('sealed', 'opened'));
      }
    }
    show(bodies);
    if (bodies.length && records.length > 1) notes.unshift('Opened ' + bodies.length + ' of ' + files.length + '.');
    const uniq = [...new Set(notes)];
    if (uniq.length) say($('openMsg'), uniq.slice(0, 6).join(' ') + (uniq.length > 6 ? ' …' : ''), bodies.length ? 'ok' : '');
  };
  $('file').addEventListener('change', (e) => openFiles(e.target.files));
  const drop = $('drop');
  ['dragenter', 'dragover'].forEach((t) => drop.addEventListener(t, (e) => (e.preventDefault(), drop.classList.add('over'))));
  ['dragleave', 'drop'].forEach((t) => drop.addEventListener(t, () => drop.classList.remove('over')));
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    openFiles(e.dataTransfer && e.dataTransfer.files);
  });
})();
