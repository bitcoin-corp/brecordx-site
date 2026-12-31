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

  const isKey = (k) => typeof k === 'string' && /^0[23][0-9a-fA-F]{64}$/.test(k);

  /**
   * Seal { tool, asked, answered } with `wallet`. Resolves with the envelope to keep.
   * ⚠ The owner is asked of the wallet NOW, never taken from what Connect remembered (`identityKey` is only the
   * page's guess): somebody who switched accounts in bWalletX since connecting would otherwise get a record that
   * names the old key while the wallet sealed it to the new one.
   */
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
    const { publicKey: owner } = await wallet.getPublicKey({ identityKey: true });
    if (!isKey(owner)) throw new Error('Your wallet did not say which key it seals to, so nothing was sealed.');
    const { ciphertext } = await wallet.encrypt({ plaintext, protocolID: PROTOCOL, keyID, counterparty: 'self' });
    return {
      brecordx: 1,
      protocolID: PROTOCOL,
      keyID,
      owner,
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

  /** Seal an opened record's body again, for `recipient` (their identity key). Their wallet opens it with
      counterparty = sender (your identity key), so only the two of you can read this copy. */
  async function share(wallet, myKey, recipient, body, now = new Date()) {
    if (!isKey(recipient)) throw new Error('That is not an identity key.');
    if (!isKey(myKey)) throw new Error('Connect bWalletX first.');
    if (recipient.toLowerCase() === myKey.toLowerCase()) throw new Error('That is your own key. Share with someone else.');
    const plaintext = Array.from(enc.encode(JSON.stringify(body)));
    if (plaintext.length > MAX_BYTES) throw new Error('That record is too long to share (200 KB at most).');
    const keyID = newKeyID();
    const { ciphertext } = await wallet.encrypt({ plaintext, protocolID: PROTOCOL, keyID, counterparty: recipient });
    return {
      brecordx: 1,
      protocolID: PROTOCOL,
      keyID,
      owner: recipient,
      sender: myKey,
      sealedAt: now.toISOString(),
      ciphertext: b64(ciphertext),
    };
  }

  window.bRecordX = { seal, open, share, check, isKey, PROTOCOL, MAX_BYTES };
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
      // The wallet is on another account than Connect remembered: show and use the one it sealed to.
      if (sealed.owner !== key) { key = sealed.owner; $('who').textContent = 'Sealing with ' + short(key); }
      $('sBytes').textContent = sealed.ciphertext.slice(0, 220) + (sealed.ciphertext.length > 220 ? '…' : '');
      $('sealedBox').hidden = false;
      $('opened').hidden = true;
      document.dispatchEvent(new CustomEvent('brecordx:sealed', { detail: { env: sealed } }));
      $('sealedBox').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (e) {
      say($('recMsg'), why(e));
    } finally {
      go.disabled = false;
      go.textContent = 'Seal it with my bWalletX';
    }
  });

  /* $handle lookups for identity keys (public, CORS-open), cached per page. */
  const handles = new Map();
  const handleOf = (k) => {
    if (!handles.has(k))
      handles.set(
        k,
        fetch('https://pay.bwallet.space/api/paymail/lookup?key=' + encodeURIComponent(k))
          .then((r) => (r.ok ? r.json() : null))
          .then((j) => (j && typeof j.paymail === 'string' ? '$' + j.paymail.split('@')[0] : null))
          .catch(() => null),
      );
    return handles.get(k);
  };
  /* "$boase", "boase", "boase@bwalletx.com" or an identity key -> the identity key. */
  const keyFor = async (input) => {
    const v = String(input || '').trim();
    if (isKey(v)) return { key: v, label: short(v) };
    const m = /^\$?([a-z0-9][a-z0-9._-]{0,63})(?:@bwalletx\.com)?$/i.exec(v);
    if (!m) throw new Error('Type their $handle (like $boase) or their identity key.');
    const r = await fetch('https://pay.bwallet.space/api/paymail/id/' + encodeURIComponent(m[1].toLowerCase()) + '@bwalletx.com').catch(() => null);
    const j = r && r.ok ? await r.json().catch(() => null) : null;
    if (!j || !isKey(j.pubkey)) throw new Error('No bWalletX found for $' + m[1] + '.');
    return { key: j.pubkey, label: '$' + m[1].toLowerCase() };
  };

  /* Where a record came from. Sealed with 'self': only your wallet could have made it. Sealed by another key: that key
     made it. A known $handle means someone shared it; an unknown one is usually your recorder, but anyone who knows
     your public key can seal a record to you, so it is labelled as such. */
  const from = (env, el) => {
    if (!env.sender) {
      el.textContent = 'Sealed by your own wallet.';
      el.className = 'from mine';
      return;
    }
    el.textContent = 'Sealed to you by key ' + short(env.sender) + '. Your Claude Code recorder makes these, but so could anyone who knows your public key: trust it only if it came from your own computer.';
    el.className = 'from warn';
    handleOf(env.sender).then((h) => {
      if (h) {
        el.textContent = 'Shared with you by ' + h + ' (' + short(env.sender) + ').';
        el.className = 'from';
      }
    });
  };

  const shareBox = (body) => {
    const row = document.createElement('div');
    row.className = 'share';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-ghost btn-sm';
    btn.textContent = 'Share this record';
    row.appendChild(btn);
    btn.addEventListener(
      'click',
      () => {
        btn.remove();
        const input = document.createElement('input');
        input.placeholder = '$handle or identity key';
        input.setAttribute('aria-label', 'Who to share it with: their $handle or identity key');
        input.autocomplete = 'off';
        input.spellcheck = false;
        const go = document.createElement('button');
        go.type = 'button';
        go.className = 'btn btn-gold btn-sm';
        go.textContent = 'Seal a copy for them';
        const msg = document.createElement('p');
        msg.className = 'msg';
        msg.hidden = true;
        msg.setAttribute('role', 'status');
        row.append(input, go, msg);
        input.focus();
        const run = async () => {
          go.disabled = true;
          say(msg, '');
          try {
            const to = await keyFor(input.value);
            const w = await needWallet();
            const env = await share(w, key, to.key, body);
            download(env, 'brecordx-for-' + to.label.replace(/[^a-z0-9]/gi, '').slice(0, 20) + '-');
            say(msg, 'Sealed for ' + to.label + '. Send them the file that just downloaded: only their bWalletX can open it.', 'ok');
          } catch (e) {
            say(msg, why(e).replace('nothing was sealed', 'nothing was shared'));
          } finally {
            go.disabled = false;
          }
        };
        go.addEventListener('click', run);
        input.addEventListener('keydown', (e) => e.key === 'Enter' && (e.preventDefault(), run()));
      },
      { once: true },
    );
    return row;
  };

  /** Show opened records, oldest first (a session reads top to bottom). items: [{ body, env }] */
  const show = (items) => {
    const box = $('opened');
    box.textContent = '';
    items
      .slice()
      .sort((a, b) => String(a.body.at).localeCompare(String(b.body.at)))
      .forEach(({ body, env }) => {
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
        const f = document.createElement('p');
        from(env, f);
        item.append(f, shareBox(body));
        box.appendChild(item);
      });
    box.hidden = !items.length;
    if (items.length) box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };

  $('openNow').addEventListener('click', async () => {
    if (!sealed) return;
    try {
      show([{ body: await open(await needWallet(), sealed), env: sealed }]);
    } catch (e) {
      say($('recMsg'), why(e));
    }
  });

  const download = (env, prefix) => {
    const blob = new Blob([JSON.stringify(env, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = prefix + env.sealedAt.slice(0, 10) + '-' + env.keyID.slice(-6) + '.brx.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  };
  $('save').addEventListener('click', () => sealed && download(sealed, 'brecordx-'));

  /** Open sealed envelopes with the wallet and show them. A refusal stops the rest. Tells drive.js what opened. */
  const openEnvelopes = async (records, opts = {}) => {
    const bodies = [];
    const notes = [];
    if (records.length) {
      try {
        const w = await needWallet();
        for (const x of records) {
          if (x.owner && key && x.owner !== key) {
            notes.push('One record was sealed for another wallet (' + short(x.owner) + '). Only that wallet can open it.');
            continue;
          }
          bodies.push({ body: await open(w, x), env: x });
        }
      } catch (e) {
        notes.push(why(e).replace('sealed', 'opened'));
      }
    }
    show(bodies);
    document.dispatchEvent(new CustomEvent('brecordx:opened', { detail: { envs: bodies.map((b) => b.env), fromDrive: !!opts.fromDrive } }));
    return { bodies, notes: [...new Set(notes)] };
  };
  /* For drive.js (bDriveX): the same wallet, key and opener as this page. */
  window.bRecordXPage = { needWallet, key: () => key, openEnvelopes };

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
    const { bodies, notes: more } = await openEnvelopes(records);
    notes.push(...more);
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
