# bRecordX.com

**Licence: [Open BSV License version 4](LICENSE)**, © The Bitcoin Corporation Ltd.

The website for **bRecordX**, brecordx.com: what you ask AI, and what it answers, sealed with your own keys. Part of the bWalletX family, by The Bitcoin Corporation Ltd (company no. 16735102).

## What it does today (stage 1)

- **Seal a record:** paste a question and an AI answer; the connected bWalletX encrypts them over BRC-100 `encrypt` with protocol `[2, 'brecordx']`, counterparty `self` and a fresh `keyID` per record. Nothing is uploaded unless the user saves it to their bDriveX.
- **Open it again:** `decrypt` with the same protocol and key ID. Only the wallet that sealed it can.
- **Save the sealed record** as a `.brx.json` file (`{ brecordx: 1, protocolID, keyID, owner, sealedAt, ciphertext }`, base64) and open it later on the page. Many files can be opened at once.
- **Record Claude Code, Cursor and Codex automatically** (`bwalletx record on --to <identity key>`, CLI 0.7.0+ for Claude Code; `--all` / `--for cursor,codex` with 0.8.0+): a hook in each tool seals each turn to the owner's identity key from a one-time sender key, so the CLI never holds the owner's private key. Those envelopes also carry `sender` (66-hex public key); the page opens them with `counterparty: sender` instead of `self`. The section's key fills in from the connected wallet.
- **Your records list (bDriveX):** `drive.js` signs in to `https://files.bdrivex.com` with the connected wallet (one signature; the session is kept in localStorage until it expires) and saves each `.brx.json` sealed again with the bdrivex.com client (`bdx/`, copied from bdrivex-site): ciphertext only on the server, file key wrapped by the wallet. "Show my records from bDriveX" lists `*.brx.json` files, opens them and shows them; it is the same account and the same files as on bdrivex.com. Test: `BDX_API=<bdrivex-api checkout> SDK=<@bsv/sdk dist/esm/mod.js> node test/drive.test.mjs`.
- **Share one record:** `bRecordX.share(wallet, myKey, recipient, body)` encrypts with counterparty = the recipient's identity key (a `$handle` is resolved through the bWalletX paymail PKI) and writes `owner` = recipient, `sender` = the sharer. The page labels who sealed each record; a record sealed to you by an unknown key gets a warning, because anyone who knows your public key can seal one.

Writing records to Bitcoin, recording from the extension and more AI tools, and proof of when are **Coming** on the page. Move one to Live only when someone can use it.

Note: BRC-42 keys don't include the calling site, so any site that uses protocol `[2, 'brecordx']` derives the same keys. The wallet asks the user before a site uses the protocol.

## Files

- `index.html`: the page (hand-written, no build step). Same shape as bmodelx-site.
- `record.js`: seal / open / check, exported as `window.bRecordX`, plus the page wiring.
- `drive.js`: Save to my bDriveX / Show my records from bDriveX (uses `bdx/`).
- `bwx-connect.js` + `@bwalletx/connect@0.9.3`: the Connect bWalletX button (copied from bmodelx-site; its `bwalletx:connected` event also carries the wallet for record.js).
- `vendor/bwalletx-connect/`: that package's browser build, copied unchanged from the npm tarball with its licences, so the page runs no script from another host. sha256 `bc384aaa9baa60129f5e4f25b81d694292e80da8872825226b330ca46d4c0d90`. To update: copy the new file in under its version number, then change the `src` and `integrity` in `index.html`.
- `og-brecordx-v1.png`: the share card; source `media-src/og-brecordx.html` (render at 1200x630). Change the file name (v2…) when the card changes.
- `vercel.json`: CSP, security headers, the theme file's CORS header, www → apex, deploys from `main` only.
- `.well-known/bwalletx-theme.json`, `robots.txt`, `sitemap.xml`, `llms.txt`.
- `test/record.test.mjs`: seal/open round trip against a real `ProtoWallet` from @bsv/sdk:
  `SDK=/path/to/@bsv/sdk/dist/esm/mod.js node test/record.test.mjs`

## Rules for the copy

- Status is honest: a thing is Live only when someone can use it today. Every Coming item stays visible.
- Never claim we store, read or train on anyone's conversations. We don't see them.
