<p align="center">
  <img src="public/icons/icon-192.png" width="72" alt="MiutChat logo"/>
</p>

<h1 align="center">MiutChat</h1>
<p align="center"><strong>End-to-end encrypted, anonymous, self-destructing chat rooms. No accounts. No phone number. No trace.</strong></p>

<p align="center">
  <a href="https://github.com/MiutChat/MiutChat/actions/workflows/build-check.yml"><img src="https://github.com/MiutChat/MiutChat/actions/workflows/build-check.yml/badge.svg" alt="Build check"/></a>
  <a href="https://github.com/MiutChat/MiutChat/actions/workflows/bump-version.yml"><img src="https://github.com/MiutChat/MiutChat/actions/workflows/bump-version.yml/badge.svg" alt="Bump version"/></a>
  <a href="https://github.com/MiutChat/MiutChat/actions/workflows/cleanup.yml"><img src="https://github.com/MiutChat/MiutChat/actions/workflows/cleanup.yml/badge.svg" alt="Cleanup expired rooms & messages"/></a>
</p>

<p align="center">
  <a href="https://miutchat.pages.dev">Live app</a> ·
  <a href="https://miutchat.pages.dev/about.html">About</a> ·
  <a href="https://miutchat.pages.dev/privacy.html">Privacy Policy</a> ·
  <a href="https://miutchat.pages.dev/terms.html">Terms of Service</a> ·
  <a href="./CONTRIBUTING.md">Contributing</a>
</p>

---

## What is MiutChat?

MiutChat is a free, anonymous, end-to-end encrypted chat room app. You create a room, share a short code with whoever you want to talk to, and start chatting — no sign-up, no email, no phone number. Messages are encrypted **on your device** before they're ever sent, using a key derived from the room code itself, so the server (Firestore) only ever stores ciphertext it cannot read.

Rooms are ephemeral by design: once everyone leaves, the room and everything in it is deleted, on a timer the room's admin controls (instantly, after 5 minutes by default, after an hour, after a day, or up to 7 days).

## Table of contents

- [Features](#features)
- [Tech stack](#tech-stack)
- [Project structure](#project-structure)
- [How it works](#how-it-works)
- [Multi-shard architecture](#multi-shard-architecture)
- [Local development](#local-development)
- [Deployment](#deployment)
- [Versioning](#versioning)
- [Security model](#security-model)
- [Contributing](#contributing)
- [License](#license)

## Features

- **End-to-end encryption** — AES-256-GCM, keys derived client-side via PBKDF2 from the room code. The server never sees plaintext.
- **No accounts, no identity** — join with just a room code; a random display name is generated per session.
- **Self-destructing rooms** — admin-configurable expiry (Instant / 5 min / 30 min / 1 hour / 24 hours / 7 days), counted from the moment the room becomes empty.
- **Self-destructing messages** — optional per-message auto-vanish (30s up to 24 hours, 24 hours by default), independent of room expiry.
- **Reactions, replies, editing, and soft-delete** — deleted messages become a "This message was deleted" tombstone visible to everyone, rather than silently vanishing.
- **Image & video sharing** — encrypted client-side, chunked for large files, reassembled and decrypted lazily as messages scroll into view.
- **Read receipts & delivery ticks**, typing indicators, emoji reactions.
- **Admin approval gate** — optionally require the room admin to approve new members before they can read or send messages.
- **Key rotation ("epochs")** — admins can rotate the room's encryption key at any time; auto-rotates on a message-count threshold too.
- **Anonymous in-app feedback** — stored in its own top-level Firestore collection, never linked to a room's messages or a user's identity.
- **Installable PWA** with offline-readable cached history (IndexedDB) via a service worker.
- **Fully static + serverless** — no backend server to run; deploys as a static site plus a handful of Cloudflare Pages Functions.
- **Horizontally sharded across multiple Firebase projects** — rooms are spread across any number of independent Firestore "shards" (each its own Firebase project, free Spark tier) to stay within per-project quotas as traffic grows, with a dedicated server-side registry tracking which shard each room lives on. See [Multi-shard architecture](#multi-shard-architecture).
- **Server-side expiry enforcement** — a scheduled sweep (`functions/api/cleanup.js`, run hourly via GitHub Actions) and an entry-time check (`functions/api/expire-room.js`) delete rooms past their TTL using a Firebase service account, since the client-facing security rules deliberately don't allow a non-admin's browser to do this itself.
- **Anonymous, aggregate-only usage analytics** — counters only (room/message/feedback event counts, coarse platform/country buckets); no room codes, user ids, IPs, or message content are ever stored. See `functions/_lib/analytics-store.js`.
- **Automated CI** — every pull request is build-verified before merge; version bumps and expired-room cleanup both run on a schedule via GitHub Actions. See [CI/CD](#cicd).

## Tech stack

| Layer | Choice |
|---|---|
| UI | Vanilla HTML/CSS/JS — no framework, no build-time templating beyond esbuild bundling |
| Data & realtime | [Firebase Firestore](https://firebase.google.com/docs/firestore) (client SDK, realtime listeners), sharded across N independent Firebase projects — see [Multi-shard architecture](#multi-shard-architecture) |
| Crypto | Browser [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API) (AES-256-GCM, PBKDF2, ECDSA P-256 for message signing) |
| Hosting | [Cloudflare Pages](https://pages.cloudflare.com/) (static assets + Pages Functions for a few edge endpoints) |
| Bundler | [esbuild](https://esbuild.github.io/) via a small custom [`scripts/build.js`](./scripts/build.js) — no webpack/vite |
| Offline / caching | Service worker (`sw.js`) + IndexedDB for local message/blob cache, opened directly in `app.js` |

There is intentionally no framework, no npm-dependency-heavy UI layer, and no server-rendered anything. The entire client is a handful of plain JS files loaded by `index.html`, bundled/minified by `build.js` for production.

## Project structure

```
MiutChat/
├── .github/workflows/             GitHub Actions — see CI/CD below
│   ├── build-check.yml             Builds every PR against main; catches a broken build before merge
│   ├── bump-version.yml            Auto-bumps package.json's version on every push to main
│   └── cleanup.yml                 Scheduled (hourly): calls /api/cleanup, since Cloudflare Pages has no native cron
├── src/                          Everything that gets built
│   ├── index.html                 The app itself (chat UI)
│   ├── app/
│   │   ├── app.js                 Core client (ES module): rooms, messages, reactions, UI wiring
│   │   ├── backlog-sweep.js       Pure, DOM-free sweep of a whole (possibly paginated) backlog of expired
│   │   │                          messages — app.js's other expiry paths only ever see messages already
│   │   │                          loaded into the client, so an older TTL'd message further back than that
│   │   │                          would otherwise never get queried or deleted
│   │   ├── scheduling.js          Pure helper for running periodic housekeeping (TTL sweep, presence
│   │   │                          heartbeat) off the main thread via the Scheduler API's 'background'
│   │   │                          priority, with a graceful fallback where that API doesn't exist
│   │   ├── screen-transition.js   Picks the native View Transitions API vs. the app's hand-built CSS morph
│   │   │                          for screen swaps — honors prefers-reduced-motion either way
│   │   └── lazy/                  Loaded on demand with dynamic import()
│   │       ├── file-transfer.js    Attach, chunking, decrypt, media viewer
│   │       ├── feedback.js         Post-leave survey and "report a problem"
│   │       ├── announcement.js     Admin-authored in-app announcements: Firestore stores one plain-text
│   │       │                       config string (admins never write HTML), this parses/validates/renders it
│   │       └── media-swap.js       Swaps a decrypted image into place only once it has actually loaded,
│   │                               so the placeholder's box doesn't collapse and reflow (avoids layout shift)
│   ├── core/
│   │   ├── db-manager.js          Multi-shard Firestore resolution (registry lookup, caches, cross-shard probe)
│   │   ├── security.js            Replay protection, nonce tracking, timestamp validation, canaries
│   │   └── placeholder-rotator.js Input-placeholder rotation on the join screen
│   ├── crypto/
│   │   ├── crypto-engine.js       AES-256-GCM, key derivation, signing primitives
│   │   ├── crypto-bridge.js       Glue between the UI and crypto-engine / crypto-worker
│   │   ├── crypto-worker.js       Web Worker offload for heavier crypto
│   │   └── b64.js                 Base64 encode/decode — native Uint8Array.toBase64/fromBase64 where the
│   │                              browser has it, the original manual-loop version as fallback otherwise
│   ├── sw/
│   │   ├── sw.js                  Service worker (cache-first shell, offline fallback)
│   │   └── sw-bridge.js           Main-thread bridge to the service worker
│   ├── styles/style.css           All styling (CSS custom properties for theming)
│   └── pages/                     Static marketing / legal / utility pages
│       └── landing, about, privacy, terms, 404, offline, secure-chat-for-journalists,
│           ephemeral-chat-for-support-groups (.html)
├── public/                       Copied to the site root as-is
│   ├── manifest.json  robots.txt  security.txt
│   └── icons/
├── config/
│   └── firestore.rules            Security rules for the chat shards — committed here and published
├── functions/                    Cloudflare Pages Functions (must stay at the repo root)
│   ├── _middleware.js             Runs in front of every request: maintenance-mode gate with a signed
│   │                              admin-bypass cookie (/access?key=...), crawler/bot passthrough, CORS
│   ├── _lib/                      Shared server-side helpers, not routes themselves
│   │   ├── firebase-admin.js       Service-account-based Firestore access that bypasses the security
│   │   │                          rules entirely — the plain anonymous-auth REST path (e.g. in cleanup.js)
│   │   │                          can't list or delete other people's rooms because the rules forbid it;
│   │   │                          this is what actually lets cleanup.js and expire-room.js find and wipe them
│   │   └── analytics-store.js      Schema, validation and Firestore writes for the anonymous usage
│   │                              counters — see "Anonymous usage analytics" below
│   └── api/
│       ├── health.js  rate-limit.js  canary.js  csp-report.js  notify.js
│       ├── config.js              Tells the client which Firebase shard projects are active
│       ├── shard-registry.js      Authoritative "which shard is this room on" service
│       ├── analytics.js           HTTP endpoint for the anonymous usage counters (functions/_lib/analytics-store.js)
│       ├── cleanup.js             Scheduled sweep (via cleanup.yml): deletes rooms/messages past their TTL,
│       │                          across every shard, using firebase-admin.js
│       └── expire-room.js         Entry-time deletion: someone opening an already-expired room triggers
│                                  server-side deletion right then, instead of waiting for the next sweep
├── scripts/
│   ├── build.js                   Build pipeline (esbuild + custom transforms)
│   └── version.js                 Single source of truth for the app version
├── build.js                      Two-line shim so `node build.js` (Cloudflare build command) keeps working
├── wrangler.toml                  Cloudflare Pages config (KV namespaces, env vars, rate-limit tuning)
└── package.json
```

### Source layout vs. deployed layout

The repo is organised by role, but `dist/` is always **flat** — every file lands at the site root, so URLs, the service-worker scope and cache keys never depend on how the source is arranged. To make that work, `build.js` indexes `src/`, `public/` and `config/` by file name: references inside HTML and scripts use the flat names (`app.js`, `style.css`, …), and the build fails loudly if two source files share a name. Adding a file means putting it in the folder that fits; add it to `JS_JOBS` in `scripts/build.js` only if it needs to be minified as its own output.

Modules in `src/app/lazy/` are bundled separately into content-hashed `lz-<name>-<hash>.js` chunks and loaded with `import()` the first time the feature is used. `dist/` is generated and not committed (it is in `.gitignore`).

## How it works

### Rooms and identity

A room is a Firestore document at `rooms/{roomCode}`, with subcollections for `members` and `messages`. There are no user accounts: a "member" is just a random per-session identity (name + color) stored in `localStorage`, tied to a room via a signed session token. Anyone with the room code can join (optionally subject to admin approval — see `APPROVAL GATE` in Settings).

### Encryption

Each room has a random salt, generated at creation time. The room code + that salt are fed through PBKDF2 to derive an AES-256 key entirely **client-side** — the server only ever stores the salt and ciphertext, never the derived key or plaintext. Messages are additionally signed (ECDSA P-256) so recipients can verify a message actually came from the sender it claims to be from, not just that it decrypted successfully.

Key rotation ("epochs"): an admin can force a new key to be derived (e.g. after removing a bad actor), or the room can auto-rotate after a configurable number of messages. Old messages remain readable using the epoch they were encrypted under; new messages use the new epoch.

### Room & message expiry

Two independent expiry systems:

- **Room expiry** (`inactivityTtlMs` on the room doc) — how long the *entire room* persists after the last member leaves. Configured by the admin in Settings (Instant / 5 min / 30 min / 1 hour / 24 hours / 7 days). Tracked client-side via presence listeners and enforced server-side by a scheduled Cloudflare Pages Function ([`functions/api/cleanup.js`](./functions/api/cleanup.js)) that sweeps for rooms whose `autoDeleteAt` has passed. `-1` ("Never") is no longer offered in the UI but is still honored if read on a room created before this change — see `_fmtRoomTtl`/`_handleRoomBecameEmpty` in `app.js`.
- **Message expiry** (`msgTtlMs` on the room doc) — optional per-message auto-vanish, independent of the room itself expiring. Defaults to 24 hours for newly created rooms (Off / 30s / 5 min / 1 hour / 24 hours).

### Large file transfer

Images and videos are encrypted client-side, then — since a single Firestore document is capped at ~1MB — split into ~600KB chunks, each written as its own message document tagged with a shared `groupId`. The receiving client reassembles chunks by `groupId` once all pieces have arrived, then decrypts. If a new member's initial history fetch happens to only pick up part of a large file's chunks (a real edge case with paginated history), a self-healing backfill directly queries the rest by `groupId` so the media doesn't just silently fail to render.

## Multi-shard architecture

MiutChat doesn't run on a single Firestore project. Each **shard** (`miut-db0`, `miut-db1`, `miut-db2`, …) is a *completely separate Firebase project*, each on its own free Spark-tier quota. Rooms are spread across shards so the app can keep growing without ever needing a paid Firebase plan on any single project.

**Discovery — `functions/api/config.js`.** Adding a shard is a Cloudflare dashboard change, not a code change: set `FIREBASE_DBn_API_KEY` / `_PROJECT_ID` / etc. for the next `n`, redeploy, and `config.js` picks it up automatically by scanning env vars. The client fetches `/api/config` once per session to learn which shards are currently active.

**Placement — `functions/api/shard-registry.js`.** A *dedicated* Firebase project (separate from every chat shard) stores a `bindings/{roomCode} → { db: "miut-dbN" }` map and a per-shard load counter, reached over the raw Firestore REST API (not the client SDK). It exposes:
- `lookup` — read-only. "Which shard is this room on?" Never creates a binding, so a join attempt or a typo'd code can't pollute the registry.
- `resolve` — read **or** assign-and-bind. Only ever called right after a room is actually created, to place it on whichever active, non-degraded shard currently has the least load.
- `confirm` — increments that shard's load counter once room creation has actually succeeded.
- `bind` — explicitly (over)writes a room's binding. Used both by the creator (to tell the registry its real shard) and by the client-side self-heal below.
- `report-error` — flags a shard as temporarily degraded (e.g. after a quota error) so `resolve` stops handing it new rooms.

**Resolution order — `db-manager.js`, `getDb(roomCode)`.** For an existing room, in priority order: (1) this tab's in-memory cache, (2) the registry (`lookup`), (3) this browser's own `localStorage` binding, (4) a deterministic hash across active shards, as a last resort for a room neither the registry nor this browser has ever seen.

**The failure mode this architecture creates, and how it's addressed:** a room's creator calls `resolve` (placing + binding it), then separately calls `bind` to make that binding durable — but `bind` is a best-effort network call on whatever connection the creator has at that moment. If it never lands (and historically, it had only ~3 seconds of retry — see git history), the registry has no binding for a room that genuinely exists. The *first* person to later look that room code up via `resolve` causes the registry to confidently assign it a fresh, essentially random shard — which has never heard of the room — and write that down as permanent. Every subsequent joiner is sent to the wrong shard. Two mitigations are now in place (`db-manager.js`): a durable, localStorage-backed pending-bind queue that keeps retrying a failed `bind` on every future page load until it lands, and `findRoomAcrossShards()` — a last-resort brute-force probe across every active shard, wired into `handleEnter()`, that self-corrects the registry the moment any joiner's resolved shard says a room doesn't exist.

## Local development

There's no dev server with hot reload — the project is simple enough that you can iterate directly against the built output.

```bash
git clone https://github.com/MiutChat/MiutChat.git
cd MiutChat
npm install
node build.js
```

This produces a `dist/` folder. Serve it with any static file server, e.g.:

```bash
npx serve dist
```

You'll need your own Firebase project(s) (Firestore) to actually connect to a backend — this repo doesn't include Firebase credentials. Wire up each shard project's config via the `FIREBASE_*` / `FIREBASE_DBn_*` environment variables `functions/api/config.js` reads (see [Multi-shard architecture](#multi-shard-architecture)), and deploy [`firestore.rules`](./config/firestore.rules) — which **is** committed to this repo — to every chat-shard project (the dedicated registry project referenced in `shard-registry.js` needs its own, much smaller, rule set, not covered by this file).

Local builds never touch the version number — see [Versioning](#versioning) below.

## Deployment

The project deploys to [Cloudflare Pages](https://pages.cloudflare.com/). `wrangler.toml` defines the Pages project config, KV namespaces (used for rate limiting), and environment variables.

Whatever your deploy path — Cloudflare's Git integration running `node build.js` as the configured build command, or building locally/in CI and running `wrangler pages deploy dist` — make sure **`node build.js` is the step that actually produces what gets deployed**. Skipping it (e.g. deploying a stale `dist/` folder) means none of the build-time work (minification, version stamping, SRI hashes) happens.

## Versioning

The app version is a single source of truth: the `version` field in `package.json`. Every other place a version appears — `app.js`, `sw.js`, `index.html`'s meta tag, `manifest.json`, `wrangler.toml`, and the footer of the marketing pages — is stamped in at build time by `build.js` reading through [`version.js`](./scripts/version.js). None of those are meant to be hand-edited.

**Bump scheme** (a deliberate product decision, not strict semver): the patch number increments normally and caps at `50`; the next bump after that rolls into the minor version instead of continuing past 50:

```
1.0.49 → 1.0.50 → 1.1.0 → 1.1.1 → ...
```

**When it bumps, and where:** automatically, on every push to `main`, via the GitHub Action at [`.github/workflows/bump-version.yml`](./.github/workflows/bump-version.yml). That workflow is the actual source of the bump — it runs `node scripts/version.js patch` and **commits the result back to the repository**.

This lives in a GitHub Action rather than in `build.js` deliberately. An earlier version of this project tried bumping the version inside `build.js` during the Cloudflare Pages build itself — that doesn't work, because Cloudflare (like most CI) clones the repository fresh, and shallow, for every single build. Any change `build.js` made to `package.json` during that build only ever existed inside that one throwaway container; it never made it back into the actual GitHub repo, so the next push started from the exact same committed version and computed the exact same "next" value — the version looked permanently stuck one bump behind, no matter how many times you deployed. Bumping via a GitHub Action instead means the new version is genuinely committed to git history *before* anything ever clones the repo to build or deploy it, which is the only way this can actually persist across separate deploys.

`build.js` itself never bumps anything — it only reads whatever's currently in `package.json` and stamps that value everywhere.

**Setup required for this to work:** the workflow needs permission to push commits back to the repo. In your repository's settings: **Settings → Actions → General → Workflow permissions**, select **"Read and write permissions"**. Without this, the Action will fail to push and the version won't advance.

**Manual bumps** (e.g. to deliberately jump to a new minor/major before a release):

```bash
node scripts/version.js patch   # explicit patch bump (same as an automatic one)
node scripts/version.js minor   # 1.4.9  → 1.5.0
node scripts/version.js major   # 1.5.0  → 2.0.0
```

Commit and push the result like any other change — the next automatic bump picks up from wherever this left off.

## Security model

MiutChat is designed so that the operator cannot read message content — encryption keys are derived and used entirely client-side. That said:

- This is **not audited cryptography** in the sense of a formal third-party security audit. Treat it accordingly for anything genuinely high-stakes.
- The room code itself is effectively the shared secret; anyone who has it can join (or, if the Approval Gate is off, immediately read). Share codes only with people you trust.
- Anti-screenshot measures are a deterrent, not a technical guarantee — screen capture can never be fully prevented in a browser.
- If you find a genuine security issue, please see [`SECURITY.md`](./SECURITY.md) / [`security.txt`](./public/security.txt) for how to report it responsibly rather than opening a public issue.

## Contributing

Contributions are welcome. See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for the coding style this project follows, how the build/versioning pipeline works, and the PR process.

## License

Treat the code as all-rights-reserved by default — open an issue if you'd like to use it elsewhere and want to check in first.

## Uptime monitoring

`GET /api/health` returns `{ "status": "ok", "version": …, "colo": … }` for an external uptime monitor (UptimeRobot, Better
Stack, …). Nothing inside MiutChat calls it. It reveals only the build version and the Cloudflare data-centre code, is
rate limited like every other `/api` route, and works without any headers (monitors are not browsers).
