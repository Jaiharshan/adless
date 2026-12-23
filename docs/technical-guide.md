# Technical guide

How Adless works inside, for developers and curious readers. New here? Start with the
[README](../README.md). To install it, use the [setup guide](setup-guide.md).

- [The path of a lookup](#the-path-of-a-lookup)
- [How lookups stay fast](#how-lookups-stay-fast)
- [The AI layer](#the-ai-layer)
- [Security & login](#security--login)
- [Configuration](#configuration)
- [HTTP API](#http-api)
- [Inside the code](#inside-the-code)
- [Project layout](#project-layout)
- [Build from source](#build-from-source)
- [Compared with AdGuard Home](#compared-with-adguard-home)
- [Limitations](#limitations)
- [Branding](#branding)

## The path of a lookup

<p align="center"><img src="query-flow.png" alt="Flow chart of a lookup from request to answer" width="820"></p>

A rule for a domain also covers its subdomains. If protection is paused, the list and AI
checks are skipped. A blocked name gets `0.0.0.0` / `::`, or NXDOMAIN if you set
`block_mode` to `nxdomain`.

## How lookups stay fast

<p align="center"><img src="upstream.png" alt="Adless asks upstream 1. After 300 ms of silence it also asks upstream 2, which answers. Upstream 1 moves to the back of the queue." width="860"></p>

- **Upstreams back each other up.** If one is silent for 300 ms, the next is asked
  too and the first good answer wins. Silent servers move to the back of the queue
  and are retried now and then, so a resolver your network blocks costs almost nothing.
- **Large answers** that do not fit in UDP are fetched over TCP.
- **Bounded cache:** at most 20,000 answers or 16 MB, with TTLs that count down.
  "No such name" answers are cached too, for up to 15 minutes.

Measured on an i3-7020U laptop over a LAN with 490k rules: ~106,000–123,000 blocked
answers per second, cached answers typically under 1 ms, and new lookups about as
fast as asking the upstream directly.

## The AI layer

The blocklists catch *known* bad domains. The AI catches the *unknown* ones —
freshly-registered ad, tracker, phishing and malware domains that no list has
added yet — by learning what such names look like.

### How it scores a name
- **Model:** logistic regression over two kinds of features, all computed from the
  domain string itself: **lexical** signals (length, digit ratio, entropy, label
  structure, digit/letter mixing…) and **hashed character n-grams** (3–5 chars).
  No network, no lookups — pure string math.
- **Training data (free, from what you already run):** positives are the HaGeZi
  blocklist domains; negatives are the Tranco top-sites list. The model generalizes
  their patterns to score domains it has never seen.
- **Footprint:** the model is a ~512 KB weight file compiled into the binary.
  Scoring a domain is one hashed dot product — microseconds, a few KB of RAM.
- **Honest metrics (held-out test set):** AUC ≈ 0.88. At the default 0.99
  confidence: precision ≈ 0.98, recall ≈ 0.41, false-positive rate ≈ 0.9%. The
  dashboard shows these live for whatever threshold you pick.

#### Choosing the confidence level

Measured on 75,000 names the model had never seen:

| Confidence | Bad names caught | Right when it acts | Good names wrongly marked |
|---|---|---|---|
| 90% | 60.7% | 93.3% | 4.3% |
| 95% | 54.8% | 95.2% | 2.8% |
| 97% | 50.5% | 96.3% | 1.9% |
| 98% | 47.2% | 96.9% | 1.5% |
| 99% (default) | 41.5% | 97.9% | 0.9% |
| 99.5% | 36.0% | 98.5% | 0.6% |

"Right when it acts" was measured with equal numbers of good and bad names. In a real
home most names are good, so expect more of its catches to be mistakes. That is why flag
only is the default.

### Why it's safe to run
A DNS filter must almost never be wrong, so three guards apply before the AI can
act, and it only ever looks at domains **not already on a list**:
1. Your **allowlist** always wins.
2. A **120k top-sites whitelist** is never AI-blocked.
3. Default mode is **flag-only** — suspicious domains are logged and counted but
   still resolve. Flip to **block** on the dashboard when you trust it, and tune
   the confidence slider (higher = fewer mistakes, catches less).

### Self-learning
The model doesn't stay frozen — it learns from how *you* use it, in two ways:

<p align="center"><img src="learning.png" alt="Flow chart: corrections adjust the live model instantly, and a full retrain combines them with HaGeZi and Tranco data" width="820"></p>

- **Online (instant).** Every time you **block** or **allow** a domain, or click
  **safe?** / **bad?** on a row in the query log, the live model is nudged toward
  your decision on the spot — the correction takes effect on the very next query,
  with no restart. A "safe" correction can't be blocked again; a "bad" one is
  caught even after you remove the rule, because the *model* learned it. Every
  decision is appended to `<data>/ai/feedback.jsonl`.
- **Scheduled retrain (thorough).** Turn on **Auto-retrain** (and pick an interval)
  or hit **Retrain now**, and the server rebuilds the whole model in-process from
  the HaGeZi and Tranco lists **plus every correction you've ever made**, then swaps it
  in live. Each retrain downloads the newest lists (about 20 MB), and training takes a
  few seconds of CPU. The files are kept in `<data>/ai/data/raw`; if a download fails
  or looks wrong, the saved copy is used and the dashboard says so.
  Auto-retrain is **off by default** — online learning alone keeps the model fresh
  for most setups.

Online learning is gentle and best-effort; the scheduled retrain is what
re-grounds the whole model from the full dataset, so your feedback compounds over
time instead of drifting.

### Retraining (from the command line)
Everything is reproducible and every download is logged to [`ai/DOWNLOADS.md`](../ai/DOWNLOADS.md):

```bash
go run ./cmd/trainer            # downloads data if missing, trains, evaluates, writes ai/models/
go run ./cmd/trainer -refresh   # the same, but always with the newest data
go build -ldflags "-s -w" -o adless .   # rebuild to embed the new model
```

Inspect the model by hand:

```bash
go run ./cmd/score paypal.com login-verify-paypal-secure.ru claim-free-prize.top
```

At runtime the server prefers an updated model in `<data>/ai/model.bin` (+
`benign.txt`, `model.meta.json`) and falls back to the embedded one, so you can
drop in a retrained model on the laptop without rebuilding.

## Security & login

Adless is meant to run on your LAN, but it does not trust the network blindly:

- **First-run setup.** The first time you open the dashboard it asks you to create
  a single admin account (username + password, 8+ chars). Until then no data is
  served — every API returns `401`.
- **Password storage.** Only a **PBKDF2-HMAC-SHA256** hash (210k iterations, random
  16-byte salt) is stored, compared in constant time. The plaintext is never
  written anywhere. All standard library — still zero dependencies.
- **Sessions.** Login issues a random 256-bit token in an **HttpOnly**,
  **SameSite=Strict** cookie (and **Secure** under HTTPS), that lasts
  7 days. "Sign out" revokes it server-side, and a restart signs everyone out.
- **Brute-force protection.** Five wrong passwords from an IP triggers a growing
  lockout (up to 15 min).
- **Hardened responses.** A strict **Content-Security-Policy** (`script-src 'self'`
  — no inline JS), plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`
  and `Referrer-Policy: no-referrer`. State-changing requests are rejected if their
  `Origin` is cross-site (CSRF defence on top of the SameSite cookie).
- **Query-log safety.** Attacker-controlled domain names in the log are escaped and
  stripped of control bytes, and the UI uses no inline event handlers — so a
  crafted domain can't inject script into your browser.
- **Home network only.** DNS and the dashboard answer private addresses and the
  machine's own subnets. Everyone else is ignored or refused ([`netguard.go`](../netguard.go)).
- **DNS hardening.** Upstream replies are accepted only if their transaction ID
  matches the request (anti-spoofing), and the per-packet worker pool is bounded so
  a flood can't exhaust memory.

### Turn on HTTPS

```bash
adless -tls                       # self-signed cert, auto-generated into <data>/tls/
adless -tls-cert cert.pem -tls-key key.pem   # or bring your own
```

A self-signed cert shows a one-time browser warning (it's valid for `localhost`,
`adless.local` and the box's LAN IPs). For a trusted cert, pass your own with
`-tls-cert` / `-tls-key`.

## Configuration

`adless.json` is created in the data dir on first run:

| Key | Meaning |
|---|---|
| `dns_listen` | DNS bind address, e.g. `:53` or `:5353` |
| `http_listen` | dashboard address, e.g. `:3000` |
| `upstreams` | upstream resolvers tried in order (`host:port`) |
| `block_mode` | `zero` (answer `0.0.0.0`/`::`) or `nxdomain` |
| `enabled` | master protection switch |
| `refresh_hours` | how often to re-download lists |
| `cache_seconds` | TTL cap for the answer cache |
| `lists` | blocklist sources (`name`, `url`, `enabled`) |
| `ai_enabled` | run the AI on names that no list covers |
| `ai_mode` | `flag` (log only) or `block` |
| `ai_threshold` | score needed to act, 0.5 to 0.999 (default 0.99) |
| `ai_learn` | learn at once from your corrections |
| `ai_autotrain` / `ai_train_days` | automatic retraining, and how many days apart |
| `user_block` / `user_allow` | your custom rules |
| `auth_user` | dashboard admin username (set on first run) |
| `auth_cred` | PBKDF2-HMAC-SHA256 password **hash** — never the password |
| `tls_enabled` | serve the dashboard over HTTPS |

To edit the file by hand, stop Adless first, then start it again. Flags override the
file for a run: `-data`, `-dns`, `-http`, `-tls`
(enable HTTPS), `-tls-cert` / `-tls-key` (use your own certificate).

The config file holds the password hash, so it is written `0600` in a `0700`
data dir.

## HTTP API

Everything except `/api/auth/*` needs a valid session cookie (set by setup/login);
without one it returns `401`.

| Method & path | Purpose |
|---|---|
| `GET /api/auth/status` | `{configured, authed, secure}` — public |
| `POST /api/auth/setup` | first-run only: `{user, pass}` creates the admin |
| `POST /api/auth/login` | `{user, pass}` → session cookie (rate-limited) |
| `POST /api/auth/logout` | revoke the session |
| `GET /api/state` | config + stats + filter summary |
| `GET /api/querylog?n=100` | recent queries, newest first |
| `POST /api/toggle` | flip protection on/off |
| `POST /api/rules` | `{action:add\|remove, kind:block\|allow, domain}` |
| `POST /api/lists` | `{action:toggle, name, enabled}` or `{action:refresh}` |
| `GET /api/ai` | AI settings, metrics and learning status |
| `POST /api/ai` | any of `{enabled, mode, threshold, learn, autotrain, train_days}` |
| `POST /api/ai/feedback` | `{domain, bad}` teaches the model and adds an allow or block rule |
| `POST /api/ai/retrain` | start a full retrain in the background |

## Inside the code

- **`dns.go`** — parses the DNS header + question, decides block/forward, relays
  upstream traffic byte-for-byte (so forwarding is correct without a full record
  implementation), synthesizes blocked answers with a name-compression pointer,
  and caches by real TTL (`minTTL` walks the answer section).
- **`filter.go`** — parses hosts + Adblock lists into a suffix set; a lookup walks
  a domain's parents so one rule covers all subdomains; allow overrides block.
- **`stats.go`** — a bounded ring buffer of recent queries + running totals, so
  memory stays flat on a small machine.
- **`upstream.go`** — asks the upstream servers and races them when one is slow.
- **`cache.go`** — the size-limited answer cache.
- **`classifier.go`** and **`ai/`** — the AI policy, the model and its training.
- **`auth.go`**, **`tls.go`**, **`netguard.go`** — login, HTTPS certificates and the
  home-network-only check.
- **`web.go` / `web/index.html`** — JSON API + one embedded dashboard page.

## Project layout
```
adless/
  *.go              DNS server, filter, cache, stats, web, classifier
  ai/               AI package: features, model, online learning, train pipeline
    data/raw/       downloaded datasets (git-ignored; regenerable)
    models/         model.bin, benign.txt, model.meta.json (embedded default)
    DOWNLOADS.md    ledger of every fetched dataset (URL, size, SHA-256)
  classifier.go     scoring, policy, online learning, feedback, retrain
  cmd/trainer/      builds and evaluates the model (CLI front end for ai.Train)
  cmd/score/        prints a domain's score
  <data>/ai/        runtime: learned model, feedback.jsonl, retrained artifacts
  web/index.html    dashboard
  deploy/           installer and systemd unit
  docs/             guides and images; docs/src holds the image sources
```

## Build from source

Needs Go 1.23+. No network needed (zero dependencies).

```bash
go test ./...
go build -ldflags "-s -w" -o adless .      # on Windows: -o adless.exe

# cross-compile from any OS:
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o adless-linux-amd64 .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "-s -w" -o adless-linux-arm64 .
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -ldflags "-s -w" -o adless-linux-armv7 .
```

## Compared with AdGuard Home

| | AdGuard Home | Adless |
|---|---|---|
| Binary | ~30 MB | ~8–9 MB |
| Dependencies | none (Go) | none (Go) |
| RAM | varies with lists | ~50–110 MB with 490k rules; ~320 MB for a few seconds during an AI retrain |
| Config | YAML | one small JSON file |
| UI | full React app | one embedded HTML page |

Adless is deliberately smaller in scope, see [Limitations](#limitations).

## Limitations

- No DNS-over-HTTPS/TLS/QUIC **server** (upstreams are plain UDP). Fine on a LAN.
  The *dashboard* can run over HTTPS; DNS itself is plain UDP/TCP.
- No per-client rules, schedules, DHCP server, or "safe search" rewriting.
- Single admin account (no multi-user roles). DNS and dashboard only
  answer the local network (private addresses and the machine's own subnets), but DNS
  has no login: any device on that network can use it.
- Blocklist parsing covers hosts + `||domain^`; cosmetic/regex rules are ignored
  (a DNS filter can't apply them).

## Branding

The logo is [`logo.svg`](../logo.svg). The social-preview card is
[`docs/og-image.png`](og-image.png), made from [`docs/og-card.html`](og-card.html).
The banner and flow charts are made from the pages in [`docs/src`](src).

- **GitHub:** upload `docs/og-image.png` under **Settings → General → Social
  preview**.
- **A public site** (if you ever host the dashboard), add to `<head>`:
  ```html
  <meta property="og:title" content="Adless">
  <meta property="og:description" content="Self-hosted DNS ad, tracker & threat blocker with an on-device AI that learns.">
  <meta property="og:image" content="https://your-domain/og-image.png">
  <meta name="twitter:card" content="summary_large_image">
  ```

