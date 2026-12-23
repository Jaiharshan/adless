<p align="center"><img src="logo.svg" width="96" alt="Adless logo"></p>

<h1 align="center">Adless</h1>

<p align="center">
  <b>Self-hosted DNS ad, tracker &amp; threat blocker — with an on-device AI that learns.</b><br>
  One ~8&nbsp;MB static binary. No runtime, no GPU, no Python. Built for a headless, low-spec box.
</p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-19e3c2.svg">
  <img alt="Go 1.23" src="https://img.shields.io/badge/Go-1.23-2bb3ff.svg">
  <img alt="Platforms" src="https://img.shields.io/badge/Linux%20%C2%B7%20Windows-amd64%20%C2%B7%20arm64%20%C2%B7%20armv7-8aa0b4.svg">
  <img alt="Dependencies: 0" src="https://img.shields.io/badge/dependencies-0-19e3c2.svg">
</p>

<p align="center"><img src="docs/hero.png" alt="Adless dashboard on a computer and a phone" width="100%"></p>

<p align="center">
  <a href="#how-it-works">How it works</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#quick-start-test-it-on-your-pc-first">Quick start</a> ·
  <a href="#install-on-a-linux-box">Install</a> ·
  <a href="#the-ai-layer">The AI</a> ·
  <a href="#security--login">Security</a> ·
  <a href="#credits">Credits</a>
</p>

A small, self-hosted **DNS ad &amp; tracker blocker** with a web dashboard — an
original, lightweight take on AdGuard Home, built for a **headless, low-spec
machine**. It is **not** a copy of AdGuard Home's code: it's a clean, independent
implementation of the same idea — a filtering DNS resolver plus a dashboard — with
an on-device learning classifier on top.

## How it works

Every app and website first asks a DNS server "where is this site?". Adless becomes
that server for your home. It answers normally for real sites, and gives a dead end for
ads, trackers and malware, so they never load. Nothing is installed on your devices.

<p align="center"><img src="docs/network.png" alt="Phones, computers and TVs ask Adless. Ads, trackers and malware get 0.0.0.0. Normal websites are looked up at an upstream DNS server." width="900"></p>

### What happens to every lookup

<p align="center"><img src="docs/query-flow.png" alt="Flow chart: allow list, then blocklists, then the top-120,000 check, then the AI, then the cache, then an upstream DNS server" width="820"></p>

With protection paused, a lookup goes straight to the cache step.

### When an upstream DNS server is slow

Adless does not sit and wait. If the first server is silent for 300 ms, it asks the next
one too, and the first good answer wins.

```mermaid
sequenceDiagram
    participant D as Your device
    participant A as Adless
    participant U1 as Upstream 1
    participant U2 as Upstream 2
    D->>A: Where is example.com?
    A->>U1: Ask
    Note over A,U1: Silent for 300 ms
    A->>U2: Ask as well
    U2-->>A: Answer
    A-->>D: Answer, also saved in the cache
    Note over A,U1: Upstream 1 moves to the back of the queue
```

## Screenshots

Taken from a test copy with made-up traffic.

![Dashboard with totals, most blocked domains, top clients and the live query log](docs/dashboard.png)

**Live query log.** See each lookup and why it was blocked. Use **safe?** and **bad?** to correct the AI.

![Live query log](docs/query-log.png)

**AI controls.** Choose flag or block, set how sure it must be, and see its measured accuracy.

![AI threat detection panel](docs/ai-panel.png)

<table>
  <tr>
    <th>One switch per blocklist</th>
    <th>Works on a phone</th>
  </tr>
  <tr>
    <td align="center"><img src="docs/blocklists.png" alt="Blocklist switches" width="480"></td>
    <td align="center"><img src="docs/phone.png" alt="Dashboard on a phone" width="290"></td>
  </tr>
</table>

## What it does

- **Filters DNS for your whole network.** Point a device (or your router) at this
  machine's IP as its DNS server; ads, trackers and malware domains are answered
  with `0.0.0.0` (or NXDOMAIN) instead of the real address.
- **Blocklists with a switch for each.** Knows 32 lists: 29 from **HaGeZi**, grouped
  into Core protection, Security, Annoyances, Content control and per-vendor Device
  trackers, plus one each from AdGuard, AdAway and StevenBlack. Every list is
  an independent toggle on the dashboard, with a one-line description and a hint
  on when to turn it off, so if blocking one breaks a service you flip just that
  switch. Enabling a list downloads it on the spot. Defaults on: HaGeZi Multi PRO,
  Threat Intel (Medium) and Pop-Up Ads.
- **AI threat detection (on-device).** A tiny logistic-regression model, baked
  into the binary, scores domains that *no blocklist covers yet* and catches
  brand-new ad/phishing/malware names by their shape. Runs in microseconds, needs
  no GPU or Python, and is safe by default: **flag-only** mode until you switch it
  to block, a confidence threshold you control, and a 120k-site whitelist plus
  your allowlist that it will never block. See [The AI layer](#the-ai-layer).
- **Self-learning.** The model learns from your allow/block/teach decisions
  instantly, and can retrain itself in-process from fresh lists plus all your
  feedback — on a schedule or on demand. See [Self-learning](#self-learning).
- **Custom rules.** Block or allow individual domains from the dashboard; an
  allow rule always wins.
- **Answer cache** with real TTLs, so repeat lookups are instant and upstream
  traffic drops.
- **Live dashboard** — totals, % blocked, most-blocked domains, top clients, a
  live query log, list toggles, and a protection on/off switch. Responsive, so it
  works on a phone as well as a desktop.
- **Protected by a login.** A first-run setup page creates one admin account; the
  password is stored only as a PBKDF2-HMAC-SHA256 hash, and every API and page
  sits behind a session cookie. Optional **HTTPS** with one flag. See
  [Security & login](#security--login).
- **Tiny & dependency-free.** Pure Go standard library; the DNS engine is
  implemented from the wire format up. No CGO, no modules to fetch.

## Why it suits a low-spec headless box

| | AdGuard Home | Adless |
|---|---|---|
| Binary | ~30 MB | ~8–9 MB |
| Dependencies | none (Go) | none (Go) |
| RAM | varies with lists | ~50–110 MB with 490k rules; ~320 MB for a few seconds during an AI retrain |
| Config | YAML | one small JSON file |
| UI | full React app | one embedded HTML page |

Adless is deliberately smaller in scope (see [Limitations](#limitations)).

## Quick start (test it on your PC first)

You need [Go 1.23+](https://go.dev/dl/) and Git. There is nothing else to download.

```bash
git clone https://github.com/Jaiharshan/adless.git
cd adless
go build -ldflags "-s -w" -o adless .      # on Windows: -o adless.exe
```

Port 53 needs admin/root, so test on a high port:

```bash
./adless -dns :15353 -http :3000 -data ./data
```

Open <http://localhost:3000>, then query it from Linux, macOS or WSL:

```bash
dig @127.0.0.1 -p 15353 app-measurement.com   # -> 0.0.0.0 (blocked)
dig @127.0.0.1 -p 15353 example.com           # -> real IP (allowed)
```

Windows `nslookup` does not work reliably with a custom port. Once Adless runs on
port 53, plain `nslookup app-measurement.com <server-ip>` is enough.

Which domains are blocked is up to the enabled lists. The defaults leave a few
Google ad hosts such as `ad.doubleclick.net` alone; add them under **Custom rules**
if you want them gone (sponsored search and shopping links may stop working).

## Install on a Linux box

```mermaid
flowchart LR
    A[Build the program] --> B[Copy 3 files<br>to the box]
    B --> C[Run install.sh]
    C --> D[Create your login]
    D --> E[Fix the box's IP<br>in the router]
    E --> F[Try it on<br>one device]
    F --> G[Set it as DNS<br>in the router]
```

For Ubuntu/Debian. Build for Linux, copy three files over and run the installer:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o dist/adless-linux-amd64 .

ssh user@laptop 'mkdir -p ~/adless-setup'
scp dist/adless-linux-amd64 user@laptop:adless-setup/adless
scp deploy/install.sh deploy/adless.service user@laptop:adless-setup/
ssh -t user@laptop 'sudo bash ~/adless-setup/install.sh'
```

In Windows PowerShell, set the build options first:
`$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"`

[`deploy/install.sh`](deploy/install.sh) installs Adless as a service under its own
unprivileged user, frees port 53 from `systemd-resolved` (the machine keeps its own
internet access), and stops a laptop from sleeping when its lid is closed. A failed
first install is rolled back. Run it again to upgrade, or with `--uninstall` to
undo everything except your settings in `/var/lib/adless`.

Then:

1. Open `https://<laptop-ip>:3000` **straight away** and create the admin login. The
   certificate is self-signed, so the browser warns once.
2. Reserve the laptop's IP address in your router, so it never changes.
3. Set one device's DNS server to the laptop's IP and try it for a few days, then set
   it in the router's DHCP settings to cover the whole network. If the router also
   hands out an IPv6 DNS server, change or turn that off too, or devices will bypass
   Adless.

## Build from source

Needs Go 1.23+. No network needed (zero dependencies).

```bash
go test ./...
go build -ldflags "-s -w" -o adless .

# cross-compile from any OS:
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o adless-linux-amd64 .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags "-s -w" -o adless-linux-arm64 .
```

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
| `user_block` / `user_allow` | your custom rules |
| `auth_user` | dashboard admin username (set on first run) |
| `auth_cred` | PBKDF2-HMAC-SHA256 password **hash** — never the password |
| `tls_enabled` | serve the dashboard over HTTPS |

Flags override the file for a run: `-data`, `-dns`, `-http`, `-tls`
(enable HTTPS), `-tls-cert` / `-tls-key` (use your own certificate).

The config file holds the password hash, so it is written `0600` in a `0700`
data dir.

## Security & login

Adless is meant to run on your LAN, but it no longer trusts the network blindly:

- **First-run setup.** The first time you open the dashboard it asks you to create
  a single admin account (username + password, 8+ chars). Until then no data is
  served — every API returns `401`.
- **Password storage.** Only a **PBKDF2-HMAC-SHA256** hash (210k iterations, random
  16-byte salt) is stored, compared in constant time. The plaintext is never
  written anywhere. All standard library — still zero dependencies.
- **Sessions.** Login issues a random 256-bit token in an **HttpOnly**,
  **SameSite=Strict** cookie (and **Secure** under HTTPS), with a sliding 7-day
  expiry. "Sign out" revokes it server-side.
- **Brute-force protection.** Five wrong passwords from an IP triggers a growing
  lockout (up to 15 min).
- **Hardened responses.** A strict **Content-Security-Policy** (`script-src 'self'`
  — no inline JS), plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`
  and `Referrer-Policy: no-referrer`. State-changing requests are rejected if their
  `Origin` is cross-site (CSRF defence on top of the SameSite cookie).
- **Query-log safety.** Attacker-controlled domain names in the log are escaped and
  stripped of control bytes, and the UI uses no inline event handlers — so a
  crafted domain can't inject script into your browser.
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

## HTTP API

All `/api/*` below require a valid session cookie (set by setup/login); without
one they return `401`.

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

## Inside the code

- **`dns.go`** — parses the DNS header + question, decides block/forward, relays
  upstream traffic byte-for-byte (so forwarding is correct without a full record
  implementation), synthesizes blocked answers with a name-compression pointer,
  and caches by real TTL (`minTTL` walks the answer section).
- **`filter.go`** — parses hosts + Adblock lists into a suffix set; a lookup walks
  a domain's parents so one rule covers all subdomains; allow overrides block.
- **`stats.go`** — a bounded ring buffer of recent queries + running totals, so
  memory stays flat on a small machine.
- **`web.go` / `web/index.html`** — JSON API + one embedded dashboard page.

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

<p align="center"><img src="docs/learning.png" alt="Flow chart: corrections adjust the live model instantly, and a full retrain combines them with fresh HaGeZi and Tranco data" width="820"></p>

- **Online (instant).** Every time you **block** or **allow** a domain, or click
  **safe?** / **bad?** on a row in the query log, the live model is nudged toward
  your decision on the spot — the correction takes effect on the very next query,
  with no restart. A "safe" correction can't be blocked again; a "bad" one is
  caught even after you remove the rule, because the *model* learned it. Every
  decision is appended to `<data>/ai/feedback.jsonl`.
- **Scheduled retrain (thorough).** Turn on **Auto-retrain** (and pick an interval)
  or hit **Retrain now**, and the server rebuilds the whole model in-process from
  the latest HaGeZi lists **plus every correction you've ever made**, then swaps it
  in live. On a low-spec box a retrain is a ~20 MB download and a few seconds of
  CPU (seconds only, if the datasets are already cached in `<data>/ai/data/raw`).
  Auto-retrain is **off by default** — online learning alone keeps the model fresh
  for most setups.

Online learning is gentle and best-effort; the scheduled retrain is what
re-grounds the whole model from the full dataset, so your feedback compounds over
time instead of drifting.

### Retraining (from the command line)
Everything is reproducible and every download is logged to [`ai/DOWNLOADS.md`](ai/DOWNLOADS.md):

```bash
go run ./cmd/trainer            # downloads data, trains, evaluates, writes ai/models/
go build -ldflags "-s -w" -o adless .   # rebuild to embed the new model
```

Inspect the model by hand:

```bash
go run ./cmd/score paypal.com login-verify-paypal-secure.ru claim-free-prize.top
```

At runtime the server prefers an updated model in `<data>/ai/model.bin` (+
`benign.txt`, `model.meta.json`) and falls back to the embedded one, so you can
drop in a retrained model on the laptop without rebuilding.

### Project layout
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
  docs/             images; docs/src holds the pages they are made from
```

## How lookups stay fast

- **Upstreams back each other up.** If one is silent for 300 ms, the next is asked
  too and the first good answer wins. Silent servers move to the back of the queue
  and are retried now and then, so a resolver your network blocks costs almost nothing.
- **Large answers** that do not fit in UDP are fetched over TCP.
- **Bounded cache:** at most 20,000 answers or 16 MB, with TTLs that count down.
  "No such name" answers are cached too, for up to 15 minutes.

Measured on an i3-7020U laptop over a LAN with 490k rules: ~106,000–123,000 blocked
answers per second, cached answers typically under 1 ms, and new lookups about as
fast as asking the upstream directly.

## Limitations (honest scope vs AdGuard Home)

- No DNS-over-HTTPS/TLS/QUIC **server** (upstreams are plain UDP). Fine on a LAN.
  The *dashboard* can run over HTTPS; DNS itself is plain UDP/TCP.
- No per-client rules, schedules, DHCP server, or "safe search" rewriting.
- Single admin account (no multi-user roles). DNS and dashboard only
  answer the local network (private addresses and the machine's own subnets), but DNS
  has no login: any device on that network can use it.
- Blocklist parsing covers hosts + `||domain^`; cosmetic/regex rules are ignored
  (a DNS filter can't apply them).

## Branding

The logo is [`logo.svg`](logo.svg). The social-preview card is
[`docs/og-image.png`](docs/og-image.png), made from [`docs/og-card.html`](docs/og-card.html).
The banner and flow charts are made from the pages in [`docs/src`](docs/src).

- **GitHub:** upload `docs/og-image.png` under **Settings → General → Social
  preview**.
- **A public site** (if you ever host the dashboard), add to `<head>`:
  ```html
  <meta property="og:title" content="Adless">
  <meta property="og:description" content="Self-hosted DNS ad, tracker & threat blocker with an on-device AI that learns.">
  <meta property="og:image" content="https://your-domain/og-image.png">
  <meta name="twitter:card" content="summary_large_image">
  ```

## Credits

The code in Adless is our own and uses only Go's standard library, but it depends on the
work of these projects. Thank you to everyone who maintains them.

| Project | How Adless uses it | Their license |
|---|---|---|
| [hagezi/dns-blocklists](https://github.com/hagezi/dns-blocklists) | 29 of the 32 blocklists, including the 3 that are on by default. Also the "bad" examples the AI learns from | GPL-3.0 |
| [AdguardTeam/AdGuardSDNSFilter](https://github.com/AdguardTeam/AdGuardSDNSFilter), through [HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry) | Optional blocklist "AdGuard DNS filter" | GPL-3.0 |
| [AdAway/adaway.github.io](https://github.com/AdAway/adaway.github.io) | Optional blocklist "AdAway hosts" | CC BY 3.0 |
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | Optional blocklist "StevenBlack unified" | MIT |
| [Tranco](https://tranco-list.eu) ([DistriNet/tranco-list](https://github.com/DistriNet/tranco-list)) | The "good" examples the AI learns from, and the 120,000 popular sites it never blocks | see their site |
| [AdguardTeam/AdGuardHome](https://github.com/AdguardTeam/AdGuardHome) | The idea that inspired Adless. None of its code is used | GPL-3.0 |
| [Go](https://github.com/golang/go) | The language and standard library | BSD-3-Clause |

- **Blocklists are not in this repo.** Adless downloads the ones you switch on straight
  from their makers, and each list stays under its own license.
- **What is in this repo:** the trained model (`ai/models/model.bin`), which was made from
  HaGeZi and Tranco data, and `ai/models/benign.txt`, which is taken from the Tranco list.
- Tranco is described in: V. Le Pochat, T. Van Goethem, S. Tajalizadehkhoob, M. Korczyński
  and W. Joosen, "Tranco: A Research-Oriented Top Sites Ranking Hardened Against
  Manipulation", NDSS 2019.
- Default upstream DNS servers: [Quad9](https://quad9.net),
  [Cloudflare](https://one.one.one.one) and [Google Public DNS](https://developers.google.com/speed/public-dns).

## License

The Adless code is released under the [MIT License](LICENSE) — free to use, modify and
distribute. Data from other projects keeps its own terms, see [Credits](#credits).

## Legal

Adless is original code and is not affiliated with AdGuard. "AdGuard" and
"AdGuard Home" are trademarks of their owner; they're referenced only to describe
what this project is similar to. The bundled blocklist URLs belong to their
respective maintainers under their own licenses.
