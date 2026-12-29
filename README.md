<p align="center"><img src="logo.svg" width="96" alt="Adless logo"></p>

<h1 align="center">Adless</h1>

<p align="center">
  <b>Blocks ads, trackers and dangerous websites for every device in your home.</b><br>
  Free, private, and small enough to run on an old laptop.
</p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-19e3c2.svg">
  <img alt="Go 1.23" src="https://img.shields.io/badge/Go-1.23-2bb3ff.svg">
  <img alt="Platforms" src="https://img.shields.io/badge/Linux%20%C2%B7%20Windows-amd64%20%C2%B7%20arm64%20%C2%B7%20armv7-8aa0b4.svg">
  <img alt="Dependencies: 0" src="https://img.shields.io/badge/dependencies-0-19e3c2.svg">
</p>

<p align="center"><img src="docs/hero.png" alt="Adless dashboard on a computer and a phone" width="100%"></p>

## Where to start

| You want to... | Go to |
|---|---|
| Understand what this is, in simple words | [Adless in one minute](#adless-in-one-minute) |
| See the main features | [Key points](#key-points) |
| Know what it can and cannot block | [What to expect](#what-to-expect) |
| Set it up at home | [Setup guide](docs/setup-guide.md) |
| Fix a problem | [Troubleshooting](docs/setup-guide.md#troubleshooting) |
| See every blocklist | [Blocklist catalog](docs/blocklists.md) |
| Read how the code, AI, API and security work | [Technical guide](docs/technical-guide.md) |

## Adless in one minute

Every website has a name, like `example.com`. Before your phone can open it, it asks a
**DNS server** for the address. DNS is the phone book of the internet.

Ads and trackers have names too. **Adless is a phone book that refuses to give out the
address of ads, trackers and dangerous sites.** Your device cannot reach them, so they do
not load. Normal websites work as usual.

You run it on one computer that stays on, and tell your router to use it. You do not
install an app on each device.

<p align="center"><img src="docs/network.png" alt="Phones, computers and TVs ask Adless. Ads, trackers and malware get 0.0.0.0. Normal websites are looked up at an upstream DNS server." width="900"></p>

## Key points

| | In simple words | For technical readers |
|---|---|---|
| **Covers the whole home** | Phones, computers, TVs and other devices, with no app to install on them | Filtering DNS server on UDP and TCP port 53 |
| **Ready-made blocklists** | 32 lists, each with its own on/off switch. 3 good ones are already on | About 488,000 rules by default. Reads hosts files and <code>&#124;&#124;domain^</code> rules |
| **AI for new threats** | Spots suspicious names that no list knows yet | Logistic regression on 12 name features plus hashed 3–5 letter pieces. AUC 0.88 |
| **Learns from you** | Press **safe?** or **bad?** and it remembers | Online updates, plus a full retrain on your own machine |
| **You are in control** | Allow or block any site yourself. Your allow rule always wins | Rules also cover every subdomain |
| **Easy dashboard** | See what was blocked, on a computer or a phone | One built-in page and a JSON API |
| **Private** | No Adless account, no cloud, no usage reports | Query log is kept in memory only, last 5,000 lookups |
| **Protected** | Needs a password, and ignores anyone outside your home network | PBKDF2 password hash, HTTPS option, strict CSP, LAN-only guard |
| **Fast** | Repeat lookups are answered almost instantly | Cache typically answers in under 1 ms. Upstreams back each other up after 300 ms |
| **Light** | Runs on an old laptop | One file of about 9 MB, about 50–110 MB of memory, no dependencies |

## What to expect

Adless works by website **name**. That makes it simple and covers every device, but it also
sets some limits.

| Works well | Does not work |
|---|---|
| Ads in many apps and websites | YouTube ads, because they come from the same place as the videos |
| Trackers that follow you between sites | Sponsored posts inside apps such as Instagram or Facebook |
| Known scam, phishing and malware sites | Removing the empty box where an ad used to be |
| Tracking by phones and smart TVs (optional lists) | Devices on mobile data, a VPN or their own private DNS |

For the best result in a web browser, use Adless **together with** a browser ad blocker.
Adless is an extra layer of safety, not a replacement for antivirus software.

## How it works

### What happens to every lookup

1. Your device asks Adless for a website's address.
2. If the name is on **your allow list**, it goes through.
3. If it is on a **blocklist**, it is blocked.
4. If no list knows it, the **AI** checks how suspicious the name looks. Popular websites skip this.
5. If it is fine, Adless gives the saved answer, or asks a public DNS server and saves the answer for next time.

<details>
<summary><b>Show the full flow chart</b></summary>
<p align="center"><img src="docs/query-flow.png" alt="Flow chart: allow list, then blocklists, then the top-120,000 check, then the AI, then the cache, then an upstream DNS server" width="820"></p>
With protection paused, a lookup goes straight to the "answer already saved?" step.
</details>

### What the AI does

Blocklists only know sites that someone has already reported. New scam sites appear every
day, and their names often look alike: long, random, or stuffed with words like "login",
"verify" and "prize". The AI learned these patterns from 250,000 bad and 250,000 good names.

- **It runs on your own computer.** Names are not sent to any AI service, and it needs no graphics card.
- **It is careful.** It starts in **flag only** mode: it marks suspicious names but does not
  block them. You decide when to switch to **Block it**.
- **It never blocks** the 120,000 popular sites it knows, or anything on your allow list.
- **It is not perfect.** At the normal setting (99% sure), it caught about 41 of every 100
  bad names in testing, and wrongly marked about 1 of every 100 good ones. Treat it as an
  extra helper on top of the blocklists.

You choose how strict it is. This chart shows what each setting catches, and what it gets wrong:

![AI strictness: bad names caught and good names wrongly marked at each setting](docs/images/ai-strictness.png)

<details>
<summary><b>Show how it learns from you</b></summary>
<p align="center"><img src="docs/learning.png" alt="Flow chart: corrections adjust the live model instantly, and a full retrain combines them with HaGeZi and Tranco data" width="820"></p>
</details>

More detail: [The AI layer](docs/technical-guide.md#the-ai-layer).

## The dashboard

These pictures are from a test copy with made-up traffic.

![Dashboard with totals, most blocked domains, top clients and the live query log](docs/dashboard.png)

| Card | What it means |
|---|---|
| **Queries** | How many times your devices asked for a website's address |
| **Blocked** | How many of those were stopped |
| **Allowed** | How many went through |
| **From cache** | How many were answered instantly from memory |
| **Filter rules** | How many bad names Adless knows right now |
| **AI caught** | How many the AI blocked, and how many it only flagged |

**Live query log.** Shows each lookup and what happened to it. If something was blocked by
mistake, press **safe?** next to it. If something bad got through, press **bad?**.

![Live query log](docs/query-log.png)

<details>
<summary><b>More screenshots: AI controls, blocklists and phone view</b></summary>

![AI threat detection panel](docs/ai-panel.png)

<table>
  <tr><th>One switch per blocklist</th><th>Works on a phone</th></tr>
  <tr>
    <td align="center"><img src="docs/blocklists.png" alt="Blocklist switches" width="480"></td>
    <td align="center"><img src="docs/phone.png" alt="Dashboard on a phone" width="290"></td>
  </tr>
</table>
</details>

## Get started

**What you need:** a computer that can stay on (an old laptop is fine), running Ubuntu or
Debian Linux, and access to your router's settings. You will copy and paste a few commands.

<p align="center"><img src="docs/install.png" alt="Build, copy 3 files, run install.sh, create your login, reserve its IP in the router, try one device, then set it as DNS in the router" width="860"></p>

**[Open the setup guide](docs/setup-guide.md)** for every step, including how to try it on
one device first, update it and remove it.

<details>
<summary><b>For developers: try it in one minute</b></summary>

You need [Go 1.23+](https://go.dev/dl/) and Git.

```bash
git clone https://github.com/Jaiharshan/adless.git
cd adless
go build -ldflags "-s -w" -o adless .      # on Windows: -o adless.exe
./adless -dns :15353 -http :3000 -data ./data
```

Open <http://localhost:3000>, create a login, then test it:

```bash
dig @127.0.0.1 -p 15353 app-measurement.com   # 0.0.0.0 = blocked
dig @127.0.0.1 -p 15353 example.com           # a real address = allowed
```
</details>

## Common questions

<details>
<summary><b>Will it slow down my internet?</b></summary>

No. Your downloads and videos do not pass through Adless. It only answers the small "where
is this site?" question at the start, and many of those answers come straight from memory.
</details>

<details>
<summary><b>What if the Adless computer turns off?</b></summary>

If Adless is your only DNS server, websites stop opening until it is back. You can enter a
second DNS server such as `1.1.1.1` in the router as a backup. The trade-off: devices may
use the backup at any time, so some ads can get through.
</details>

<details>
<summary><b>A website or app stopped working. What do I do?</b></summary>

Open the dashboard, find the blocked name in the live query log, and press **safe?**. If you
are not sure which one it is, turn protection off for a moment to check that Adless is the cause.
</details>

<details>
<summary><b>Can Adless see my passwords or messages?</b></summary>

No. It only sees website **names**, such as `example.com`. It does not see the pages you
open, what you type, or your messages.
</details>

<details>
<summary><b>What information leaves my home?</b></summary>

- Names that are not blocked or already saved are looked up at a public DNS server (Quad9
  first, then Cloudflare or Google). These lookups are not encrypted, so your internet
  provider can see them too.
- Adless downloads the blocklists you switched on, and the AI's training lists if you retrain it.

Nothing is sent to the makers of Adless.
</details>

<details>
<summary><b>Can other people at home see what I visit?</b></summary>

Anyone with the dashboard password can see which device asked for which website name. The log
holds the last 5,000 lookups and is cleared when Adless restarts. Tell the people you live with.
</details>

<details>
<summary><b>Does it cost anything?</b></summary>

No. Adless is free and open source.
</details>

<details>
<summary><b>How is it different from AdGuard Home?</b></summary>

The idea is the same, and AdGuard Home has more features. Adless is smaller, and adds an AI
that learns from your choices. See the [comparison](docs/technical-guide.md#compared-with-adguard-home).
</details>

## Words explained

| Word | Meaning |
|---|---|
| **DNS** | The phone book of the internet. Turns a name like `example.com` into an address |
| **IP address** | The number that identifies a device or website, such as `192.168.1.50` |
| **Domain** | The name of a website, such as `example.com` |
| **Query / lookup** | One question to the phone book: "where is this site?" |
| **Blocklist** | A list of known bad names, kept up to date by volunteers |
| **Tracker** | A hidden service that records what you do across websites and apps |
| **Upstream** | The public DNS server Adless asks when it needs a real answer |
| **Cache** | Short-term memory for recent answers, so they are instant next time |
| **Router** | The box that connects your home to the internet |
| **Self-hosted** | It runs on your own computer, not on a company's |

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
