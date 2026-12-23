# Setup guide

This guide takes you from nothing to a protected home. You will copy and paste some
commands, but you do not need to know how to program. Unsure about a word? See
[words explained](../README.md#words-explained).

- [What you need](#what-you-need)
- [Step 1: Build the program](#step-1-build-the-program)
- [Step 2: Install it on the Linux computer](#step-2-install-it-on-the-linux-computer)
- [Step 3: Create your login](#step-3-create-your-login)
- [Step 4: Keep its address the same](#step-4-keep-its-address-the-same)
- [Step 5: Try it on one device](#step-5-try-it-on-one-device)
- [Step 6: Protect the whole home](#step-6-protect-the-whole-home)
- [Everyday use](#everyday-use)
- [Troubleshooting](#troubleshooting)
- [Update, back up or remove](#update-back-up-or-remove)

<p align="center"><img src="install.png" alt="Build, copy 3 files, run install.sh, create your login, reserve its IP in the router, try one device, then set it as DNS in the router" width="860"></p>

## What you need

- **A computer that can stay on**, with Ubuntu or Debian Linux. An old laptop is fine. A
  network cable is more reliable than Wi-Fi. This guide calls it the **Adless computer**.
- **SSH turned on** on that computer, so you can control it from your own:
  `sudo apt install openssh-server`
- **Your own computer**, with [Git](https://git-scm.com/downloads) and
  [Go 1.23 or newer](https://go.dev/dl/) installed.
- **Your router's login**, often printed on a sticker on the router.

In the commands below, replace `user` with your username on the Adless computer, and
`192.168.1.50` with its address. To find the address, run `hostname -I` on it.

## Step 1: Build the program

There is no ready-made download yet, so you turn the code into a program once, on your own
computer.

**On Windows**, in PowerShell:

```powershell
git clone https://github.com/Jaiharshan/adless.git
cd adless
$env:GOOS="linux"; $env:GOARCH="amd64"; $env:CGO_ENABLED="0"
go build -ldflags "-s -w" -o dist/adless .
```

**On Mac or Linux**, in Terminal:

```bash
git clone https://github.com/Jaiharshan/adless.git
cd adless
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "-s -w" -o dist/adless .
```

`amd64` is right for normal PCs and laptops. For a 64-bit ARM computer, use `arm64` instead.

## Step 2: Install it on the Linux computer

Stay in the same folder, and run these one at a time. You may be asked for the Adless
computer's password.

```bash
ssh user@192.168.1.50 "mkdir -p adless-setup"
scp dist/adless deploy/install.sh deploy/adless.service user@192.168.1.50:adless-setup/
ssh -t user@192.168.1.50 "sudo bash adless-setup/install.sh"
```

It worked if you see **ADLESS IS RUNNING** and a web address.

<details>
<summary><b>What does the installer change?</b></summary>

- Installs Adless as a service that starts by itself, under its own limited user.
- Frees port 53 from `systemd-resolved`. The computer keeps its own internet access.
- Stops a laptop from going to sleep when you close the lid.
- If a first install fails, it puts everything back. You can read it here:
  [`deploy/install.sh`](../deploy/install.sh).
</details>

## Step 3: Create your login

**Do this straight away**, because the first person to open the page creates the login.

1. Open `https://192.168.1.50:3000` in your browser, using your own address.
2. Your browser shows a warning. This is expected: Adless made its own security certificate,
   which your browser does not know. Choose **Advanced**, then continue.
3. Choose a username and a password with at least 8 characters.

## Step 4: Keep its address the same

Routers can give a computer a new address at any time. If that happened, your devices could
no longer find Adless.

In your router's settings, look for **DHCP reservation**, **Address reservation** or **Static
lease**, and reserve the current address for the Adless computer.

## Step 5: Try it on one device

Test for a few days before you change anything for the whole home. Set the DNS server of one
device to your Adless address. Menu names can differ a little between versions.

| Device | Where to change it |
|---|---|
| **Windows 11** | Settings → Network & internet → your connection → DNS server assignment → Edit → Manual → IPv4 |
| **Mac** | System Settings → Network → your connection → Details → DNS |
| **iPhone / iPad** | Settings → Wi-Fi → the **i** next to your network → Configure DNS → Manual |
| **Android** | Settings → Wi-Fi → your network → edit → Advanced → IP settings: Static → DNS 1 |

**Check that it works:** open a few websites, then look at the dashboard. The **Queries**
number should go up. On a computer you can also run this:

```
nslookup app-measurement.com 192.168.1.50
```

The answer `0.0.0.0` means blocked, so Adless is working.

## Step 6: Protect the whole home

1. In your router's settings, find the **DNS server** fields. They are usually under **DHCP**
   or **LAN**.
2. Enter your Adless address as the first (primary) DNS server and save.
3. If the router also gives out an **IPv6** DNS server, turn that off. Otherwise devices can
   go around Adless.
4. Reconnect your devices, or restart the router, so they pick up the change.

**Should you fill in the second DNS server?**

| Second DNS | Good | Not so good |
|---|---|---|
| Leave it empty | Nothing goes around Adless | No websites open while the Adless computer is off |
| `1.1.1.1` | Internet keeps working if Adless is off | Devices may use it at any time, so some ads get through |

## Everyday use

| You want to... | Do this on the dashboard |
|---|---|
| Unblock a website | Find it in the live query log and press **safe?** |
| Block a website | Type its name under **Custom rules** and press **Block** |
| Pause all blocking | Use the **Protection** switch at the top |
| Block more, such as smart TV tracking | Turn on a list under **Blocklists**. See the [catalog](blocklists.md) |
| Let the AI block, not just warn | Under **AI threat detection**, choose **Block it** |

**Tip:** leave the AI on **Flag only** for a week and look at what it marks. Switch to
**Block it** if you agree with its choices.

## Troubleshooting

<details>
<summary><b>A website or app does not work</b></summary>

1. Turn the **Protection** switch off and try again. If it still fails, Adless is not the cause.
2. If it works now, turn protection back on and open the site again.
3. In the live query log, look for names marked **blocked** at that moment. Press **safe?** on
   the one that belongs to the site.
4. If you recently turned on an extra blocklist, try turning it off.

Your device may remember the old answer for a short time. Close the app and open it again.
</details>

<details>
<summary><b>I still see ads</b></summary>

- **On YouTube or in social media feeds:** this is normal. Those ads come from the same place
  as the content.
- **On one device only:** check that it is not on mobile data or a VPN. On Android, set
  **Private DNS** to Off. In Chrome, Edge or Firefox, turn off **secure DNS** (also called
  DNS over HTTPS). On Apple devices, iCloud Private Relay can also go around Adless.
- **On every device:** check the router's DNS settings, including IPv6 and the second DNS server.
- **From Google ad links:** the default lists leave a few alone, such as `ad.doubleclick.net`.
  You can block them under **Custom rules**, but sponsored search and shopping links may stop working.
</details>

<details>
<summary><b>No websites open at all</b></summary>

1. Check that the Adless computer is on and connected to the network.
2. On that computer, run `systemctl status adless`. It should say **active (running)**. If it
   does not, run `sudo systemctl restart adless`.
3. Check that its address has not changed. See [step 4](#step-4-keep-its-address-the-same).
4. To get back online right away, set the router's DNS to `1.1.1.1`, then look for the problem.
</details>

<details>
<summary><b>The dashboard does not open</b></summary>

- The address must start with `https://` and end with `:3000`.
- You must be on your home network. Adless refuses connections from outside.
- If it says there were too many attempts, wait up to 15 minutes before you log in again.
</details>

<details>
<summary><b>I forgot the dashboard password</b></summary>

Run this on the Adless computer. It removes only the login. Your rules and lists stay.

```bash
sudo systemctl stop adless
sudo sed -i '/"auth_user"/d; /"auth_cred"/d' /var/lib/adless/adless.json
sudo systemctl start adless
```

Then open the dashboard and create a new login **straight away**.
</details>

<details>
<summary><b>The numbers on the dashboard went back to zero</b></summary>

This is normal after a restart. Counts and the query log are kept in memory only. Your
settings, rules and what the AI learned are saved.
</details>

To see messages from Adless itself, run `journalctl -u adless -n 50` on the Adless computer.
Still stuck? [Open an issue](https://github.com/Jaiharshan/adless/issues). Remove passwords
and private website names from anything you post.

## Update, back up or remove

**Update:** in your `adless` folder, run `git pull`, then repeat steps 1 (only the build
command, with its settings) and 2. Your settings are kept.

**Back up:** everything Adless saves is in one folder. This makes a copy in your home folder:

```bash
sudo tar czf adless-backup.tar.gz -C /var/lib adless
```

Keep the file private. It contains your rules and a scrambled form of your password.

**Remove:** first change the DNS server in your router back to automatic, or your home will
have no working internet. Then run this on the Adless computer:

```bash
sudo bash ~/adless-setup/install.sh --uninstall
```

Your settings stay in `/var/lib/adless` in case you come back.
