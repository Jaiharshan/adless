#!/bin/bash
# Installs Adless as a permanent service on Ubuntu/Debian.
#   sudo bash install.sh              install or upgrade
#   sudo bash install.sh --uninstall  put everything back (keeps /var/lib/adless)
set -euo pipefail
cd "$(dirname "$0")"

RESOLVED=/etc/systemd/resolved.conf.d/adless.conf
LID=/etc/systemd/logind.conf.d/adless.conf
UNIT=/etc/systemd/system/adless.service
BIN=/usr/local/bin/adless
STUB=/run/systemd/resolve/stub-resolv.conf
DIRECT=/run/systemd/resolve/resolv.conf

[ "$(id -u)" = 0 ] || { echo "Run this with sudo: sudo bash install.sh"; exit 1; }

uninstall() {
  systemctl disable --now adless 2>/dev/null || true
  rm -f "$UNIT" "$BIN" "$LID"
  systemctl daemon-reload
  if [ -f "$RESOLVED" ]; then
    rm -f "$RESOLVED"
    [ "$(readlink /etc/resolv.conf)" != "$DIRECT" ] || ln -sfn "$STUB" /etc/resolv.conf
    systemctl restart systemd-resolved
  fi
  systemctl kill -s HUP systemd-logind || true
}

if [ "${1:-}" = --uninstall ]; then
  uninstall
  echo "Adless removed. Your settings are still in /var/lib/adless."
  exit 0
fi

[ -f adless ] && [ -f adless.service ] || { echo "adless and adless.service must be next to this script"; exit 1; }
upgrade=no; [ ! -f "$UNIT" ] || upgrade=yes
failed() {
  echo; echo "INSTALL FAILED. Last messages from Adless:"
  journalctl -u adless -n 15 --no-pager 2>/dev/null || true
  [ "$upgrade" = yes ] || { uninstall; echo "Everything was put back as it was."; }
}
trap failed ERR

echo "1/4 Installing the program"
id adless >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin adless
install -m 755 adless "$BIN.new" && mv "$BIN.new" "$BIN"
install -m 644 adless.service "$UNIT"

echo "2/4 Freeing port 53 (this computer keeps its own internet access)"
if systemctl is-active --quiet systemd-resolved; then
  mkdir -p "$(dirname "$RESOLVED")"
  printf '[Resolve]\nDNSStubListener=no\n' > "$RESOLVED"
  case "$(readlink -f /etc/resolv.conf)" in "$STUB") ln -sfn "$DIRECT" /etc/resolv.conf ;; esac
  systemctl restart systemd-resolved
fi

echo "3/4 Keeping the computer awake when the lid is closed"
mkdir -p "$(dirname "$LID")"
printf '[Login]\nHandleLidSwitch=ignore\nHandleLidSwitchExternalPower=ignore\n' > "$LID"
systemctl kill -s HUP systemd-logind || true

echo "4/4 Starting Adless"
systemctl daemon-reload
systemctl enable adless
systemctl restart adless
for _ in $(seq 20); do
  if systemctl is-active --quiet adless && (exec 3<>/dev/tcp/127.0.0.1/53) 2>/dev/null; then ok=1; break; fi
  sleep 1
done
[ "${ok:-0}" = 1 ]
trap - ERR
ip=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
echo
echo "ADLESS IS RUNNING"
echo "Create your login now:  https://${ip:-<this-computer>}:3000"
