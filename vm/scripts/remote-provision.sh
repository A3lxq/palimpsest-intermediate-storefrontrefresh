#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: real Python3 +
# venv + Flask + Node/jsdom (for the review bot) + openssh-server, no
# Docker anywhere -- a direct translation of this same box's own
# docker/entrypoint.sh (see docker/). Idempotent.
#
# Flags are STATIC (same convention as every other VM-distributed
# box): derived once from a fixed release secret at provisioning time,
# baked into this image -- not per-deployment-secret like the Docker
# build. Reuses the box's own real flags/generate_flags.py verbatim
# (scp'd in by provision.sh), so there's exactly one place the HMAC
# formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Refresh2021!"  # fixed/narrative, matches the Docker build exactly
export SVC_PASSWORD

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Palimpsest Retail -- Build Three (the storefront refresh)..."

echo "== Python venv + Flask =="
sudo python3 -m venv /opt/venv
sudo /opt/venv/bin/pip install --quiet flask==3.0.3

echo "== Node.js + the review bot's jsdom dependency =="
sudo apt-get update -qq
sudo apt-get install -y -qq nodejs npm >/dev/null
sudo mkdir -p /opt/bot
sudo cp /tmp/bot-src/package.json /tmp/bot-src/run_bot.js /opt/bot/
(cd /opt/bot && sudo npm install --omit=dev --silent)

echo "== 'refresh_svc' Linux account: the SSH foothold =="
sudo id -u refresh_svc >/dev/null 2>&1 || sudo useradd -m -s /bin/bash refresh_svc
echo "refresh_svc:${SVC_PASSWORD}" | sudo chpasswd

echo "== App source =="
sudo mkdir -p /opt/app/templates
sudo cp /tmp/app-src/app.py /opt/app/app.py
sudo cp /tmp/app-src/templates/*.html /opt/app/templates/
sudo cp /tmp/generate_flags.py /opt/generate_flags.py

echo "== Undocumented info-disclosure refresher (flag 1) =="
sudo mkdir -p /srv/legacy
sudo tee /srv/legacy/changelog_draft.txt >/dev/null <<EOF
Build Three internal changelog draft (never meant to be public).
- Added product reviews
- Added account settings
- Added receipt archive search

Flag: $(flag 1)
EOF
sudo chmod -R a+rX /srv/legacy

echo "== refresh_svc's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) =="
HOME_DIR="/home/refresh_svc"
echo "$(flag 7)" | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<EOF
To-do:
- Stop reusing the refresh service password everywhere (yeah, right).
- Ops gave me passwordless sudo on 'tar' ages ago so I can grab a
  quick backup of the ops logs without bugging anyone for root.
  Never got around to asking for anything narrower.

Flag 8: $(flag 8)
EOF
sudo chown -R refresh_svc:refresh_svc "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== Root-only log, reachable via the 'tar' GTFOBins trick (flag 9) =="
sudo tee /var/log/palimpsest_ops.log >/dev/null <<EOF
[ops] Build Three shipped the storefront refresh, same cut corners as before
[ops] refresh_svc password unchanged since deployment

Flag 9: $(flag 9)
EOF
sudo chown root:root /var/log/palimpsest_ops.log
sudo chmod 600 /var/log/palimpsest_ops.log

echo "== sudoers: refresh_svc may run 'tar' as root, no password =="
sudo tee /etc/sudoers.d/refresh_svc >/dev/null <<'EOF'
refresh_svc ALL=(ALL) NOPASSWD: /usr/bin/tar
EOF
sudo chmod 440 /etc/sudoers.d/refresh_svc

echo "== Final root flag (flag 10) =="
echo "$(flag 10)" | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== Enabling SSH password auth for refresh_svc only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-refresh-svc-password-auth.conf >/dev/null <<'EOF'
Match User refresh_svc
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-refresh-svc-password-auth.conf
sudo sshd -t

echo "== Web app: systemd service =="
sudo tee /etc/systemd/system/palimpsest-web.service >/dev/null <<EOF
[Unit]
Description=Palimpsest Retail Build Three web app
After=network.target

[Service]
Environment=CTF_SECRET=$RELEASE_SECRET
Environment=SVC_PASSWORD=$SVC_PASSWORD
ExecStart=/opt/venv/bin/python3 /opt/app/app.py
WorkingDirectory=/opt/app
Restart=always

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now palimpsest-web.service

echo "== Restarting ssh to pick up the password-auth config =="
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Provisioning complete."
