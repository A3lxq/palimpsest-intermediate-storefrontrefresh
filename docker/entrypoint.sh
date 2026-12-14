#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Refresh2021!"  # fixed/narrative -- discoverable via /api/profile IDOR refresher, same for every team by design
export SVC_PASSWORD

echo "[*] Initializing Palimpsest Retail -- Build Three (the storefront refresh)..."

# --- 'refresh_svc' Linux account: the SSH foothold ----------------------
if ! id refresh_svc &>/dev/null; then
    useradd -m -s /bin/bash refresh_svc
fi
echo "refresh_svc:${SVC_PASSWORD}" | chpasswd
mkdir -p /run/sshd

# --- Undocumented refresher: info disclosure target (flag 1) ------------
mkdir -p /srv/legacy
cat << EOF > /srv/legacy/changelog_draft.txt
Build Three internal changelog draft (never meant to be public).
- Added product reviews
- Added account settings
- Added receipt archive search

Flag: $(flag 1)
EOF
chmod -R a+rX /srv/legacy

# --- refresh_svc's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) -
HOME_DIR="/home/refresh_svc"
echo "$(flag 7)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- Stop reusing the refresh service password everywhere (yeah, right).
- Ops gave me passwordless sudo on 'tar' ages ago so I can grab a
  quick backup of the ops logs without bugging anyone for root.
  Never got around to asking for anything narrower.

Flag 8: $(flag 8)
EOF
chown -R refresh_svc:refresh_svc "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'tar' GTFOBins trick (flag 9) ---
mkdir -p /var/log
cat << EOF > /var/log/palimpsest_ops.log
[ops] Build Three shipped the storefront refresh, same cut corners as before
[ops] refresh_svc password unchanged since deployment

Flag 9: $(flag 9)
EOF
chown root:root /var/log/palimpsest_ops.log
chmod 600 /var/log/palimpsest_ops.log

# --- sudoers: refresh_svc may run 'tar' as root, no password ------------
cat << 'EOF' > /etc/sudoers.d/refresh_svc
refresh_svc ALL=(ALL) NOPASSWD: /usr/bin/tar
EOF
chmod 440 /etc/sudoers.d/refresh_svc

# --- Final root flag (flag 10) -------------------------------------------
mkdir -p /root
echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

cd /app && python3 app.py &

exec /usr/sbin/sshd -D -e
