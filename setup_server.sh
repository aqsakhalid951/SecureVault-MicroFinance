#!/bin/bash
# Run from the project folder on Ubuntu: sudo deploy/setup_server.sh SERVER_IP SUBNET ADMIN_IP
# First copy your SSH public key to the server; password login gets disabled.
set -euo pipefail
[ $# -eq 3 ] || { echo "Usage: $0 SERVER_IP SUBNET ADMIN_IP"; exit 1; }
apt update
apt install -y python3-venv nginx ufw fail2ban unattended-upgrades openssh-server
id securevault &>/dev/null || useradd -r -s /usr/sbin/nologin securevault
mkdir -p /opt/securevault
cp core.py app.py manage.py arp_monitor.py requirements.txt /opt/securevault/
cd /opt/securevault
python3 -m venv venv
venv/bin/pip install -r requirements.txt
[ -f vault.db ] || venv/bin/python manage.py init "$1"
touch auth.log
chown -R securevault: /opt/securevault
chmod 700 keys

cat > /etc/systemd/system/securevault.service <<EOF
[Service]
User=securevault
WorkingDirectory=/opt/securevault
ExecStart=/opt/securevault/venv/bin/python app.py
Restart=on-failure
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/nginx/sites-available/securevault <<EOF
server {
  listen 443 ssl;
  ssl_certificate /opt/securevault/keys/server.crt;
  ssl_certificate_key /opt/securevault/keys/server.key;
  ssl_protocols TLSv1.3;
  location / {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host \$host;
    proxy_set_header X-Forwarded-For \$remote_addr;
  }
}
EOF
ln -sf /etc/nginx/sites-available/securevault /etc/nginx/sites-enabled/
rm -f /etc/nginx/sites-enabled/default

echo 'failregex = AUTH_FAIL ip=<HOST>$' | sed '1i [Definition]' > /etc/fail2ban/filter.d/securevault.conf
cat > /etc/fail2ban/jail.d/securevault.conf <<EOF
[securevault]
enabled = true
port = 443
filter = securevault
backend = auto
logpath = /opt/securevault/auth.log
maxretry = 5
findtime = 600
bantime = 600
EOF
printf 'PasswordAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/00-securevault.conf

ufw default deny incoming
ufw default allow outgoing
ufw allow from "$2" to any port 443 proto tcp
ufw allow from "$3" to any port 22 proto tcp
ufw logging on
ufw --force enable
systemctl daemon-reload
systemctl enable --now securevault fail2ban
systemctl restart ssh nginx fail2ban
echo "Done. Import /opt/securevault/keys/ca.crt on the workstations."
