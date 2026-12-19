# SecureVault lab demo

All data is fake. Run attack tests only on your own isolated VMs.

## Quick start (one machine)
    python -m venv venv
    venv\Scripts\activate          (Linux: source venv/bin/activate)
    pip install -r requirements.txt
    python manage.py init 127.0.0.1
    python app.py --dev

Open https://127.0.0.1:8443 . Note the printed passwords and TOTP secrets, and add each
secret to Google Authenticator ("Enter a setup key", time based).

## Three machines
Server (Ubuntu): `sudo deploy/setup_server.sh SERVER_IP 192.168.56.0/24 ADMIN_IP`
Then open https://SERVER_IP . Workstations: import `ca.crt` as a trusted root, keep the
firewall and antivirus on, use standard accounts, enable disk encryption and screen lock.
On the server, run manage.py like this:
`cd /opt/securevault && sudo -u securevault venv/bin/python manage.py verify`

## Demo script
| # | Show | Steps | Expected |
|---|------|-------|----------|
| 1 | Login with MFA | Log in as officer1 | Records appear |
| 2 | Cracked password | Correct password, wrong code, 5 times | Refused, then locked; admin1 unlocks |
| 3 | Encryption | `python manage.py crypto-demo` | Decrypts; changed or moved data rejected |
| 4 | RBAC | ali sees only loan 1; auditor1 sees masked data | Least privilege |
| 5 | Self-approval | officer1 approves loan 3 | Denied |
| 6 | Step-up | officer1 approves loan 2 (250,000) with the next code | Code required |
| 7 | Modified cookie | Browser dev tools, edit `sid`, refresh | Back to login, logged |
| 8 | Audit anchor | Approve loan 1, `python manage.py anchor`, `verify` | OK |
| 9 | Tampered loan | `python manage.py tamper loan`, refresh | TAMPERING DETECTED |
| 10 | Tampered log | `python manage.py tamper log`, `verify` | TAMPERED |
| 11 | Firewall | `sudo ufw status verbose`; `curl http://SERVER_IP:8000` from a workstation | Blocked |
| 12 | Brute force | Repeated bad logins, `sudo fail2ban-client status securevault` | IP banned (three-machine setup) |
| 13 | ARP spoofing | See below | ALERT |
| 14 | Performance | `python manage.py bench` | Put the time in the design note |

Wait for a new code between uses: each code works only once. Run steps 9 and 10 last,
on demo data. To reset, delete vault.db, keys/, anchors.txt and restart.

## ARP detection
On the staff workstation or server:
`sudo venv/bin/python arp_monitor.py enp0s3 SERVER_IP GATEWAY_IP`
(use your interface name from `ip a`). Ping the server once so the true MAC is learned.
From your own attacker VM on the same host-only network:
`sudo arpspoof -i enp0s3 -t WORKSTATION_IP SERVER_IP` (package dsniff). Stop with Ctrl+C.
If there is no gateway on a host-only network, give only the server IP.

## Sniffing comparison
Capture a login in Wireshark: with HTTPS the password is not readable.

## Phishing landing page
Send each consenting teammate `https://SERVER_IP/awareness?p=P1` (P2, P3).
Clicks appear in the audit log. Reset the demo data afterwards if needed.

## Limits
Sessions are held in memory (restart logs everyone out). Backups are not automated.
The master key sits on the same server, so a root attacker can read everything.
