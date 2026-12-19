"""Passive ARP spoofing detector. sudo python arp_monitor.py IFACE SERVER_IP GATEWAY_IP"""
import sys, time, logging
from scapy.all import ARP, sniff

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s",
                    handlers=[logging.StreamHandler(), logging.FileHandler("arp_alerts.log")])
iface, protected = sys.argv[1], set(sys.argv[2:])
table, changes = {}, {}

def check(p):
    ip, mac = p[ARP].psrc, p[ARP].hwsrc
    if ip == "0.0.0.0":
        return
    old = table.get(ip)
    table[ip] = mac
    if old is None:
        logging.info(f"Learned {ip} -> {mac}")
    elif old != mac:
        now = time.time()
        changes[ip] = [t for t in changes.get(ip, []) if now - t < 60] + [now]
        if ip in protected or len(changes[ip]) > 2:
            logging.warning(f"ALERT possible ARP spoofing: {ip} changed {old} -> {mac}")

sniff(iface=iface, filter="arp", prn=check, store=False)
