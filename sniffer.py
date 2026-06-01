from scapy.all import *
from datetime import datetime
from collections import defaultdict
import os

# ─────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────

LOG_FILE        = "logs/network_log.txt"
ALERT_FILE      = "logs/alerts.txt"
MAX_PACKETS_PER_IP = 100   # Alert threshold per IP
FILTER_PROTOCOL    = None  # Set to "TCP", "UDP", "ICMP" or None for all

SUSPICIOUS_PORTS = {
    21:   "FTP — credentials sent in cleartext",
    23:   "Telnet — unencrypted remote access",
    25:   "SMTP — email protocol (possible spam)",
    53:   "DNS — possible DNS poisoning",
    80:   "HTTP — unencrypted web traffic",
    110:  "POP3 — unencrypted email",
    135:  "RPC — common attack vector",
    139:  "NetBIOS — Windows file sharing",
    143:  "IMAP — unencrypted email",
    445:  "SMB — ransomware vector (WannaCry)",
    3389: "RDP — remote desktop, brute-force target",
    8080: "HTTP-alt — often used by malware",
}

# ─────────────────────────────────────────
#  COUNTERS & STATE
# ─────────────────────────────────────────

packet_count  = 0
stats         = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
ip_counter    = defaultdict(int)   # packets per source IP
alerted_ips   = set()              # IPs already alerted

os.makedirs("logs", exist_ok=True)

# ─────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────

def get_protocol(proto_num):
    return {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, "OTHER")

def log(filepath, line):
    with open(filepath, "a", encoding="utf-8") as f:
        f.write(line + "\n")

def print_separator(char="=", length=50):
    print(char * length)

def print_stats():
    total = sum(stats.values())
    print("\n" + "─" * 50)
    print("  LIVE STATISTICS")
    print("─" * 50)
    for proto, count in stats.items():
        if total > 0:
            pct = (count / total) * 100
            bar = "█" * int(pct / 5)
            print(f"  {proto:<6} {count:>5} packets  {pct:5.1f}%  {bar}")
    print(f"  {'TOTAL':<6} {total:>5} packets")
    print("─" * 50)

# ─────────────────────────────────────────
#  CORE CALLBACK
# ─────────────────────────────────────────

def packet_callback(packet):
    global packet_count

    if not packet.haslayer(IP):
        return

    packet_count += 1
    timestamp  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    src_ip     = packet[IP].src
    dst_ip     = packet[IP].dst
    protocol   = get_protocol(packet[IP].proto)

    # ── Protocol filter ──────────────────
    if FILTER_PROTOCOL and protocol != FILTER_PROTOCOL:
        return

    # ── Stats ────────────────────────────
    stats[protocol] += 1
    ip_counter[src_ip] += 1

    # ── Ports ────────────────────────────
    src_port = dst_port = None
    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    # ── Payload ──────────────────────────
    payload = None
    if packet.haslayer(Raw):
        try:
            payload = packet[Raw].load.decode(errors="ignore")[:120]
        except Exception:
            pass

    # ── Suspicious port detection ─────────
    suspicious = []
    for port in [src_port, dst_port]:
        if port and port in SUSPICIOUS_PORTS:
            suspicious.append(f"  ⚠  Port {port} — {SUSPICIOUS_PORTS[port]}")

    # ── IP flood detection ────────────────
    flood_alert = None
    if ip_counter[src_ip] >= MAX_PACKETS_PER_IP and src_ip not in alerted_ips:
        alerted_ips.add(src_ip)
        flood_alert = (
            f"[ALERT] {timestamp} | "
            f"IP {src_ip} sent {ip_counter[src_ip]}+ packets — possible flood/scan"
        )
        print(f"\n{'!'*50}")
        print(f"  🚨 FLOOD ALERT")
        print(f"  IP {src_ip} has sent {ip_counter[src_ip]} packets!")
        print(f"  Possible port scan or DoS attack.")
        print(f"{'!'*50}\n")
        log(ALERT_FILE, flood_alert)

    # ── Print packet ──────────────────────
    print_separator()
    print(f"Packet #{packet_count}")
    print(f"Time           : {timestamp}")
    print(f"Source IP      : {src_ip}")
    print(f"Destination IP : {dst_ip}")
    print(f"Protocol       : {protocol}")

    if src_port:
        print(f"Source Port    : {src_port}")
        print(f"Dest Port      : {dst_port}")

    if suspicious:
        for s in suspicious:
            print(s)

    if payload:
        print(f"Payload        : {payload}")

    # ── Print stats every 50 packets ─────
    if packet_count % 50 == 0:
        print_stats()

    # ── Log to file ───────────────────────
    log_line = (
        f"{timestamp} | "
        f"{src_ip}:{src_port or '-'} -> "
        f"{dst_ip}:{dst_port or '-'} | "
        f"{protocol}"
    )
    if suspicious:
        log_line += " | ⚠ SUSPICIOUS PORT"
    log(LOG_FILE, log_line)

# ─────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 50)
    print("  CodeAlpha — Advanced Network Sniffer")
    print("  github.com/YOUR_USERNAME/CodeAlpha_BasicNetworkSniffer")
    print("=" * 50)

    if FILTER_PROTOCOL:
        print(f"  Filter active : {FILTER_PROTOCOL} only")
    else:
        print("  Capturing     : ALL protocols")

    print(f"  Flood alert   : triggered at {MAX_PACKETS_PER_IP} packets/IP")
    print(f"  Log file      : {LOG_FILE}")
    print(f"  Alert file    : {ALERT_FILE}")
    print("=" * 50)
    print("  Press Ctrl+C to stop\n")

    try:
        sniff(prn=packet_callback, store=False)
    except KeyboardInterrupt:
        print("\n\n  Capture stopped by user.")
        print_stats()
        print(f"\n  Total packets captured : {packet_count}")
        print(f"  Log saved to           : {LOG_FILE}")
        print(f"  Alerts saved to        : {ALERT_FILE}")
        print("=" * 50)