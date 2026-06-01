# CodeAlpha — Basic Network Sniffer

A real-time network packet analyzer built with Python and Scapy, developed as part of the CodeAlpha Cybersecurity Internship program.

---

## Project Overview

This tool captures live network traffic and analyzes each packet in real time.
It displays source and destination IP addresses, protocols, ports, payloads, and raises alerts for suspicious activity — giving a clear and practical view of how data flows through a network.

---

## Features

- Captures live network packets in real time
- Detects and labels protocols: TCP, UDP, ICMP
- Displays source and destination IP addresses and ports
- Extracts raw payload content from packets
- Timestamps every captured packet
- Saves all traffic to a log file: `logs/network_log.txt`
- Detects suspicious ports (Telnet, FTP, SMB, RDP, etc.)
- Raises flood/scan alerts when an IP exceeds 100 packets
- Saves security alerts to a separate file: `logs/alerts.txt`
- Displays live protocol statistics every 50 packets
- Supports protocol filtering (TCP / UDP / ICMP / ALL)
- Graceful shutdown with summary on Ctrl+C

---

## Technologies Used

| Tool        | Purpose                              |
|-------------|--------------------------------------|
| Python 3.x  | Core programming language            |
| Scapy       | Packet capturing and analysis        |
| Npcap       | Low-level network access on Windows  |
| datetime    | Timestamping each packet             |
| collections | IP packet frequency tracking         |

---

## Project Structure

```
CodeAlpha_BasicNetworkSniffer/
│
├── sniffer.py              Main sniffer script
├── requirements.txt        Python dependencies
├── README.md               Project documentation
├── logs/
│   ├── network_log.txt     Full traffic log
│   └── alerts.txt          Security alerts only
└── screenshots/            Demo screenshots
```

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/CodeAlpha_BasicNetworkSniffer.git
cd CodeAlpha_BasicNetworkSniffer
```

### 2. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 3. Install Npcap (Windows only)

Download and install from: https://npcap.com/#download

During installation, enable the option: WinPcap API-compatible mode

---

## Usage

This tool requires administrator privileges on Windows to access raw network interfaces.

Run VSCode or your terminal as Administrator, then:

```bash
python sniffer.py
```

### Sample Output

```
==================================================
  CodeAlpha — Advanced Network Sniffer
==================================================
  Capturing     : ALL protocols
  Flood alert   : triggered at 100 packets/IP
  Log file      : logs/network_log.txt
  Alert file    : logs/alerts.txt
==================================================

==================================================
Packet #1
Time           : 2026-06-01 19:28:25
Source IP      : 192.168.1.100
Destination IP : 140.82.114.21
Protocol       : TCP
Source Port    : 52130
Dest Port      : 443
```

### Protocol Statistics (displayed every 50 packets)

```
--------------------------------------------------
  LIVE STATISTICS
--------------------------------------------------
  TCP      70 packets   70.0%  ##############
  UDP      30 packets   30.0%  ######
  ICMP      0 packets    0.0%
  TOTAL   100 packets
--------------------------------------------------
```

### Flood Alert Example

```
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  FLOOD ALERT
  IP 192.168.1.55 has sent 100 packets!
  Possible port scan or DoS attack.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
```

---

## Configuration

At the top of `sniffer.py`, you can adjust the following settings:

```python
MAX_PACKETS_PER_IP = 100     # Flood alert threshold
FILTER_PROTOCOL    = None    # Set to "TCP", "UDP", "ICMP" or None for all
```

---

## Monitored Suspicious Ports

| Port | Service  | Risk                              |
|------|----------|-----------------------------------|
| 21   | FTP      | Credentials sent in cleartext     |
| 23   | Telnet   | Unencrypted remote access         |
| 80   | HTTP     | Unencrypted web traffic           |
| 445  | SMB      | Ransomware vector (WannaCry)      |
| 3389 | RDP      | Remote desktop, brute-force target|
| 8080 | HTTP-alt | Often used by malware             |

---

## Log Format

### network_log.txt

```
2026-06-01 19:28:25 | 192.168.1.100:52130 -> 140.82.114.21:443 | TCP
2026-06-01 19:28:25 | 192.168.1.100:1234  -> 8.8.8.8:53        | UDP | SUSPICIOUS PORT
```

### alerts.txt

```
[ALERT] 2026-06-01 19:28:25 | IP 192.168.1.55 sent 100+ packets — possible flood/scan
```

---

## Legal and Ethical Notice

This tool is developed strictly for educational purposes.
Only use it on networks you own or have explicit written permission to monitor.
Unauthorized packet sniffing is illegal in most jurisdictions and is a violation of privacy laws.

---

## Author

KABRE Rasmata
CodeAlpha Cybersecurity Internship
GitHub: https://github.com/Rasmata
LinkedIn: https://linkedin.com/in/rasmata-kabré-555b34387

---

## License

## License

This project is intended for educational purposes only.
