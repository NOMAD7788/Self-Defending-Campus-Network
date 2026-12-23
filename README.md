# Self-Defending Campus Network (SDCN)

**Design and Implementation of a Self-Defending Campus Network for Small Enterprises in Oman Using 802.1X Authentication and Automated Threat Quarantine**

Diploma Project (PROJN) — Middle East College, Oman.

> ⚠️ All credentials, keys and secrets in this repository are for an **isolated GNS3 lab only** and must be changed before any real deployment.

---

## 1. What this project does

Small enterprises are frequently attacked but are weakest at **detecting** intrusions and **responding** to them, and flat networks let threats such as ransomware spread sideways with ease. This project builds a campus network that **defends itself with minimal human intervention**:

1. **Authenticates** every device before it gets access (802.1X) and places it in the correct VLAN for its group.
2. **Detects** attacks coming from inside the LAN (port scans, SSH brute-force) using an IDS fed by a SPAN port.
3. **Responds automatically** — a Python engine isolates the offending switch port into a Quarantine VLAN within seconds.
4. **Is monitored** through a secured web dashboard with a full audit log, from which an administrator can review activity and release a device.

The whole system runs virtualised on a single 16 GB laptop using only free / open-source software.

---

## 2. The self-defending loop

```
Attacker (authenticated staff device)
      │ attacks
      ▼
SW-ACC1  ──SPAN mirror──►  Suricata (IDS1)  ──alert──►  Python quarantine engine
      ▲                                                        │ finds attacker's port
      │ port moved to VLAN 99 (SSH)                            │
      └────────────────────────────────────────────────────────┘
                              │
                              ▼
                   Quarantine VLAN 99 (attacker isolated)
                              │
                     Dashboard + audit log
                   (admin reviews / releases)
```

---

## 3. Network design

| VLAN | Name | Subnet | Purpose |
|------|------|--------|---------|
| 10 | Management | 10.10.10.0/24 | Admin / management |
| 20 | Staff | 10.10.20.0/24 | Normal users |
| 30 | Servers | 10.10.30.0/24 | RADIUS, IDS, dashboard |
| 99 | Quarantine | 10.10.99.0/24 | Isolated attackers |
| 999 | Native-unused | — | Unused native VLAN (anti VLAN-hopping) |

| Device | Address | Role |
|--------|---------|------|
| FW1 (pfSense CE 2.9.2) | gateways .1 | Firewall, inter-VLAN routing, DHCP, DNS |
| SW-CORE / SW-ACC1 / SW-ACC2 (Cisco IOU L2) | 10.10.30.2–.4 | Switching, 802.1X, SPAN (SSH-only mgmt) |
| RADIUS1 (FreeRADIUS 3.0.26) | 10.10.30.10 | 802.1X authentication (PEAP-MSCHAPv2) |
| IDS1 (Ubuntu) | 10.10.30.20 | Suricata 6.0.4 + quarantine engine + dashboard |
| Kali Linux 2026.3 | DHCP (VLAN 20) | Attacker, for testing only |

---

## 4. Repository structure

```
.
├── README.md
├── engine/
│   ├── q.py            # automatic quarantine engine (watches eve.json, SSH to switch)
│   └── app.py          # Flask monitoring dashboard + audit log
├── suricata/
│   └── sdcn.rules      # custom detection rules (SID 1000001 scan, 1000002 SSH brute)
├── radius/
│   ├── users.txt       # 802.1X accounts -> VLAN mapping
│   ├── clients.conf    # switch as a RADIUS client
│   └── eap.txt         # PEAP / MSCHAPv2 configuration
└── switches/
    ├── SW-CORE.txt     # running-config
    ├── SW-ACC1.txt     # running-config (802.1X + SPAN)
    └── SW-ACC2.txt     # running-config
```

---

## 5. How the components work

### Authentication (802.1X + FreeRADIUS)
Each access port stays closed until the device authenticates with **PEAP-MSCHAPv2**, so passwords are never sent in clear text. FreeRADIUS returns a dynamic VLAN per group using the tunnel attributes `Tunnel-Type`, `Tunnel-Medium-Type` and `Tunnel-Private-Group-Id` (manager → VLAN 10, staff → VLAN 20). The RADIUS client requires `Message-Authenticator` on incoming packets.

### Detection (SPAN + Suricata)
A local SPAN session on SW-ACC1 mirrors the user ports to Suricata's monitoring interface (`ens4`, no IP). Two custom rules:
- **SID 1000001** — 20+ TCP SYN packets in 10 s → port scan (MITRE ATT&CK T1046).
- **SID 1000002** — 5+ connections to TCP/22 in 60 s → SSH brute force (T1110).

### Automatic response (`engine/q.py`)
Reads `eve.json`; for each alert from the two custom signatures it checks a **whitelist** of trusted infrastructure (gateway + switches) so it can never isolate the network itself, finds the attacker's MAC and switch port, connects to the switch over SSH (Netmiko) and moves the port to **VLAN 99** (force-authorized + bounce). Every alert and action is written to an **SQLite audit database** with the time taken to contain.

### Monitoring (`engine/app.py`)
A Flask web app on port 5000, reachable only from the administrator VLAN and requiring a login. Shows live statistics, the alert / quarantine log, a manual-quarantine control and a **Release** button.

---

## 6. How to run it

On **IDS1**:

```bash
# Suricata runs as a service (auto-starts on boot):
sudo systemctl status suricata

# start the quarantine engine (unbuffered so the log is live):
sudo python3 -u /opt/sdcn/q.py  > /tmp/eng.log  2>&1 &

# start the dashboard:
sudo python3     /opt/sdcn/app.py > /tmp/dash.log 2>&1 &
```

Open the dashboard at `http://10.10.30.20:5000` from the administrator PC (VLAN 30) and log in.

---

## 7. Testing summary

| Area | Test | Result |
|------|------|--------|
| Authentication | Manager → VLAN 10, Staff → VLAN 20, others denied | ✅ |
| Segmentation | User VLANs blocked from Servers / other VLANs | ✅ |
| Detection | Nmap scan and Hydra SSH brute-force alerted | ✅ |
| Automatic quarantine | Attacker isolated to VLAN 99 in ~4 seconds | ✅ |
| Isolation | Quarantined device cannot reach any other VLAN / internet | ✅ |
| Whitelist | Trusted addresses are never quarantined | ✅ |
| Dashboard / log | Alerts and actions shown live; full audit record | ✅ |
| Release | Device returned to normal from the dashboard | ✅ |
| Response time | ~4 s automatic vs ~2 min manual (≈30× faster) | ✅ |

---

## 8. Team

| ID | Name | Responsibility |
|----|------|----------------|
| 23f24432 | Al Mohanad Al Busaidi | Network & firewall |
| 24s25119 | Osama Al-Badai | 802.1X / RADIUS |
| 26s27766 | Elyas Al Quwaitai | SPAN / Suricata |
| 25s26641 | Musab Al Manthari | Quarantine engine & dashboard |

Supervisor: Ms Fatma Al Shuhaimi — Middle East College.
