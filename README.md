# Lab C5 — Network Enumeration (30 Challenges)

> **Course:** Chapter 5 — Enumeration
> **Attacker:** Kali Linux (`eth1` Host-Only `192.168.56.106`, `eth0` NAT for internet)
> **Target:** Metasploitable 2 — `192.168.56.105` · MAC `08:00:27:63:DB:3A` · IPv6 `fe80::a00:27ff:fe63:db3a`

---

## Lab Environment

| Role | Machine | Network | IP |
|------|---------|---------|----|
| Attacker | Kali Linux | Host-Only (`eth1`) | `192.168.56.106` |
| Attacker | Kali Linux | NAT (`eth0`) | internet access (DNS challenges) |
| Target | Metasploitable 2 | Host-Only (`eth0`) | `192.168.56.105` |

Both machines sit on the **VirtualBox Host-Only** network so the attacker can reach the target directly. A second **NAT** adapter on Kali provides internet for the public DNS challenges (PART B).

---

## Progress Summary

| Part | Scope | Status |
|------|-------|--------|
| **A** | Metasploitable enumeration (16) | ✅ 16/16 |
| **B** | Public DNS enumeration (4) | ✅ 4/4 |
| **C** | Local analysis — Wireshark & IPv6 (2) | ✅ 2/2 |
| **D** | Documentation & correlation (3) | ✅ 3/3 |
| **E** | Extra-setup services — LDAP/NTP/AD/VPN (5) | ⚙️ Optional |

**Completed: 25 / 30** (minimum requirement is 10)

---

# PART A — Metasploitable Enumeration

## Ch5 — TTL OS Fingerprinting
```bash
ping -c 3 192.168.56.105
```
**Finding:** `ttl=64` → target is **Linux** (Windows typically uses TTL 128).
![Ch5](screenshots/ch05_ttl.png)

## Ch2 — Fast Nmap Scan
```bash
nmap -F 192.168.56.105
```
**Finding:** 18 open ports — 21, 22, 23, 25, 53, 80, 111, 139, 445, 513, 514, 2049, 2121, 3306, 5432, 5900, 6000, 8009.
![Ch2](screenshots/ch02_fast_nmap.png)

## Ch16 — Version Detection
```bash
nmap -sV 192.168.56.105
```
**Finding (key versions):**
| Port | Service | Version |
|------|---------|---------|
| 21 | ftp | vsftpd 2.3.4 |
| 22 | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 |
| 23 | telnet | Linux telnetd |
| 25 | smtp | Postfix smtpd |
| 53 | domain | ISC BIND 9.4.2 |
| 80 | http | Apache httpd 2.2.8 (Ubuntu DAV/2) |
| 139/445 | smb | Samba 3.x |
| 1099 | java-rmi | GNU Classpath grmiregistry |
| 1524 | bindshell | **Metasploitable root shell** |
| 2121 | ftp | ProFTPD 1.3.1 |
| 3306 | mysql | MySQL 5.0.51a-3ubuntu5 |
| 5432 | postgresql | PostgreSQL 8.3.0–8.3.7 |
| 5900 | vnc | VNC (protocol 3.3) |
| 6667 | irc | UnrealIRCd |
| 8180 | http | Apache Tomcat/Coyote JSP 1.1 |

![Ch16](screenshots/ch16_version.png)

## Ch17 — OS Detection
```bash
sudo nmap -O 192.168.56.105
```
**Finding:** `Running: Linux 2.6.X` · `OS details: Linux 2.6.9 – 2.6.33` · Network distance: 1 hop.
![Ch17](screenshots/ch17_os.png)

## Ch1 — NetBIOS Enumeration
```bash
nmblookup -A 192.168.56.105
```
**Finding:** NetBIOS name **METASPLOITABLE** (`<00><03><20>`), workgroup **WORKGROUP** (`<00><1e>`).
![Ch1](screenshots/ch01_netbios.png)

## Ch9 — FTP Banner Grabbing
```bash
nc 192.168.56.105 21
```
**Finding:** Banner `220 (vsFTPd 2.3.4)` — a version with a well-known backdoor.
![Ch9](screenshots/ch09_ftp_banner.png)

## Ch10 — Anonymous FTP Login
```bash
ftp 192.168.56.105
# user: anonymous   password: (blank)
```
**Finding:** `230 Login successful` — **anonymous FTP is allowed**. Remote system type: UNIX.
![Ch10](screenshots/ch10_ftp_anon.png)

## Ch7 — SMTP VRFY / EXPN
```bash
nc 192.168.56.105 25
VRFY root
VRFY smfadmin
```
**Finding:** `VRFY root` → `252 2.0.0 root` (user exists); `VRFY smfadmin` → `550 ... User unknown`. SMTP **VRFY leaks valid users**.
![Ch7](screenshots/ch07_smtp_vrfy.png)

## Ch29 — SMTP Enumeration via Nmap
```bash
nmap -p25 --script=smtp-enum-users,smtp-open-relay 192.168.56.105
```
**Finding:** `smtp-enum-users` — RCPT method returned an unhandled status code; `smtp-open-relay` — server is **not** an open relay (all tests failed).
![Ch29](screenshots/ch29_smtp_nmap.png)

## Ch19 — RPC Info
```bash
rpcinfo -p 192.168.56.105
```
**Finding:** RPC services registered — `portmapper` (111), `nfs` (2049), `nlockmgr`, `mountd`, `status`.
![Ch19](screenshots/ch19_rpcinfo.png)

## Ch13 — NFS Exports
```bash
showmount -e 192.168.56.105
```
**Finding:** `Export list: / *` — the **entire root filesystem is exported to every host**. Critical misconfiguration.
![Ch13](screenshots/ch13_nfs.png)

## Ch18 — Finger Enumeration
```bash
finger root@192.168.56.105
```
**Finding:** `connect: Connection refused` — the **finger service (port 79) is not running** on this host. Documented as unavailable.
![Ch18](screenshots/ch18_finger.png)

## Ch11 — SMB NSE Enumeration
```bash
nmap --script smb-os-discovery -p445 192.168.56.105
nmap --script smb-enum-users -p445 192.168.56.105
```
**Finding:** OS **Unix (Samba 3.0.20-Debian)**, computer name `metasploitable`, domain `localdomain`. `smb-enum-users` lists local accounts: root, msfadmin, backup, bin, daemon, ftp, games, mail, news, postgres, proftpd, sys, sshd, tomcat55, www-data, and more (most flagged *Account disabled*).
![Ch11a](screenshots/ch11_smb_os.png)
![Ch11b](screenshots/ch11_smb_users.png)

## Ch12 — Enum4linux
```bash
enum4linux 192.168.56.105
```
**Finding:** Null session succeeds. Domain SID `S-1-5-21-1042354039-2475377354-766472396`. Enumerated users via RID cycling — Administrator (500), Domain Admins (512), Domain Users (513), Domain Guests (514), root (1000), daemon, bin, sys, and others. No printers returned.
![Ch12](screenshots/ch12_enum4linux.png)

## Ch4 — SNMPwalk
```bash
snmpwalk -v1 -c public 192.168.56.105
```
**Finding:** `Timeout: No Response` — **SNMP is not running** with community `public`. Documented as unavailable.
![Ch4](screenshots/ch04_snmpwalk.png)

## Ch14 — SNMP NSE
```bash
nmap -sU -p161 --script=snmp-sysdescr,snmp-processes 192.168.56.105
```
**Finding:** `161/udp closed snmp` — confirms SNMP service is closed on the target.
![Ch14](screenshots/ch14_snmp_nse.png)

---

# PART B — Public DNS Enumeration

## Ch3 — DNS Records
```bash
nslookup unikl.edu.my
dig MX unikl.edu.my
dig NS unikl.edu.my
```
**Finding:** A record → `103.148.105.96`; MX → `unikl-edu-my.mail.protection.outlook.com` (Microsoft 365 mail); NS → `dns1.unikl.edu.my`, `dns2.unikl.edu.my`.
![Ch3a](screenshots/ch03_nslookup.png)
![Ch3b](screenshots/ch03_dig_mx_ns.png)

## Ch15 — DNS Zone Transfer
```bash
dig axfr zonetransfer.me @nsztm1.digi.ninja
```
**Finding:** **Zone transfer succeeded** — 53 records dumped (SOA, DNSKEY, MX via Google, many subdomains incl. `internal`, `vpn`, `office`, `owa`). Demonstrates the risk of an open AXFR.
![Ch15](screenshots/ch15_zone_transfer.png)

## Ch20 — DNSSEC Enumeration
```bash
dig DNSKEY cloudflare.com +short
dig NSEC3 cloudflare.com
```
**Finding:** `cloudflare.com` publishes DNSKEY records (KSK 257 / ZSK 256) → **DNSSEC enabled**; NSEC3 query returns SOA (`ns3.cloudflare.com`).
![Ch20](screenshots/ch20_dnssec.png)

## Ch23 — DNS Cache Snooping
```bash
dig google.com @8.8.8.8 +norecurse
```
**Finding:** Non-recursive query returns 6 cached A records (`173.194.118.x`) → the domain is **already cached** on the resolver (cache snooping works).
![Ch23](screenshots/ch23_cache_snoop.png)

---

# PART C — Local Analysis

## Ch24 — Wireshark Capture of Scan Traffic
Capture on interface **`eth1`**, display filter `ip.addr == 192.168.56.105`, while running an nmap scan.
**Finding:** TCP SYN packets from `192.168.56.106` → `192.168.56.105` across many ports; RST/ACK replies on closed ports, SYN/ACK on open ports (e.g. port 21). 224 packets captured.
![Ch24](screenshots/ch24_wireshark.png)

## Ch27 — IPv6 Discovery
```bash
# On Metasploitable: ip -6 addr  →  fe80::a00:27ff:fe63:db3a
sudo nmap -6 -O fe80::a00:27ff:fe63:db3a%eth1
```
**Finding:** Target is reachable over **IPv6 link-local**; open ports include 22, 53, 2121, 5432; OS detection `Linux 2.6.18 – 2.6.34`. Shows services exposed via IPv6 even when IPv4 firewalls exist.
![Ch27](screenshots/ch27_ipv6.png)

---

# PART D — Documentation & Correlation

## Ch22 — Correlation Table
Combining user/service findings across multiple techniques:

| Source / Technique | Finding | Detail | Ref |
|---|---|---|---|
| SMB (enum4linux) | user `msfadmin`, `root` | Samba 3.0.20, null session, `tmp` share | Ch12 |
| SMTP (VRFY) | user `root` exists | `root` → 252; unknown → 550 | Ch7 |
| FTP (anonymous) | login without password | 230 Login successful, vsFTPd 2.3.4 | Ch9, Ch10 |
| NFS (showmount) | `/` exported | `/ *` — full root to all hosts | Ch13 |
| SMB (smb-enum-users) | 30+ local accounts | root, msfadmin, www-data, postgres… | Ch11 |
| SNMP / Finger | not running | services closed on target | Ch4, Ch18 |

## Ch26 — Full Enumeration Profile

**Host:** `192.168.56.105` · MAC `08:00:27:63:DB:3A` (VirtualBox) · IPv6 `fe80::a00:27ff:fe63:db3a` · OS **Linux 2.6.x (Metasploitable 2)**

**Open Ports & Services**
| Port | Service | Version |
|---|---|---|
| 21 | ftp | vsftpd 2.3.4 (anon ON) |
| 22 | ssh | OpenSSH 4.7p1 |
| 23 | telnet | Linux telnetd |
| 25 | smtp | Postfix (VRFY ON) |
| 53 | domain | ISC BIND 9.4.2 |
| 80 | http | Apache 2.2.8 |
| 111 | rpcbind | RPC |
| 139/445 | smb | Samba 3.0.20 |
| 512/513/514 | exec/login/shell | r-services |
| 1099 | java-rmi | grmiregistry |
| 1524 | bindshell | root shell |
| 2049 | nfs | export `/` |
| 2121 | ftp | ProFTPD 1.3.1 |
| 3306 | mysql | MySQL 5.0.51a |
| 5432 | postgresql | 8.3.x |
| 5900 | vnc | protocol 3.3 |
| 6000 | X11 | access denied |
| 6667 | irc | UnrealIRCd |
| 8009 | ajp13 | Apache Jserv |
| 8180 | http | Tomcat/Coyote |

**Key Weaknesses:** anonymous FTP, null SMB sessions, NFS root export, SMTP VRFY, legacy r-services, exposed databases, backdoored vsftpd 2.3.4, UnrealIRCd, IPv6 exposure.

## Ch30 — Final CTF Enumeration Summary (≥10 categories)

1. **OS:** Linux 2.6.x (Metasploitable 2), TTL=64
2. **Large attack surface:** 20+ open TCP ports
3. **FTP:** vsftpd 2.3.4 + anonymous login (backdoored version)
4. **SMB:** Samba 3.0.20 with null/guest sessions, 30+ users enumerated
5. **Users identified:** root, msfadmin (via SMB + SMTP)
6. **SMTP VRFY** enabled → user enumeration
7. **NFS:** root `/` exported to all hosts
8. **Legacy services:** telnet, rlogin/rsh (cleartext)
9. **Databases exposed:** MySQL (3306), PostgreSQL (5432)
10. **Remote access exposed:** VNC (5900), X11 (6000), bindshell (1524)
11. **Vulnerable daemons:** UnrealIRCd (6667), Tomcat AJP (8009/8180)
12. **IPv6 exposure:** same services reachable via `fe80::` link-local
13. **DNS findings (external):** zone transfer open on `zonetransfer.me`, DNSSEC on `cloudflare.com`, cache snooping on `8.8.8.8`

**Conclusion:** Metasploitable 2 exposes a wide surface of outdated and misconfigured services, making it an ideal enumeration training target. Enumeration alone reveals multiple paths an attacker could pursue toward exploitation.

---

# PART E — Extra-Setup Services (Optional, Not Completed)

These require additional servers/services beyond the lab VMs and were **not** attempted:

| Ch | Challenge | Requirement |
|----|-----------|-------------|
| Ch6 | Anonymous LDAP | OpenLDAP server (`slapd`) |
| Ch8 | NTP Enumeration | running `ntpd` |
| Ch28 | NTP Trace | running `ntpd` |
| Ch21 | Windapsearch LDAP | Windows Server Active Directory |
| Ch25 | IKE Scan VPN | strongSwan / IPsec VPN |

> The minimum requirement (10 challenges) is far exceeded with 25 completed across PART A–D.

---

## Tools Used
`nmap` · `nmblookup` · `nc` · `ftp` · `rpcinfo` · `showmount` · `finger` · `enum4linux` · `snmpwalk` · `nslookup` · `dig` · `Wireshark`

## Disclaimer
All testing was performed in an isolated VirtualBox lab against machines the author controls (Metasploitable 2) and public DNS test services (`zonetransfer.me`, `cloudflare.com`). For educational purposes only.
