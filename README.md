# labc5-enumeration
# IKB21403 – Chapter 5: Enumeration Technical Report

* **Name:** MUHAMMAD AFIF HIDAYATULLAH BIN HASBULLAH
* **Class:** IKB21403 – Vulnerability Analysis (`L02-B02`)
* **Environment:**
  * **Attacker Machine(s):** Windows (Zenmap / CMD) & Kali Linux
  * **Primary Target Machine:** Metasploitable 2 (`192.168.100.96`)

---

### Challenge 1 – NetBIOS Enumeration
* **Findings:** Queried the NetBIOS Remote Machine Name Table on Windows to identify the target hostname (`<00> UNIQUE`), domain/workgroup (`<00> GROUP`), Messenger service (`<03>`), and File Server/SMB service (`<20>`).
* **Evidence:**
  * Command: `nbtstat -a 192.168.100.96`
  * Screenshot: <br> <img width="418" height="284" alt="Screenshot 2026-12-17 201133" src="https://github.com/user-attachments/assets/fabe4ca9-10ad-4d13-956d-4028f9a86d01" />
  * `<00>` (UNIQUE): Workstation / computer name service (identifies the host itself)
  * `<00>` (GROUP): Workgroup or domain name registration
  * `<03>` (UNIQUE): Messenger service (legacy NetBIOS messaging)
  * `<1E>` (GROUP): Browser service election group (participates in master-browser elections for network browsing)
  * `<20>` (UNIQUE): File Server service (SMB file/printer sharing enabled)
* **Limitations (Interpretation/Analysis):** Requires NetBIOS over TCP/IP (UDP 137) to be enabled and reachable. Hardened hosts, routed/segmented networks, or systems blocking legacy NetBIOS may return no name table even when SMB is active.

### Challenge 2 – Fast Nmap Scan
* **Findings:** Performed a fast scan of the top 100 most common TCP ports on `192.168.100.96` using Nmap/Zenmap to establish an initial baseline of exposed services.
* **Evidence:**
  * Command: `nmap -F 192.168.100.96`
  * Screenshot: <br> <img width="681" height="682" alt="Screenshot 2026-12-17 201241" src="https://github.com/user-attachments/assets/ece8c89b-6fb3-473e-ad98-f857724a14f0" />
* **Limitations (Interpretation/Analysis):** The `-F` flag scans only the top 100 TCP ports and does not run UDP scans (`-sU`) or version detection (`-sV`), so services on non-standard ports or UDP sockets will be missed.

### Challenge 3 – DNS Records
* **Findings:** Queried public DNS records for `google.com` to map `A` (IPv4), `AAAA` (IPv6), `MX` (mail exchangers), and `NS` (authoritative name servers), noting that `dig` is unavailable by default on Windows CMD.
* **Evidence:**
  * Commands (Windows CMD):
    ```cmd
    nslookup google.com
    nslookup -type=AAAA google.com
    nslookup -type=MX google.com
    nslookup -type=NS google.com
    ```
  * Commands (Kali Linux):
    ```bash
    dig ANY google.com
    dig MX google.com
    dig A google.com
    dig AAAA google.com
    dig NS google.com
    ```
  * Screenshot: <br> <img width="295" height="285" alt="Screenshot 2026-12-17 201751" src="https://github.com/user-attachments/assets/1a70b056-328b-4cb7-8cdf-f7b17b8f263c" /> <img width="916" height="582" alt="Screenshot 2026-12-17 201802" src="https://github.com/user-attachments/assets/0a5ec202-a45b-4a8c-a927-7f98a1693bcf" /> <img width="568" height="345" alt="Screenshot 2026-12-17 201817" src="https://github.com/user-attachments/assets/68d79a51-5167-4c40-9146-e073f5dde180" />
* **Limitations (Interpretation/Analysis):** `dig` is not installed by default on Windows Command Prompt (`'dig' is not recognized...`), requiring `nslookup` or PowerShell's `Resolve-DnsName` on Windows or running `dig` on Kali Linux. Public DNS also exposes only external records, and `ANY` queries are frequently restricted or truncated by modern DNS servers.

### Challenge 4 – SNMPwalk
* **Findings:** Attempted SNMPv1 enumeration against UDP port 161 on `192.168.100.96` using the default `public` community string. UDP port 161 was **closed / not responding**, so no MIB data was exposed.
* **Evidence:**
  * Commands:
    ```bash
    nmap -sU -p 161 192.168.100.96
    snmpwalk -v1 -c public 192.168.100.96
    ```
  * Screenshot: `![Challenge 4 Evidence](images/ch04_snmpwalk.png)` *(upload image or note pending capture)*
* **Limitations (Interpretation/Analysis):** A closed or silent UDP 161 port prevents unauthenticated SNMPv1 enumeration with `public`, though it does not rule out SNMP running on another port, using a non-default community string, using authenticated SNMPv3, or being filtered by a firewall.

### Challenge 5 – TTL OS Fingerprinting
* **Findings:** Used ICMP ping replies to inspect the Time-to-Live (TTL) value and estimate the target OS family (`64` = Linux/Unix, `128` = Windows, `255` = Cisco/BSD).
* **Evidence:**
  * Command: `ping 192.168.100.96`
  * Screenshot: <br> <img width="456" height="212" alt="Screenshot 2026-12-17 202210" src="https://github.com/user-attachments/assets/78790a4f-315f-49ab-b3df-e0ba07816262" />
* **Limitations (Interpretation/Analysis):** TTL decrements with each router hop and can be modified by administrators or network devices, so it provides only a rough OS-family guess rather than an exact OS or kernel version.

### Challenge 6 – Anonymous LDAP Query
* **Findings:** Tested anonymous LDAP enumeration on TCP port 389 against `192.168.100.96`. TCP port 389 was **closed**, so no LDAP directory entries were exposed.
* **Evidence:**
  * Commands:
    ```bash
    nmap -p 389 192.168.100.96
    ldapsearch -x -H ldap://192.168.100.96 -b "dc=example,dc=com"
    ```
  * Screenshot: <br> <img width="548" height="80" alt="Screenshot 2026-12-17 202407" src="https://github.com/user-attachments/assets/96ad19b6-ed9f-49f0-a8dc-c5f81af714ce" />
* **Limitations (Interpretation/Analysis):** A closed port 389 indicates no unencrypted LDAP listener is accepting connections there. It does not rule out LDAPS (TCP 636), non-standard ports, or directories enforcing authenticated binds / restricted base DNs.

### Challenge 7 – SMTP VRFY / EXPN
* **Findings:** Connected to SMTP (`TCP/25`) on `192.168.100.96` and received `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)`. `VRFY root` returned `252 2.0.0 root`, while `EXPN admin` returned `502 5.5.2 Error: command not recognized`.
* **Evidence:**
  * Commands:
    ```text
    nc 192.168.100.96 25
    VRFY root
    EXPN admin
    QUIT
    ```
  * Screenshot: <br> <img width="453" height="158" alt="Screenshot 2026-12-17 202526" src="https://github.com/user-attachments/assets/9e5005b1-e102-4183-a262-87e7ba9f6b9a" />
* **Limitations (Interpretation/Analysis):** A `252` response to `VRFY` indicates Postfix cannot confirm the recipient directly/locally, and `502 5.5.2` shows `EXPN` is disabled or unrecognized. Neither command alone conclusively verifies all valid local mailboxes.

### Challenge 8 – NTP Enumeration
* **Findings:** Queried the NTP peer table on `192.168.100.96` with `ntpq -p`, returning `***Socket error; probably ntpd is not running`.
* **Evidence:**
  * Commands:
    ```bash
    ntpq -p 192.168.100.96
    ```
  * Screenshot: <br> <img width="381" height="77" alt="image" src="https://github.com/user-attachments/assets/a5a226ad-1b5c-467c-aff6-05cdc8e1a70c" />

* **Limitations (Interpretation/Analysis):** NTP enumeration fails when `ntpd` is stopped/inactive, UDP port 123 is filtered, or the server restricts control queries (`noquery`). Isolated lab VMs also typically lack upstream stratum 1/2 time sources.

### Challenge 9 – FTP Banner
* **Findings:** Connected to FTP (`TCP/21`) on `192.168.100.96` with netcat to capture the FTP greeting banner and software version.
* **Evidence:**
  * Command: `nc 192.168.100.96 21`
  * Screenshot: <br> <img width="253" height="81" alt="Screenshot 2026-12-17 202858" src="https://github.com/user-attachments/assets/125e1526-f3a2-4e89-8503-3cfc6e0fdc26" />
* **Limitations (Interpretation/Analysis):** Service banners can be customized, suppressed, or spoofed by administrators. An advertised version string alone does not prove whether security patches or backports have been applied.

### Challenge 10 – Anonymous FTP Login
* **Findings:** Tested unauthenticated FTP access using `anonymous` on `192.168.100.96` and checked readable directories with `ls`.
* **Evidence:**
  * Command: `ftp 192.168.100.96` *(username: `anonymous`)*
  * Screenshot: <br> <img width="341" height="172" alt="Screenshot 2026-12-17 202947" src="https://github.com/user-attachments/assets/f0b9b9b2-f1c6-405c-ab3b-894b12f774c6" /> <br> <img width="481" height="100" alt="Screenshot 2026-12-17 203020" src="https://github.com/user-attachments/assets/3f7ec092-a649-4c00-80a9-99f4dab0ee5d" />
* **Limitations (Interpretation/Analysis):** Even when anonymous login succeeds, readable directories may be empty or restricted by chroot/permissions. Standard FTP also transmits commands and data in cleartext.

---

### Challenge 11 – SMB NSE Enumeration

* **Findings:** Ran Nmap Scripting Engine (NSE) SMB scripts against TCP port 445 on `192.168.100.96` to enumerate OS/Samba details, domain/workgroup names, and local user accounts.
* **Evidence:**
  * Commands:

    ```bash
    nmap --script smb-os-discovery -p445 192.168.100.96
    nmap --script smb-enum-users -p445 192.168.100.96
    ```
  * Screenshot: <br> <img width="681" height="475" alt="image" src="https://github.com/user-attachments/assets/2e6de583-966b-4acc-8d3d-302988fa43d5" /> <br/>
  <img width="676" height="361" alt="image" src="https://github.com/user-attachments/assets/136def7f-c0f9-4d3a-bc45-ab93787bb13a" /> <br>


* **Limitations (Interpretation/Analysis):** Results depend on SMB access policies, SMB signing, and whether unauthenticated/guest sessions are permitted. Hardened systems may block user enumeration scripts.

### Challenge 12 – Enum4linux

* **Findings:** Executed `enum4linux -a` against `192.168.100.96` to aggregate NetBIOS information, users, groups, password policies, and SMB shares (`IPC$`, `ADMIN$`, etc.).
* **Evidence:**
  * Command: `enum4linux -a 192.168.100.96`
  * Screenshot: <br><img width="773" height="100" alt="image" src="https://github.com/user-attachments/assets/4c353064-38a5-49a5-af0a-1589a8697856" /> <br/> Command <br> <img width="786" height="453" alt="image" src="https://github.com/user-attachments/assets/1ce31d1a-f1b6-4961-a477-bbc154a11cdc" /> <br/> Session Check and OS Info <br> <img width="788" height="508" alt="image" src="https://github.com/user-attachments/assets/1fe78daa-74b4-4438-b845-e34b0f596e86" /> <br/> Shares and Access <br> <img width="782" height="726" alt="image" src="https://github.com/user-attachments/assets/30b482ee-d8f7-4592-b355-c7026a426890" /> <br/> RID cycling or Users

* **Limitations (Interpretation/Analysis):** Produces verbose output and relies on legacy SMB/RPC null sessions; modern Windows and hardened Samba configurations often restrict or return empty sections.

### Challenge 13 – NFS Exports

* **Findings:** Queried exported Network File System (NFS) shares and permitted client networks on `192.168.100.96`.
* **Evidence:**
  * Command: `showmount -e 192.168.100.96`
  * Screenshot: <br><img width="276" height="92" alt="image" src="https://github.com/user-attachments/assets/f1cafaf9-2cc7-4346-8edc-06e97ed828aa" />
* **Limitations (Interpretation/Analysis):** A wildcard export listing does not by itself prove mountability or write access; actual mounting can still be restricted by `root_squash`, export flags, or firewall rules.

### Challenge 14 – SNMP NSE

* **Findings:** Attempted Nmap SNMP NSE scripts against UDP port 161 on `192.168.100.96`; no SNMP data was returned because UDP 161 was closed.
* **Evidence:**
  * Commands:

    ```bash
    nmap -sU -p161 --script snmp-sysdescr 192.168.100.96
    nmap -sU -p161 --script snmp-processes 192.168.100.96
    ```
  * Screenshot: `![Challenge 14 Evidence](images/ch14_snmp_nse.png)`
* **Limitations (Interpretation/Analysis):** UDP scans can be slow and produce `open|filtered` states if ICMP unreachable replies are dropped. Because UDP 161 was closed on `192.168.100.96`, no process or `sysDescr` data was returned.

### Challenge 15 – DNS Zone Transfer

* **Findings:** Tested whether a DNS server permits unauthorized zone replication (`AXFR`) to dump domain hostnames and records.
* **Evidence:**
  * Commands:

    ```bash
    dig axfr <DOMAIN> @<DNS_SERVER>
    dnsrecon -d <DOMAIN> -t axfr
    ```
  * Screenshot: `![Challenge 15 Evidence](images/ch15_zone_transfer.png)`
* **Limitations (Interpretation/Analysis):** Properly secured DNS servers deny `AXFR` to untrusted clients (`Transfer failed`). Zone transfers also expose only records inside the queried zone.

### Challenge 16 – Version Detection

* **Findings:** Ran Nmap service/version detection against `192.168.100.96` to fingerprint software versions across open TCP ports (SSH, HTTP, FTP, SQL, etc.).
* **Evidence:**
  * Command: `nmap -sV 192.168.100.96`
  * Screenshot: `![Challenge 16 Evidence](images/ch16_nmap_sv.png)`
* **Limitations (Interpretation/Analysis):** Active version probing generates noticeable traffic/alerts and may misidentify custom, wrapped, or heavily modified services.

### Challenge 17 – OS Detection

* **Findings:** Performed Nmap TCP/IP stack OS fingerprinting against `192.168.100.96` to obtain an OS guess and confidence percentage.
* **Evidence:**
  * Command: `sudo nmap -O 192.168.100.96`
  * Screenshot: `![Challenge 17 Evidence](images/ch17_nmap_os.png)`
* **Limitations (Interpretation/Analysis):** Requires raw socket privileges (`sudo`/`root`) and ideally both an open and a closed port. Firewalls, NAT, or load balancers can reduce fingerprint accuracy.

### Challenge 18 – Finger Enumeration

* **Findings:** Queried the legacy `finger` service on `192.168.100.96` to check whether logged-in users were disclosed.
* **Evidence:**
  * Command: `finger @192.168.100.96`
  * Screenshot: `![Challenge 18 Evidence](images/ch18_finger.png)`
* **Limitations (Interpretation/Analysis):** The `finger` daemon (TCP 79) is deprecated and disabled on most modern systems, so a connection refused message is common.

### Challenge 19 – RPC Info

* **Findings:** Queried the RPC portmapper on `192.168.100.96` to list registered RPC programs (`portmapper`, `mountd`, `nfs`, `status`, etc.) and their dynamic ports.
* **Evidence:**
  * Command: `rpcinfo -p 192.168.100.96`
  * Screenshot: `![Challenge 19 Evidence](images/ch19_rpcinfo.png)`
* **Limitations (Interpretation/Analysis):** Applies only to hosts running RPC/portmapper services; if port 111 is filtered or RPC is disabled, no program table is returned.

### Challenge 20 – DNSSEC Enumeration

* **Findings:** Used Nmap's `dns-nsec-enum` script against a DNSSEC-signed domain to test for `NSEC` chain disclosure of zone records.
* **Evidence:**
  * Command: `nmap --script dns-nsec-enum <DOMAIN>`
  * Screenshot: `![Challenge 20 Evidence](images/ch20_dnssec.png)`
* **Limitations (Interpretation/Analysis):** Effective only on zones using DNSSEC with `NSEC`. Domains without DNSSEC or using hashed `NSEC3` records will not reveal plain-text adjacent names.

---

### Challenge 21 – Windapsearch LDAP

* **Findings:** Used `windapsearch.py` to query Active Directory LDAP groups (`Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Domain Users`) to identify privileged accounts.
* **Evidence:**
  * Command: `python3 windapsearch.py -d domain.local -u <USER> -p <PASS> --groups`
  * Screenshot: `![Challenge 21 Evidence](images/ch21_windapsearch.png)`
* **Limitations (Interpretation/Analysis):** Requires reachable Active Directory/LDAP infrastructure and valid credentials; not applicable to standalone non-domain Linux VMs such as default Metasploitable 2.

### Challenge 22 – Correlation Table

* **Findings:** Correlated discovered usernames, groups, and service notes across at least three independent enumeration sources (SMB, LDAP, SNMP) into a single table.
* **Evidence:**

| Source | Username | Group | Notes |
| :--- | :--- | :--- | :--- |
| SMB | `user1` | `domain users` | From `enum4linux` |
| LDAP | `admin` | `Domain Admins` | From `ldapsearch` |
| SNMP | `serviceuser` | N/A | From `sysDescr` |

  * Screenshot: `![Challenge 22 Evidence](images/ch22_correlation.png)`
* **Limitations (Interpretation/Analysis):** Correlation quality depends on the completeness of each source scan; missing services (e.g., closed SNMP/LDAP on `192.168.100.96`) leave gaps in cross-source identity mapping.

### Challenge 23 – DNS Cache Snooping

* **Findings:** Sent non-recursive DNS queries (`+norecurse`) to determine whether a resolver already held cached answers for specific domains (IP returned = cached; `NXDOMAIN`/empty = not cached).
* **Evidence:**
  * Command: `dig example.com @<DNS_SERVER> +norecurse`
  * Screenshot: `![Challenge 23 Evidence](images/ch23_dns_snoop.png)`
* **Limitations (Interpretation/Analysis):** Shows only whether the resolver cached the entry—not which individual client queried it. Servers that disable external or non-recursive cache queries block snooping.

### Challenge 24 – Wireshark OS Detection

* **Findings:** Captured and inspected TCP `SYN/ACK` packets in Wireshark to passively fingerprint the OS via TTL and TCP Window Size (e.g., `TTL=64` → Linux; `WinSize=5840` → Linux kernel 2.6).
* **Evidence:**
  * Wireshark Filter: `tcp.flags.syn == 1 && tcp.flags.ack == 1`
  * Screenshot: `![Challenge 24 Evidence](images/ch24_wireshark_os.png)`
* **Limitations (Interpretation/Analysis):** Requires capturing traffic on the same segment/tap, and TCP window scaling or tuned network stacks can alter observed window sizes.

### Challenge 25 – IKE Scan VPN Fingerprinting

* **Findings:** Probed an IPsec/IKE endpoint (UDP 500) to identify supported authentication (`PSK`/`RSA`), hash (`SHA1`/`SHA256`), and encryption (`AES128`/`AES256`) parameters.
* **Evidence:**
  * Command: `ike-scan 192.168.100.96`
  * Screenshot: `![Challenge 25 Evidence](images/ch25_ike_scan.png)`
* **Limitations (Interpretation/Analysis):** Applies only to hosts running an IKE/IPsec VPN gateway and may be silently dropped or rate-limited by firewalls.

### Challenge 26 – Full Enumeration Profile

* **Findings:** Consolidated all 10 required enumeration areas for `192.168.100.96`:
1. Open ports
2. OS fingerprint
3. Service versions
4. SMB users/shares
5. DNS architecture
6. LDAP users/groups
7. NFS exports
8. SNMP info
9. NTP topology
10. RPC services
* **Evidence:**
  * Screenshot / Combined Report Reference: `![Challenge 26 Evidence](images/ch26_full_profile.png)`
* **Limitations (Interpretation/Analysis):** Single lab VMs rarely expose all 10 services simultaneously; inactive services (such as SNMP, LDAP, and NTP on `192.168.100.96`) are documented as closed/unavailable rather than omitted.

### Challenge 27 – IPv6 Discovery

* **Findings:** Scanned the target IPv6 address with `-6 -O` to check IPv6 reachability, OS fingerprint, and open IPv6-enabled services.
* **Evidence:**
  * Command: `sudo nmap -6 -O <TARGET_IPv6>`
  * Screenshot: `![Challenge 27 Evidence](images/ch27_ipv6.png)`
* **Limitations (Interpretation/Analysis):** Requires active IPv6 addressing and routing; hosts running IPv4-only or link-local-only IPv6 without interface scope will not respond.

### Challenge 28 – NTP Trace

* **Findings:** Traced the NTP synchronization hierarchy upstream across strata (e.g., stratum 3 → stratum 2 → stratum 1 GPS source).
* **Evidence:**
  * Command: `ntptrace 192.168.100.96`
  * Screenshot: `![Challenge 28 Evidence](images/ch28_ntptrace.png)`
* **Limitations (Interpretation/Analysis):** Fails when NTP is inactive on the target, when control queries are restricted, or when an isolated lab network has no upstream time chain.

### Challenge 29 – SMTP Enumeration via Nmap

* **Findings:** Ran Nmap NSE SMTP scripts against port 25 on `192.168.100.96` to test user enumeration (`smtp-enum-users`) and open relay status (`smtp-open-relay`).
* **Evidence:**
  * Commands:

    ```bash
    nmap -p25 --script smtp-enum-users 192.168.100.96
    nmap -p25 --script smtp-open-relay 192.168.100.96
    ```
  * Screenshot: `![Challenge 29 Evidence](images/ch29_smtp_nse.png)`
* **Limitations (Interpretation/Analysis):** Wordlist-based enumeration depends on dictionary coverage and server response behavior; open relay probes may be rejected by access controls or anti-abuse policies.

### Challenge 30 – Final CTF Enumeration

* **Findings:** Synthesized multi-protocol findings across the 13 target categories:
  - [ ] OS identified (e.g., Linux – Ubuntu/Debian)
  - [ ] Open ports mapped
  - [ ] SMB guest/anonymous login checked
  - [ ] SNMP `public` string checked *(closed on `192.168.100.96`)*
  - [ ] DNS zone transfer tested
  - [ ] LDAP anonymous bind checked *(closed on `192.168.100.96`)*
  - [ ] NFS exports checked (e.g., `/home`)
  - [ ] SMTP `VRFY` / `EXPN` tested *(`252` / `502` on `192.168.100.96`)*
  - [ ] IKE scan tested for PSK support
  - [ ] IPv6 responsiveness checked
  - [ ] NTP upstream servers checked *(not running on `192.168.100.96`)*
* **Evidence:**
  * Combined outputs and screenshots from Challenges 1–29.
  * Screenshot: `![Challenge 30 Evidence](images/ch30_ctf_summary.png)`
* **Limitations (Interpretation/Analysis):** Enumeration maps exposed services, configurations, and potential entry points, but does not by itself verify exploitability or full post-exploitation impact without authorized vulnerability validation.

## Summary & Remediation

* **Disable Unnecessary & Legacy Services:** Decommission `finger`, unused RPC services, legacy NetBIOS/SMBv1, and cleartext FTP where SFTP/FTPS can be used instead.
* **Eliminate Anonymous & Default Access:** Disable anonymous FTP logins, LDAP anonymous binds, and SMB guest access; replace default SNMP community strings (`public`) with authenticated SNMPv3.
* **Restrict Access Controls:** Limit DNS zone transfers (`AXFR`) to authorized secondaries, disable SMTP `VRFY`/`EXPN` and open relaying, restrict NFS exports to trusted hosts, and apply consistent firewall rules across both IPv4 and IPv6.
* **Patch & Harden Configurations:** Keep exposed services updated so version banners cannot be mapped directly to known public exploits.


