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
* **Findings:** Queried DNS records for `google.com` via `192.168.100.1`, mapping `A` (IPv4), `AAAA` (IPv6), `SOA`, `HTTPS`, `NS` (`ns1.google.com`–`ns4.google.com`), and `MX` (`10 smtp.google.com`) records.
* **Evidence:**
  * Commands (Kali Linux):
    ```bash
    nslookup google.com
    dig ANY google.com
    dig MX google.com
    ```
  * Screenshot: <br> <img width="295" height="285" alt="Screenshot 2026-12-17 201751" src="https://github.com/user-attachments/assets/1a70b056-328b-4cb7-8cdf-f7b17b8f263c" /> <img width="916" height="582" alt="Screenshot 2026-12-17 201802" src="https://github.com/user-attachments/assets/0a5ec202-a45b-4a8c-a927-7f98a1693bcf" /> <img width="568" height="345" alt="Screenshot 2026-12-17 201817" src="https://github.com/user-attachments/assets/68d79a51-5167-4c40-9146-e073f5dde180" />
* **Limitations (Interpretation/Analysis):** Results reflect non-authoritative/cached responses from `192.168.100.1` rather than direct authoritative queries, and `ANY` queries can still be truncated or restricted by other resolvers (also, `dig` is not installed by default on Windows CMD, where `nslookup` or `Resolve-DnsName` is used instead)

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
* **Findings:** Attempted `snmp-sysdescr` and `snmp-processes` against `192.168.100.96` (`161/udp`); both scans reported `161/udp closed snmp` with no script output, and also surfaced MAC `08:00:27:B8:77:5B` (Oracle VirtualBox).
* **Evidence:**
  * Commands: `sudo nmap -sU -p 161 --script snmp-sysdescr 192.168.100.96` and `sudo nmap -sU -p 161 --script snmp-processes 192.168.100.96`
  * Screenshots: <br><img width="552" height="215" alt="image" src="https://github.com/user-attachments/assets/97bbf64d-7db7-41ce-8645-4329678b8b7a" /> <br/> snpm-sysdescr <br> <img width="539" height="189" alt="image" src="https://github.com/user-attachments/assets/3794cc3c-e08c-4f32-bf57-20d0abef0bd0" /> <br/> snmp-processes <br>
* **Limitations (Interpretation/Analysis):** A closed UDP 161 port prevents SNMPv1/v2c NSE enumeration here, though it does not rule out SNMP on non-default ports, authenticated SNMPv3, or host/network-level filtering.


### Challenge 15 – DNS Zone Transfer

* **Findings:** Tested unauthorized DNS zone replication (`AXFR`) against `google.com` across `ns1.google.com`–`ns4.google.com`; all transfers were denied (`; Transfer failed.` in `dig` and `Zone Transfer Failed` in `dnsrecon`), with IPv4 `TCP/53` open on the name servers and IPv6 `TCP/53` reported as filtered/blocked.
* **Evidence:**
  * Commands:
    ```bash
    dig axfr google.com @ns1.google.com
    dnsrecon -d google.com -t axfr
    ```
  * Screenshots: <br>
   <img width="772" height="133" alt="image" src="https://github.com/user-attachments/assets/b97c9f57-cbd2-48ba-b2c1-be23eed59381" />
   <br/> dig AXFR
  <br>
   <img width="599" height="611" alt="image" src="https://github.com/user-attachments/assets/d9b99219-94e6-406b-b2c4-b0e1417731cb" />
   <br/> dnsrecon

* **Limitations (Interpretation/Analysis):** A denied `AXFR` confirms zone-transfer hardening rather than proving the absence of subdomains or internal DNS records, and the IPv6 `TCP/53` filtered errors can reflect local IPv6 routing/connectivity limits rather than server-side policy.

### Challenge 16 – Version Detection

* **Findings:** Fingerprinted 23 open TCP ports on `192.168.100.96` (`metasploitable.localdomain` / `irc.Metasploitable.LAN`, MAC `08:00:27:B8:77:5B`), including `21/tcp` (`vsftpd 2.3.4`), `22/tcp` (`OpenSSH 4.7p1 Debian 8ubuntu1`), `23/tcp` (`Linux telnetd`), `25/tcp` (`Postfix smtpd`), `53/tcp` (`ISC BIND 9.4.2`), `80/tcp` (`Apache httpd 2.2.8`), `139/445/tcp` (`Samba smbd 3.X - 4.X`), `1524/tcp` (`Metasploitable root shell`), `2049/tcp` (`nfs 2-4`), `3306/tcp` (`MySQL 5.0.51a-3ubuntu5`), `5432/tcp` (`PostgreSQL DB 8.3.0 - 8.3.7`), `6667/tcp` (`UnrealIRCd`), and `8180/tcp` (`Apache Tomcat/Coyote JSP engine 1.1`).
* **Evidence:**
  * Command: `nmap -sV 192.168.100.96`
  * Screenshot: <br> <img width="769" height="479" alt="image" src="https://github.com/user-attachments/assets/8b5e083d-d8be-48d7-9450-b7521b8b92f7" />

* **Limitations (Interpretation/Analysis):** Active version probing generates noticeable traffic/alerts and may misidentify custom, wrapped, or banner-spoofed daemons; `139/445/tcp` only reported a `3.X - 4.X` range rather than an exact patch build, and UDP-only or filtered ports are excluded without explicit UDP flags.


### Challenge 17 – OS Detection

* **Findings:** TCP/IP OS fingerprinting against `192.168.100.96` (MAC `08:00:27:B8:77:5B`, 1 hop) identified `Linux 2.6.X` (`Linux 2.6.9 - 2.6.33`, `cpe:/o:linux:linux_kernel:2.6`) and confirmed 23 open TCP ports.
* **Evidence:**
  * Command: `nmap -O 192.168.100.96`
  * Screenshot: <br> <img width="639" height="517" alt="image" src="https://github.com/user-attachments/assets/a6988255-5093-4b29-8754-1e7c8bd06334" />
* **Limitations (Interpretation/Analysis):** Stack-based OS guesses are range estimates rather than exact patch builds, and filtering or NAT can reduce accuracy.
* 
### Challenge 18 – Finger Enumeration

* **Findings:** Queried the `finger` service on `192.168.100.96`, which returned `finger: connect: Connection refused`, confirming the service is disabled or not listening rather than disclosing logged-in users.
* **Evidence:**
  * Command: `finger @192.168.100.96`
  * Screenshot: <br> <img width="273" height="54" alt="image" src="https://github.com/user-attachments/assets/184a9205-4deb-4c53-8410-543df5196d8c" />
* **Limitations (Interpretation/Analysis):** A refused connection on TCP port 79 indicates the daemon is inactive or rejected at the host/firewall level; it does not prove accounts do not exist or rule out enumeration via other protocols.

### Challenge 19 – RPC Info

* **Findings:** Queried the RPC portmapper on `192.168.100.96` (port 111, TCP/UDP v2), confirming active RPC services including `status` (v1, UDP 41318 / TCP 59758), `nfs` (v2–v4, TCP/UDP 2049), `nlockmgr` (v1/v3/v4, UDP 54158 / TCP 59769), and `mountd` (v1–v3, UDP 46969 / TCP 48927).
* **Evidence:**
  * Command: `rpcinfo -p 192.168.100.96`
  * Screenshot: <br> <img width="299" height="337" alt="image" src="https://github.com/user-attachments/assets/15e90f0e-42f5-420b-9858-75e7dc631896" />

* **Limitations (Interpretation/Analysis):** Portmapper output reflects services registered at scan time and does not verify authentication controls, export permissions, or exploitability; dynamic ports (`mountd`, `nlockmgr`, `status`) can shift across restarts or firewall rules.


### Challenge 20 – DNSSEC Enumeration

* **Findings:** Ran `nmap --script dns-nsec-enum` against `google.com` (`142.250.193.238`, IPv6 `2404:6800:4001:804::200e`, rDNS `del11s18-in-f14.1e100.net`), observing only `80/tcp` and `443/tcp` open with no `NSEC` chain output disclosed.
* **Evidence:**
  * Command: `nmap --script dns-nsec-enum google.com`
  * Screenshot: <br> <img width="510" height="177" alt="image" src="https://github.com/user-attachments/assets/ce812942-b449-4efa-b435-f4fd8f68861c" />
* **Limitations (Interpretation/Analysis):** `dns-nsec-enum` only enumerates zones signed with `NSEC` (not unsigned domains or `NSEC3`-hashed zones), and running it against a host IP/domain rather than an authoritative DNS server on UDP/TCP 53 can yield no zone-walking results.

## Summary & Remediation

* **Disable Unnecessary & Legacy Services:** Decommission `finger`, unused RPC services, legacy NetBIOS/SMBv1, and cleartext FTP where SFTP/FTPS can be used instead.
* **Eliminate Anonymous & Default Access:** Disable anonymous FTP logins, LDAP anonymous binds, and SMB guest access; replace default SNMP community strings (`public`) with authenticated SNMPv3.
* **Restrict Access Controls:** Limit DNS zone transfers (`AXFR`) to authorized secondaries, disable SMTP `VRFY`/`EXPN` and open relaying, restrict NFS exports to trusted hosts, and apply consistent firewall rules across both IPv4 and IPv6.
* **Patch & Harden Configurations:** Keep exposed services updated so version banners cannot be mapped directly to known public exploits.


