
## 2048 MB  (runs: spectranox 3, kali 3, parrot 3)
| Measure | spectranox | kali | parrot |
|---|---|---|---|
| Desktop ready, seconds after start | 25 s (25-26) | 50 s (49-52) | 114 s (113-115) |
| Memory used at rest | 549 MB (546-554) | 751 MB (751-752) | 1227 MB (1222-1238) |
| Memory still free for programs | 1420 MB (1415-1423) | 1217 MB (1217-1218) | 740 MB (730-745) |
| Processes running | 142 (141-142) | 159 (157-161) | 146 (145-146) |
| Background services | 17 (17-17) | 20 (20-20) | 24 (24-24) |
| Processor free at rest | 100 % (100-100) | 98 % (0-98) | 93 % (83-98) |
| Terminal opens, first time | 871 ms (837-977) | 1389 ms (1384-4198) | 773 ms (623-1187) |
| Terminal opens, again | 329 ms (311-406) | 736 ms (479-1087) | 814 ms (809-849) |
| Firefox opens, first time | 5525 ms (5034-5788) | 11585 ms (11016-11760) | 25865 ms (24424-25985) |
| Firefox opens, again | 1829 ms (1722-1895) | 2943 ms (2674-3417) | 32125 ms (27489-32652) |
| Memory used with Firefox open | 963 MB (957-967) | 1201 MB (1189-1237) | 1702 MB (1697-1712) |
| File manager opens | 457 ms (448-499) | 660 ms (624-865) | 11411 ms (10365-14663) |
| Packages installed | 4223 (4223-4223) | 2933 (2933-2933) | 3579 (3579-3579) |
| Commands available | 5656 (5656-5656) | 4351 (4351-4351) | 3894 (3894-3894) |
| Test bed check: fixed sum job | 231 ms (223-235) | 280 ms (223-288) | 281 ms (236-534) |
| failed_units | 0 | 0 | 3 cpupower-gui.service hostapd-wpe.service sslh. |
| session_type | x11 | x11 | wayland |
| desktop |  xfce4-session |  xfce4-session | KDE plasmashell |
| kernel | 7.2.15+kali-amd64 | 7.2.15+kali-amd64 | 7.2.11+parrot7.1-amd64 |
| os | Spectranox Security OS 1.0 (Redevil) | Kali GNU/Linux Rolling | Parrot Security 7.5 (echo) |
| login_manager | lightdm started_at_s=14 | lightdm started_at_s=39 | lightdm started_at_s=49 |
| swap_total_mb | 1968 | 0 | 0 |
| zram | 1969 MB |  |  |

### 25 tools at 2048 MB: time to start (first / again), processor time, peak memory, result
| Tool | spectranox | kali | parrot |
|---|---|---|---|
| nmap: start-first | 41 ms / cpu 39 ms / exit 0 | 12 ms / cpu 10 ms / exit 0 | 135 ms / cpu 106 ms / exit 0 |
| nmap: start-again | 76 ms / cpu 54 ms / exit 0 | 101 ms / cpu 83 ms / exit 0 | 117 ms / cpu 87 ms / exit 0 |
| nmap: peak memory MB | 13 | 11 | 10 / 11 |
| nmap: scan-own-machine-1000-ports | 108 ms / cpu 97 ms / exit 0 | 95 ms / cpu 83 ms / exit 0 | 444 ms / cpu 169 ms / exit 0 |
| metasploit: start-first | 20985 ms / cpu 19799 ms / exit 0 | 1564 ms / cpu 1388 ms / exit 1 / said: from /usr/bin/msfconsole:21:in `<main>' | not installed |
| metasploit: start-again | 2752 ms / cpu 2452 ms / exit 0 | 3080 ms / cpu 2169 ms / exit 1 / said: from /usr/bin/msfconsole:21:in `<main>' | not installed |
| metasploit: peak memory MB | 164 | 73 | - |
| sqlmap: start-first | 1732 ms / cpu 1577 ms / exit 0 | 1762 ms / cpu 1646 ms / exit 0 | 1731 ms / cpu 1450 ms / exit 0 |
| sqlmap: start-again | 1863 ms / cpu 1724 ms / exit 0 | 2130 ms / cpu 1907 ms / exit 0 | 1552 ms / cpu 1416 ms / exit 0 |
| sqlmap: peak memory MB | 73 | 72 / 73 | 64 |
| john: start-first | 22 ms / cpu 15 ms / exit 0 | 23 ms / cpu 19 ms / exit 0 | 29 ms / cpu 24 ms / exit 0 |
| john: start-again | 158 ms / cpu 95 ms / exit 0 | 49 ms / cpu 38 ms / exit 0 | 724 ms / cpu 600 ms / exit 0 |
| john: peak memory MB | 12 | 11 | 10 / 11 |
| john: john-selftest | 5335 ms / cpu 5034 ms / exit 0 / Raw: 19222K c/s real, 20021K c/s virtual Raw: 21648K c/s real, 22501K  | 5338 ms / cpu 4966 ms / exit 0 / Raw: 18833K c/s real, 20204K c/s virtual Raw: 19937K c/s real, 21718K  | 6384 ms / cpu 4284 ms / exit 0 / Raw: 14128K c/s real, 20782K c/s virtual Raw: 19075K c/s real, 19583K  |
| hashcat: start-first | 501 ms / cpu 434 ms / exit 0 | 1453 ms / cpu 1179 ms / exit 0 | 38 ms / cpu 30 ms / exit 0 |
| hashcat: start-again | 21 ms / cpu 18 ms / exit 0 | 18 ms / cpu 15 ms / exit 0 | 34 ms / cpu 28 ms / exit 0 |
| hashcat: peak memory MB | 19 / 20 | 19 | 11 |
| hashcat: self-benchmark | 10346 ms / cpu 9320 ms / exit 0 | 8216 ms / cpu 7171 ms / exit 252 / said: * Device #1: Not enough allocatable device memory or free host m | 9147 ms / cpu 3375 ms / exit -9 |
| hydra: start-first | 604 ms / cpu 327 ms / exit 255 / said: hydra -L logins.txt -P pws.txt -M targets.txt ssh | 488 ms / cpu 373 ms / exit 255 / said: hydra -L logins.txt -P pws.txt -M targets.txt ssh | 723 ms / cpu 588 ms / exit 255 / said: hydra -L logins.txt -P pws.txt -M targets.txt ssh |
| hydra: start-again | 504 ms / cpu 297 ms / exit 255 / said: hydra -L logins.txt -P pws.txt -M targets.txt ssh | 2129 ms / cpu 1675 ms / exit 255 / said: hydra -L logins.txt -P pws.txt -M targets.txt ssh | 3285 ms / cpu 2638 ms / exit 255 / said: hydra -L logins.txt -P pws.txt -M targets.txt ssh |
| hydra: peak memory MB | 47 | 46 | 30 / 31 |
| aircrack-ng: start-first | 13 ms / cpu 9.0 ms / exit 0 | 13 ms / cpu 11 ms / exit 0 | 12 ms / cpu 10 ms / exit 0 |
| aircrack-ng: start-again | 14 ms / cpu 10 ms / exit 0 | 35 ms / cpu 23 ms / exit 0 | 62 ms / cpu 51 ms / exit 0 |
| aircrack-ng: peak memory MB | 12 | 11 | 10 / 11 |
| aircrack-ng: aircrack-selftest | 8049 ms / cpu 7556 ms / exit 0 / 2797.928 k/s 2959.704 k/s 2981.963 k/s | 8071 ms / cpu 7476 ms / exit 0 / 2764.846 k/s 2936.183 k/s 2963.422 k/s | 8870 ms / cpu 7985 ms / exit 0 / 2872.021 k/s 2973.300 k/s 2998.040 k/s |
| nikto: start-first | 163 ms / cpu 139 ms / exit 0 | 192 ms / cpu 164 ms / exit 0 | 85 ms / cpu 82 ms / exit 0 |
| nikto: start-again | 165 ms / cpu 141 ms / exit 0 | 295 ms / cpu 240 ms / exit 0 | 381 ms / cpu 305 ms / exit 0 |
| nikto: peak memory MB | 25 | 25 | 24 / 25 |
| gobuster: start-first | 85 ms / cpu 65 ms / exit 0 | 223 ms / cpu 186 ms / exit 0 | 255 ms / cpu 212 ms / exit 0 |
| gobuster: start-again | 48 ms / cpu 43 ms / exit 0 | 13 ms / cpu 9.0 ms / exit 0 | 266 ms / cpu 218 ms / exit 0 |
| gobuster: peak memory MB | 12 / 13 | 11 | 11 / 12 |
| dirb: start-first | 74 ms / cpu 55 ms / exit 255 / said: dirb https://secure_url/ (Simple Test with SSL) | 46 ms / cpu 38 ms / exit 255 / said: dirb https://secure_url/ (Simple Test with SSL) | 192 ms / cpu 150 ms / exit 255 / said: dirb https://secure_url/ (Simple Test with SSL) |
| dirb: start-again | 48 ms / cpu 41 ms / exit 255 / said: dirb https://secure_url/ (Simple Test with SSL) | 24 ms / cpu 19 ms / exit 255 / said: dirb https://secure_url/ (Simple Test with SSL) | 298 ms / cpu 239 ms / exit 255 / said: dirb https://secure_url/ (Simple Test with SSL) |
| dirb: peak memory MB | 12 | 11 | 11 |
| wpscan: start-first | 1236 ms / cpu 1123 ms / exit 0 | 1789 ms / cpu 1550 ms / exit 0 | 2067 ms / cpu 1765 ms / exit 0 |
| wpscan: start-again | 995 ms / cpu 921 ms / exit 0 | 1222 ms / cpu 1082 ms / exit 0 | 1812 ms / cpu 1541 ms / exit 0 |
| wpscan: peak memory MB | 58 | 57 / 58 | 61 / 62 |
| wireshark: start-first | 384 ms / cpu 264 ms / exit 0 | 1327 ms / cpu 1041 ms / exit 0 | 2913 ms / cpu 2385 ms / exit 0 |
| wireshark: start-again | 600 ms / cpu 456 ms / exit 0 | 1508 ms / cpu 1230 ms / exit 0 | 2519 ms / cpu 2105 ms / exit 0 |
| wireshark: peak memory MB | 170 / 171 | 169 / 170 | 149 |
| burpsuite: start-first | 1652 ms / cpu 1300 ms / exit 0 | 3766 ms / cpu 3114 ms / exit 0 | 8756 ms / cpu 3996 ms / exit 0 |
| burpsuite: start-again | 1286 ms / cpu 1060 ms / exit 0 | 2515 ms / cpu 2161 ms / exit 0 | 6571 ms / cpu 3809 ms / exit 0 |
| burpsuite: peak memory MB | 81 | 79 / 80 | 85 / 86 |
| searchsploit: start-first | 32 ms / cpu 22 ms / exit 2 / said: * When updating or displaying help, search terms will be ignored | 70 ms / cpu 61 ms / exit 2 / said: * When updating or displaying help, search terms will be ignored | not installed |
| searchsploit: start-again | 32 ms / cpu 22 ms / exit 2 / said: * When updating or displaying help, search terms will be ignored | 32 ms / cpu 27 ms / exit 2 / said: * When updating or displaying help, search terms will be ignored | not installed |
| searchsploit: peak memory MB | 12 | 11 | - |
| whatweb: start-first | 358 ms / cpu 328 ms / exit 0 | 537 ms / cpu 465 ms / exit 0 | 1360 ms / cpu 613 ms / exit 0 |
| whatweb: start-again | 347 ms / cpu 333 ms / exit 0 | 336 ms / cpu 308 ms / exit 0 | 603 ms / cpu 491 ms / exit 0 |
| whatweb: peak memory MB | 38 | 38 | 36 |
| ffuf: start-first | 80 ms / cpu 63 ms / exit 0 | 259 ms / cpu 212 ms / exit 0 | 275 ms / cpu 221 ms / exit 0 |
| ffuf: start-again | 42 ms / cpu 38 ms / exit 0 | 10 ms / cpu 8.0 ms / exit 0 | 265 ms / cpu 220 ms / exit 0 |
| ffuf: peak memory MB | 12 / 13 | 11 / 12 | 11 / 12 |
| enum4linux: start-first | 107 ms / cpu 69 ms / exit 0 | 92 ms / cpu 70 ms / exit 0 | 124 ms / cpu 100 ms / exit 0 |
| enum4linux: start-again | 65 ms / cpu 58 ms / exit 0 | 55 ms / cpu 49 ms / exit 0 | 178 ms / cpu 83 ms / exit 0 |
| enum4linux: peak memory MB | 12 | 11 | 11 |
| netexec: start-first | 1704 ms / cpu 1575 ms / exit 1 / said: 1.5.1 - Yippie-Ki-Yay - Kali Linux - | 2386 ms / cpu 2064 ms / exit 1 / said: 1.5.1 - Yippie-Ki-Yay - Kali Linux - | 3140 ms / cpu 2079 ms / exit 1 / said: 1.5.1 - Yippie-Ki-Yay - 1.5.1-0parrot3 - |
| netexec: start-again | 1512 ms / cpu 1435 ms / exit 1 / said: 1.5.1 - Yippie-Ki-Yay - Kali Linux - | 1716 ms / cpu 1558 ms / exit 1 / said: 1.5.1 - Yippie-Ki-Yay - Kali Linux - | 3459 ms / cpu 1957 ms / exit 1 / said: 1.5.1 - Yippie-Ki-Yay - 1.5.1-0parrot3 - |
| netexec: peak memory MB | 66 | 66 | 60 |
| tcpdump: start-first | 15 ms / cpu 9.0 ms / exit 0 | 52 ms / cpu 42 ms / exit 0 | 140 ms / cpu 119 ms / exit 0 |
| tcpdump: start-again | 6.0 ms / cpu 4.0 ms / exit 0 | 22 ms / cpu 17 ms / exit 0 | 157 ms / cpu 110 ms / exit 0 |
| tcpdump: peak memory MB | 11 / 12 | 11 | 10 / 11 |
| masscan: start-first | 40 ms / cpu 34 ms / exit 1 / said: GIT version: unknown | 20 ms / cpu 14 ms / exit 1 / said: GIT version: unknown | 21 ms / cpu 17 ms / exit 1 / said: GIT version: unknown |
| masscan: start-again | 39 ms / cpu 34 ms / exit 1 / said: GIT version: unknown | 7.0 ms / cpu 5.0 ms / exit 1 / said: GIT version: unknown | 22 ms / cpu 15 ms / exit 1 / said: GIT version: unknown |
| masscan: peak memory MB | 12 / 13 | 11 | 10 / 11 |
| amass: start-first | 632 ms / cpu 322 ms / exit 0 | 6180 ms / cpu 126 ms / exit 6 / said: curl: (6) Could not resolve host: github.com | not installed |
| amass: start-again | 141 ms / cpu 124 ms / exit 0 | 6191 ms / cpu 142 ms / exit 6 / said: curl: (6) Could not resolve host: github.com | not installed |
| amass: peak memory MB | 65 / 67 | 11 | - |
| theharvester: start-first | 2252 ms / cpu 1974 ms / exit 0 | 2610 ms / cpu 2226 ms / exit 0 | not installed |
| theharvester: start-again | 1854 ms / cpu 1741 ms / exit 0 | 1938 ms / cpu 1764 ms / exit 0 | not installed |
| theharvester: peak memory MB | 95 | 94 | - |
| recon-ng: start-first | 592 ms / cpu 568 ms / exit 0 | 681 ms / cpu 648 ms / exit 0 | 1674 ms / cpu 1393 ms / exit 0 |
| recon-ng: start-again | 615 ms / cpu 596 ms / exit 0 | 814 ms / cpu 630 ms / exit 0 | 2063 ms / cpu 1177 ms / exit 0 |
| recon-ng: peak memory MB | 45 | 44 / 45 | 41 / 42 |
| binwalk: start-first | 1915 ms / cpu 1629 ms / exit 0 | 4493 ms / cpu 3666 ms / exit 0 | 1432 ms / cpu 1241 ms / exit 0 |
| binwalk: start-again | 1427 ms / cpu 1337 ms / exit 0 | 1492 ms / cpu 1384 ms / exit 0 | 1331 ms / cpu 1142 ms / exit 0 |
| binwalk: peak memory MB | 110 / 111 | 109 / 110 | 48 |
| binwalk: look-into-own-file | 3425 ms / cpu 3312 ms / exit 0 | 4493 ms / cpu 4193 ms / exit 0 | 3289 ms / cpu 3083 ms / exit 0 |
| radare2: start-first | 144 ms / cpu 92 ms / exit 0 | 555 ms / cpu 448 ms / exit 0 | not installed |
| radare2: start-again | 56 ms / cpu 38 ms / exit 0 | 27 ms / cpu 24 ms / exit 0 | not installed |
| radare2: peak memory MB | 27 | 26 / 27 | - |
| radare2: analyse-own-file | 100 ms / cpu 94 ms / exit 0 | 261 ms / cpu 211 ms / exit 0 | not installed |
| tshark: list-interfaces | 771 ms / cpu 493 ms / exit 0 | 1994 ms / cpu 1523 ms / exit 0 | 4184 ms / cpu 2376 ms / exit 0 |

## 1024 MB  (runs: spectranox 1, kali 0, parrot 0)
| Measure | spectranox | kali | parrot |
|---|---|---|---|
| Desktop ready, seconds after start | 25 s | n/a | n/a |
| Memory used at rest | 472 MB | n/a | n/a |
| Memory still free for programs | 490 MB | n/a | n/a |
| Processes running | 142 | n/a | n/a |
| Background services | 16 | n/a | n/a |
| Processor free at rest | 100 % | n/a | n/a |
| Terminal opens, first time | 932 ms | n/a | n/a |
| Terminal opens, again | 320 ms | n/a | n/a |
| Firefox opens, first time | 7632 ms | n/a | n/a |
| Firefox opens, again | 3561 ms | n/a | n/a |
| Memory used with Firefox open | 668 MB | n/a | n/a |
| File manager opens | 741 ms | n/a | n/a |
| Packages installed | 4223 | n/a | n/a |
| Commands available | 5656 | n/a | n/a |
| Test bed check: fixed sum job | 234 ms | n/a | n/a |
| failed_units | 0 | - | - |
| session_type | x11 | - | - |
| desktop |  xfce4-session | - | - |
| kernel | 7.2.15+kali-amd64 | - | - |
| os | Spectranox Security OS 1.0 (Redevil) | - | - |
| login_manager | lightdm started_at_s=14 | - | - |
| swap_total_mb | 962 | - | - |
| zram | 963 MB | - | - |

### 25 tools at 1024 MB: time to start (first / again), processor time, peak memory, result
| Tool | spectranox | kali | parrot |
|---|---|---|---|
| nmap: start-first | 82 ms / cpu 51 ms / exit 0 | - | - |
| nmap: start-again | 77 ms / cpu 48 ms / exit 0 | - | - |
| nmap: peak memory MB | 12 | - | - |
| nmap: scan-own-machine-1000-ports | 132 ms / cpu 97 ms / exit 0 | - | - |
| metasploit: start-first | 22658 ms / cpu 20736 ms / exit 0 | - | - |
| metasploit: start-again | 3574 ms / cpu 2963 ms / exit 0 | - | - |
| metasploit: peak memory MB | 164 | - | - |
| sqlmap: start-first | 1862 ms / cpu 1626 ms / exit 0 | - | - |
| sqlmap: start-again | 1747 ms / cpu 1578 ms / exit 0 | - | - |
| sqlmap: peak memory MB | 73 | - | - |
| john: start-first | 176 ms / cpu 123 ms / exit 0 | - | - |
| john: start-again | 146 ms / cpu 86 ms / exit 0 | - | - |
| john: peak memory MB | 12 | - | - |
| john: john-selftest | 5403 ms / cpu 5061 ms / exit 0 / Raw: 21953K c/s real, 22868K c/s virtual | - | - |
| hashcat: start-first | 492 ms / cpu 427 ms / exit 0 | - | - |
| hashcat: start-again | 37 ms / cpu 27 ms / exit 0 | - | - |
| hashcat: peak memory MB | 19 | - | - |
| hashcat: self-benchmark | 5567 ms / cpu 5001 ms / exit 252 / said: * Device #1: Not enough allocatable device memory or free host m | - | - |
| hydra: start-first | 1211 ms / cpu 702 ms / exit 255 / said: hydra -L logins.txt -P pws.txt -M targets.txt ssh | - | - |
| hydra: start-again | 1016 ms / cpu 538 ms / exit 255 / said: hydra -L logins.txt -P pws.txt -M targets.txt ssh | - | - |
| hydra: peak memory MB | 46 | - | - |
| aircrack-ng: start-first | 24 ms / cpu 15 ms / exit 0 | - | - |
| aircrack-ng: start-again | 15 ms / cpu 9.0 ms / exit 0 | - | - |
| aircrack-ng: peak memory MB | 11 | - | - |
| aircrack-ng: aircrack-selftest | 8075 ms / cpu 7690 ms / exit 0 / 2868.706 k/s | - | - |
| nikto: start-first | 214 ms / cpu 168 ms / exit 0 | - | - |
| nikto: start-again | 192 ms / cpu 147 ms / exit 0 | - | - |
| nikto: peak memory MB | 25 | - | - |
| gobuster: start-first | 83 ms / cpu 60 ms / exit 0 | - | - |
| gobuster: start-again | 76 ms / cpu 60 ms / exit 0 | - | - |
| gobuster: peak memory MB | 12 | - | - |
| dirb: start-first | 60 ms / cpu 45 ms / exit 255 / said: dirb https://secure_url/ (Simple Test with SSL) | - | - |
| dirb: start-again | 54 ms / cpu 44 ms / exit 255 / said: dirb https://secure_url/ (Simple Test with SSL) | - | - |
| dirb: peak memory MB | 12 | - | - |
| wpscan: start-first | 1316 ms / cpu 1171 ms / exit 0 | - | - |
| wpscan: start-again | 1040 ms / cpu 934 ms / exit 0 | - | - |
| wpscan: peak memory MB | 58 | - | - |
| wireshark: start-first | 679 ms / cpu 493 ms / exit 0 | - | - |
| wireshark: start-again | 669 ms / cpu 393 ms / exit 0 | - | - |
| wireshark: peak memory MB | 169 | - | - |
| burpsuite: start-first | 1747 ms / cpu 1304 ms / exit 0 | - | - |
| burpsuite: start-again | 1382 ms / cpu 1054 ms / exit 0 | - | - |
| burpsuite: peak memory MB | 76 | - | - |
| searchsploit: start-first | 43 ms / cpu 22 ms / exit 2 / said: * When updating or displaying help, search terms will be ignored | - | - |
| searchsploit: start-again | 42 ms / cpu 23 ms / exit 2 / said: * When updating or displaying help, search terms will be ignored | - | - |
| searchsploit: peak memory MB | 11 | - | - |
| whatweb: start-first | 477 ms / cpu 399 ms / exit 0 | - | - |
| whatweb: start-again | 380 ms / cpu 314 ms / exit 0 | - | - |
| whatweb: peak memory MB | 38 | - | - |
| ffuf: start-first | 85 ms / cpu 67 ms / exit 0 | - | - |
| ffuf: start-again | 78 ms / cpu 60 ms / exit 0 | - | - |
| ffuf: peak memory MB | 12 | - | - |
| enum4linux: start-first | 119 ms / cpu 96 ms / exit 0 | - | - |
| enum4linux: start-again | 59 ms / cpu 51 ms / exit 0 | - | - |
| enum4linux: peak memory MB | 12 | - | - |
| netexec: start-first | 1813 ms / cpu 1606 ms / exit 1 / said: 1.5.1 - Yippie-Ki-Yay - Kali Linux - | - | - |
| netexec: start-again | 1587 ms / cpu 1435 ms / exit 1 / said: 1.5.1 - Yippie-Ki-Yay - Kali Linux - | - | - |
| netexec: peak memory MB | 66 | - | - |
| tcpdump: start-first | 31 ms / cpu 17 ms / exit 0 | - | - |
| tcpdump: start-again | 25 ms / cpu 15 ms / exit 0 | - | - |
| tcpdump: peak memory MB | 11 | - | - |
| masscan: start-first | 42 ms / cpu 37 ms / exit 1 / said: GIT version: unknown | - | - |
| masscan: start-again | 38 ms / cpu 32 ms / exit 1 / said: GIT version: unknown | - | - |
| masscan: peak memory MB | 13 | - | - |
| amass: start-first | 369 ms / cpu 238 ms / exit 0 | - | - |
| amass: start-again | 390 ms / cpu 254 ms / exit 0 | - | - |
| amass: peak memory MB | 67 | - | - |
| theharvester: start-first | 1957 ms / cpu 1746 ms / exit 0 | - | - |
| theharvester: start-again | 2051 ms / cpu 1841 ms / exit 0 | - | - |
| theharvester: peak memory MB | 95 | - | - |
| recon-ng: start-first | 587 ms / cpu 560 ms / exit 0 | - | - |
| recon-ng: start-again | 1096 ms / cpu 1020 ms / exit 0 | - | - |
| recon-ng: peak memory MB | 45 | - | - |
| binwalk: start-first | 2586 ms / cpu 2137 ms / exit 0 | - | - |
| binwalk: start-again | 2019 ms / cpu 1687 ms / exit 0 | - | - |
| binwalk: peak memory MB | 105 | - | - |
| binwalk: look-into-own-file | 3590 ms / cpu 3413 ms / exit 0 | - | - |
| radare2: start-first | 149 ms / cpu 90 ms / exit 0 | - | - |
| radare2: start-again | 145 ms / cpu 89 ms / exit 0 | - | - |
| radare2: peak memory MB | 27 | - | - |
| radare2: analyse-own-file | 111 ms / cpu 99 ms / exit 0 | - | - |
| tshark: list-interfaces | 1208 ms / cpu 792 ms / exit 0 | - | - |
