---
name: reverse-engineering
description: Invoke this skill when a task needs reverse-engineering methodology, training resources, or a curated reading list — foundational reading (Yurichev's RE4B, onethawt bibliography), practical malware-analysis workshops (Malware Unicorn RE101/RE102), tool-specific tutorials (radare2, the one disassembler that genuinely runs in ARTEX's container), gamified crackme/CTF practice (reversing.kr, challenges.re, flaws.cloud), and conference/community sources (REcon, 0x00sec). Companion to exploit-development (binary exploitation courses) and zero-day-research (vuln-research methodology).
trigger: reverse engineering, re tools, malware analysis workshop, radare2, r2, crackme, keygenme, disassembly, decompilation, malware unicorn, recon conference, ida pro, ghidra, binary ninja, unpacking, anti-debugging, packed malware
---

# Reverse Engineering

Curated from a real reading list plus direct inspection (git clone + live fetch, with archive.org fallback where needed) of each resource's actual current state. Several of these sources have gone dark since being originally recommended — flagged explicitly below rather than silently omitted, since knowing a link is dead is itself useful. Companion to [exploit-development](../exploit-development/SKILL.md) (binary exploitation courses) and [zero-day-research](../zero-day-research/SKILL.md) (vulnerability-research methodology, Ghidra automation, fuzzing).

**Tool availability inside ARTEX's own container**: `radare2`/`r2` is apt-installable (not
pre-staged) and is the one disassembler in this list that genuinely runs headless in ARTEX's Debian
container — the Megabeets tutorial below is realistically hands-on-followable here. Ghidra is not
pre-installed either but its headless analyzer (needs a fetched JDK + Ghidra release) is the next
most realistic option; see the **[ghidra](../ghidra/SKILL.md)** skill for ARTEX's self-hosted
Ghidra sidecar. IDA Pro and Binary Ninja are paid/licensed and not available at all. The Malware Unicorn
workshops' own tooling (x64dbg/x32dbg, IDA Free, Sysinternals) is Windows-GUI-only and ships its own
VM images — treat those workshops as a reading/methodology resource for this container, not
something to run inside it.

## Recommended Learning Path

```
1. Foundational reading (parallel, not sequential — dip into both):
   - onethawt/reverseengineering-reading-list  (bibliography — stock a team library from this)
   - Yurichev's Reverse Engineering for Beginners (RE4B)  (textbook-depth assembly/PE/ELF fundamentals)

2. Drill the reading with hands-on exercises:
   - challenges.re  (RE4B's companion site, 87 exercises across x86/x64/MIPS/ARM/ARM64/.NET/JVM)

3. First structured malware-analysis workflow (triage -> static -> dynamic):
   - Malware Unicorn RE101  (clean/simple Windows samples, establishes vocabulary + toolchain)
   - Malware Unicorn RE102  (realistic packed/evasive Windows malware -- directly relevant to real incident triage)

4. Learn a free tool deeply via command-by-command practice:
   - Megabeets' Journey into Radare2, Parts 1-2  (crackme -> exploitation, real r2 command reference)

5. Gamified/incremental practice once fundamentals are solid:
   - reversing.kr  (27 challenges, points + solve-count difficulty signal)
   - flaws.cloud  (cloud-misconfiguration CTF -- different skill: AWS/IAM, not memory corruption)

6. Going deeper / staying current:
   - recon.cx (REcon)  (20 years of advanced RE conference talks, slides + video archive)
   - 0x00sec.org forum  (active community, poster-quality varies -- verify before acting on it)
```

---

## Foundational Reading & Bibliography

### onethawt/reverseengineering-reading-list
- **URL**: https://github.com/onethawt/reverseengineering-reading-list/blob/master/README.md
- **Covers**: A curated, categorized bibliography of RE tools, books, and papers, maintained since the mid-2010s — a genuinely organized reading list, not a marketing page.
- **Structure**:
  - **Software & Libraries**: IDA Pro, Ghidra, Binary Ninja, Capstone, Hopper, PeachPy, Radare2, x64dbg, re_lab (Docker RE environment)
  - **Android**: Offensive & Defensive Android Reverse Engineering (DEFCON23 training)
  - **Assembly/Disassembly**: firmware analysis, ARMv7 disassembling, UROBOROS reassembly tool
  - **Basics**: RE101/RE102 NYU:Poly 2010 slide decks, CTF Field Guide (Trail of Bits)
    - **Books**: Modern X86 Assembly Language Programming; Practical Malware Analysis; Practical Reverse Engineering; Reversing: Secrets of Reverse Engineering (Eldad Eilam); Reverse Engineering for Beginners (Yurichev); The IDA Pro Book
  - **Data Structures**: 5 academic papers on automatic data-structure recovery from binaries (Howard, MemPick, TIE, etc.)
  - **Exploitation**: automated vuln discovery, Megamos crypto immobilizer attack, memory graph introspection, remote car hacking (Miller/Valasek)
  - **Instruction Sets**: Intel SDM, x86 opcode references, JSON x86-64 instruction set, felixcloutier.com
  - **Mac and iOS**: iOS App RE book, iOS Kernel Security, jailbreak techniques, Reversing iOS Apps
  - **Malware Analysis** (separate file): high-level IR reconstruction (BH 2015), Adware analysis, AlienSpy RAT trojan analysis
  - **Network**: protocol reverse engineering from network traces
  - **Obfuscation/Deobfuscation**: JS deobfuscation via AST/partial evaluation
  - **Unpacking**: The Art of Unpacking (BlackHat whitepaper)
  - **Windows**: Driver Signature Enforcement bypass series (3 parts), HyperV/vmbus internals, PatchGuard bypass (x64/Vista/7/8/10), Win32 (PInvoke.net)
- **Best for**: A fast, categorized jump-off point to primary sources rather than a tutorial itself — use as a bibliography to stock a team RE library.

### Reverse Engineering for Beginners (Dennis Yurichev, "RE4B")
- **URL**: https://beginners.re/ (PDF: https://beginners.re/RE4B-EN.pdf)
- **Covers**: Free, open-source (CC BY-SA) RE/assembly textbook (also called "Understanding Assembly Language"), in active revision since the early 2010s. Used as coursework at 30+ universities (Auburn, Johns Hopkins, Texas A&M, Technion, TU Munich, and more) and endorsed by figures including Halvar Flake, Richard Stallman, and Mikko Hyppönen.
- **Structure**: Available in English, Russian, French, German, Japanese, Italian, Polish, Chinese (2 vols), Korean, and Farsi. Topics include Oracle RDBMS internals, Itanium architecture, copy-protection dongles, `LD_PRELOAD`, stack overflow, ELF format, Win32 PE format, x86-64, critical sections, syscalls, TLS (thread-local storage), position-independent code (PIC), profile-guided optimization, C++ STL internals, OpenMP, and Win32 SEH. Companion hands-on exercises spun off to challenges.re (below).
- **Best for**: Deep, from-scratch assembly/x86-64/ELF/PE fundamentals for readers who need textbook-depth explanation before hands-on crackme work.

### challenges.re
- **URL**: https://challenges.re/
- **Covers**: RE4B's companion hands-on exercise site — practical assembly-reading and reversing drills.
- **Structure**: 87 total challenges across 3 levels (Level 1: 62 basic, Level 2: 12 intermediate, Level 3: 3 advanced — author notes boundaries are "blurred"). Presented as raw assembly listings or executables spanning x86, x64, MIPS, ARM, ARM64, plus CLR (.NET) and JVM (Java) bytecode; OS coverage includes Windows, Linux, Mac OS X, and Raspberry Pi Linux. Categories: amateur cryptography (5), crackme/keygenme (2), data structures, stack manipulation/patching. Standard task: (1) describe the function in one sentence, (2) rewrite it in C/C++.
- **Best for**: Drilling exactly what RE4B teaches — reading raw disassembly and reconstructing source-level logic — across a wide spread of architectures/ABIs.

---

## Practical Malware-Analysis Workshops

### Malware Unicorn RE101
- **URL**: https://malwareunicorn.org/workshops/re101.html
- **Covers**: Hands-on introductory Windows malware-analysis workshop teaching the standard triage → static → dynamic analysis pipeline on real (but curated/safe) sample binaries.
- **Structure**: Foundational concepts (x86/IA-32 assembly, PE format, memory/registers/control flow, malware classes, common evasion) then 3 modules: **Triage** (hashing, string extraction, automated sandboxing), **Static Analysis** (disassembly, function tracing, API pattern recognition via IDA Free), **Dynamic Analysis** (runtime behavior via x64dbg/x32dbg). Tooling: IDA Free, x64dbg/x32dbg, PE Bear, BinText, Sysinternals (procmon/procexp), HxD, Wireshark, InetSim. Ships two prebuilt VMs (Victim: Windows 10 ~23GB; Sniffer: Lubuntu 18.04 ~7GB). Requires 8GB RAM/40GB storage minimum.
- **Best for**: A team's very first structured malware-analysis exercise — establishes the triage/static/dynamic vocabulary and toolchain used in every later, harder workshop. Start here before RE102.

### Malware Unicorn RE102
- **URL**: https://malwareunicorn.org/workshops/re102.html
- **Covers**: Intermediate follow-on to RE101 — analyzing a real obfuscated/packed Windows malware sample (Delphi-based) with active anti-analysis defenses. Requires RE101 completion.
- **Structure**: (1) Triage & context (PE headers, imports, strings, VirusTotal), (2) Static analysis of Delphi app structure/control flow, (3) Encryption identification (recognizing RC4 in disassembly via large-buffer allocation + loop/XOR patterns), (4) Dynamic debugging to bypass evasion, (5) Unpacking via custom scripts. Defenses taught/defeated: anti-automation (foreground-window checks, sleep delays), anti-debugging (`OutputDebugString` detection), stack-based string obfuscation, VM/sandbox detection (registry artifacts, BIOS strings, driver files, physical drive enumeration), and a custom multi-layer packer (compression + RC4). Tools: IDA Free/Pro, x32dbg, HxD, CFF Explorer, Python 2.7, YASM/GoLink, Process Explorer.
- **Best for**: Moving from clean/simple samples (RE101) to realistic in-the-wild evasive malware with packing, anti-debug, and crypto obfuscation — **directly relevant to real Acme incident triage of unknown packed binaries** received by the SOC.

---

## Tool-Specific Tutorial

### Megabeets — A Journey into Radare2
- **URL**: https://www.megabeets.net/a-journey-into-radare-2-part-1/
- **Covers**: Practical, command-by-command radare2 tutorial written by a core radare2/Cutter maintainer. Confirmed: **2 parts exist** (no Part 3 published).
- **Structure**:
  - **Part 1 – Simple Crackme**: install/update r2 from git, CLI flags (`-A`, `-d`, `-a`, `-b`, `-c`), `rabin2 -I` binary triage, `aa`/`aaa` analysis, flags/flagspaces (`fs`, `f`), string listing (`iz`/`izz`), xrefs (`axt`, `@@`), seeking (`s`), `pdf` disassembly of `main`, Visual Mode (`V`)/Visual Graph Mode (`VV`), `rahash2` for rot13, `ood`/`dc` to debug-solve the crackme (target: `megabeets_0x1`, ELF32 x86, not stripped).
  - **Part 2 – Exploitation**: same binary family recompiled with NX enabled (`megabeets_0x2`) — buffer overflow via unchecked `scanf` copy into a stack buffer. Covers mitigation checking (`rabin2 -I` → nx/canary/pic/relro), De Bruijn pattern generation (`ragg2 -P`), offset discovery (`wopO`), `rarun2` profiles for stdin-driven exploitation, `il`/`ii` library/import enumeration, and building a ret2libc-style plan (leak `puts` real address → compute libc base → call `system("/bin/sh")`) to defeat NX+ASLR.
- **Best for**: The best available practical, copy-pasteable radare2 command reference for teams standardizing on r2/Cutter as a free IDA/Ghidra alternative — also doubles as a solid intro to Linux binary exploitation (stack overflow → NX/ASLR bypass), bridging directly into [exploit-development](../exploit-development/SKILL.md).

---

## Gamified Challenge Practice

### reversing.kr
- **URL**: http://reversing.kr/challenge.php *(note: the `www.` prefix fails TLS negotiation in this environment — use the bare domain)*
- **Covers**: Long-running (2012–present) Korean RE/crackme challenge site with a points-and-leaderboard format.
- **Structure**: 27 challenges, point values 100–280 (rough difficulty proxy), each with a live solve-count: Easy Crack (100, 8600 solves), Easy Keygen (100, 5644), Easy Unpack (100, 4420), Music Player (150), Replace (150), ImagePrc (120), Position (160), Direct3D FPS (140), Ransomware (120), Twist1 (190), Easy ELF (100), WindowsKernel (220), AutoHotkey1/2 (130), CSHOP (120), PEPassword (150), HateIntel (150), SimpleVM (240), x64 Lotto (140), CSHARP (160), Flash Encrypt (240), MetroApp (190), CRC1 (250)/CRC2 (280), Multiplicative (170), Adventure (250, only 86 solves — hardest), CustomShell (220).
- **Best for**: Gamified, incremental crackme practice across varied formats (native PE/ELF, .NET, AutoHotkey, Flash, kernel-mode, VM-based obfuscation) with a built-in difficulty signal (solve-count/points) — good for tracking individual team-member progress.

### flaws.cloud
- **URL**: http://flaws.cloud/
- **Covers**: An AWS-misconfiguration CTF by Scott Piper (Summit Route) — explicitly **not** classic memory-corruption RE; teaches AWS-specific mistakes (no SQLi/XSS/buffer overflows) via sequential subdomain levels with an optional hint chain, each level designed to teach how to avoid the previous level's mistake.
- **Structure**: **Level 1 confirmed live** — "buckets of fun," find the first sub-domain; Hint 1 walks through identifying that `flaws.cloud` is S3-hosted via `dig`/`nslookup` exploiting the bucket-name-must-match-domain-name S3 quirk. **Levels 2+ are NOT independently confirmed live** — their subdomains (e.g. `level2.flaws.cloud`) return NXDOMAIN against public resolvers, suggesting that infrastructure has been decommissioned even though the landing page and Level 1 remain up. Widely-published third-party write-ups describe further levels (public bucket listing/web hosting, EC2 instance-metadata credential theft via SSRF, backup-bucket discovery, public EBS snapshots) but treat those as secondhand, not confirmed.
- **Best for**: Cloud-security skill-building on S3/IAM/EC2-metadata misconfiguration classes — **directly relevant given this tenant's own tracked open risk of public blob/storage access** (see `azure-security-operations`) — though only Level 1 is currently verifiable as live.

---

## Conference Archives & Community

### recon.cx (REcon)
- **URL**: https://recon.cx/
- **Covers**: REcon, the "Premier Reverse Engineering Conference" — single-track RE/advanced-exploitation conference held annually in Montreal since 2005 (2025 was its 20th anniversary).
- **Structure**: Dedicated archives page (`/2026/en/archive.html`) with three parallel archives:
  - **Conference websites**: 2025, 2024, 2023, 2022, 2019, 2018, 2017, 2016, 2015, 2014, 2013, 2012, 2011, 2010, 2008, 2006, 2005 (gaps at 2007/2009/2020-2021, likely COVID-era hiatus)
  - **Speaker slides**: 2025, 2024, 2023, 2022, 2017 (+ separate "RECON BRX 2017" Brussels edition), 2016, 2015, 2014, 2010, 2008, 2006, 2005
  - **Videos**: official YouTube channel for recent years, plus per-year archives back through 2013 (2005/2006/2008/2011 via archive.org)
  - Format: 3-day single-track conference + up to 4 days of paid technical training (2025 topics: fuzzing Windows userland apps, Rust for cybersecurity, reversing Rust/Go binaries, Windows internals for reverse engineers).
- **Best for**: The deepest available public archive of advanced RE/exploitation conference talks (slides + video) spanning two decades — a source for specific historical vulnerability-class or toolchain deep-dives, not a beginner resource.

### 0x00sec.org
- **URL**: https://0x00sec.org/ (forum at https://forum.0x00sec.org/)
- **Covers**: Main domain is now a blog of "Spotlight" articles (recent topics: supply-chain/LLM-profiling risks, copying code to read-only memory without `mprotect`, emulating Kimsuky's LNK-based initial access, a "Hacking C++" series on defeating CFI). Actual community discussion happens on the separate Discourse forum.
- **Structure**: Live forum categories: **General** (56 topics), **Spotlight Discussion** (3), **Offensive Security** (33), **Defensive Security** (3), **Web Security** (5), **Programming** (7), **Malware** (13). A pinned "Tech Resource Wiki" organizes recommended reading: Fundamentals (e.g. *The Linux Command Line*), Binary Exploitation (*Hacking: The Art of Exploitation* 2nd ed., *The Shellcoder's Handbook*, *Gray Hat Hacking* 6th ed.), and Programming/Development. Common tags: `reverse-engineering`, `redteam`, `vulnerability`, `challenge`, `crypto`, `malware`.
- **Best for**: Community Q&A and recent write-ups rather than structured curriculum — content quality is **poster-dependent**, per the original source description. Treat as a discussion/leads source, verify anything before acting on it, don't cite it as authoritative on its own.

---

## Dead / Unreachable Resources (flagged, not silently dropped)

| Resource | Status | Note |
|---|---|---|
| **LiveOverflow Binary Hacking index** (`liveoverflow.com/binary_hacking/index.html`) | Dead — Cloudflare 523 (origin unreachable) on the legacy `old.liveoverflow.com` subdomain | The "35 no bullshit binary videos" index appears permanently retired. The *current* liveoverflow.com (same author, live) is now organized by topic tiles instead: Game Hacking – Pwn Adventure 3 (11 videos), Capture The Flag (3), Web Hacking (3), Exploit Walkthrough (2), Memory Corruption (2), Browser Exploitation/WebKit JSObject internals (9), Reverse Engineering (1), and a 7-part Sudo "Baron Samedit" (CVE-2021-3156) walkthrough series. Redirect the team to liveoverflow.com's current topic pages and the LiveOverflow YouTube channel directly. |
| **Shellstorm** (`shellstorm.org`) | Dead — serves only the default nginx welcome page, no application content | Domain is parked/decommissioned. Historically hosted Jonathan Salwan's shellcode database and RE blog; not reachable at this URL today. If the historical shellcode database is needed, it would have to be located via archive.org or Salwan's current site. |

---

## Ethical & Legal Considerations

Same posture as [zero-day-research](../zero-day-research/SKILL.md#ethical--legal-considerations) and [exploit-development](../exploit-development/SKILL.md#ethical--legal-considerations):
- Only reverse-engineer binaries you own, that a course/CTF explicitly provides (Malware Unicorn's VM images, reversing.kr/challenges.re targets, flaws.cloud's own infrastructure), or that arrived as a real incoming threat this SOC is authorized to analyze (malware samples, suspected 0-day artifacts).
- These resources exist so this SOC can **understand and reverse-engineer real incoming malware/exploitation attempts** — not to develop offensive capability against third parties.
- Handle real malware samples per standard containment practice: isolated/sandboxed analysis VMs (per Malware Unicorn's own VM-based workshop design), never on production or internet-connected hosts, no live network access unless deliberately using an isolated fake-internet tool like InetSim.

## Related Skills

- **[exploit-development](../exploit-development/SKILL.md)** — binary exploitation courses and technique reference (sibling skill, same source ingestion)
- **[zero-day-research](../zero-day-research/SKILL.md)** — vulnerability-research methodology, fuzzing frameworks, Ghidra automation, kernel exploitation
