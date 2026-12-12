---
name: zero-day-research
description: Invoke this skill when a task is 0-day/unknown-vulnerability research on an authorized target — attack-surface analysis, fuzzing (AFL++, LibFuzzer, Syzkaller), manual code auditing for memory-corruption/logic/injection/crypto bugs, exploit-primitive development (ROP, shellcode, heap exploitation), mitigation bypass, and responsible-disclosure coordination. Most of the fuzzing/exploit-primitive tooling here is apt/pip-fetchable and genuinely runs in ARTEX's own Debian container; the Ghidra/Microsoft-security-stack integration described below belongs to a different machine — see the reality check.
trigger: zero-day, 0-day, vulnerability research, exploit development, fuzzing, afl, libfuzzer, exploit primitives, rop chains, shellcode, vulnerability discovery, cve research, exploit writing, buffer overflow, heap exploitation, use after free
---

# Zero-Day Vulnerability Research

## Reality check: what actually runs in ARTEX vs. what's reference-only

The fuzzing and exploit-primitive sections below (AFL++, LibFuzzer, Syzkaller, pwntools, Ropper,
`grep`-based code auditing) are ordinary Linux CLI tooling — apt/pip-fetchable, not pre-staged, and
genuinely runnable headless in ARTEX's own Debian container. Drop the `wsl` prefix shown in some
commands below — that's a Windows-Subsystem-for-Linux artifact copied from a different machine's
setup; ARTEX's container *is* already Linux, so these run with a plain `apt-get install
afl++`/`clang`/etc., no `wsl` wrapper needed. GDB, WinDbg, and Frida are listed further down as
dynamic-analysis tools: GDB is apt-installable and runs here; **WinDbg is Windows-only and Frida
needs an attached target process/device** — neither is something ARTEX's own container drives
standalone. The "Ghidra Vulnerability Analysis" and "Integration with Microsoft Security Stack"
sections below describe tooling and credentials that belong to Acme's separate Engineer (SOC)
workstation, not ARTEX — see the notes in each section.

## Core Methodology

### 1. Target Selection & Reconnaissance
- **Attack Surface Analysis**: Identify externally accessible services, file parsers, network protocols
- **Technology Stack**: Determine languages, frameworks, dependencies, third-party libraries
- **Historical Vulnerabilities**: Research past CVEs for patterns and recurring weaknesses
- **Patch Analysis**: Diff security patches to understand vulnerability classes

### 2. Fuzzing & Automated Discovery

#### AFL++ (American Fuzzy Lop)
```bash
# Install AFL++ (fetchable, not pre-staged in ARTEX's image)
apt-get install -y afl++

# Compile target with instrumentation
afl-gcc -o target target.c

# Create seed corpus
mkdir input
echo "sample input" > input/seed1.txt

# Start fuzzing
afl-fuzz -i input -o output -m none -- ./target @@
```

#### LibFuzzer (LLVM-based)
```bash
# Compile with sanitizers (needs clang — fetchable: apt-get install -y clang)
clang++ -g -O1 -fsanitize=fuzzer,address -o fuzz_target fuzz_target.cpp

# Run fuzzer
./fuzz_target -max_total_time=3600
```

#### Syzkaller (Linux Kernel Fuzzing)
```bash
# Clone and build syzkaller
git clone https://github.com/google/syzkaller
cd syzkaller
make

# Configure kernel fuzzing
./bin/syz-manager -config kernel.cfg
```

### 3. Manual Code Auditing

#### Static Analysis Patterns
```bash
# Search for dangerous functions in C/C++ code (ripgrep is pre-installed in ARTEX; plain grep works too)
rg -n "strcpy|sprintf|gets|scanf" ./source/

# Find SQL injection points in web apps
rg -n "query.*\\\$_GET|query.*\\\$_POST" ./webapp/

# Identify XML external entity vulnerabilities
rg -n "DOMDocument|simplexml_load" ./php/
```

#### Common Vulnerability Classes
- **Memory Corruption**: Buffer overflows, heap overflows, use-after-free, double-free
- **Logic Flaws**: Authentication bypass, authorization bypass, race conditions
- **Injection**: SQL, command, LDAP, XPath, XXE, SSTI
- **Cryptographic**: Weak algorithms, improper key management, padding oracle

### 4. Exploit Development

#### Exploit Primitives
```python
# ROP chain generation with pwntools
from pwn import *

binary = ELF('./target')
rop = ROP(binary)

# Build ROP chain
rop.call('system', ['/bin/sh'])
payload = b'A' * 64 + rop.chain()
```

#### Shellcode Development
```python
# Linux x64 execve shellcode
shellcode = asm(shellcraft.amd64.linux.sh())

# Windows x64 calc.exe shellcode (msfvenom)
# msfvenom -p windows/x64/exec CMD=calc.exe -f python
```

#### Heap Exploitation
```c
// Use-after-free pattern
void *ptr = malloc(128);
free(ptr);
// ... attacker controls reallocation ...
*(int *)ptr = 0x41414141; // Write to freed memory
```

### 5. Ghidra Vulnerability Analysis

Use the **[ghidra](../ghidra/SKILL.md)** skill for ARTEX's self-hosted Ghidra sidecar (decompile,
rank attack surface, extract strings/imports — headless, no GUI here) and
[patch-diff](../patch-diff/SKILL.md) for ARTEX's actual patch-diffing capability. The
Java/`.bat` snippets below are the *technique* (a Ghidra script that flags unsafe functions,
headless binary diffing) — if Ghidra gets fetched into the container for a task, the batch-file
invocation becomes `support/analyzeHeadless` (a shell script, no `.bat`, no `C:\projects`-style
Windows path).

#### Automated Vulnerability Scanning
```java
// Ghidra script: Find buffer overflow candidates
import ghidra.program.model.listing.*;

FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
for (Function func : functions) {
    // Look for strcpy, sprintf without bounds checking
    if (func.getName().contains("strcpy") || func.getName().contains("sprintf")) {
        println("Potential unsafe function: " + func.getName() + " @ " + func.getEntryPoint());
    }
}
```

#### Binary Diffing for Patch Analysis
```bash
# Compare pre-patch and post-patch binaries (Linux headless invocation)
./ghidra_11.*/support/analyzeHeadless /tmp/ghidra-project BinaryDiff \
    -import vulnerable.exe -postScript BinDiff.java \
    -scriptPath ./ghidra_scripts
```

## Advanced Techniques

### Bypassing Modern Mitigations

#### DEP/NX Bypass (ROP)
```python
# ROP chain to call VirtualProtect (Windows)
from ropper import RopperService

rs = RopperService()
rs.addFile('target.exe')
rs.loadGadgetsFor()

# Find gadgets: pop rdi; ret
gadgets = rs.search(search='pop rdi')
```

#### ASLR Bypass (Information Leak)
```python
# Leak stack/heap addresses via format string
payload = b'%p ' * 20  # Leak 20 stack values
```

#### CFI/CET Bypass
- **Indirect call validation**: Find gadgets within valid call targets
- **Shadow stack bypass**: Exploit race conditions or hardware bugs

### Kernel Exploitation

#### Linux Kernel Module
```c
// Kernel use-after-free exploit skeleton
struct vulnerable_obj *obj = kmalloc(sizeof(*obj), GFP_KERNEL);
kfree(obj);
// Spray heap with controlled data
for (int i = 0; i < 1000; i++) {
    spray_heap();
}
// Trigger use-after-free
trigger_uaf(obj);
```

#### Windows Driver Exploitation
```c
// IOCTL handler vulnerability
NTSTATUS DriverIoControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PVOID userBuffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG bufferLength = IoGetCurrentIrpStackLocation(Irp)->Parameters.DeviceIoControl.InputBufferLength;
    
    // Missing size validation - heap overflow
    memcpy(kernelBuffer, userBuffer, bufferLength);
}
```

## Responsible Disclosure

### Disclosure Timeline (Standard)
1. **Day 0**: Report vulnerability to vendor via security@vendor.com
2. **Day 7**: Vendor acknowledges receipt
3. **Day 30**: Vendor provides initial assessment
4. **Day 90**: Vendor releases patch or requests extension
5. **Day 90+**: Public disclosure (with or without patch)

### Disclosure Platforms
- **MITRE CVE**: Request CVE ID via https://cveform.mitre.org/
- **CERT/CC**: Coordinated disclosure via https://www.kb.cert.org/vuls/report/
- **HackerOne**: Managed disclosure program
- **Google Project Zero**: 90-day public disclosure policy

### Report Template
```markdown
## Vulnerability Report

**Product**: [Vendor Product Name]
**Version**: [Affected versions]
**Vulnerability Type**: [CWE-XXX - Buffer Overflow]
**Severity**: [Critical/High/Medium/Low]

### Summary
Brief description of the vulnerability.

### Impact
What an attacker can achieve (RCE, privilege escalation, information disclosure).

### Reproduction Steps
1. Step-by-step instructions
2. Include minimal PoC code
3. Specify environment requirements

### Proof of Concept
```code
// Minimal exploit demonstrating vulnerability
```

### Suggested Remediation
How to fix the vulnerability (input validation, bounds checking, etc.).

### Timeline
- Discovery Date: YYYY-MM-DD
- Vendor Notification: YYYY-MM-DD
- Vendor Response: YYYY-MM-DD
```

## Tools & Frameworks

### Binary Analysis
- **Ghidra**: NSA reverse engineering platform — not pre-installed in ARTEX; headless analyzer is fetchable (JDK + release tarball), GUI mode is not usable in this container
- **IDA Pro**: Commercial disassembler and decompiler — licensed, not available to ARTEX
- **Binary Ninja**: Modern reverse engineering platform — licensed, not available to ARTEX
- **radare2**: Open-source reverse engineering framework — apt-installable, genuinely runs headless in ARTEX's container

### Fuzzing Frameworks
- **AFL++**: Coverage-guided fuzzing
- **LibFuzzer**: LLVM in-process fuzzer
- **Honggfuzz**: Security-oriented fuzzer
- **Boofuzz**: Network protocol fuzzing

### Exploit Development
- **pwntools**: Python CTF framework and exploit dev library
- **Metasploit Framework**: Exploit development and testing
- **ROPgadget**: ROP chain generation
- **Ropper**: Advanced ROP gadget finder

### Dynamic Analysis
- **GDB + GEF**: Enhanced debugger for exploit dev
- **WinDbg**: Windows kernel debugging
- **Frida**: Dynamic instrumentation toolkit
- **Pin**: Intel dynamic binary instrumentation

### Sanitizers
- **AddressSanitizer (ASan)**: Memory error detector
- **MemorySanitizer (MSan)**: Uninitialized memory detector
- **ThreadSanitizer (TSan)**: Data race detector
- **UndefinedBehaviorSanitizer (UBSan)**: Undefined behavior detector

## Reporting a real finding (not an ARTEX capability)

If this skill's methodology turns up a genuine 0-day or active-exploitation indicator against a
Acme-owned target, **ARTEX itself has no Defender for Endpoint or Sentinel credentials and no
PowerShell/.NET runtime to call them with.** Submitting an indicator to Defender for Endpoint or
hunting for it in Sentinel is Acme's separate Engineer (SOC) workspace's job — it already has its
own Graph/ARM app registration, `SecureCredentialManager` credential vault, and the `defender-api`
equivalent skill there. Hand the finding (hash, affected host, CVE if assigned) to the operator for
that pipeline; don't fabricate or attempt the PowerShell calls this section used to show here.

## Ethical & Legal Considerations

- **Authorization**: Only test systems you own or have explicit written permission to test
- **Bug Bounty Scope**: Respect program scope and rules of engagement
- **Disclosure Ethics**: Follow responsible disclosure timelines
- **Exploit Sales**: Never sell exploits to malicious actors or oppressive regimes
- **CFAA Compliance**: U.S. Computer Fraud and Abuse Act restrictions
- **DMCA Exemptions**: Security research exemptions under Section 1201(j)

## Related Skills

- **[exploit-development](../exploit-development/SKILL.md)** - Curated learning path for the exploit-primitive techniques used above (companion skill, read together rather than duplicating)
- **[reverse-engineering](../reverse-engineering/SKILL.md)** - RE methodology/tools and curated reading list underlying the manual-auditing and Ghidra-script work above
- **[patch-diff](../patch-diff/SKILL.md)** - ARTEX's actual binary patch-diffing capability (N-day recovery), the real counterpart to this skill's "Binary Diffing for Patch Analysis" example
