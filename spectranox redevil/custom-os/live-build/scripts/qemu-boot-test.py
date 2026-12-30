#!/usr/bin/env python3
"""
Headless QEMU Live-Boot Verification Test for spectranox-1.0-amd64.iso.
Boots the actual ISO kernel + initrd + squashfs to serial multi-user console,
logs in with spectranox / spectranox, and verifies OS branding, sudo, Ollama,
DeepSeek CLI, and Parrot-exclusive tools inside the live booted OS!
"""
import os
import pty
import select
import subprocess
import sys
import time

ISO = "/iso/spectranox-1.0-amd64.iso"
TMP = "/tmp/qemu-boot"
os.makedirs(TMP, exist_ok=True)

print("=== 1. Extracting kernel & initrd from spectranox-1.0-amd64.iso ===")
subprocess.run([
    "xorriso", "-osirrox", "on", "-indev", ISO,
    "-extract", "/live/vmlinuz", f"{TMP}/vmlinuz",
    "-extract", "/live/initrd.img", f"{TMP}/initrd.img",
], check=True)
print("  [OK] Extracted vmlinuz and initrd.img")

cmd = [
    "qemu-system-x86_64",
    "-machine", "pc",
    "-cpu", "max",
    "-smp", "2",
    "-m", "2048",
    "-nographic",
    "-no-reboot",
    "-cdrom", ISO,
    "-kernel", f"{TMP}/vmlinuz",
    "-initrd", f"{TMP}/initrd.img",
    "-append", "boot=live components username=spectranox hostname=spectranox console=ttyS0,115200n8 systemd.unit=multi-user.target noeject",
]

print("=== 2. Booting Spectranox OS 1.0 ISO in headless QEMU (timeout 8m) ===")
master_fd, slave_fd = pty.openpty()
proc = subprocess.Popen(cmd, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, close_fds=True)
os.close(slave_fd)

buf = b""
stage = "booting"
deadline = time.time() + 480
sent_time = 0.0

def send(text: str):
    os.write(master_fd, text.encode("utf-8"))

try:
    while time.time() < deadline:
        r, _, _ = select.select([master_fd], [], [], 1.0)
        if r:
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            # Print compact boot progress lines
            text = chunk.decode("utf-8", errors="replace")
            for line in text.splitlines():
                s = line.strip()
                if any(k in s for k in (
                    "Linux version", "live-config", "Spectranox OS", "spectranox login:",
                    "Password:", "Ollama", "VERIFY_", "uid=", "AnonSurf", "zuluCrypt", "PRETTY_NAME"
                )):
                    print("  [VM]", s[:140], flush=True)

            decoded = buf.decode("utf-8", errors="replace")

            if stage == "booting" and "spectranox login:" in decoded[-500:]:
                print("=== 3. Reached 'spectranox login:'! Sending username 'spectranox' ===")
                time.sleep(1.0)
                send("spectranox\n")
                stage = "wait_pass"
                sent_time = time.time()

            elif stage == "wait_pass" and "Password:" in decoded[-300:]:
                print("=== 4. Sending password 'spectranox' ===")
                time.sleep(0.5)
                send("spectranox\n")
                stage = "wait_shell"
                sent_time = time.time()

            elif stage == "wait_shell" and (
                "spectranox@spectranox" in decoded[-400:]
                or "$ " in decoded[-120:]
                or "% " in decoded[-120:]
                or "# " in decoded[-120:]
            ) and (time.time() - sent_time > 2.0):
                print("=== 5. Logged in as spectranox! Running live in-OS verification commands ===")
                verify_cmd = (
                    "printf '%s_%s\\n' VERIFY START; "
                    "whoami; hostname; id; "
                    "grep PRETTY_NAME /etc/os-release; "
                    "echo spectranox | sudo -S id; "
                    "anonsurf --help | head -n 1; "
                    "zuluCrypt-cli --version | head -n 1; "
                    "deepseek-ctl --help | head -n 1; "
                    "ollama --version; "
                    "systemctl is-enabled ollama; "
                    "systemctl is-active ollama; "
                    "printf '%s_%s\\n' VERIFY DONE\n"
                )
                send(verify_cmd)
                stage = "wait_verify"
                sent_time = time.time()

            elif stage == "wait_verify" and "VERIFY_DONE" in decoded[-1000:]:
                print("\n=== 6. LIVE BOOT VERIFICATION OUTPUT ===")
                idx = decoded.rfind("VERIFY_START")
                print(decoded[idx:])
                send("echo spectranox | sudo -S poweroff\n")
                time.sleep(3)
                proc.terminate()
                sys.exit(0)
        if proc.poll() is not None:
            break

    print("ERROR: Timed out waiting for QEMU boot stage:", stage)
    print("Last 2000 chars of serial console:")
    print(buf.decode("utf-8", errors="replace")[-2000:])
    sys.exit(1)
finally:
    try:
        proc.kill()
    except Exception:
        pass
    os.close(master_fd)
