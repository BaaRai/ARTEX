#!/usr/bin/env python3
"""Post-process an exported OVF 1.0 OVA into a Universal Cross-OS OVA compatible with:
  - VirtualBox (Windows, macOS, Linux)
  - VMware Workstation / Player / Fusion / ESXi (OVF 1.0 + vmx/EFI metadata)
  - Proxmox VE & QEMU/UTM (clean OVF 1.0 + streamOptimized VMDK + SHA-256 manifest)

Fixes common VirtualBox export hazards:
  - Removes Windows-only AudioAdapter driver="WAS" (makes audio host-agnostic across Windows/macOS/Linux)
  - Ensures explicit VMSVGA Display with >= 64 MB VRAM and 3D acceleration off (prevents VM black screens)
  - Ensures USBTablet pointing and Bidirectional clipboard
  - Ensures Hyper-V NEM safe CPU count (never defaults to 2 vCPUs)
  - Ensures VMware EFI firmware hint (<vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi"/>)
  - Removes spaces/parentheses from VMDK filenames for strict ESXi/VMware/Proxmox OVF parsers
  - Recomputes the SHA-256 .mf manifest and writes tar members in strict OVF order (.ovf, .mf, .vmdk)
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import sys
import tarfile
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def patch_ovf_xml(ovf_text: str, old_vmdk: str, new_vmdk: str,
                  ram_mb: int = 2048, cpus: int = 1, vram_mb: int = 64, efi: bool = True) -> str:
    text = ovf_text

    # 1. Ensure vmw namespace on Envelope if EFI hint is added
    if efi and 'xmlns:vmw=' not in text:
        text = text.replace(
            'xmlns:vbox="http://www.virtualbox.org/ovf/machine"',
            'xmlns:vbox="http://www.virtualbox.org/ovf/machine" xmlns:vmw="http://www.vmware.com/schema/ovf"',
            1,
        )

    # 2. Rename VMDK reference cleanly (no spaces or parentheses)
    if old_vmdk != new_vmdk:
        text = text.replace(f'ovf:href="{old_vmdk}"', f'ovf:href="{new_vmdk}"')

    # 3. Guarantee CPU & RAM values in OVF VirtualHardwareSection and vbox:Machine
    text = re.sub(
        r'(<rasd:ResourceType>3</rasd:ResourceType>\s*<rasd:VirtualQuantity>)\d+(</rasd:VirtualQuantity>)',
        rf'\g<1>{cpus}\g<2>',
        text,
    )
    text = re.sub(
        r'(<rasd:Caption>)\d+ virtual CPUs?(</rasd:Caption>)',
        rf'\g<1>{cpus} virtual CPU{"s" if cpus != 1 else ""}\g<2>',
        text,
    )
    text = re.sub(
        r'(<rasd:ResourceType>4</rasd:ResourceType>\s*<rasd:VirtualQuantity>)\d+(</rasd:VirtualQuantity>)',
        rf'\g<1>{ram_mb}\g<2>',
        text,
    )
    text = re.sub(
        r'(<rasd:Caption>)\d+ MB of memory(</rasd:Caption>)',
        rf'\g<1>{ram_mb} MB of memory\g<2>',
        text,
    )
    text = re.sub(r'<Memory RAMSize="\d+"\s*/>', f'<Memory RAMSize="{ram_mb}"/>', text)
    text = re.sub(r'<CPU count="\d+"', f'<CPU count="{cpus}"', text)
    text = re.sub(r'<CPU\s*/>', f'<CPU count="{cpus}"/>', text)

    # 4. Make VirtualBox audio driver host-agnostic and ensure audio output is enabled across Windows/macOS/Linux
    text = re.sub(r'(<AudioAdapter\b[^>]*?)\s+driver="[^"]*"', r'\1 driver="Default"', text)
    if '<AudioAdapter ' in text and 'driver=' not in text:
        text = re.sub(r'(<AudioAdapter\b[^>]*?)(/>)', r'\1 driver="Default"\2', text)
    if '<AudioAdapter ' in text and 'enabledOut=' not in text:
        text = re.sub(r'(<AudioAdapter\b[^>]*?)(/>)', r'\1 enabledOut="true"\2', text)
    text = re.sub(
        r'(<Item>\s*<rasd:AutomaticAllocation>)false(</rasd:AutomaticAllocation>(?:(?!</Item>).)*?<rasd:ResourceType>35</rasd:ResourceType>)',
        r'\g<1>true\g<2>',
        text,
        flags=re.DOTALL,
    )

    # 5. Ensure Display VMSVGA + VRAMSize >= vram_mb + accelerate3d off inside <Hardware>
    if '<Display ' in text:
        text = re.sub(
            r'<Display\b[^/]*/>',
            f'<Display controller="VMSVGA" VRAMSize="{vram_mb}"/>',
            text,
        )
    else:
        text = text.replace(
            '<Hardware>',
            f'<Hardware>\n        <Display controller="VMSVGA" VRAMSize="{vram_mb}"/>',
            1,
        )

    # 6. Ensure USBTablet HID & Bidirectional Clipboard in <Hardware>
    if '<HID ' not in text:
        text = text.replace(
            '<Hardware>',
            '<Hardware>\n        <HID Pointing="USBTablet"/>',
            1,
        )
    text = re.sub(r'<Clipboard\s*/>', '<Clipboard mode="Bidirectional"/>', text)

    # 7. Add VMware EFI hint inside VirtualHardwareSection (ovf:required="false" so VirtualBox ignores cleanly)
    if efi and 'vmw:key="firmware"' not in text:
        text = text.replace(
            '</VirtualHardwareSection>',
            '      <vmw:Config ovf:required="false" vmw:key="firmware" vmw:value="efi"/>\n    </VirtualHardwareSection>',
            1,
        )

    # Validate well-formed XML
    ET.fromstring(text)
    return text


def repack_universal_ova(in_ova: Path, out_ova: Path,
                         ram_mb: int = 2048, cpus: int = 1, vram_mb: int = 64, efi: bool = True) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="sx-ova-ovf10-"))
    try:
        with tarfile.open(in_ova, "r") as tf:
            members = tf.getmembers()
            tf.extractall(tmp)

        ovf_files = [tmp / m.name for m in members if m.name.endswith(".ovf")]
        vmdk_files = [tmp / m.name for m in members if m.name.endswith(".vmdk")]
        if len(ovf_files) != 1 or len(vmdk_files) != 1:
            raise RuntimeError(f"Expected 1 .ovf and 1 .vmdk in {in_ova}, found {ovf_files} and {vmdk_files}")

        ovf_path = ovf_files[0]
        vmdk_path = vmdk_files[0]
        base = "Spectranox-Security-OS-1.0"
        new_ovf_name = f"{base}.ovf"
        new_vmdk_name = f"{base}-disk001.vmdk"
        new_mf_name = f"{base}.mf"

        ovf_text = ovf_path.read_text(encoding="utf-8")
        if 'ovf:version="1.0"' not in ovf_text:
            raise RuntimeError("Input OVA is not OVF 1.0 (export VirtualBox VM with --ovf10 first).")

        patched = patch_ovf_xml(
            ovf_text,
            old_vmdk=vmdk_path.name,
            new_vmdk=new_vmdk_name,
            ram_mb=ram_mb,
            cpus=cpus,
            vram_mb=vram_mb,
            efi=efi,
        )

        stage = tmp / "stage"
        stage.mkdir()
        out_ovf = stage / new_ovf_name
        out_vmdk = stage / new_vmdk_name
        out_mf = stage / new_mf_name

        out_ovf.write_text(patched, encoding="utf-8", newline="\n")
        shutil.move(str(vmdk_path), str(out_vmdk))

        ovf_sha = sha256_file(out_ovf)
        vmdk_sha = sha256_file(out_vmdk)
        out_mf.write_text(
            f"SHA256({new_ovf_name})= {ovf_sha}\n"
            f"SHA256({new_vmdk_name})= {vmdk_sha}\n",
            encoding="utf-8",
            newline="\n",
        )

        out_ova.parent.mkdir(parents=True, exist_ok=True)
        tmp_ova = out_ova.with_suffix(".ova.tmp")
        # OVF 1.0 spec section 5.1: .ovf MUST be the first file in the tar archive.
        # GNU_FORMAT supports >8 GiB VMDK files via standard base-256 size headers without PAX extensions.
        with tarfile.open(tmp_ova, "w", format=tarfile.GNU_FORMAT) as tf:
            tf.add(out_ovf, arcname=new_ovf_name)
            tf.add(out_mf, arcname=new_mf_name)
            tf.add(out_vmdk, arcname=new_vmdk_name)
        os.replace(tmp_ova, out_ova)
        print(f"[ova-ovf10] Wrote universal OVF 1.0 OVA: {out_ova}")
        print(f"            OVF SHA256 : {ovf_sha}")
        print(f"            VMDK SHA256: {vmdk_sha}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: patch-ova-ovf10.py IN.ova OUT.ova [RAM_MB] [CPUS] [VRAM_MB]", file=sys.stderr)
        return 2
    in_ova = Path(argv[1])
    out_ova = Path(argv[2])
    ram_mb = int(argv[3]) if len(argv) > 3 else 2048
    cpus = int(argv[4]) if len(argv) > 4 else 1
    vram_mb = int(argv[5]) if len(argv) > 5 else 64
    repack_universal_ova(in_ova, out_ova, ram_mb=ram_mb, cpus=cpus, vram_mb=vram_mb, efi=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
