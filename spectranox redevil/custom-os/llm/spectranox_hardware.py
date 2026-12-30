#!/usr/bin/env python3
"""Spectranox OS hardware detection and AI model-size recommendation.

This module answers one question: which local AI model size can this machine run, and where
(graphics card or processor)? It reads the processor, memory, graphics adapters, virtual machine
kind, free storage and the Ollama memory cap, then compares them with the tier table that the
caller passes in.

Rules of this module:
- Standard library only. It does not import any other Spectranox module: callers pass the tier
  table and the edition limit (max_tier) in.
- No network. Everything read from the system goes through an injectable `runner` (programs) and
  `readers` (files), so tests run on pure fixtures.
- detect() never raises. Anything that cannot be read degrades to the documented empty value and
  a plain sentence in `notes`.

Memory figures are MiB throughout (the kernel's kB / 1024, nvidia-smi's MiB, the tier table's MB).
Sentences show them in GB (MiB / 1024) with one decimal.
"""
from __future__ import annotations

import os
import platform
import re
import shlex
import shutil
import subprocess

MIB = 1024 * 1024
DESKTOP_RESERVE_MB = 2500          # memory kept for the desktop when a model runs on the processor
RUN_TIMEOUT = 10                   # seconds for each helper program

NVIDIA_SMI_ARGV = ["nvidia-smi", "--query-gpu=name,memory.total,memory.free",
                   "--format=csv,noheader,nounits"]
LSPCI_ARGV = ["lspci", "-mm", "-nn"]

DRM_DIR = "/sys/class/drm"
PCI_DEVICES_DIR = "/sys/bus/pci/devices"
DMI_DIR = "/sys/class/dmi/id"
OLLAMA_UNIT = "/etc/systemd/system/ollama.service"
OLLAMA_DROPIN_DIR = "/etc/systemd/system/ollama.service.d"
ROCM_DIRS = ("/usr/lib/ollama/rocm", "/usr/local/lib/ollama/rocm")
PERSISTENCE_DIRS = ("/run/live/persistence", "/lib/live/mount/persistence")
DEFAULT_MODELS_DIR = "/var/lib/ollama/.ollama/models"   # where this OS keeps the engine's models (HOME of ollama.service)
RAM_FILESYSTEMS = ("tmpfs", "ramfs")

VENDOR_IDS = {
    "10de": "nvidia",
    "1002": "amd",
    "8086": "intel",
    "80ee": "vm",   # VirtualBox
    "15ad": "vm",   # VMware
    "1af4": "vm",   # virtio
    "1234": "vm",   # QEMU / Bochs standard VGA
    "1b36": "vm",   # QXL
    "1414": "vm",   # Hyper-V
    "1ab8": "vm",   # Parallels
}
VENDOR_SHORT = {"10de": "NVIDIA", "1002": "AMD", "8086": "Intel"}
VM_ADAPTER_NAMES = {
    "80ee": "VirtualBox graphics adapter",
    "15ad": "VMware SVGA adapter",
    "1af4": "Virtio GPU",
    "1234": "QEMU standard VGA",
    "1b36": "QXL paravirtual graphics",
    "1414": "Hyper-V virtual graphics adapter",
    "1ab8": "Parallels display adapter",
}
VM_VENDOR_SHORT = {"80ee": "VirtualBox", "15ad": "VMware", "1af4": "Virtio", "1234": "QEMU",
                   "1b36": "QEMU", "1414": "Microsoft", "1ab8": "Parallels"}
VM_KIND_BY_ADAPTER = {"80ee": "virtualbox", "15ad": "vmware", "1af4": "kvm", "1234": "qemu",
                      "1b36": "qemu", "1414": "hyperv", "1ab8": "parallels"}

WHY_NVIDIA_NO_DRIVER = ("NVIDIA card found, but the NVIDIA driver is not installed, "
                        "so AI runs on the processor")
# These texts are shown in Settings (the "this device" card): everyday words, and no names of
# the programs the system uses for the check (docs/ERROR-MESSAGES.md).
WHY_NVIDIA_NO_SMI = ("The NVIDIA driver is loaded, but it did not report this card, "
                     "so AI runs on the processor")
WHY_AMD_NO_VRAM = ("AMD graphics found, but the size of its memory cannot be read, "
                   "so AI runs on the processor")
WHY_AMD_NO_ROCM = ("AMD card found, but this system cannot use AMD cards for AI yet, "
                   "so AI runs on the processor")
WHY_INTEL = "Intel integrated graphics share system memory, so AI runs on the processor"
WHY_VM = "No graphics card is passed through to this virtual machine, so AI runs on the processor"
WHY_OTHER = "This graphics adapter cannot be used for AI, so AI runs on the processor"


class _Notes(list):
    """The plain notes of one detection (a list of sentences). The fact behind a note (which
    file could not be read, how a tool ended) is not put into the note: it is handed to
    *on_detail*(code, text), which the caller sends to the root-only detail log."""

    def __init__(self, on_detail=None):
        super().__init__()
        self._on_detail = on_detail if callable(on_detail) else None

    def detail(self, code: str, text: str) -> None:
        if self._on_detail is not None:
            try:
                self._on_detail(code, text)
            except Exception:
                pass


def _exc_text(exc) -> str:
    """Kind and text of an exception, for the detail function only."""
    return f"{type(exc).__name__}: {exc}"


def _note(notes, sentence: str, code: str = "", detail: str = "") -> None:
    notes.append(sentence)
    if code and isinstance(notes, _Notes):
        notes.detail(code, detail)


# ---------------------------------------------------------------------------------------------
# Default system access (replaced by fixtures in tests)
# ---------------------------------------------------------------------------------------------

def _default_runner(argv, timeout):
    """Run a program and return (exit code, stdout). 127 when the program is not on PATH."""
    exe = shutil.which(argv[0])
    if not exe:
        return 127, ""
    try:
        proc = subprocess.run([exe] + list(argv[1:]), stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=timeout, text=True,
                              errors="replace", check=False)
        return proc.returncode, proc.stdout or ""
    except (OSError, subprocess.SubprocessError, ValueError):
        return 1, ""


def _fs_read(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except (OSError, ValueError):
        return None


def _fs_listdir(path):
    try:
        return sorted(os.listdir(path))
    except (OSError, ValueError):
        return []


def _fs_readlink(path):
    try:
        return os.readlink(path)
    except (OSError, ValueError):
        return None


def _fs_statvfs(path):
    """Return (free_mb, fstype) for the filesystem holding `path`, or None."""
    try:
        st = os.statvfs(path)
    except (OSError, ValueError):
        return None
    free_mb = int(st.f_bavail * st.f_frsize // MIB)
    fstype = ""
    best = -1
    real = os.path.realpath(path)
    mounts = _fs_read("/proc/mounts") or ""
    for line in mounts.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mnt = parts[1].replace("\\040", " ")
        if real == mnt or real.startswith(mnt.rstrip("/") + "/") or mnt == "/":
            if len(mnt) > best:
                best = len(mnt)
                fstype = parts[2]
    return free_mb, fstype


DEFAULT_READERS = {
    "read": _fs_read,
    "exists": os.path.exists,
    "listdir": _fs_listdir,
    "readlink": _fs_readlink,
    "statvfs": _fs_statvfs,
}

# Used for any key missing from an injected `readers` dict, so a partial fixture never falls
# through to the real filesystem.
_NULL_READERS = {
    "read": lambda path: None,
    "exists": lambda path: False,
    "listdir": lambda path: [],
    "readlink": lambda path: None,
    "statvfs": lambda path: None,
}


class _Sys:
    """Wraps the runner and readers so that no call can raise."""

    def __init__(self, runner, readers):
        self._runner = runner or _default_runner
        if readers is None:
            base = dict(DEFAULT_READERS)
        else:
            base = dict(_NULL_READERS)
            base.update(readers)
        self._r = base
        self._machine = base.get("machine") or platform.machine

    def _call(self, key, path, default):
        try:
            value = self._r[key](path)
        except Exception:   # a broken reader must not break detection
            return default
        return default if value is None else value

    def read(self, path):
        value = self._call("read", path, None)
        return value if isinstance(value, str) else None

    def exists(self, path):
        return bool(self._call("exists", path, False))

    def listdir(self, path):
        value = self._call("listdir", path, [])
        try:
            return [str(v) for v in value]
        except TypeError:
            return []

    def readlink(self, path):
        value = self._call("readlink", path, None)
        return value if isinstance(value, str) else None

    def statvfs(self, path):
        value = self._call("statvfs", path, None)
        try:
            free_mb, fstype = value
            return int(free_mb), str(fstype or "")
        except (TypeError, ValueError):
            return None

    def machine(self):
        try:
            return str(self._machine() or "")
        except Exception:
            return ""

    def run(self, argv, timeout=RUN_TIMEOUT):
        try:
            result = self._runner(list(argv), timeout)
            rc, out = result
            return int(rc), out if isinstance(out, str) else ""
        except Exception:
            return 1, ""


# ---------------------------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------------------------

def _gb(mb) -> str:
    """MiB as "N.N GB"."""
    return f"{float(mb or 0) / 1024:.1f} GB"


def _num(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _hex_id(text):
    """'0x10de\\n' -> '10de'; anything unreadable -> ''."""
    if not text:
        return ""
    value = text.strip().lower()
    if value.startswith("0x"):
        value = value[2:]
    return value if re.fullmatch(r"[0-9a-f]{4}", value) else ""


def _int_or_none(text):
    if text is None:
        return None
    try:
        return int(str(text).strip(), 0)
    except (TypeError, ValueError):
        return None


def _smi_mib(text):
    value = (text or "").strip()
    if value.lower().endswith("mib"):
        value = value[:-3].strip()
    try:
        number = float(value)
    except ValueError:
        return None   # "[N/A]", "[Not Supported]", empty
    return int(number) if number >= 0 else None


def _basename(path):
    return os.path.basename(path.rstrip("/")) if path else ""


# ---------------------------------------------------------------------------------------------
# Processor and memory
# ---------------------------------------------------------------------------------------------

def _detect_cpu(sys_, notes):
    cpu = {"model": "", "cores": 0, "threads": 0, "avx2": False, "arch": sys_.machine()}
    text = sys_.read("/proc/cpuinfo")
    if not text:
        _note(notes, "The processor could not be read.", "processor", "/proc/cpuinfo could not be read")
        return cpu
    threads = 0
    core_keys = set()
    cores_per_package = {}
    model = ""
    avx2 = False
    for block in re.split(r"\n\s*\n", text):
        fields = {}
        for line in block.splitlines():
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields[key.strip().lower()] = value.strip()
        if "processor" not in fields:
            continue
        threads += 1
        if not model:
            model = fields.get("model name") or fields.get("hardware") or fields.get("model") or ""
        flags = fields.get("flags") or fields.get("features") or ""
        if "avx2" in flags.split():
            avx2 = True
        package = fields.get("physical id", "0")
        if "core id" in fields:
            core_keys.add((package, fields["core id"]))
        if "cpu cores" in fields:
            cores_per_package[package] = _int_or_none(fields["cpu cores"]) or 0
    if core_keys:
        cores = len(core_keys)
    elif cores_per_package:
        cores = sum(cores_per_package.values())
    else:
        cores = threads
    cpu.update({"model": model, "cores": cores, "threads": threads, "avx2": avx2})
    return cpu


def _detect_memory(sys_, notes):
    text = sys_.read("/proc/meminfo")
    values = {}
    if text:
        for line in text.splitlines():
            match = re.match(r"^(\w+):\s+(\d+)\s*kB", line.strip())
            if match:
                values[match.group(1)] = int(match.group(2)) // 1024
    if "MemTotal" not in values:
        _note(notes, "The amount of memory could not be read.", "memory",
              "/proc/meminfo could not be read or holds no MemTotal")
    total = values.get("MemTotal", 0)
    return total, values.get("MemAvailable", values.get("MemFree", 0)), values.get("SwapTotal", 0)


# ---------------------------------------------------------------------------------------------
# Graphics adapters
# ---------------------------------------------------------------------------------------------

_LSPCI_ID = re.compile(r"^(.*?)\s*\[([0-9a-fA-F]{4})\]$")


def _parse_lspci(text):
    """Display controllers from `lspci -mm -nn`: [{slot, vendor_id, device_id, vendor, device}]."""
    devices = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            continue
        if len(tokens) < 4:
            continue
        slot = tokens[0]
        fields = [t for t in tokens[1:] if not re.fullmatch(r"-[rp][0-9a-fA-F]+", t)]
        if len(fields) < 3:
            continue
        parsed = []
        for field in fields[:3]:
            match = _LSPCI_ID.match(field.strip())
            parsed.append((match.group(1), match.group(2).lower()) if match else (field, ""))
        (_, class_id), (vendor, vendor_id), (device, device_id) = parsed
        if not class_id.startswith("03") or not vendor_id:
            continue
        devices.append({"slot": slot, "vendor_id": vendor_id, "device_id": device_id,
                        "vendor": vendor, "device": device})
    return devices


def _lspci_name(entry):
    vendor_id = entry["vendor_id"]
    device = entry["device"].strip()
    if not device or device.lower() == "device":   # lspci has no name for this id
        return _fallback_name(vendor_id, entry["device_id"])
    brackets = re.findall(r"\[([^\[\]]+)\]", device)
    marketing = brackets[-1].strip() if brackets else device
    short = (VENDOR_SHORT.get(vendor_id) or VM_VENDOR_SHORT.get(vendor_id)
             or entry["vendor"].strip())
    if not marketing:
        return short
    if short and not marketing.lower().startswith(short.lower()):
        return f"{short} {marketing}"
    return marketing


def _fallback_name(vendor_id, device_id):
    if vendor_id in VM_ADAPTER_NAMES:
        return VM_ADAPTER_NAMES[vendor_id]
    short = VENDOR_SHORT.get(vendor_id, "Unknown")
    return f"{short} graphics ({vendor_id}:{device_id})" if device_id else f"{short} graphics"


def _new_gpu(vendor_id, device_id, driver, addr):
    return {"vendor": VENDOR_IDS.get(vendor_id, "other"), "name": "",
            "pci": f"{vendor_id}:{device_id}" if vendor_id else "",
            "driver": driver, "vram_mb": None, "vram_free_mb": None,
            "accelerated": False, "why": "", "_addr": addr, "_vendor_id": vendor_id,
            "_device_id": device_id, "_smi": False}


def _normalize_driver(raw, vendor_id):
    name = (raw or "").strip()
    if vendor_id == "1af4" and name.replace("_", "-") in ("virtio-pci", "virtio-gpu"):
        return "virtio-gpu"
    return name


def _detect_gpus(sys_, notes):
    gpus = []
    seen_addrs = set()
    cards = [c for c in sys_.listdir(DRM_DIR) if re.fullmatch(r"card\d+", c)]
    cards.sort(key=lambda c: int(c[4:]))
    for card in cards:
        dev = f"{DRM_DIR}/{card}/device"
        vendor_id = _hex_id(sys_.read(dev + "/vendor"))
        if not vendor_id:
            continue
        pci_class = (sys_.read(dev + "/class") or "").strip().lower()
        if pci_class and not pci_class.replace("0x", "").startswith("03"):
            continue
        addr = _basename(sys_.readlink(dev)) or card
        if addr in seen_addrs:
            continue
        seen_addrs.add(addr)
        device_id = _hex_id(sys_.read(dev + "/device"))
        driver = _normalize_driver(_basename(sys_.readlink(dev + "/driver")), vendor_id)
        gpu = _new_gpu(vendor_id, device_id, driver, addr)
        if gpu["vendor"] == "amd":
            total = _int_or_none(sys_.read(dev + "/mem_info_vram_total"))
            used = _int_or_none(sys_.read(dev + "/mem_info_vram_used"))
            if total and total > 0:
                gpu["vram_mb"] = total // MIB          # sysfs reports bytes
                if used is not None and 0 <= used <= total:
                    gpu["vram_free_mb"] = (total - used) // MIB
        gpus.append(gpu)

    # Names from lspci; it also lists adapters that have no driver and so no /sys/class/drm card.
    rc, out = sys_.run(LSPCI_ARGV)
    lspci = _parse_lspci(out) if rc == 0 else []
    unmatched = {}
    for gpu in gpus:
        unmatched[gpu["pci"]] = unmatched.get(gpu["pci"], 0) + 1
    for entry in lspci:
        pci = f"{entry['vendor_id']}:{entry['device_id']}"
        if unmatched.get(pci, 0) > 0:
            unmatched[pci] -= 1
            continue
        addr = entry["slot"] if entry["slot"].count(":") >= 2 else "0000:" + entry["slot"]
        driver = _normalize_driver(_basename(sys_.readlink(f"{PCI_DEVICES_DIR}/{addr}/driver")),
                                   entry["vendor_id"])
        gpus.append(_new_gpu(entry["vendor_id"], entry["device_id"], driver, addr))
    names = {}
    for entry in lspci:
        names.setdefault(f"{entry['vendor_id']}:{entry['device_id']}", _lspci_name(entry))
    for gpu in gpus:
        gpu["name"] = names.get(gpu["pci"]) or _fallback_name(gpu["_vendor_id"], gpu["_device_id"])

    # NVIDIA memory from nvidia-smi (only present with the proprietary driver).
    rc, out = sys_.run(NVIDIA_SMI_ARGV)
    rows = []
    if rc == 0:
        for line in out.splitlines():
            if not line.strip():
                continue
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 3:
                continue
            rows.append((",".join(parts[:-2]).strip(), _smi_mib(parts[-2]), _smi_mib(parts[-1])))
        if not rows:
            _note(notes, "The NVIDIA driver listed no graphics card.", "graphics",
                  "nvidia-smi answered but listed no graphics card")
    elif rc != 127:
        _note(notes, "The memory of the NVIDIA card could not be read.", "graphics",
              f"nvidia-smi ended with exit code {rc}")
    nvidia = sorted((g for g in gpus if g["vendor"] == "nvidia"), key=lambda g: g["_addr"])
    for index, (name, total, free) in enumerate(rows):
        if index < len(nvidia):
            gpu = nvidia[index]
        else:
            gpu = _new_gpu("10de", "", "nvidia", f"nvidia-smi-{index}")
            gpu["pci"] = ""
            gpus.append(gpu)
        if name:
            gpu["name"] = name
        gpu["vram_mb"] = total
        gpu["vram_free_mb"] = free
        gpu["driver"] = gpu["driver"] or "nvidia"
        gpu["_smi"] = True

    rocm = any(sys_.exists(path) for path in ROCM_DIRS)
    for gpu in gpus:
        _judge_gpu(gpu, rocm)
    return [{k: v for k, v in gpu.items() if not k.startswith("_")} for gpu in gpus]


def _judge_gpu(gpu, rocm):
    vendor = gpu["vendor"]
    if vendor == "nvidia":
        if gpu["driver"] == "nvidia" and gpu["_smi"]:
            gpu["accelerated"] = True
            if gpu["vram_mb"]:
                gpu["why"] = (f"NVIDIA card with {_gb(gpu['vram_mb'])} of graphics memory and the "
                              "NVIDIA driver, so AI can run on it")
            else:
                gpu["why"] = ("The NVIDIA driver works, but the card did not report its memory "
                              "size, so no model is placed on it")
        elif gpu["driver"] == "nvidia":
            gpu["why"] = WHY_NVIDIA_NO_SMI
        else:
            gpu["why"] = WHY_NVIDIA_NO_DRIVER
    elif vendor == "amd":
        if not gpu["vram_mb"]:
            gpu["why"] = WHY_AMD_NO_VRAM
        elif not rocm:
            gpu["why"] = WHY_AMD_NO_ROCM
        else:
            gpu["accelerated"] = True
            gpu["why"] = (f"AMD card with {_gb(gpu['vram_mb'])} of graphics memory that this system "
                          "can use, so AI can run on it")
    elif vendor == "intel":
        gpu["why"] = WHY_INTEL
    elif vendor == "vm":
        gpu["why"] = WHY_VM
    else:
        gpu["why"] = WHY_OTHER


# ---------------------------------------------------------------------------------------------
# Virtual machine, storage, Ollama cap
# ---------------------------------------------------------------------------------------------

def _detect_vm(sys_, gpus_raw_vendor_ids):
    if sys_.exists("/.dockerenv"):
        return {"virtual": True, "kind": "docker"}
    version = (sys_.read("/proc/version") or "").lower()
    if "microsoft" in version or "wsl" in version:
        return {"virtual": True, "kind": "wsl"}
    vendor = (sys_.read(DMI_DIR + "/sys_vendor") or "").strip()
    product = (sys_.read(DMI_DIR + "/product_name") or "").strip()
    both = f"{vendor} {product}".lower()
    kind = ""
    if "virtualbox" in both or "innotek" in both:
        kind = "virtualbox"
    elif "vmware" in both:
        kind = "vmware"
    elif "microsoft corporation" in vendor.lower() and "virtual machine" in product.lower():
        kind = "hyperv"
    elif "parallels" in both:
        kind = "parallels"
    elif "utm" in both or "apple virtualization" in both:
        kind = "utm"
    elif "kvm" in both or "openstack" in both or "kubevirt" in both:
        kind = "kvm"
    elif "qemu" in both or "bochs" in both:
        kind = "qemu"
    elif "xen" in both:
        kind = "xen"
    if not kind:
        for vendor_id in gpus_raw_vendor_ids:
            if vendor_id in VM_KIND_BY_ADAPTER:
                kind = VM_KIND_BY_ADAPTER[vendor_id]
                break
    return {"virtual": bool(kind), "kind": kind}


def _detect_storage(sys_, models_dir, notes):
    models_dir = models_dir or os.environ.get("OLLAMA_MODELS") or DEFAULT_MODELS_DIR
    storage = {"models_dir": models_dir, "free_mb": 0, "kind": "disk", "live": False,
               "persistent": False}
    cmdline = (sys_.read("/proc/cmdline") or "").split()
    storage["live"] = "boot=live" in cmdline
    mounts = sys_.read("/proc/mounts")
    persistent = False
    if mounts:
        for line in mounts.splitlines():
            parts = line.split()
            if len(parts) >= 2 and any(parts[1] == d or parts[1].startswith(d + "/")
                                       for d in PERSISTENCE_DIRS):
                persistent = True
                break
    else:
        persistent = any(sys_.listdir(d) for d in PERSISTENCE_DIRS)
    storage["persistent"] = persistent
    probe = models_dir
    while probe and not sys_.exists(probe):
        parent = os.path.dirname(probe.rstrip("/")) or "/"
        if parent == probe:
            break
        probe = parent
    info = sys_.statvfs(probe or "/")
    fstype = ""
    if info is None:
        _note(notes, "The free disk space could not be checked.", "storage",
              f"the free space of {models_dir} (asked at {probe or '/'}) could not be read")
    else:
        storage["free_mb"] = max(0, info[0])
        fstype = info[1]
    if (storage["live"] and not persistent) or fstype in RAM_FILESYSTEMS:
        storage["kind"] = "ram"
    if storage["live"] and not persistent:
        notes.append("Live session without persistence: models are kept in memory and are lost "
                     "at shutdown, which also leaves less memory for running them.")
    return storage


def _parse_memory_high(value, ram_mb):
    text = value.strip()
    if not text or text.lower() == "infinity":
        return None
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*%", text)
    if match:
        return int(ram_mb * float(match.group(1)) / 100) if ram_mb > 0 else None
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([KMGT]?)", text, re.IGNORECASE)
    if match:
        mult = {"": 1, "K": 1024, "M": MIB, "G": 1024 * MIB, "T": 1024 * 1024 * MIB}
        return int(float(match.group(1)) * mult[match.group(2).upper()] // MIB)
    return None


def _detect_ollama_cap(sys_, ram_mb):
    files = [OLLAMA_UNIT]
    files += [f"{OLLAMA_DROPIN_DIR}/{name}" for name in sorted(sys_.listdir(OLLAMA_DROPIN_DIR))
              if name.endswith(".conf")]
    setting = None      # systemd: the last assignment wins; an empty assignment resets it
    for path in files:
        text = sys_.read(path)
        if not text:
            continue
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("MemoryHigh="):
                setting = line.split("=", 1)[1]
    if setting is None:
        return None
    return _parse_memory_high(setting, ram_mb)


# ---------------------------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------------------------

def _empty_result(models_dir=None):
    return {"cpu": {"model": "", "cores": 0, "threads": 0, "avx2": False, "arch": ""},
            "ram_mb": 0, "ram_available_mb": 0, "swap_mb": 0,
            "gpus": [], "accelerated_vram_mb": 0,
            "vm": {"virtual": False, "kind": ""},
            "storage": {"models_dir": models_dir or DEFAULT_MODELS_DIR, "free_mb": 0,
                        "kind": "disk", "live": False, "persistent": False},
            "ollama_memory_cap_mb": None, "notes": []}


def detect(*, models_dir=None, runner=None, readers=None, on_detail=None) -> dict:
    """Describe this machine for model sizing. Never raises; unreadable parts stay empty.

    "notes" are plain sentences. What lies behind one (a file, a tool's exit code, an
    exception) goes to *on_detail*(code, text) when it is given, and is not kept otherwise."""
    hw = _empty_result(models_dir)
    notes = hw["notes"] = _Notes(on_detail)
    try:
        sys_ = _Sys(runner, readers)
    except Exception as exc:
        _note(notes, "This computer could not be checked.", "start", _exc_text(exc))
        return hw
    steps = [
        ("processor", lambda: hw.update(cpu=_detect_cpu(sys_, notes))),
        ("memory", lambda: hw.update(dict(zip(("ram_mb", "ram_available_mb", "swap_mb"),
                                              _detect_memory(sys_, notes))))),
        ("graphics", lambda: hw.update(gpus=_detect_gpus(sys_, notes))),
        ("virtual machine", lambda: hw.update(vm=_detect_vm(
            sys_, [g["pci"][:4] for g in hw["gpus"] if g.get("vendor") == "vm"]))),
        ("storage", lambda: hw.update(storage=_detect_storage(sys_, models_dir, notes))),
        ("memory limit of the AI engine", lambda: hw.update(
            ollama_memory_cap_mb=_detect_ollama_cap(sys_, hw["ram_mb"]))),
    ]
    for label, step in steps:
        try:
            step()
        except Exception as exc:
            _note(notes, f"Could not check the {label}.", "step", label + ": " + _exc_text(exc))
    accelerated = [g["vram_mb"] for g in hw["gpus"] if g.get("accelerated") and g.get("vram_mb")]
    hw["accelerated_vram_mb"] = max(accelerated) if accelerated else 0
    if not hw["gpus"]:
        notes.append("No graphics card was found, so AI runs on the processor.")
    elif not hw["accelerated_vram_mb"]:
        notes.append("No graphics card can run AI here, so AI runs on the processor.")
    if any(g.get("vendor") == "nvidia" and g.get("driver") != "nvidia" for g in hw["gpus"]):
        notes.append("Installing the NVIDIA driver would let larger models run on the graphics card.")
    return hw


def fit(req: dict, hw: dict) -> dict:
    """Where a model of these requirements runs on this machine: gpu, cpu or no."""
    req = req if isinstance(req, dict) else {}
    hw = hw if isinstance(hw, dict) else {}
    need_vram = _num(req.get("vram_mb"))
    need_ram = _num(req.get("ram_mb"))
    params = _num(req.get("params_b")) or 0.0
    vram = _num(hw.get("accelerated_vram_mb")) or 0.0
    if need_vram is not None and vram > 0 and vram >= need_vram:
        return {"fit": "gpu", "speed": "fast",
                "reason": (f"Runs on the graphics card: needs about {_gb(need_vram)} of graphics "
                           f"memory, this device has {_gb(vram)}")}
    ram = _num(hw.get("ram_mb")) or 0.0
    cap = _num(hw.get("ollama_memory_cap_mb")) or ram
    avail = max(0.0, min(cap, ram - DESKTOP_RESERVE_MB))
    cpu = hw.get("cpu") if isinstance(hw.get("cpu"), dict) else {}
    threads = int(_num(cpu.get("threads")) or 0)
    avx2 = bool(cpu.get("avx2"))
    if need_ram is not None and threads >= 2 and need_ram <= avail:
        usable = params <= 2 or (params <= 4 and threads >= 8 and avx2)
        how = "Runs on the processor" if usable else "Runs slowly on the processor"
        return {"fit": "cpu", "speed": "usable" if usable else "slow",
                "reason": f"{how}: needs {_gb(need_ram)} of memory, {_gb(avail)} is available for AI"}
    if threads < 2:
        reason = f"Does not fit: needs at least 2 processor threads, this machine reports {threads}"
    elif need_ram is None:
        reason = "Does not fit: the memory this model needs is unknown"
    elif vram > 0 and need_vram is not None:
        reason = (f"Does not fit: needs about {_gb(need_vram)} of graphics memory (this device has "
                  f"{_gb(vram)}) or {_gb(need_ram)} of memory on the processor "
                  f"({_gb(avail)} is available for AI)")
    else:
        reason = (f"Does not fit: needs {_gb(need_ram)} of memory on the processor, "
                  f"{_gb(avail)} is available for AI")
    return {"fit": "no", "speed": "none", "reason": reason}


def recommend(hw: dict, tiers: list, *, max_tier: str, installed=frozenset(),
              available=frozenset()) -> dict:
    """Pick the tier to use on this machine, never above max_tier."""
    hw = hw if isinstance(hw, dict) else {}
    tiers = [t for t in (tiers or []) if isinstance(t, dict) and t.get("id")]
    installed = set(installed or ())
    available = set(available or ())
    ids = [t["id"] for t in tiers]
    max_rank = ids.index(max_tier) if max_tier in ids else -1
    storage = hw.get("storage") if isinstance(hw.get("storage"), dict) else {}
    free_mb = _num(storage.get("free_mb")) or 0.0
    # A download needs the file twice for a moment: once in the downloads folder and once as the
    # engine's own copy. When the downloads folder is on another disk, each disk holds one copy.
    separate = storage.get("downloads_separate") is True
    downloads_free = _num(storage.get("downloads_free_mb")) if separate else None
    disk_factor = 1.05 if separate else 2.1

    def disk_ok(file_mb):
        if free_mb < file_mb * disk_factor:
            return False
        return downloads_free is None or downloads_free >= file_mb * 1.05

    per_tier = {}
    for rank, tier in enumerate(tiers):
        tid = tier["id"]
        result = fit(tier, hw)
        file_mb = _num(tier.get("file_mb")) or 0.0
        is_installed = tid in installed
        per_tier[tid] = {"fit": result["fit"], "speed": result["speed"], "reason": result["reason"],
                         "disk_ok": bool(is_installed or disk_ok(file_mb)),
                         "allowed": rank <= max_rank, "installed": is_installed,
                         "available": tid in available}

    candidates = [t for t in tiers if per_tier[t["id"]]["allowed"]
                  and (per_tier[t["id"]]["installed"] or per_tier[t["id"]]["available"])]

    def label(tier):
        return str(tier.get("label") or tier["id"])

    def disk_note(tier):
        row = per_tier[tier["id"]]
        if row["disk_ok"]:
            return ""
        file_mb = _num(tier.get("file_mb")) or 0.0
        if downloads_free is not None and free_mb >= file_mb * disk_factor:
            return (f"; free {_gb(file_mb * 1.05)} in the downloads folder before downloading it "
                    f"({_gb(downloads_free)} is free)")
        return (f"; free {_gb(file_mb * disk_factor)} of disk space before downloading it "
                f"({_gb(free_mb)} is free)")

    def result(tier, why):
        return {"tier": tier["id"], "where": "local", "why": why + disk_note(tier),
                "per_tier": per_tier}

    def numbers(tier):
        """The fit reason's figures alone: "needs 4.4 GB of memory, 5.6 GB is available for AI".
        The reason itself starts with where the model runs, which the sentence already says."""
        reason = str(per_tier[tier["id"]]["reason"] or "")
        if ": " in reason:
            reason = reason.split(": ", 1)[1]
        return reason[:1].lower() + reason[1:]

    gpu = [t for t in candidates if per_tier[t["id"]]["fit"] == "gpu"]
    if gpu:
        tier = gpu[-1]
        return result(tier, f"{label(tier)} is the largest allowed model that fits on the graphics "
                            f"card ({numbers(tier)})")
    usable = [t for t in candidates
              if per_tier[t["id"]]["fit"] == "cpu" and per_tier[t["id"]]["speed"] == "usable"]
    if usable:
        tier = usable[-1]
        return result(tier, f"{label(tier)} is the largest allowed model that runs at a usable "
                            f"speed on the processor ({numbers(tier)})")
    cpu = [t for t in candidates if per_tier[t["id"]]["fit"] == "cpu"]
    if cpu:
        tier = cpu[0]
        return result(tier, f"{label(tier)} is the smallest allowed model this machine can run, and "
                            f"it runs slowly on the processor ({numbers(tier)})")

    allowed_ids = [t["id"] for t in tiers if per_tier[t["id"]]["allowed"]]
    if not allowed_ids:
        why = "This edition allows no local model, so none is recommended"
        return {"tier": None, "where": "none", "why": why, "per_tier": per_tier}
    too_big = any(per_tier[tid]["fit"] == "no" for tid in allowed_ids)
    if not candidates:
        what = "No allowed model is installed or available to download"
    else:
        what = "None of the installed or available models fits this machine"
    if too_big:
        why = (f"{what}, and this machine cannot run some of the larger models your edition "
               "allows, so use a cloud model")
        return {"tier": None, "where": "cloud", "why": why, "per_tier": per_tier}
    return {"tier": None, "where": "none", "why": what, "per_tier": per_tier}


def summary(hw: dict) -> str:
    """One line for the settings screen and logs."""
    hw = hw if isinstance(hw, dict) else {}
    parts = []
    gpus = hw.get("gpus") or []
    gpu_texts = []
    for gpu in gpus:
        text = gpu.get("name") or "Graphics adapter"
        if gpu.get("vram_mb"):
            text += f" {round(gpu['vram_mb'] / 1024)} GB"
        vendor = gpu.get("vendor")
        if gpu.get("accelerated"):
            text += " (runs AI)"
        elif vendor == "nvidia" and gpu.get("driver") != "nvidia":
            text += " (driver missing: runs on processor)"
        elif vendor == "nvidia":
            text += " (driver not answering: runs on processor)"
        elif vendor == "amd":
            text += " (not usable for AI yet: runs on processor)" if gpu.get("vram_mb") else \
                " (memory unknown: runs on processor)"
        elif vendor == "intel":
            text += " (shared memory: runs on processor)"
        elif vendor == "vm":
            text += " (virtual adapter: runs on processor)"
        else:
            text += " (not supported: runs on processor)"
        gpu_texts.append(text)
    counts = {}
    for text in gpu_texts:      # identical adapters are shown once with a count
        counts[text] = counts.get(text, 0) + 1
    grouped = [text if n == 1 else f"{n} x {text}" for text, n in counts.items()]
    parts.append(", ".join(grouped) if grouped else "No graphics card")
    ram = _num(hw.get("ram_mb")) or 0
    parts.append(f"{round(ram / 1024)} GB RAM" if ram else "RAM unknown")
    cpu = hw.get("cpu") if isinstance(hw.get("cpu"), dict) else {}
    threads = int(_num(cpu.get("threads")) or 0)
    parts.append(f"{threads} threads" if threads else "threads unknown")
    vm = hw.get("vm") if isinstance(hw.get("vm"), dict) else {}
    if vm.get("virtual"):
        parts.append(f"virtual machine ({vm.get('kind') or 'unknown'})")
    storage = hw.get("storage") if isinstance(hw.get("storage"), dict) else {}
    if storage.get("live"):
        parts.append("live session" + ("" if storage.get("persistent") else ", no persistence"))
    return " | ".join(parts)


if __name__ == "__main__":
    import json
    import sys as _sysmod
    info = detect()
    if "--json" in _sysmod.argv[1:]:
        print(json.dumps(info, indent=2))
    else:
        print(summary(info))
        for note in info["notes"]:
            print("- " + note)
