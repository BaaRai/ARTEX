#!/usr/bin/env python3
"""Tests for spectranox_hardware: detection on fixtures, fit() and recommend()."""
import importlib.util
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "spectranox_hardware", os.path.join(HERE, "spectranox_hardware.py"))
hwmod = importlib.util.module_from_spec(_spec)
sys.modules["spectranox_hardware"] = hwmod
_spec.loader.exec_module(hwmod)

# Tier table from the contract (SPEC.md section 3.1).
TIERS = [
    {"id": "1.5b", "label": "1.5B", "params_b": 1.5, "file_mb": 1100, "vram_mb": 2900, "ram_mb": 2800},
    {"id": "2b", "label": "2B", "params_b": 2, "file_mb": 1650, "vram_mb": 4000, "ram_mb": 3600},
    {"id": "4b", "label": "4B", "params_b": 4, "file_mb": 2500, "vram_mb": 5100, "ram_mb": 4500},
    {"id": "8b", "label": "8B", "params_b": 8, "file_mb": 5000, "vram_mb": 7500, "ram_mb": 6800},
    {"id": "16b", "label": "16B", "params_b": 16, "file_mb": 9900, "vram_mb": 13000, "ram_mb": 12200},
    {"id": "24b", "label": "24B", "params_b": 24, "file_mb": 14400, "vram_mb": 16500, "ram_mb": 15900},
    {"id": "48b", "label": "48B", "params_b": 48, "file_mb": 29000, "vram_mb": 32500, "ram_mb": 30800},
    {"id": "72b", "label": "72B", "params_b": 72, "file_mb": 47400, "vram_mb": 49400, "ram_mb": 48000},
    {"id": "92b", "label": "92B", "params_b": 92, "file_mb": 56000, "vram_mb": 58000, "ram_mb": 56300},
]
TIER = {t["id"]: t for t in TIERS}
ALL_IDS = frozenset(TIER)

CONTRACT_KEYS = {"cpu", "ram_mb", "ram_available_mb", "swap_mb", "gpus", "accelerated_vram_mb",
                 "vm", "storage", "ollama_memory_cap_mb", "notes"}
GPU_KEYS = {"vendor", "name", "pci", "driver", "vram_mb", "vram_free_mb", "accelerated", "why"}

CPUINFO_8T_AVX2 = "".join(
    f"processor\t: {i}\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz\n"
    f"physical id\t: 0\ncore id\t\t: {i // 2}\ncpu cores\t: 4\nflags\t\t: fpu sse sse2 avx avx2 fma\n\n"
    for i in range(8))
CPUINFO_4T_NO_AVX2 = "".join(
    f"processor\t: {i}\nmodel name\t: Intel(R) N150\nphysical id\t: 0\ncore id\t\t: {i}\n"
    f"cpu cores\t: 4\nflags\t\t: fpu sse sse2 avx\n\n" for i in range(4))


def meminfo(total_mb, avail_mb=None, swap_mb=0):
    avail_mb = total_mb // 2 if avail_mb is None else avail_mb
    return (f"MemTotal:       {total_mb * 1024} kB\nMemFree:        1000 kB\n"
            f"MemAvailable:   {avail_mb * 1024} kB\nSwapTotal:      {swap_mb * 1024} kB\n")


class FakeSystem:
    """Files, symlinks and programs for detect(); nothing touches the real machine."""

    def __init__(self):
        self.files = {}
        self.links = {}
        self.dirs = {}
        self.paths = set()
        self.statvfs_map = {}
        self.commands = {}
        self.calls = []

    def add_card(self, card, vendor, device, driver=None, addr=None, cls="0x030000", extra=None):
        base = f"/sys/class/drm/{card}/device"
        self.dirs.setdefault("/sys/class/drm", []).append(card)
        self.files[base + "/vendor"] = f"0x{vendor}\n"
        self.files[base + "/device"] = f"0x{device}\n"
        if cls is not None:
            self.files[base + "/class"] = cls + "\n"
        self.links[base] = f"../../../{addr or '0000:01:00.0'}"
        if driver:
            self.links[base + "/driver"] = f"../../../../bus/pci/drivers/{driver}"
        for name, value in (extra or {}).items():
            self.files[base + "/" + name] = value

    def readers(self):
        def read(path):
            return self.files.get(path)

        def exists(path):
            return path in self.paths or path in self.files or path in self.dirs

        def listdir(path):
            return list(self.dirs.get(path, []))

        def readlink(path):
            return self.links.get(path)

        def statvfs(path):
            return self.statvfs_map.get(path)

        return {"read": read, "exists": exists, "listdir": listdir, "readlink": readlink,
                "statvfs": statvfs, "machine": lambda: "x86_64"}

    def runner(self, argv, timeout):
        self.calls.append(list(argv))
        return self.commands.get(argv[0], (127, ""))

    def detect(self, **kw):
        return hwmod.detect(runner=self.runner, readers=self.readers(), **kw)


def base_system(ram_mb=16384, cpuinfo=CPUINFO_8T_AVX2):
    fake = FakeSystem()
    fake.files["/proc/cpuinfo"] = cpuinfo
    fake.files["/proc/meminfo"] = meminfo(ram_mb)
    fake.files["/proc/version"] = "Linux version 6.12.0-kali1-amd64 (devel@kali.org) gcc 14\n"
    fake.files["/proc/cmdline"] = "BOOT_IMAGE=/vmlinuz root=UUID=abc ro quiet\n"
    fake.files["/proc/mounts"] = "/dev/sda2 / ext4 rw 0 0\n"
    fake.files["/sys/class/dmi/id/sys_vendor"] = "LENOVO\n"
    fake.files["/sys/class/dmi/id/product_name"] = "82JW\n"
    fake.paths.add("/")
    fake.statvfs_map["/"] = (100000, "ext4")
    return fake


def hw_with(vram=0, ram=16384, threads=8, avx2=True, cap="70%", free_mb=100000):
    cap_mb = None if cap is None else int(ram * 0.70)
    return {"cpu": {"model": "x", "cores": threads // 2, "threads": threads, "avx2": avx2,
                    "arch": "x86_64"},
            "ram_mb": ram, "ram_available_mb": ram // 2, "swap_mb": 0, "gpus": [],
            "accelerated_vram_mb": vram, "vm": {"virtual": False, "kind": ""},
            "storage": {"models_dir": "/m", "free_mb": free_mb, "kind": "disk", "live": False,
                        "persistent": False},
            "ollama_memory_cap_mb": cap_mb, "notes": []}


LSPCI_NVIDIA = ('01:00.0 "VGA compatible controller [0300]" "NVIDIA Corporation [10de]" '
                '"GA107M [GeForce RTX 3050 Mobile] [25a2]" -ra1 "Lenovo [17aa]" "Device [3a5c]"\n'
                '00:1f.3 "Audio device [0403]" "Intel Corporation [8086]" "Sound [51c8]" -r01 "" ""\n')


class DetectNeverFails(unittest.TestCase):
    def test_detect_with_nothing_readable_returns_every_contract_key(self):
        hw = hwmod.detect(runner=lambda argv, timeout: (127, ""), readers={})
        self.assertEqual(set(hw), CONTRACT_KEYS)
        self.assertEqual(set(hw["cpu"]), {"model", "cores", "threads", "avx2", "arch"})
        self.assertEqual(set(hw["storage"]), {"models_dir", "free_mb", "kind", "live", "persistent"})
        self.assertEqual(hw["gpus"], [])
        self.assertEqual(hw["accelerated_vram_mb"], 0)
        self.assertIsNone(hw["ollama_memory_cap_mb"])
        self.assertTrue(any("No graphics card" in n for n in hw["notes"]))

    def test_detect_survives_readers_and_runner_that_raise(self):
        def boom(*_a, **_k):
            raise RuntimeError("broken")
        readers = {k: boom for k in ("read", "exists", "listdir", "readlink", "statvfs", "machine")}
        hw = hwmod.detect(runner=boom, readers=readers)
        self.assertEqual(set(hw), CONTRACT_KEYS)
        self.assertEqual(hw["cpu"]["threads"], 0)

    def test_detect_survives_readers_returning_wrong_types(self):
        readers = {"read": lambda p: 42, "exists": lambda p: "yes", "listdir": lambda p: None,
                   "readlink": lambda p: 7, "statvfs": lambda p: "x"}
        hw = hwmod.detect(runner=lambda a, t: ("bad", None), readers=readers)
        self.assertEqual(set(hw), CONTRACT_KEYS)

    def test_a_partial_readers_dict_never_falls_back_to_the_real_filesystem(self):
        hw = hwmod.detect(runner=lambda a, t: (127, ""), readers={"read": lambda p: None})
        self.assertEqual(hw["ram_mb"], 0)
        self.assertEqual(hw["cpu"]["threads"], 0)

    def test_the_default_runner_reports_a_missing_program_as_exit_127(self):
        self.assertEqual(hwmod._default_runner(["spectranox-no-such-program-xyz"], 2), (127, ""))


class ProcessorAndMemory(unittest.TestCase):
    def test_cpuinfo_gives_model_cores_threads_and_avx2(self):
        hw = base_system().detect()
        self.assertEqual(hw["cpu"]["threads"], 8)
        self.assertEqual(hw["cpu"]["cores"], 4)
        self.assertTrue(hw["cpu"]["avx2"])
        self.assertIn("i5-10300H", hw["cpu"]["model"])
        self.assertEqual(hw["cpu"]["arch"], "x86_64")

    def test_a_processor_without_avx2_is_reported_as_such(self):
        hw = base_system(cpuinfo=CPUINFO_4T_NO_AVX2).detect()
        self.assertFalse(hw["cpu"]["avx2"])
        self.assertEqual(hw["cpu"]["threads"], 4)

    def test_meminfo_kilobytes_become_mib(self):
        fake = base_system()
        fake.files["/proc/meminfo"] = meminfo(31800, avail_mb=20000, swap_mb=2048)
        hw = fake.detect()
        self.assertEqual((hw["ram_mb"], hw["ram_available_mb"], hw["swap_mb"]), (31800, 20000, 2048))


class NvidiaDetection(unittest.TestCase):
    def test_an_nvidia_card_on_nouveau_is_not_accelerated(self):
        fake = base_system()
        fake.add_card("card0", "10de", "25a2", driver="nouveau")
        fake.commands["lspci"] = (0, LSPCI_NVIDIA)
        hw = fake.detect()
        self.assertEqual(len(hw["gpus"]), 1)
        gpu = hw["gpus"][0]
        self.assertEqual(set(gpu), GPU_KEYS)
        self.assertEqual((gpu["vendor"], gpu["driver"], gpu["pci"]), ("nvidia", "nouveau", "10de:25a2"))
        self.assertFalse(gpu["accelerated"])
        self.assertEqual(gpu["why"], hwmod.WHY_NVIDIA_NO_DRIVER)
        self.assertEqual(gpu["name"], "NVIDIA GeForce RTX 3050 Mobile")
        self.assertEqual(hw["accelerated_vram_mb"], 0)
        self.assertIn("driver missing: runs on processor", hwmod.summary(hw))

    def test_an_nvidia_card_with_no_driver_at_all_is_found_through_lspci(self):
        fake = base_system()
        fake.commands["lspci"] = (0, LSPCI_NVIDIA)
        hw = fake.detect()
        self.assertEqual(len(hw["gpus"]), 1)
        self.assertEqual(hw["gpus"][0]["driver"], "")
        self.assertFalse(hw["gpus"][0]["accelerated"])
        self.assertEqual(hw["gpus"][0]["why"], hwmod.WHY_NVIDIA_NO_DRIVER)

    def test_the_lspci_only_adapter_takes_its_driver_from_the_pci_device_link(self):
        fake = base_system()
        fake.commands["lspci"] = (0, LSPCI_NVIDIA)
        fake.links["/sys/bus/pci/devices/0000:01:00.0/driver"] = "../../../bus/pci/drivers/nouveau"
        hw = fake.detect()
        self.assertEqual(hw["gpus"][0]["driver"], "nouveau")

    def test_nvidia_driver_and_nvidia_smi_make_the_card_accelerated(self):
        fake = base_system()
        fake.add_card("card1", "10de", "25a2", driver="nvidia")
        fake.commands["lspci"] = (0, LSPCI_NVIDIA)
        fake.commands["nvidia-smi"] = (0, "NVIDIA GeForce RTX 3050 Laptop GPU, 6144, 5900\n")
        hw = fake.detect()
        gpu = hw["gpus"][0]
        self.assertTrue(gpu["accelerated"])
        self.assertEqual((gpu["vram_mb"], gpu["vram_free_mb"]), (6144, 5900))
        self.assertEqual(gpu["name"], "NVIDIA GeForce RTX 3050 Laptop GPU")
        self.assertIn("6.0 GB", gpu["why"])
        self.assertEqual(hw["accelerated_vram_mb"], 6144)
        self.assertIn(hwmod.NVIDIA_SMI_ARGV, fake.calls)

    def test_nvidia_smi_with_several_gpus_and_not_available_fields_is_parsed(self):
        fake = base_system()
        fake.add_card("card0", "10de", "2204", driver="nvidia", addr="0000:01:00.0")
        fake.add_card("card1", "10de", "2204", driver="nvidia", addr="0000:02:00.0")
        fake.add_card("card2", "10de", "1eb8", driver="nvidia", addr="0000:03:00.0")
        fake.commands["nvidia-smi"] = (0, "NVIDIA GeForce RTX 3090, 24576, 24000\n"
                                          "NVIDIA GeForce RTX 3090, 24576, [N/A]\n"
                                          "Tesla T4, [N/A], [N/A]\n")
        hw = fake.detect()
        self.assertEqual([g["vram_mb"] for g in hw["gpus"]], [24576, 24576, None])
        self.assertEqual(hw["gpus"][1]["vram_free_mb"], None)
        self.assertTrue(all(g["accelerated"] for g in hw["gpus"]))
        self.assertEqual(hw["accelerated_vram_mb"], 24576)

    def test_a_failing_nvidia_smi_leaves_the_card_unaccelerated_with_a_note(self):
        fake = base_system()
        fake.add_card("card0", "10de", "25a2", driver="nvidia")
        fake.commands["nvidia-smi"] = (9, "NVIDIA-SMI has failed because the driver is not loaded\n")
        hw = fake.detect()
        self.assertFalse(hw["gpus"][0]["accelerated"])
        self.assertEqual(hw["gpus"][0]["why"], hwmod.WHY_NVIDIA_NO_SMI)
        # The note is plain; the tool's name and how it ended are for the detail function.
        self.assertIn("The memory of the NVIDIA card could not be read.", hw["notes"])
        self.assertFalse(any("exit code" in n or "nvidia-smi" in n for n in hw["notes"]))
        self.assertEqual(hw["accelerated_vram_mb"], 0)

    def test_nvidia_smi_answering_without_sysfs_cards_still_adds_the_gpus(self):
        fake = base_system()
        fake.commands["nvidia-smi"] = (0, "NVIDIA A100 80GB PCIe, 81920, 81000\n")
        hw = fake.detect()
        self.assertEqual(len(hw["gpus"]), 1)
        self.assertTrue(hw["gpus"][0]["accelerated"])
        self.assertEqual(hw["accelerated_vram_mb"], 81920)

    def test_nvidia_smi_values_with_units_are_still_read(self):
        self.assertEqual(hwmod._smi_mib("11170 MiB"), 11170)
        self.assertIsNone(hwmod._smi_mib("[Not Supported]"))
        self.assertIsNone(hwmod._smi_mib(""))

    def test_connector_entries_and_non_display_devices_are_ignored(self):
        fake = base_system()
        fake.add_card("card0", "10de", "25a2", driver="nouveau")
        fake.dirs["/sys/class/drm"].append("card0-HDMI-A-1")
        fake.add_card("card9", "8086", "51c8", driver="snd_hda_intel", cls="0x040300",
                      addr="0000:00:1f.3")
        hw = fake.detect()
        self.assertEqual([g["pci"] for g in hw["gpus"]], ["10de:25a2"])


class AmdIntelAndOthers(unittest.TestCase):
    def amd_system(self, rocm):
        fake = base_system()
        fake.add_card("card0", "1002", "73df", driver="amdgpu", extra={
            "mem_info_vram_total": str(12 * 1024 ** 3) + "\n",
            "mem_info_vram_used": str(1024 ** 3) + "\n"})
        fake.commands["lspci"] = (0, '03:00.0 "VGA compatible controller [0300]" '
                                     '"Advanced Micro Devices, Inc. [AMD/ATI] [1002]" '
                                     '"Navi 22 [Radeon RX 6700 XT] [73df]" -rc1 "" ""\n')
        if rocm:
            fake.paths.add("/usr/lib/ollama/rocm")
        return fake

    def test_amd_memory_files_are_bytes_and_become_mib(self):
        hw = self.amd_system(rocm=True).detect()
        gpu = hw["gpus"][0]
        self.assertEqual((gpu["vram_mb"], gpu["vram_free_mb"]), (12288, 11264))
        self.assertEqual(gpu["name"], "AMD Radeon RX 6700 XT")

    def test_amd_with_rocm_present_is_accelerated(self):
        hw = self.amd_system(rocm=True).detect()
        self.assertTrue(hw["gpus"][0]["accelerated"])
        self.assertEqual(hw["accelerated_vram_mb"], 12288)

    def test_amd_without_rocm_runs_on_the_processor_and_says_rocm(self):
        hw = self.amd_system(rocm=False).detect()
        self.assertFalse(hw["gpus"][0]["accelerated"])
        self.assertEqual(hw["gpus"][0]["why"], hwmod.WHY_AMD_NO_ROCM)
        self.assertNotIn("ROCm", hw["gpus"][0]["why"])       # no names of the system's own parts

    def test_amd_without_a_memory_figure_is_not_accelerated(self):
        fake = base_system()
        fake.add_card("card0", "1002", "6798", driver="radeon")
        fake.paths.add("/usr/local/lib/ollama/rocm")
        hw = fake.detect()
        self.assertFalse(hw["gpus"][0]["accelerated"])
        self.assertEqual(hw["gpus"][0]["why"], hwmod.WHY_AMD_NO_VRAM)

    def test_intel_integrated_graphics_share_system_memory(self):
        fake = base_system()
        fake.add_card("card0", "8086", "46a6", driver="i915", addr="0000:00:02.0")
        hw = fake.detect()
        gpu = hw["gpus"][0]
        self.assertEqual((gpu["vendor"], gpu["driver"], gpu["accelerated"]), ("intel", "i915", False))
        self.assertIn("share system memory", gpu["why"])

    def test_an_unknown_vendor_is_other_and_not_accelerated(self):
        fake = base_system()
        fake.add_card("card0", "1a03", "2000", driver="ast")
        gpu = fake.detect()["gpus"][0]
        self.assertEqual((gpu["vendor"], gpu["accelerated"]), ("other", False))

    def test_lspci_lines_with_revision_and_programming_interface_options_parse(self):
        entries = hwmod._parse_lspci(
            '00:02.0 "VGA compatible controller [0300]" "Intel Corporation [8086]" '
            '"Alder Lake-P GT2 [Iris Xe Graphics] [46a6]" -r0c -p00 "Lenovo [17aa]" "Device [3a5c]"\n'
            'garbage "unterminated\n')
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0]["vendor_id"], entries[0]["device_id"]), ("8086", "46a6"))
        self.assertEqual(hwmod._lspci_name(entries[0]), "Intel Iris Xe Graphics")


class VirtualMachines(unittest.TestCase):
    def dmi(self, vendor, product):
        fake = base_system(ram_mb=8192)
        fake.files["/sys/class/dmi/id/sys_vendor"] = vendor + "\n"
        fake.files["/sys/class/dmi/id/product_name"] = product + "\n"
        return fake

    def test_a_virtualbox_guest_is_processor_only(self):
        fake = self.dmi("innotek GmbH", "VirtualBox")
        fake.add_card("card0", "80ee", "beef", driver="vboxvideo", addr="0000:00:02.0")
        hw = fake.detect()
        self.assertEqual(hw["vm"], {"virtual": True, "kind": "virtualbox"})
        gpu = hw["gpus"][0]
        self.assertEqual((gpu["vendor"], gpu["driver"], gpu["accelerated"]), ("vm", "vboxvideo", False))
        self.assertEqual(gpu["why"], hwmod.WHY_VM)
        self.assertEqual(hw["accelerated_vram_mb"], 0)
        rec = hwmod.recommend(hw, TIERS, max_tier="92b", available=ALL_IDS)
        self.assertNotEqual(rec["per_tier"][rec["tier"]]["fit"], "gpu")
        self.assertTrue(all(row["fit"] != "gpu" for row in rec["per_tier"].values()))

    def test_dmi_strings_give_the_vm_kind(self):
        cases = [("VMware, Inc.", "VMware Virtual Platform", "vmware"),
                 ("QEMU", "Standard PC (Q35 + ICH9, 2009)", "qemu"),
                 ("Red Hat", "KVM", "kvm"),
                 ("OpenStack Foundation", "OpenStack Nova", "kvm"),
                 ("Microsoft Corporation", "Virtual Machine", "hyperv"),
                 ("Parallels Software International Inc.", "Parallels Virtual Platform", "parallels"),
                 ("UTM", "Apple Virtualization Generic Platform", "utm"),
                 ("Xen", "HVM domU", "xen")]
        for vendor, product, kind in cases:
            with self.subTest(kind=kind, product=product):
                self.assertEqual(self.dmi(vendor, product).detect()["vm"],
                                 {"virtual": True, "kind": kind})

    def test_a_microsoft_laptop_is_not_a_virtual_machine(self):
        self.assertEqual(self.dmi("Microsoft Corporation", "Surface Laptop 5").detect()["vm"],
                         {"virtual": False, "kind": ""})

    def test_wsl_is_found_from_proc_version(self):
        fake = base_system()
        fake.files["/proc/version"] = "Linux version 5.15.153.1-microsoft-standard-WSL2\n"
        self.assertEqual(fake.detect()["vm"], {"virtual": True, "kind": "wsl"})

    def test_docker_is_found_from_dockerenv(self):
        fake = base_system()
        fake.paths.add("/.dockerenv")
        self.assertEqual(fake.detect()["vm"], {"virtual": True, "kind": "docker"})

    def test_a_virtual_adapter_alone_marks_a_virtual_machine(self):
        fake = base_system()
        fake.files["/sys/class/dmi/id/sys_vendor"] = "\n"
        fake.files["/sys/class/dmi/id/product_name"] = "\n"
        fake.add_card("card0", "1af4", "1050", driver="virtio-pci")
        hw = fake.detect()
        self.assertEqual(hw["vm"], {"virtual": True, "kind": "kvm"})
        self.assertEqual(hw["gpus"][0]["driver"], "virtio-gpu")

    def test_bare_metal_is_not_virtual(self):
        self.assertEqual(base_system().detect()["vm"], {"virtual": False, "kind": ""})


class StorageAndOllamaCap(unittest.TestCase):
    def test_free_space_is_measured_at_the_nearest_existing_folder(self):
        fake = base_system()
        fake.paths.add("/var/lib")
        fake.statvfs_map["/var/lib"] = (42000, "ext4")
        hw = fake.detect(models_dir="/var/lib/ollama/models")
        self.assertEqual(hw["storage"]["models_dir"], "/var/lib/ollama/models")
        self.assertEqual((hw["storage"]["free_mb"], hw["storage"]["kind"]), (42000, "disk"))

    def test_a_live_session_without_persistence_keeps_models_in_ram(self):
        fake = base_system()
        fake.files["/proc/cmdline"] = "BOOT_IMAGE=/live/vmlinuz boot=live components quiet\n"
        fake.files["/proc/mounts"] = "overlay / overlay rw 0 0\n"
        fake.statvfs_map["/"] = (3000, "overlay")
        hw = fake.detect(models_dir="/m")
        self.assertEqual(hw["storage"]["live"], True)
        self.assertEqual(hw["storage"]["persistent"], False)
        self.assertEqual(hw["storage"]["kind"], "ram")
        self.assertTrue(any("Live session without persistence" in n for n in hw["notes"]))

    def test_a_live_session_with_persistence_stores_models_on_disk(self):
        fake = base_system()
        fake.files["/proc/cmdline"] = "boot=live persistence\n"
        fake.files["/proc/mounts"] = ("overlay / overlay rw 0 0\n"
                                      "/dev/sdb3 /run/live/persistence/sdb3 ext4 rw 0 0\n")
        hw = fake.detect(models_dir="/m")
        self.assertEqual((hw["storage"]["live"], hw["storage"]["persistent"], hw["storage"]["kind"]),
                         (True, True, "disk"))

    def test_a_models_folder_on_tmpfs_counts_as_ram(self):
        fake = base_system()
        fake.paths.add("/tmp/models")
        fake.statvfs_map["/tmp/models"] = (8000, "tmpfs")
        self.assertEqual(fake.detect(models_dir="/tmp/models")["storage"]["kind"], "ram")

    def test_memory_high_percent_is_applied_to_ram(self):
        fake = base_system(ram_mb=16000)
        fake.files[hwmod.OLLAMA_UNIT] = "[Service]\nExecStart=/usr/bin/ollama serve\nMemoryHigh=70%\n"
        self.assertEqual(fake.detect()["ollama_memory_cap_mb"], 11200)

    def test_a_drop_in_overrides_the_unit_and_infinity_removes_the_cap(self):
        fake = base_system(ram_mb=16000)
        fake.files[hwmod.OLLAMA_UNIT] = "[Service]\nMemoryHigh=70%\n"
        fake.dirs[hwmod.OLLAMA_DROPIN_DIR] = ["10-mem.conf", "notes.txt"]
        fake.files[hwmod.OLLAMA_DROPIN_DIR + "/10-mem.conf"] = "[Service]\nMemoryHigh=8G\n"
        self.assertEqual(fake.detect()["ollama_memory_cap_mb"], 8192)
        fake.files[hwmod.OLLAMA_DROPIN_DIR + "/10-mem.conf"] = "[Service]\nMemoryHigh=infinity\n"
        self.assertIsNone(fake.detect()["ollama_memory_cap_mb"])

    def test_no_memory_high_means_no_cap(self):
        fake = base_system()
        fake.files[hwmod.OLLAMA_UNIT] = "[Service]\nExecStart=/usr/bin/ollama serve\n"
        self.assertIsNone(fake.detect()["ollama_memory_cap_mb"])


class FitRealCards(unittest.TestCase):
    def fits_gpu(self, vram, tier):
        return hwmod.fit(TIER[tier], hw_with(vram=vram, ram=4096))["fit"] == "gpu"

    def test_a_6_gb_card_holds_4b_but_not_8b(self):
        self.assertTrue(self.fits_gpu(6144, "4b"))
        self.assertFalse(self.fits_gpu(6144, "8b"))

    def test_an_8_gb_card_holds_8b(self):
        self.assertTrue(self.fits_gpu(8192, "8b"))

    def test_a_12_gb_card_does_not_hold_16b(self):
        self.assertFalse(self.fits_gpu(12288, "16b"))

    def test_a_16_gb_card_holds_16b_but_not_24b(self):
        self.assertTrue(self.fits_gpu(16384, "16b"))
        self.assertFalse(self.fits_gpu(16384, "24b"))

    def test_a_24_gb_card_holds_24b(self):
        self.assertTrue(self.fits_gpu(24576, "24b"))

    def test_a_48_gb_card_holds_48b_but_not_72b(self):
        self.assertTrue(self.fits_gpu(49152, "48b"))
        self.assertFalse(self.fits_gpu(49152, "72b"))

    def test_an_80_gb_card_holds_92b(self):
        self.assertTrue(self.fits_gpu(81920, "92b"))

    def test_a_gpu_fit_is_fast_and_its_reason_states_gb_with_one_decimal(self):
        result = hwmod.fit(TIER["4b"], hw_with(vram=6144))
        self.assertEqual((result["fit"], result["speed"]), ("gpu", "fast"))
        self.assertIn("5.0 GB", result["reason"])
        self.assertIn("6.0 GB", result["reason"])


class FitProcessor(unittest.TestCase):
    def test_8_gb_ram_with_the_70_percent_cap_runs_up_to_4b_on_the_processor(self):
        hw = hw_with(ram=8192)
        for tier in ("1.5b", "2b", "4b"):
            with self.subTest(tier=tier):
                self.assertEqual(hwmod.fit(TIER[tier], hw)["fit"], "cpu")
        self.assertEqual(hwmod.fit(TIER["8b"], hw)["fit"], "no")

    def test_16_gb_ram_runs_8b_but_not_16b(self):
        hw = hw_with(ram=16384)
        self.assertEqual(hwmod.fit(TIER["8b"], hw)["fit"], "cpu")
        self.assertEqual(hwmod.fit(TIER["16b"], hw)["fit"], "no")

    def test_the_ollama_cap_limits_the_processor_fit(self):
        hw = hw_with(ram=16384)
        hw["ollama_memory_cap_mb"] = 6000
        self.assertEqual(hwmod.fit(TIER["8b"], hw)["fit"], "no")
        hw["ollama_memory_cap_mb"] = None
        self.assertEqual(hwmod.fit(TIER["8b"], hw)["fit"], "cpu")

    def test_the_processor_reason_states_need_and_available_memory(self):
        result = hwmod.fit(TIER["4b"], hw_with(ram=8192))
        self.assertEqual(result["reason"],
                         "Runs on the processor: needs 4.4 GB of memory, 5.6 GB is available for AI")

    def test_speed_is_usable_up_to_2b_and_up_to_4b_only_with_8_threads_and_avx2(self):
        fast_cpu = hw_with(ram=65536, threads=8, avx2=True)
        weak_cpu = hw_with(ram=65536, threads=4, avx2=False)
        no_avx2 = hw_with(ram=65536, threads=16, avx2=False)
        self.assertEqual(hwmod.fit(TIER["2b"], weak_cpu)["speed"], "usable")
        self.assertEqual(hwmod.fit(TIER["4b"], weak_cpu)["speed"], "slow")
        self.assertEqual(hwmod.fit(TIER["4b"], no_avx2)["speed"], "slow")
        self.assertEqual(hwmod.fit(TIER["4b"], fast_cpu)["speed"], "usable")
        self.assertEqual(hwmod.fit(TIER["8b"], fast_cpu)["speed"], "slow")

    def test_fewer_than_two_threads_never_fits_the_processor(self):
        result = hwmod.fit(TIER["1.5b"], hw_with(ram=65536, threads=1))
        self.assertEqual((result["fit"], result["speed"]), ("no", "none"))
        self.assertIn("2 processor threads", result["reason"])

    def test_a_too_small_card_falls_back_to_the_processor(self):
        result = hwmod.fit(TIER["8b"], hw_with(vram=6144, ram=16384))
        self.assertEqual(result["fit"], "cpu")

    def test_no_fit_reason_names_both_needs_when_there_is_a_card(self):
        result = hwmod.fit(TIER["16b"], hw_with(vram=6144, ram=8192))
        self.assertEqual(result["fit"], "no")
        self.assertIn("12.7 GB of graphics memory", result["reason"])
        self.assertIn("6.0 GB", result["reason"])

    def test_fit_on_empty_inputs_is_no(self):
        self.assertEqual(hwmod.fit({}, {})["fit"], "no")


class Recommend(unittest.TestCase):
    def test_never_recommends_above_max_tier(self):
        rec = hwmod.recommend(hw_with(vram=81920, ram=262144), TIERS, max_tier="4b",
                              available=ALL_IDS)
        self.assertEqual((rec["tier"], rec["where"]), ("4b", "local"))
        self.assertFalse(rec["per_tier"]["8b"]["allowed"])
        self.assertTrue(rec["per_tier"]["4b"]["allowed"])

    def test_picks_the_highest_gpu_tier_that_is_allowed_and_available(self):
        rec = hwmod.recommend(hw_with(vram=24576, ram=32768), TIERS, max_tier="24b",
                              available=ALL_IDS)
        self.assertEqual(rec["tier"], "24b")
        self.assertIn("graphics card", rec["why"])

    def test_a_gpu_tier_that_is_neither_installed_nor_available_is_skipped(self):
        rec = hwmod.recommend(hw_with(vram=24576, ram=32768), TIERS, max_tier="92b",
                              installed={"8b"}, available={"1.5b"})
        self.assertEqual(rec["tier"], "8b")
        self.assertTrue(rec["per_tier"]["8b"]["installed"])
        self.assertFalse(rec["per_tier"]["24b"]["available"])

    def test_processor_only_picks_the_largest_usable_tier(self):
        rec = hwmod.recommend(hw_with(ram=16384, threads=8, avx2=True), TIERS, max_tier="24b",
                              available=ALL_IDS)
        self.assertEqual(rec["tier"], "4b")
        self.assertEqual(rec["where"], "local")
        self.assertIn("usable speed", rec["why"])

    def test_without_a_usable_tier_the_smallest_slow_tier_is_picked(self):
        rec = hwmod.recommend(hw_with(ram=16384, threads=4, avx2=False), TIERS, max_tier="24b",
                              available={"4b", "8b"})
        self.assertEqual(rec["tier"], "4b")
        self.assertEqual(rec["per_tier"]["4b"]["speed"], "slow")
        self.assertIn("slowly", rec["why"])

    def test_nothing_installed_or_available_gives_a_clear_none(self):
        rec = hwmod.recommend(hw_with(ram=16384), TIERS, max_tier="4b")
        self.assertEqual((rec["tier"], rec["where"]), (None, "none"))
        self.assertIn("installed or available", rec["why"])

    def test_cloud_when_the_edition_allows_more_than_the_machine_can_run(self):
        rec = hwmod.recommend(hw_with(ram=4096), TIERS, max_tier="24b", available=ALL_IDS)
        self.assertEqual((rec["tier"], rec["where"]), (None, "cloud"))
        self.assertIn("cloud", rec["why"])

    def test_an_unknown_max_tier_allows_nothing(self):
        rec = hwmod.recommend(hw_with(vram=81920), TIERS, max_tier="999b", available=ALL_IDS)
        self.assertEqual((rec["tier"], rec["where"]), (None, "none"))
        self.assertTrue(all(not row["allowed"] for row in rec["per_tier"].values()))

    def test_per_tier_rows_have_every_contract_field_for_every_tier(self):
        rec = hwmod.recommend(hw_with(vram=8192), TIERS, max_tier="24b", available=ALL_IDS)
        self.assertEqual(list(rec["per_tier"]), [t["id"] for t in TIERS])
        for row in rec["per_tier"].values():
            self.assertEqual(set(row), {"fit", "speed", "reason", "disk_ok", "allowed", "installed",
                                        "available"})
        self.assertEqual(set(rec), {"tier", "where", "why", "per_tier"})

    def test_disk_ok_needs_2_1_times_the_file_size_unless_installed(self):
        hw = hw_with(vram=8192, free_mb=10000)
        rec = hwmod.recommend(hw, TIERS, max_tier="92b", installed={"16b"}, available=ALL_IDS)
        self.assertTrue(rec["per_tier"]["4b"]["disk_ok"])       # 2500 * 2.1 = 5250
        self.assertFalse(rec["per_tier"]["8b"]["disk_ok"])      # 5000 * 2.1 = 10500
        self.assertTrue(rec["per_tier"]["16b"]["disk_ok"])      # installed
        self.assertEqual(rec["tier"], "8b")
        self.assertIn("disk space", rec["why"])

    def test_with_downloads_on_a_second_disk_each_disk_needs_room_for_one_copy(self):
        hw = hw_with(vram=8192, free_mb=6000)                    # the engine's disk
        hw["storage"].update(downloads_separate=True, downloads_free_mb=100000)
        rec = hwmod.recommend(hw, TIERS, max_tier="92b", available=ALL_IDS)
        self.assertTrue(rec["per_tier"]["8b"]["disk_ok"])       # 5000 * 1.05 = 5250 fits in 6000
        self.assertFalse(rec["per_tier"]["16b"]["disk_ok"])     # 9900 * 1.05 does not
        hw["storage"]["downloads_free_mb"] = 3000               # now the downloads disk is the short one
        rec = hwmod.recommend(hw, TIERS, max_tier="92b", available=ALL_IDS)
        self.assertTrue(rec["per_tier"]["4b"]["disk_ok"])       # 2500 * 1.05 = 2625
        self.assertFalse(rec["per_tier"]["8b"]["disk_ok"])
        self.assertEqual(rec["tier"], "8b")
        self.assertIn("in the downloads folder", rec["why"])

    def test_the_why_is_one_sentence_without_a_trailing_full_stop_inside(self):
        rec = hwmod.recommend(hw_with(vram=6144), TIERS, max_tier="24b", available=ALL_IDS)
        self.assertEqual(rec["tier"], "4b")
        self.assertNotIn(". ", rec["why"])

    def test_a_virtualbox_student_machine_with_8_gb_gets_4b_on_the_processor(self):
        fake = base_system(ram_mb=8192)
        fake.files["/sys/class/dmi/id/sys_vendor"] = "innotek GmbH\n"
        fake.files["/sys/class/dmi/id/product_name"] = "VirtualBox\n"
        fake.files[hwmod.OLLAMA_UNIT] = "[Service]\nMemoryHigh=70%\n"
        fake.add_card("card0", "80ee", "beef", driver="vboxvideo")
        rec = hwmod.recommend(fake.detect(), TIERS, max_tier="4b", available=ALL_IDS)
        self.assertEqual((rec["tier"], rec["where"]), ("4b", "local"))
        self.assertEqual(rec["per_tier"]["4b"]["fit"], "cpu")


class Summary(unittest.TestCase):
    def test_summary_is_one_line_with_card_ram_and_threads(self):
        fake = base_system(ram_mb=31800)
        fake.add_card("card0", "10de", "25a2", driver="nouveau")
        fake.commands["lspci"] = (0, LSPCI_NVIDIA)
        text = hwmod.summary(fake.detect())
        self.assertEqual(text, "NVIDIA GeForce RTX 3050 Mobile (driver missing: runs on processor)"
                               " | 31 GB RAM | 8 threads")

    def test_summary_shows_card_memory_when_accelerated(self):
        fake = base_system(ram_mb=31800)
        fake.add_card("card0", "10de", "25a2", driver="nvidia")
        fake.commands["nvidia-smi"] = (0, "NVIDIA GeForce RTX 3050 Laptop GPU, 6144, 6000\n")
        self.assertTrue(hwmod.summary(fake.detect()).startswith(
            "NVIDIA GeForce RTX 3050 Laptop GPU 6 GB (runs AI) | 31 GB RAM"))

    def test_a_wsl_guest_lists_its_virtual_adapters_once_with_a_count(self):
        fake = base_system()
        fake.files["/proc/version"] = "Linux version 6.6.87.2-microsoft-standard-WSL2\n"
        fake.commands["lspci"] = (0,
            '369e:00:00.0 "3D controller [0302]" "Microsoft Corporation [1414]" '
            '"Basic Render Driver [008e]" -p00 "" ""\n'
            '591e:00:00.0 "3D controller [0302]" "Microsoft Corporation [1414]" "Device [008a]" -p00 "" ""\n'
            '70f7:00:00.0 "3D controller [0302]" "Microsoft Corporation [1414]" '
            '"Basic Render Driver [008e]" -p00 "" ""\n')
        hw = fake.detect()
        self.assertEqual([g["name"] for g in hw["gpus"]],
                         ["Microsoft Basic Render Driver", "Hyper-V virtual graphics adapter",
                          "Microsoft Basic Render Driver"])
        self.assertTrue(all(g["vendor"] == "vm" and not g["accelerated"] for g in hw["gpus"]))
        self.assertTrue(hwmod.summary(hw).startswith(
            "2 x Microsoft Basic Render Driver (virtual adapter: runs on processor), "
            "Hyper-V virtual graphics adapter (virtual adapter: runs on processor) |"))

    def test_vm_adapter_names_from_lspci_carry_the_hypervisor_name(self):
        entry = {"slot": "00:0f.0", "vendor_id": "15ad", "device_id": "0405",
                 "vendor": "VMware", "device": "SVGA II Adapter"}
        self.assertEqual(hwmod._lspci_name(entry), "VMware SVGA II Adapter")
        entry = {"slot": "00:02.0", "vendor_id": "80ee", "device_id": "beef",
                 "vendor": "InnoTek Systemberatung GmbH", "device": "VirtualBox Graphics Adapter"}
        self.assertEqual(hwmod._lspci_name(entry), "VirtualBox Graphics Adapter")

    def test_summary_of_an_empty_result_does_not_fail(self):
        self.assertEqual(hwmod.summary({}), "No graphics card | RAM unknown | threads unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
