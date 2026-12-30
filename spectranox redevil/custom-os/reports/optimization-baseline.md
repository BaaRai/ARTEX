# Spectranox OS — Block 0 Measured Multi-Tier Baseline (`run35`)

**Measured:** 2026-12-30 (VirtualBox 7.2, `launch-spectranox.ps1`, `F:\SpectranoxOS-Images\run35\spectranox-1.0-amd64.iso`, `spectranox-noactivate`, Hyper-V NEM safe vCPU configuration: `1 vCPU` on 1.5/2 GB, `3 vCPUs + maxcpus=2` on 4/8 GB).

## Measured Baseline Table

| Allocated RAM | `MemTotal` | `SPECTRANOX_HW_TIER` | Used RAM | Available RAM | Free (unbuffered) | ZRAM (`zstd`) | Boot Time (`systemd-analyze`) | Failed Units | `xfwm4` `use_compositing` | Desktop + Taskbar Render | Screenshot |
|---|---:|---|---:|---:|---:|---:|---|---:|---|---|---|
| **1.5 GB** (`1536 MB`, 1 vCPU) | `1465 MB` | `low` | **561 MB** | **904 MB** | `123 MB` | `1.4G` | **25.396s** (`6.485s` kernel + `18.911s` userspace) | `0` | `true` *(confirmed defect #1)* | Clean (`xfdesktop`, `spectranox-topbar`, `spectranox-dock`, `spectranox-clock`, `spectranox-graphs`) | `D:\SpectranoxOS-Images\ag-bench-shots\block0-1536mb.png` |
| **2.0 GB** (`2048 MB`, 1 vCPU) | `1969 MB` | `low` | **574 MB** | **1395 MB** | `629 MB` | `1.9G` | **25.381s** (`6.501s` kernel + `18.879s` userspace) | `0` | `true` *(confirmed defect #1)* | Clean (all 5 desktop/shell windows) | `D:\SpectranoxOS-Images\ag-bench-shots\block0-2048mb.png` |
| **4.0 GB** (`4096 MB`, `maxcpus=2`) | `3917 MB` | `mid` | **768 MB** | **3149 MB** | `2533 MB` | `3.8G` | **20.743s** (`6.544s` kernel + `14.199s` userspace) | `0` | `true` *(software-display)* | Clean (all 5 desktop/shell windows) | `D:\SpectranoxOS-Images\ag-bench-shots\block0-4096mb.png` |
| **8.0 GB** (`8192 MB`, `maxcpus=2`) | `7943 MB` | `standard` | **1008 MB** | **6935 MB** | `6532 MB` | `7.8G` | **21.164s** (`6.780s` kernel + `14.383s` userspace) | `0` | `true` *(software-display)* | Clean (all 5 desktop/shell windows) | `D:\SpectranoxOS-Images\ag-bench-shots\block0-8192mb.png` |
