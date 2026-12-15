# ARTEX MCP stdio server (`artex-mcp-server`)

`cmd/artex-mcp-server` mengekspos instance ARTEX yang sedang berjalan melalui transport stdio JSON-RPC 2.0 Model Context Protocol (MCP) agar klien MCP eksternal dan IDE dapat memeriksa task, coverage, finding, postur egress, dan laporan, atau memulai task dan retest finding melalui HTTP API ARTEX yang terautentikasi.

## Build

```bash
go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
```

## Konfigurasi

| Variabel lingkungan | Wajib | Deskripsi |
| --- | --- | --- |
| `ARTEX_URL` | Ya | URL dasar `http://` atau `https://` server ARTEX (misalnya `http://127.0.0.1:8787`). Kredensial yang disertakan dalam URL akan ditolak. |
| `ARTEX_TOKEN` | Direkomendasikan | JWT Bearer operator yang dikirim dalam `Authorization: Bearer <token>`. Tidak pernah dicatat dalam log atau ditampilkan dalam error. |

## Batasan keamanan

- **Tanpa bypass persetujuan**: persetujuan target-gate dan command-intercept tetap khusus manusia di ARTEX Web UI dan sengaja tidak diekspos sebagai tool MCP.
- **Tidak mengikuti redirect**: redirect HTTP ditolak agar Bearer token tidak bocor ke origin lain.
- **Validasi ID yang ketat**: `task_id` dan `finding_id` harus berupa integer positif sebelum path API dibuat.
- **Payload terbatas**: baris input JSON-RPC dibatasi hingga 1 MiB dan respons HTTP dibatasi hingga 512 KiB.

## Tools yang tersedia

- Read-only: `artex_health`, `artex_list_tasks`, `artex_get_task`, `artex_list_findings`, `artex_get_task_coverage`, `artex_get_task_frontier`, `artex_get_task_egress`, `artex_get_task_report`
- Tindakan operator: `artex_create_task`, `artex_start_finding_retest`
