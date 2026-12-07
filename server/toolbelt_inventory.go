package server

import (
	"encoding/json"
	"log"

	"github.com/Autumn-27/artex/db"
)

// Onda 10 / E4 — the worker sandbox (Dockerfile.worker toolbelt stage) ships a
// pinned command-line inventory. These declarations flow through the EXISTING
// shell-hints channel (assembly.go): kind="shell" rows bound to "worker" get
// appended to Bash's description, so the agent plans against what actually
// exists inside the sandbox — no new prompt section, cache-prefix intact.
//
// The docker e2e test (sandbox/docker_e2e_test.go) asserts the same bin names
// against the real container; toolbelt_inventory_test.go pins the two lists
// together so neither can drift silently.

type toolbeltBin struct{ Key, Description string }

// toolbeltSeeds is the single Go-side source for the shell-row seeds. Every
// key MUST exist in Dockerfile.worker (apt list or npm install) — the drift
// test enforces it. Descriptions double as the hint text the model reads;
// they state capability, never promise paths the image might not carry.
func toolbeltSeeds() []toolbeltBin {
	return []toolbeltBin{
		{"hydra", "parallel login brute-forcer (ssh, http-form, rdp, postgres and friends) — pair with a wordlist you fetch or generate"},
		{"john", "John the Ripper (jumbo) offline password cracker — pick the format with --format, rules via --rule"},
		{"hashcat", "hashcat CPU/GPU hash cracker — -m <mode> selects the hash type; --show recovers cracked pairs"},
		{"ncrack", "network service cracker (ssh/ftp/http-auth discovery + brute) — use when hydra's module set misses the service"},
		{"sshpass", "non-interactive ssh/scp password auth (sshpass -p SECRET ssh ...) — the password rides argv, mind ps on shared hosts"},
		{"node", "Node.js v22.23.4 (pinned tarball+sha256) JavaScript runtime for agent-generated scripts"},
		{"npm", "npm bundled with the pinned Node — global installs land under /usr/local/lib/node_modules"},
		{"playwright-cli", "Playwright CLI 0.1.22 with chromium preinstalled — drive SPAs post-login through Bash (`playwright-cli open --browser=chromium <url>`, then goto/click/snapshot); the CLI default channel 'chrome' is NOT in the image, ALWAYS pass --browser=chromium there; browsers cached at PLAYWRIGHT_BROWSERS_PATH"},
		// Onda 14 / E9: read-only clients as the NON-HTTP evidence channel. A money,
		// wallet, queue or ledger finding is proven by querying the datastore; without
		// these bins the only proof left was HTTP (the audit named this exact gap).
		{"psql", "PostgreSQL client — read-only evidence from a relational target or your own ledger (`psql \"$DSN\" -c 'select …'`); pair with -tA for machine-readable output"},
		{"mysql", "MySQL/MariaDB client — same role for MySQL targets (`mysql -h host -u user -pPASS -e 'select …'`); mind that the password rides argv on shared hosts"},
		{"redis-cli", "Redis client — inspect queues, caches and rate-limit counters as evidence (`redis-cli -h host info keyspace`, `--scan` for keys) — prefer --scan over KEYS on big datasets"},
	}
}

// seedToolbelt inserts every declaration above, idempotently, bound to worker.
// Called from wireTools next to the traffic-tool seeds; failures log and move
// on (a missing hint degrades the prompt, never the boot).
func seedToolbelt(pg *db.DB) {
	workerAgents, _ := json.Marshal([]string{"worker"})
	for _, b := range toolbeltSeeds() {
		if err := pg.SeedShellTool(b.Key, b.Description, workerAgents); err != nil {
			log.Printf("[tools] seed shell %s failed: %v", b.Key, err)
		}
	}
}
