import re
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

FILES = ["activity_api.go", "findings_api.go", "chat_api.go", "llm_config.go", "traffic_api.go",
         "settings_api.go", "skills_api.go", "agent_admin_api.go", "profile_model_api.go",
         "server_mgmt.go", "routes.go", "server.go", "customtool.go"]


def exists(rev, path):
    r = subprocess.run(["git", "cat-file", "-e", f"{rev}:{path}"], capture_output=True)
    return r.returncode == 0


print("== propriedade dos arquivos server/*.go ==")
for f in FILES:
    print(f"  {f:<24} meu(HEAD)={'sim' if exists('HEAD', 'server/' + f) else 'nao'}  base(MERGE_HEAD)={'sim' if exists('MERGE_HEAD', 'server/' + f) else 'nao'}")

# ---- seção DIFERENTES do relatório de duplicatas -----------------------------
out = subprocess.run(["python", "tmp_dups.py"], capture_output=True, text=True, encoding="utf-8").stdout
sec = out.split("== DIFERENTES")
if len(sec) > 1:
    linhas = [l for l in sec[1].split("\n") if l.strip()][:45]
    print(f"\n== DIFERENTES ({len(linhas)}) ==")
    for l in linhas:
        print(l)
else:
    print("(nenhuma)")