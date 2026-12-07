import sys

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

p = "Dockerfile.worker"
s = open(p, encoding="utf-8").read()
lines = s.split("\n")


def hunks(ls):
    out = []
    i = 0
    while i < len(ls):
        if ls[i].startswith("<<<<<<<"):
            mid = next(j for j in range(i, len(ls)) if ls[j].startswith("======="))
            end = next(j for j in range(mid, len(ls)) if ls[j].startswith(">>>>>>>"))
            out.append((i, mid, end))
            i = end + 1
        else:
            i += 1
    return out


hs = hunks(lines)
assert len(hs) == 3, f"esperava 3 hunks, achei {len(hs)}"

# --- hunk 3 (env): união com continuação correta -----------------------------
i, mid, end = hs[2]
ours = lines[i + 1:mid]        # ['    GPG_KEY=""']
theirs = lines[mid + 1:end]    # WORDLISTS_DIR / FFUF_WORDLISTS_DIR
assert ours[0].strip().startswith("GPG_KEY"), ours
new3 = [ours[0].rstrip() + " \\"] + [t.rstrip() for t in theirs[:-1]] + [theirs[-1]]

# --- hunk 2 (bloco final da imagem): união com os dois intentos -------------
i, mid, end = hs[1]
new2 = """    chown -R 10001:10001 /workspace /home/exec; \\
    find / -xdev -perm /6000 -type f -exec chmod a-s {} +

# artex-runner sets PYTHONPYCACHEPREFIX to this directory so Python never reads
# a __pycache__ shipped inside /workspace. Prebuilding the system modules here
# keeps imports from recompiling the stdlib on every run.
RUN python3 -X pycache_prefix=/usr/local/lib/artex-pycache -m compileall -q -j0 \\
      "$(python3 -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')" /usr/lib/python3/dist-packages

COPY --from=wrap-build /out/artex-exec-wrap /usr/local/bin/artex-exec-wrap
# 0711 on /root lets the executor traverse into root's playwright browser cache
# (same arrangement as the main image, whose stage-3 does this chmod too).
RUN chmod 0755 /usr/local/bin/artex-exec-wrap && chmod 0711 /root

# nmap on the worker PATH is the task-proxy TCP connect scan (cmd/artex-nmap):
# /usr/local/bin comes before /usr/bin, and the stock /usr/bin/nmap has no route.
COPY --from=wrap-build /out/artex-nmap /usr/local/bin/nmap
RUN chmod 0755 /usr/local/bin/nmap

# Bundled ffuf wordlists: the agent runs in this image, not in the panel.
COPY wordlists/ /opt/wordlists/
RUN chmod -R a+rX /opt/wordlists""".split("\n")

# --- hunk 1 (estágios): fica OURS — suite de scanners + runtime python -------
i, mid, end = hs[0]
new1 = lines[i + 1:mid]

out = lines[: hs[0][0]] + new1 + lines[hs[0][2] + 1: hs[1][0]] + new2 + \
    lines[hs[1][2] + 1: hs[2][0]] + new3 + lines[hs[2][2] + 1:]
open(p, "w", encoding="utf-8", newline="").write("\n".join(out))
print("Dockerfile.worker resolvido; linhas:", len(out))
print("marcadores restantes:", sum(1 for l in out if l.startswith(("<<<<<<<", "=======", ">>>>>>>"))))