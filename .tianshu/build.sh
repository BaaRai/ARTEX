#!/usr/bin/env bash
# 朱雀部署构建脚本：ARTEX 面板（前端静态导出 + 内嵌 UI 的 Go 单二进制）+
# 渗透测试工具链（与上游 Dockerfile 运行镜像对齐，产物在 /app/bin、/app/rootfs 等）。
#
# 编译镜像：ccr.suzaku.cloud/contentlabs/build-node-go:go1.27.3-node22.23.4
# 运行镜像：ccr.suzaku.cloud/contentlabs/python:3.12-slim
# 产物：$TS_ARTIFACT_DIR/{artex,bin/,rootfs/,pylib/,skills/,wordlists/,sqlmap/,nuclei-templates/}
set -euo pipefail

cd "${TS_WORKSPACE:-$PWD}"
: "${TS_ARTIFACT_DIR:?TS_ARTIFACT_DIR 未设置}"
ARTIFACT_DIR="$TS_ARTIFACT_DIR"
mkdir -p "$ARTIFACT_DIR"

export CI=1
export NEXT_TELEMETRY_DISABLED=1
export NPM_CONFIG_FUND=false
export NPM_CONFIG_AUDIT=false
export GOPROXY="${GOPROXY:-https://goproxy.cn,https://proxy.golang.org,direct}"
export GOTOOLCHAIN=local

echo "[artex] $(go version) | node $(node --version) | npm $(npm --version)"

# 1) 前端静态导出（Next.js static export -> web/out）
(cd web && npm ci --ignore-scripts --no-audit --no-fund)
(cd web && npm run build:static)

# 2) 同步到 Go 内嵌目录并编译（复用上游 build.sh，走官方发布同一套 flags）
rm -rf server/webui/dist
mkdir -p server/webui/dist
cp -a web/out/. server/webui/dist/

ARTEX_SKIP_FRONTEND=1 \
ARTEX_COMPRESS=off \
ARTEX_BUILD_VERSION="${ARTEX_VERSION:-v0.7.2}" \
ARTEX_REVISION="${TS_COMMIT_SHA:-}" \
ARTEX_OUTPUT="$ARTIFACT_DIR/artex" \
  bash ./build.sh --target linux/amd64

test -s "$ARTIFACT_DIR/artex" || { echo "[artex] 二进制未生成" >&2; exit 1; }

# 3) 随包资源：技能目录（面板会读取 /app/skills）、内置词表
rm -rf "$ARTIFACT_DIR/skills" "$ARTIFACT_DIR/wordlists"
cp -a skills "$ARTIFACT_DIR/skills"
if [ -d wordlists ]; then
  cp -a wordlists "$ARTIFACT_DIR/wordlists"
fi

# 4) 工具链：系统工具取自 Debian 包（含依赖闭包解到 /app/rootfs，/app/bin 放 wrapper），
#    静态工具取上游 Dockerfile 的固定版本 + sha256。
echo "[artex] 打包渗透测试工具链"
TOOLS_TMP="$(mktemp -d)"
trap 'rm -rf "$TOOLS_TMP"' EXIT
ROOTFS="$ARTIFACT_DIR/rootfs"
mkdir -p "$ARTIFACT_DIR/bin" "$ROOTFS"

# 构建镜像若不是 bookworm，临时指向 bookworm 源（运行镜像 python:3.12-slim 基于 Debian 13，
# bookworm 二进制/库在更新的 glibc 上可直接运行）
CODENAME="$(. /etc/os-release && echo "${VERSION_CODENAME:-}")"
APT_SRC=()
if [ "$CODENAME" != "bookworm" ]; then
  printf 'deb http://deb.debian.org/debian bookworm main\ndeb http://deb.debian.org/debian bookworm-updates main\ndeb http://security.debian.org/debian-security bookworm-security main\n' > "$TOOLS_TMP/bookworm.list"
  APT_SRC=(-o Dir::Etc::sourcelist="$TOOLS_TMP/bookworm.list" -o Dir::Etc::sourceparts="-")
fi
apt-get "${APT_SRC[@]}" -o Acquire::Retries=8 update -qq
apt-get "${APT_SRC[@]}" -o Acquire::Retries=8 install -y -qq --no-install-recommends python3-pip unzip xz-utils >/dev/null

APT_TOOLS="curl wget git jq unzip xz-utils ripgrep dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap iproute2 net-tools fping arp-scan arping openssh-client sqlite3 xxd sshpass traceroute tcpdump"
mkdir -p "$TOOLS_TMP/debs"
mapfile -t PKGS < <(apt-cache "${APT_SRC[@]}" depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks --no-replaces --no-enhances $APT_TOOLS | grep -E '^[a-z0-9]' | sort -u)
download_one() { apt-get ${APT_OPTS:-} -qq download "$1" >/dev/null 2>&1 || true; }
export -f download_one
export APT_OPTS="${APT_SRC[*]:-}"
( cd "$TOOLS_TMP/debs" && printf '%s\n' "${PKGS[@]}" | xargs -P 8 -n 1 bash -c 'download_one "$1"' _ ) || true
echo "[artex] 下载 deb: $(ls "$TOOLS_TMP/debs"/*.deb 2>/dev/null | wc -l) 个"
for deb in "$TOOLS_TMP"/debs/*.deb; do
  name="$(dpkg-deb -f "$deb" Package)"
  case "$name" in
    # 基础库用运行镜像自带的（glibc/ld.so 版本须一致）；python3-pip 仅构建期使用
    libc6|libc-bin|tzdata|debconf|dpkg|perl-base|perl|libperl5.36|install-info|python3-pip|python3-pkg-resources|python3-setuptools|python3-wheel|python3.11|libpython3.11|libpython3.11-minimal|libpython3.11-stdlib|python3-minimal|python3.11-minimal) continue ;;
  esac
  dpkg-deb -x "$deb" "$ROOTFS"
done

# dpkg-deb -x 不执行 postinst，alternatives 需自行落地：libblas/liblapack 指向 openblas-pthread
if [ -d "$ROOTFS/usr/lib/x86_64-linux-gnu/openblas-pthread" ]; then
  cp -L "$ROOTFS/usr/lib/x86_64-linux-gnu/openblas-pthread/"* "$ROOTFS/usr/lib/x86_64-linux-gnu/"
  rm -rf "$ROOTFS/usr/lib/x86_64-linux-gnu/openblas-pthread"
fi
rm -rf "$ROOTFS/usr/lib/x86_64-linux-gnu/openblas-openmp" "$ROOTFS/usr/lib/x86_64-linux-gnu/openblas-serial" \
       "$ROOTFS/usr/lib/x86_64-linux-gnu/blis-openmp" "$ROOTFS/usr/lib/x86_64-linux-gnu/blis-pthread" "$ROOTFS/usr/lib/x86_64-linux-gnu/blis-serial" \
       "$ROOTFS/usr/share/doc" "$ROOTFS/usr/share/man" "$ROOTFS/usr/share/locale" "$ROOTFS/usr/share/perl" "$ROOTFS/usr/share/perl5" \
       "$ROOTFS/usr/share/info" "$ROOTFS/usr/share/gitweb" "$ROOTFS/usr/share/git-gui"

# 平台打包制品时不保留符号链接（libcurl.so.4 -> libcurl.so.4.8.0 等），全部解引用成实体文件
find "$ROOTFS" -type l | while IFS= read -r l; do
  t="$l"; i=0
  while [ -L "$t" ] && [ "$i" -lt 8 ]; do
    link="$(readlink "$t")"
    case "$link" in /*) t="$ROOTFS$link" ;; *) t="$(dirname "$t")/$link" ;; esac
    i=$((i+1))
  done
  if [ -f "$t" ]; then
    ln -f "$t" "$l" 2>/dev/null || true
  fi
done
find "$ROOTFS" -type l -delete 2>/dev/null || true

# 为 rootfs 里的可执行文件生成 wrapper（运行时在 /app）
LD_PATH_EXPORT='export LD_LIBRARY_PATH="/app/rootfs/usr/lib/x86_64-linux-gnu:/app/rootfs/lib/x86_64-linux-gnu:${LD_LIBRARY_PATH:-}"'
for d in usr/bin bin usr/sbin sbin; do
  [ -d "$ROOTFS/$d" ] || continue
  for f in "$ROOTFS/$d"/*; do
    [ -x "$f" ] || continue
    n="$(basename "$f")"
    [ -e "$ARTIFACT_DIR/bin/$n" ] && continue
    cat > "$ARTIFACT_DIR/bin/$n" <<WRAP
#!/bin/sh
$LD_PATH_EXPORT
exec "/app/rootfs/$d/$n" "\$@"
WRAP
    chmod 0755 "$ARTIFACT_DIR/bin/$n"
  done
done

cat > "$ARTIFACT_DIR/bin/nmap" <<WRAP
#!/bin/sh
$LD_PATH_EXPORT
exec /app/rootfs/usr/bin/nmap --datadir=/app/rootfs/usr/share/nmap "\$@"
WRAP
cat > "$ARTIFACT_DIR/bin/arp-scan" <<WRAP
#!/bin/sh
$LD_PATH_EXPORT
exec /app/rootfs/usr/sbin/arp-scan --ouifile=/app/rootfs/usr/share/arp-scan/ieee-oui.txt --macfile=/app/rootfs/usr/share/arp-scan/mac-vendor.txt "\$@"
WRAP
cat > "$ARTIFACT_DIR/bin/git" <<WRAP
#!/bin/sh
$LD_PATH_EXPORT
export GIT_EXEC_PATH="/app/rootfs/usr/lib/git-core"
export GIT_TEMPLATE_DIR="/app/rootfs/usr/share/git-core/templates"
exec /app/rootfs/usr/bin/git "\$@"
WRAP
chmod 0755 "$ARTIFACT_DIR/bin/nmap" "$ARTIFACT_DIR/bin/arp-scan" "$ARTIFACT_DIR/bin/git"

mk_wrapper() {
  cat > "$ARTIFACT_DIR/bin/$1" <<WRAP
#!/bin/sh
$LD_PATH_EXPORT
exec "/app/rootfs$2" "\$@"
WRAP
  chmod 0755 "$ARTIFACT_DIR/bin/$1"
}
[ -x "$ROOTFS/bin/nc.openbsd" ] && mk_wrapper nc /bin/nc.openbsd
[ -x "$ROOTFS/usr/bin/inetutils-telnet" ] && mk_wrapper telnet /usr/bin/inetutils-telnet
[ -x "$ROOTFS/usr/bin/traceroute.db" ] && mk_wrapper traceroute /usr/bin/traceroute.db

# 静态侦察工具（与上游 Dockerfile 相同版本与 sha256）
fetch() {
  base="$1"; asset="$2"; want="$3"; name="$4"
  d="$TOOLS_TMP/fetch_$name"; mkdir -p "$d/x"
  curl -fsSL --retry 8 --retry-all-errors --retry-delay 2 "$base/$asset" -o "$d/$asset"
  got="$(sha256sum "$d/$asset" | cut -d' ' -f1)"
  [ "$want" = "$got" ] || { echo "[artex] 校验失败 $asset: want $want got $got" >&2; return 1; }
  case "$asset" in *.zip) unzip -q "$d/$asset" -d "$d/x" ;; *) tar -xzf "$d/$asset" -C "$d/x" ;; esac
  find "$d/x" -type f -name "$name" -exec install -m 0755 {} "$ARTIFACT_DIR/bin/" \;
  test -x "$ARTIFACT_DIR/bin/$name"
}
gh="https://github.com"
fetch "$gh/projectdiscovery/nuclei/releases/download/v3.11.1" "nuclei_3.11.1_linux_amd64.zip" "ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6" nuclei
fetch "$gh/projectdiscovery/httpx/releases/download/v1.12.0" "httpx_1.12.0_linux_amd64.zip" "9d8439e8b6c9aa7d1e2314817a392e00d5178da3af5652f7475f88868f418f76" httpx
fetch "$gh/projectdiscovery/subfinder/releases/download/v2.17.0" "subfinder_2.17.0_linux_amd64.zip" "a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37" subfinder
fetch "$gh/projectdiscovery/katana/releases/download/v1.8.0" "katana_1.8.0_linux_amd64.zip" "cb027ae99d0757061b70c07a15c7a80f62c5a535ab52c4a329f80c4b0a7309d2" katana
fetch "$gh/ffuf/ffuf/releases/download/v2.3.0" "ffuf_2.3.0_linux_amd64.tar.gz" "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb" ffuf
fetch "$gh/hahwul/dalfox/releases/download/v3.2.4" "dalfox-v3.2.4-linux-x86_64-musl.tar.gz" "c11cfd2f8261973f0a2a2a1eba5a147ce77712a29acfa6343f9847fb8bb7eca2" dalfox

# sqlmap（固定提交）
rm -rf "$ARTIFACT_DIR/sqlmap"
git clone --quiet --depth 1 --branch 1.9.9 https://github.com/sqlmapproject/sqlmap "$ARTIFACT_DIR/sqlmap"
test "$(git -C "$ARTIFACT_DIR/sqlmap" rev-parse HEAD)" = "cceda39208b5aad478de2c3f731df4239d9881f6"
rm -rf "$ARTIFACT_DIR/sqlmap/.git"
cat > "$ARTIFACT_DIR/bin/sqlmap" <<'WRAP'
#!/bin/sh
exec python3 /app/sqlmap/sqlmap.py "$@"
WRAP
chmod 0755 "$ARTIFACT_DIR/bin/sqlmap"

# nuclei 模板（固定提交，nuclei 通过 NUCLEI_TEMPLATES_DIR 读取）
rm -rf "$ARTIFACT_DIR/nuclei-templates"
git clone --quiet --depth 1 --branch v10.5.1 https://github.com/projectdiscovery/nuclei-templates "$ARTIFACT_DIR/nuclei-templates"
test "$(git -C "$ARTIFACT_DIR/nuclei-templates" rev-parse HEAD)" = "79fb682760ab3d5b0e22afbb44709353cbebf023"
rm -rf "$ARTIFACT_DIR/nuclei-templates/.git"

# 运行镜像自带 python3.12 与 pip；构建镜像 python 是 3.11，这里按 cp312 wheel 下载并校验哈希
rm -rf "$ARTIFACT_DIR/pylib"
mkdir -p "$ARTIFACT_DIR/pylib"
if python3 -m pip install --quiet --no-cache-dir --disable-pip-version-check --ignore-requires-python \
    --python-version 3.12 --implementation cp --abi cp312 --only-binary=:all: \
    --platform manylinux_2_28_x86_64 --platform manylinux_2_17_x86_64 --platform manylinux2014_x86_64 \
    --target "$ARTIFACT_DIR/pylib" --require-hashes -r requirements-system.lock 2>&1 | tail -3; then
  echo "[artex] pylib 安装完成"
else
  echo "[artex] WARN: pylib 安装失败，跳过 Python 三方库" >&2
  rm -rf "$ARTIFACT_DIR/pylib"
fi

# 校验
chmod -R a+rX "$ARTIFACT_DIR/rootfs" "$ARTIFACT_DIR/bin" "$ARTIFACT_DIR/sqlmap" "$ARTIFACT_DIR/nuclei-templates" 2>/dev/null || true
for t in curl wget git jq rg dig nmap nc telnet whois fping arp-scan ssh sqlite3 sshpass traceroute tcpdump nuclei httpx subfinder katana ffuf dalfox sqlmap; do
  test -x "$ARTIFACT_DIR/bin/$t" || { echo "[artex] 缺少工具: $t" >&2; exit 1; }
done
templates="$(NUCLEI_TEMPLATES_DIR="$ARTIFACT_DIR/nuclei-templates" DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true "$ARTIFACT_DIR/bin/nuclei" -tl -silent -duc 2>/dev/null | wc -l)"
echo "[artex] nuclei 模板数: $templates"
test "$templates" -gt 10000

echo "[artex] 构建完成，产物大小 $(du -sh "$ARTIFACT_DIR" | cut -f1)"
