#!/usr/bin/env bash
# 朱雀部署构建脚本：ARTEX 面板（前端静态导出 + 内嵌 UI 的 Go 单二进制）。
#
# 编译镜像：ccr.suzaku.cloud/contentlabs/build-node-go:go1.27.3-node22.23.4
# 运行镜像：ccr.suzaku.cloud/contentlabs/python:3.12-slim
# 产物：$TS_ARTIFACT_DIR/{artex,skills/,wordlists/,...}（平台部署时放到容器 /app）
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"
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

echo "[artex] 构建完成，产物大小 $(du -sh "$ARTIFACT_DIR" | cut -f1)"
