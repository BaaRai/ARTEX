#!/bin/sh
# 朱雀部署容器入口：ARTEX 面板。
#
# 平台约定：本脚本随产物放到 /app/run.sh，由容器入口以 `run.sh start` 调用。
# 环境变量由应用运行时配置下发（见 devops 应用 ARTEX 的配置页）：
#   ARTEX_PG_HOST / ARTEX_PG_PORT / ARTEX_PG_USER / ARTEX_PG_PASSWORD / ARTEX_PG_DBNAME / ARTEX_PG_SSLMODE
#   ARTEX_SANDBOX=off（平台是单容器 K8s 落点，没有 Docker socket / artex-runner）
#   ARTEX_JWT_KEY_DIR=/app/data/keys、ARTEX_SKILL_DIR=/app/skills
set -eu

case "${1:-start}" in
  start)
    cd /app
    mkdir -p /app/data /app/data/keys /app/skills
    chmod 0755 /app/artex /app/run.sh 2>/dev/null || true
    # 数据盘（PVC）挂载在 /app/data：密钥放在其下的 keys/（服务会收紧到 0700）
    export ARTEX_JWT_KEY_DIR="${ARTEX_JWT_KEY_DIR:-/app/data/keys}"
    export ARTEX_SKILL_DIR="${ARTEX_SKILL_DIR:-/app/skills}"
    export ARTEX_SANDBOX="${ARTEX_SANDBOX:-off}"

    # 随镜像打包的工具链（/app/bin 为 wrapper，/app/rootfs 为 Debian 包内容）
    export PATH="/app/bin:${PATH:-/usr/local/bin:/usr/bin:/bin}"
    export GIT_EXEC_PATH="/app/rootfs/usr/lib/git-core"
    export GIT_TEMPLATE_DIR="/app/rootfs/usr/share/git-core/templates"
    export NUCLEI_TEMPLATES_DIR="/app/nuclei-templates"
    export DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true
    export WORDLISTS_DIR="/app/wordlists"
    export FFUF_WORDLISTS_DIR="/app/wordlists"
    if [ -d /app/pylib ]; then
      export PYTHONPATH="/app/pylib${PYTHONPATH:+:$PYTHONPATH}"
    fi

    # 容器内监听所有地址；8787 由平台 Service/Ingress 暴露，8788 是流量录制代理（仅集群内可达）
    exec /app/artex \
      -addr "${ARTEX_LISTEN_ADDR:-0.0.0.0:8787}" \
      -proxy "${ARTEX_PROXY_ADDR:-0.0.0.0:8788}" \
      -data /app/data
    ;;
  stop)
    ;;
  status)
    exec /app/artex --help >/dev/null 2>&1 || true
    ;;
  *)
    echo "未知动作: $1 (用法: run.sh [start])" >&2
    exit 2
    ;;
esac
