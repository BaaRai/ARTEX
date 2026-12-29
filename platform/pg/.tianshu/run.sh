#!/bin/sh
# 朱雀部署容器入口：ARTEX 专用 PostgreSQL 16。
#
# 平台约定：本脚本随产物放到 /app/run.sh，由容器入口以 `run.sh start` 调用。
# 数据目录 /app/data/pgdata（PVC 挂载在 /app/data）。
# 环境变量（由应用运行时配置 / 加密凭据下发）：
#   ARTEX_PG_USER（默认 artex）、ARTEX_PG_PASSWORD（必填，首启写入 initdb）、ARTEX_PG_DBNAME（默认 artex）
set -eu

PG=/app/pg
DATA=/app/data/pgdata
RUN=/app/data/run
export LD_LIBRARY_PATH="$PG/lib"

case "${1:-start}" in
  start)
    mkdir -p /app/data "$RUN"
    # postgres 不允许以 root 运行：容器内是 root 时降到 nobody(65534)
    if [ "$(id -u)" = "0" ]; then
      chown 65534:65534 /app/data "$RUN" 2>/dev/null || true
      chmod 0700 /app/data 2>/dev/null || true
      AS="setpriv --reuid=65534 --regid=65534 --clear-groups"
    else
      AS=""
    fi

    if [ ! -s "$DATA/PG_VERSION" ]; then
      echo "[artex-pg] 首次启动，初始化数据目录"
      rm -rf "$DATA"
      mkdir -p "$DATA"
      chown 65534:65534 "$DATA" 2>/dev/null || true
      chmod 0700 "$DATA" 2>/dev/null || true
      USER_NAME="${ARTEX_PG_USER:-artex}"
      if [ -n "${ARTEX_PG_PASSWORD:-}" ]; then
        PGPW="$ARTEX_PG_PASSWORD"
        PW="$RUN/.pw"
        printf '%s' "$PGPW" > "$PW"
        unset PGPW
        chown 65534:65534 "$PW" 2>/dev/null || true
        chmod 0600 "$PW"
        $AS "$PG/bin/initdb" -D "$DATA" -U "$USER_NAME" --pwfile="$PW" \
          --auth-host=scram-sha-256 --auth-local=trust -E UTF8 --locale=C >/dev/null
        rm -f "$PW"
        # 允许集群内其它 Pod（ARTEX 面板）以密码从任意地址连接
        printf 'host all all 0.0.0.0/0 scram-sha-256\nhost all all ::/0 scram-sha-256\n' >> "$DATA/pg_hba.conf"
      else
        echo "[artex-pg] 未设置 ARTEX_PG_PASSWORD，按无密码初始化（仅限内网测试）" >&2
        $AS "$PG/bin/initdb" -D "$DATA" -U "$USER_NAME" \
          --auth-host=trust --auth-local=trust -E UTF8 --locale=C >/dev/null
        printf 'host all all 0.0.0.0/0 trust\nhost all all ::/0 trust\n' >> "$DATA/pg_hba.conf"
      fi
    fi

    if [ ! -f /app/data/.db_ready ]; then
      DB="${ARTEX_PG_DBNAME:-artex}"
      USER_NAME="${ARTEX_PG_USER:-artex}"
      echo "CREATE DATABASE \"$DB\" OWNER \"$USER_NAME\";" \
        | $AS "$PG/bin/postgres" --single -D "$DATA" postgres >/dev/null
      touch /app/data/.db_ready
    fi

    exec $AS "$PG/bin/postgres" -D "$DATA" \
      -c listen_addresses='0.0.0.0' \
      -c port=5432 \
      -c unix_socket_directories="$RUN" \
      -c shared_buffers=128MB \
      -c max_connections=100 \
      -c log_min_messages=warning
    ;;
  stop)
    ;;
  *)
    echo "未知动作: $1 (用法: run.sh [start])" >&2
    exit 2
    ;;
esac
