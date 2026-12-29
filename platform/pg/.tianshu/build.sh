#!/usr/bin/env bash
# 朱雀部署构建脚本：ARTEX 专用 PostgreSQL 16.4（x86_64 / glibc）。
#
# 平台镜像目录里没有 postgres 运行时镜像，这里把 Zonky embedded-postgres-binaries
# 的独立发行包（bin/initdb、postgres、pg_ctl + lib/ + share/）打进产物；
# 运行镜像用 debian:bookworm-slim（glibc 2.36，已本地验证可运行）。
# 产物：$TS_ARTIFACT_DIR/pg/{bin,lib,share}
set -euo pipefail

: "${TS_ARTIFACT_DIR:?TS_ARTIFACT_DIR 未设置}"
ARTIFACT_DIR="$TS_ARTIFACT_DIR"
mkdir -p "$ARTIFACT_DIR/pg"

JAR_URL="https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-linux-amd64/16.4.0/embedded-postgres-binaries-linux-amd64-16.4.0.jar"
JAR_SHA256="14a5cf546aee7d327a2f5b46be6c571f2f724a2b485c270d46f3e44a1ac3df18"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if ! command -v unzip >/dev/null 2>&1 || ! command -v xz >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends unzip xz-utils >/dev/null
fi

curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 "$JAR_URL" -o "$TMP/pg.jar"
echo "${JAR_SHA256}  ${TMP}/pg.jar" | sha256sum -c -

( cd "$TMP" && unzip -q pg.jar postgres-linux-x86_64.txz )
mkdir -p "$TMP/pg"
tar -xJf "$TMP/postgres-linux-x86_64.txz" -C "$TMP/pg"
# 平台打包制品时不保留符号链接（libpq.so.5 -> libpq.so.5.16 等），这里解引用成实体文件
cp -aL "$TMP/pg/." "$ARTIFACT_DIR/pg/"
rm -rf "$ARTIFACT_DIR/pg/share/doc" "$ARTIFACT_DIR/pg/share/man" "$ARTIFACT_DIR/pg/lib/pkgconfig"
find "$ARTIFACT_DIR/pg/lib" -maxdepth 1 -name '*.a' -delete
chmod 0755 "$ARTIFACT_DIR/pg/bin/"*

if [ "$(uname -m)" = "x86_64" ]; then
  LD_LIBRARY_PATH="$ARTIFACT_DIR/pg/lib" "$ARTIFACT_DIR/pg/bin/postgres" --version
fi

test -s "$ARTIFACT_DIR/pg/bin/initdb"
test -s "$ARTIFACT_DIR/pg/bin/postgres"
echo "[artex-pg] 构建完成，产物大小 $(du -sh "$ARTIFACT_DIR/pg" | cut -f1)"
