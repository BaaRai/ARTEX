# 安装 ARTEX

[English](INSTALL.md) · [Bahasa Indonesia](INSTALL.id.md) · [Deutsch](INSTALL.de.md) · [日本語](INSTALL.ja.md) · [Русский](INSTALL.ru.md) · [简体中文](INSTALL.zh-CN.md)

ARTEX 需要自行部署。官方支持的部署方式是使用 Docker Compose 同时启动 ARTEX 和 PostgreSQL。
执行探索任务需要大语言模型（LLM）的 API 密钥。你可以先启动控制台，稍后再通过界面添加密钥。

| 安装方式 | 环境要求 | 适用场景 |
| --- | --- | --- |
| 一键安装脚本 | 带 Compose v2 的 Docker，或 Go 1.26 和 Node 22 | 希望由脚本选择 Docker 部署或本地构建 |
| Docker Compose | Docker Engine 28+ 或 Docker Desktop、Compose v2、buildx | 希望了解并控制每一步 |
| 预编译程序或源码构建 | Go 1.26、Node 22、已有的 PostgreSQL 实例，在 Linux 上以 root 身份启动 | 无法运行 Docker 或希望只部署一个可执行文件 |

## 环境要求

- Docker Engine 需要安装 Compose v2 和 buildx 插件。Docker Desktop 已包含两者。缺少 buildx 时，从仓库构建会报错 `failed to parse platform`。
- 如果能通过 Unix 套接字访问 API，也可以使用无根模式（rootless）的 Podman 作为容器引擎。运行器在容器内始终连接 `/var/run/docker.sock`，Compose 根据 `ARTEX_DOCKER_SOCK` 挂载宿主机上的套接字。`install.sh` 和 `update.sh` 会通过 `podman info` 查找无根模式的 Podman 套接字，校验后写入 `.env`。其他引擎路径需自行设置 `ARTEX_DOCKER_SOCK`。无根模式下的任务网络、cgroup 限制、端口发布和工作区所有权尚未验证（#799，后续跟进 #742），脚本仍会提示这一点。
- Compose 配置会启动 PostgreSQL 16。本地运行二进制程序或单独启动容器时，需要已有的数据库。
- 探索任务需要兼容 Anthropic 或 OpenAI 的 API 密钥。可在 `.env` 中设置，也可稍后在**系统 → 大语言模型**中配置。
- 宿主机的 8787（控制台）和 8788（流量录制代理）端口须空闲。

## 方式一：一键安装脚本（推荐）

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

选择 **1) all-Docker**。脚本会创建 `.env`，启动各项服务并显示访问地址。在支持的 Linux 发行版上，脚本还可以安装 Docker。

打开 <http://localhost:8787>。首次访问时，`/setup` 会要求输入启动时生成的一次性初始化令牌。用以下命令查看令牌。

```bash
docker compose logs artex | grep "Setup token"
```

## 方式二：手动使用 Docker Compose

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
[ -f .env ] || cp .env.example .env   # 设置 POSTGRES_PASSWORD，也可以设置 LLM 密钥
# 还要设置 ARTEX_RUNNER_TOKEN，留空会导致 Compose 拒绝启动
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

`.env.example` 特意将 `ARTEX_RUNNER_TOKEN` 留空。面板与运行器共享这个密钥，每次部署都应生成独立的值。首次运行 `docker compose` 前，将 `openssl rand -hex 32` 的输出粘贴到 `ARTEX_RUNNER_TOKEN=` 后面。如果 PowerShell 环境中缺少 `cp` 或 `openssl`，可用以下命令完成这两步。

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }   # 保留已有的 .env
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })   # 将输出粘贴到 ARTEX_RUNNER_TOKEN= 后面
```

两条构建命令都要执行。`artex-worker` 和 `artex-egress-proxy` 是仅用于构建镜像的服务，运行器会为每个任务单独创建相应的容器。只执行 `docker compose up -d --build` 会跳过这两个镜像，首个任务会报错 `No such image: artex-egress-proxy:local`（#900）。

打开 <http://localhost:8787>，粘贴初始化令牌，然后设置控制台密码。

运行以下命令检查服务状态。

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

未登录时，`/api/health` 也应返回 `{"ok":true}`。`docker compose port` 应显示 `127.0.0.1:8787`。

### 在 Windows 和 macOS 上使用 Docker Desktop

Docker Desktop 处理宿主机绑定挂载的方式可能导致智能体隔离自检失败，`artex` 容器会反复重启，日志中出现 `self-test failed`。请叠加使用命名卷的 Compose 配置文件。

```bash
# 从当前仓库构建时，需显式构建仅用于沙箱的镜像（#900）
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

后续运行 `logs`、`up -d artex` 或 `down` 时，请带上相同的两个 `-f` 参数。在 Windows 的 Git Bash 中，`./install.sh` 会在 `.env` 中设置 `COMPOSE_FILE`，后续的 `docker compose` 命令和 `./update.sh` 会自动使用这份配置。如果 `./keys` 已有绑定挂载部署留下的密钥，脚本会保留 `COMPOSE_FILE` 为空。此时请先按 README 的说明把数据迁入命名卷，再设置该变量。

如果在 WSL2 中使用 Docker Engine，且仓库位于 `/mnt/c`，也会遇到这个问题。可以叠加上述配置，或将仓库移到 WSL2 原生文件系统。有关如何迁移已有的 `keys` 和 `data` 目录，请参阅 README 中的[在 Windows 和 macOS 上使用 Docker Desktop](README.zh-CN.md#在-windows-和-macos-上使用-docker-desktop)。

### 从其他机器访问

控制台默认绑定 `127.0.0.1`。如果 ARTEX 运行在 WSL 内而你要从 Windows 访问，或需要跨主机访问远程服务器上的控制台，可以保留回环地址绑定并建立隧道。

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

然后在本机打开 <http://localhost:8787>。如果确实需要对外开放控制台，可以修改绑定地址后重新创建面板容器。

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

对外开放时，务必在控制台前部署防火墙或反向代理。初始化令牌只用于首次设置，后续访问由控制台的登录机制保护。

## 其他安装方式

- 预编译程序和发布压缩包见[安装](README.zh-CN.md#安装)中的方式三和方式五。
- 从源码构建可执行文件见同一节中的方式四。
- GHCR 从 `0.7.1` 开始提供可匿名拉取的预构建镜像，详见[使用预构建镜像部署 Compose 服务](README.zh-CN.md#使用预构建镜像部署-compose-服务)。
- Kubernetes 可使用 [`deploy/helm/artex`](deploy/helm/artex/README.md) 中的 Helm Chart 部署面板、PostgreSQL 和采用 Kubernetes 后端的沙箱运行器。每个任务在独立的 Pod 中运行，无须挂载容器运行时套接字。需要 Kubernetes 1.31 或更高版本、支持并执行 NetworkPolicy 的 CNI，以及 0.7.2 或更高版本的镜像。

## 故障排查

### `required variable ARTEX_RUNNER_TOKEN is missing a value`

如果没有 `.env`，或其中的 `ARTEX_RUNNER_TOKEN=` 为空，Compose 会在构建或启动之前停止。`.env.example` 不含令牌，只有 `install.sh` 和 `update.sh` 会自动生成。请在仓库目录中运行 Compose。如果还没有 `.env`，请先创建，再按[方式二](#方式二手动使用-docker-compose)设置令牌。该节也提供了 Windows PowerShell 命令。请粘贴命令输出的值。Compose 不会执行 `.env` 里的命令，写成 `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` 会导致启动失败。

如果 `.env` 中已有令牌却仍然报错，请检查当前 shell 是否设置了值为空的 `ARTEX_RUNNER_TOKEN`。Compose 会优先读取 shell 环境变量。用 `unset ARTEX_RUNNER_TOKEN` 清除它，在 PowerShell 中则运行 `Remove-Item Env:ARTEX_RUNNER_TOKEN`。

### `http://localhost:8787` 无响应

1. 运行 `docker compose ps`，确认 `postgres` 和 `artex` 都处于运行状态，没有反复重启。
2. 运行 `docker compose port artex 8787`，确认存在端口映射。如果没有输出，可能用错了 Compose 文件，或叠加配置移除了端口。
3. 在 Docker 宿主机上运行 `curl -sS http://127.0.0.1:8787/api/health`。如果返回 `{"ok":true}`，说明 ARTEX 已启动，请检查网络和浏览器。
4. 运行 `docker compose logs --tail=120 artex` 查看启动日志。请勿分享初始化令牌。
5. 如果浏览器与 Docker 不在同一台主机上，请参阅[从其他机器访问](#从其他机器访问)。

### `artex` 容器反复重启

检查日志中是否有 `self-test failed` 或 `crash`。使用 Docker Desktop，或在 WSL2 中从 `/mnt/c` 运行 Docker Engine 时，请使用 [Desktop 叠加配置](#在-windows-和-macos-上使用-docker-desktop)。在原生 Linux 上，请确认 `./data`、`./keys` 和 `./skills` 所在文件系统支持 POSIX 文件所有权，避免使用 Windows 或 9p 挂载。

### SELinux 拒绝访问 `./data`、`./keys`、`./skills` 或 `/var/run/docker.sock`

在启用 SELinux 强制模式的 Fedora、RHEL、Rocky 或 Alma 上，绑定挂载需要安全标签，且 `artex-runner` 需要启用 `label=disable` 以连接容器引擎套接字。SELinux 叠加配置严格遵循按需启用（opt-in），不会由 `./install.sh` 或 `./update.sh` 自动选中。

若是从现有的 `./data` 部署升级，请先停止 `artex`（`docker compose stop artex`），将 `./data` 下除 `private`、`tasks`、`egress-audit` 和 `jepa` 之外的所有条目移入 `./data/private/`，然后再按下方命令启动；详情（包括 `COMPOSE_FILE` 及与 `docker-compose.jepa-selinux.yml` 的叠加方式）请参阅 [`INSTALL.md`](INSTALL.md)。

显式叠加此配置（为 `./keys` 和 `./data/private` 设置私有标签 `:Z`，仅为 `./data/tasks`、`./data/egress-audit` 和 `./skills` 设置共享标签 `:z`，并仅对 `artex-runner` 设置 `label=disable` 且保留 `no-new-privileges:true` 与 `CHOWN`）：

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

请勿为 `./data/private` 或 `./keys` 添加 `:z`，否则宿主机上的其他容器可能读取加密密钥、流量索引和会话记录。同理，不要在 `./skills`、`./data/tasks`、`./data/egress-audit` 和 `./data/jepa` 中存放密钥等敏感信息。只要文件权限允许，共享标签还会让其他容器中的进程写入这些共享子目录。

`./skills` 中的个别文件仍可能带有沙箱执行器无法读取的标签。通过面板创建的技能或技能中的新文件可能继承面板容器的私有标签。在宿主机上移入目录的文件也可能保留原标签。`mv`、`cp -a` 和复制时覆盖已有文件都会保留标签，只有在该目录中新建文件或复制为新文件才能获得共享标签。

重启容器不一定能解决问题，因为 Podman 会跳过已重新标记过的卷。请在宿主机上重新标记整个目录树（如果 `./skills` 是符号链接，`-H` 会跟随它），然后确认文件标签显示为 `container_file_t:s0`。

```bash
sudo chcon -R -H -t container_file_t -l s0 ./skills
ls -RZ ./skills/
```

### `docker buildx version` 执行失败

根据系统安装 buildx 插件。

- Debian/Ubuntu 使用 `sudo apt-get install docker-buildx-plugin`
- Fedora 使用 `sudo dnf install docker-buildx-plugin`
- macOS（Colima）使用 `brew install docker-buildx`

### 本地构建启动时报错 `agent isolation self-test failed`

在 Docker 外启动（`./install.sh` 的选项 2、`./start.sh` 或 `./artex`）时，智能体进程以非特权用户（UID 10001）运行。无法验证隔离是否生效时，服务会拒绝启动。

- 如果提示 `the server is not root` 或 `the privilege drop is off`，请以 root 身份启动 ARTEX，例如运行 `sudo ./start.sh`。
- 如果提示 `the probe did not run through the Bash shim: exit status 126 ... Permission denied`，说明密钥目录与 `artex` 可执行文件所在目录相同。服务器将目录权限改为 0700 后，执行用户就无法运行程序。当前源码构建默认将密钥放在程序旁边的 `keys/` 中。对于旧构建，请先将已有的 `jwt.key` 和 `secret.key` 移入 `keys/`（缺少 `secret.key` 就无法解密已保存的密钥等数据），对程序所在目录执行一次 `chmod 755`，再设置 `ARTEX_JWT_KEY_DIR="$PWD/keys"` 启动程序。

### `fork/exec /usr/bin/bash: no such file or directory`

智能体的 Bash 工具需要先启动 `bash`，所以此时你的命令还没有执行。请在容器或宿主机上检查环境。

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

如果缺少 bash，请安装它（Debian/Ubuntu 使用 `apt-get install -y bash`，Alpine 使用 `apk add bash`）。如果只存在 `/bin/bash`，请以 root 身份运行 `ln -s /bin/bash /usr/bin/bash` 创建所需路径，或使用已包含 bash 的官方 Docker 镜像。修复后重启 ARTEX。

### 右上角显示 `dev`

`dev` 表示构建时没有写入版本标记，不能据此判断所在分支。当前 main 上的 `install.sh` 和 `update.sh` 会根据 `git describe` 写入 `ARTEX_VERSION`，根据 `git rev-parse HEAD` 写入 `ARTEX_REVISION`。要识别旧的本地构建，请在构建时使用的仓库中运行 `git describe --tags --always --dirty` 或 `git rev-parse HEAD`。如果仓库已删除，就只能通过镜像 ID 和构建日期识别。

### 端口 8787 或 8788 已被占用

用 `ss -ltnp | grep 8787` 等命令查找占用端口的进程并停止它，或在 `docker-compose.yml` 中修改宿主机一侧的端口映射。控制台在容器内仍使用 8787。

### 找不到初始化令牌

令牌会在启动时输出。可以在当前容器的日志中重新查看。

```bash
docker compose logs artex | grep -i "setup token"
```

如果已完成首次设置，请使用控制台密码登录。重启服务不会重置已有密码。

### 无法拉取 GHCR 镜像

拉取 `ghcr.io/baarai/artex:0.7.3` 无须 GHCR 凭据。如果出现 `denied`，请检查标签是否拼错或早于首次发布的版本。将 `ARTEX_IMAGE_TAG` 设为已发布的标签（如 `0.7.3` 或 `latest`），也可以按[方式二](#方式二手动使用-docker-compose)从仓库构建。

## 更新与备份

从仓库构建的部署可以运行 `./update.sh` 更新。也可以先运行 `git pull`，再执行[方式二](#方式二手动使用-docker-compose)中的两条 `docker compose … build` 命令重新构建镜像（带 `--profile build-only` 的命令还会重建每个任务使用的沙箱镜像），最后执行 `docker compose up -d`。

请同时备份 PostgreSQL、`./data` 和 `./keys`，详见[备份](README.zh-CN.md#备份)。如果缺少 `keys/secret.key`，仅凭数据库转储无法恢复加密存储的敏感信息。

## 获取帮助

提交安装问题时，请按 Issue 模板提供操作系统、Docker 环境、安装方式、`docker compose ps` 的输出、完整报错和最后 120 行日志。提交前请移除初始化令牌、密码、API 密钥和目标数据。
