# ARTEX installieren

[English](INSTALL.md) · [Bahasa Indonesia](INSTALL.id.md) · [Deutsch](INSTALL.de.md) · [日本語](INSTALL.ja.md) · [Русский](INSTALL.ru.md) · [简体中文](INSTALL.zh-CN.md)

> Deutsche Übersetzung von [INSTALL.md](INSTALL.md). Bei Abweichungen ist die englische Fassung die offizielle Referenz.

ARTEX ist selbstgehostet. Das unterstützte Setup ist Docker Compose, das ARTEX und PostgreSQL
zusammen startet. Für die Erkundung brauchst du einen LLM-API-Schlüssel, aber die Konsole startet auch ohne
und du kannst ihn später in der UI hinzufügen.

| Weg | Voraussetzungen | Wann du ihn nutzt |
| --- | --- | --- |
| Ein-Klick-Skript | Docker mit Compose v2 oder Go 1.26 und Node 22 | Du möchtest, dass das Skript zwischen Docker und lokalem Build wählt |
| Docker Compose | Docker Engine 28+ oder Docker Desktop, Compose v2, buildx | Du möchtest jeden Schritt sehen und kontrollieren |
| Vorgefertigte Binary oder Quellcode-Build | Go 1.26, Node 22, eine vorhandene PostgreSQL-Instanz, Linux als root gestartet | Du kannst Docker nicht ausführen oder möchtest eine einzelne Binary |

## Anforderungen

- Docker Engine mit dem Compose-v2-Plugin und dem buildx-Plugin. Docker Desktop enthält beides.
  Der Build aus dem Checkout bleibt mit `failed to parse platform` stehen, wenn buildx fehlt.
- Rootless Podman funktioniert als Container-Engine, wenn sein API-Socket als Unix-Socket erreichbar ist.
  Der Runner wählt in seinem Container immer `/var/run/docker.sock`, und Compose bindet die Host-
  Seite aus `ARTEX_DOCKER_SOCK` ein; `install.sh` und `update.sh` ermitteln einen Rootless-Podman-Socket
  (`podman info`), validieren ihn und schreiben ihn in `.env`. Setze `ARTEX_DOCKER_SOCK` selbst für jeden anderen
  Engine-Pfad. Task-Netzwerke, cgroup-Limits, Port-Veröffentlichung und Workspace-Eigentümerschaft unter
  Rootless Podman sind noch nicht verifiziert (#799; Folgeissue zu #742), daher warnen die Skripte weiterhin,
  statt volle Unterstützung zu beanspruchen.
- PostgreSQL 16 wird von den Compose-Dateien gestartet. Eine lokale Binary oder ein eigenständiger Container braucht eine
  vorhandene Datenbank.
- Ein Anthropic- oder OpenAI-kompatibler API-Schlüssel für die Erkundung. Er kann in `.env` oder später in
  **System, LLM** gesetzt werden.
- Die Ports 8787 (Konsole) und 8788 (Aufzeichnungs-Proxy) müssen auf dem Host frei sein.

## Option 1: Ein-Klick-Skript (empfohlen)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Wähle **1) all-Docker**. Das Skript erstellt `.env`, startet den Stack und gibt die URL aus. Es kann
auf unterstützten Linux-Distributionen auch Docker installieren.

Öffne <http://localhost:8787>. Beim ersten Besuch fragt `/setup` nach dem einmaligen Setup-Token, das
beim Start ausgegeben wird:

```bash
docker compose logs artex | grep "Setup token"
```

## Option 2: Docker Compose manuell

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
[ -f .env ] || cp .env.example .env   # set POSTGRES_PASSWORD, optionally an LLM key
# set ARTEX_RUNNER_TOKEN too: Compose refuses to start while it is empty
# (openssl rand -hex 32)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

`ARTEX_RUNNER_TOKEN` ist in `.env.example` absichtlich leer: Es ist ein Geheimnis, das sich Panel und
Runner teilen, sodass jede Installation einen eigenen Wert braucht. Füge das ein, was `openssl rand -hex 32` ausgibt, hinter
`ARTEX_RUNNER_TOKEN=` ein, bevor du den ersten `docker compose`-Befehl ausführst. In PowerShell, wo `cp` und
`openssl` fehlen können, lauten dieselben zwei Schritte:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }   # keeps an existing .env
$b = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
-join ($b | ForEach-Object { $_.ToString('x2') })   # paste the output after ARTEX_RUNNER_TOKEN=
```

Beide Build-Befehle sind nötig: `artex-worker` und `artex-egress-proxy` sind reine Build-only-
Services, die der Runner pro Aufgabe erzeugt, und ein einfaches `docker compose up -d --build` überspringt sie
(die erste Aufgabe schlägt dann mit `No such image: artex-egress-proxy:local` fehl, #900).

Öffne <http://localhost:8787>, füge das Setup-Token ein und wähle dann das Konsolen-Passwort.

Prüfe den Stack:

```bash
docker compose ps
docker compose port artex 8787
curl -sS http://127.0.0.1:8787/api/health
```

`/api/health` antwortet mit `{"ok":true}` ohne Sitzung. `docker compose port` sollte
`127.0.0.1:8787` anzeigen.

### Docker Desktop unter Windows und macOS

Docker Desktop stellt Host-Bind-Mounts so bereit, dass der Agent-Isolation-Self-Test scheitert, sodass der
Container `artex` mit `self-test failed` in einer Neustartschleife hängen kann. Lege die Datei für Named Volumes darüber:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Verwende dasselbe `-f`-Paar für spätere Befehle (`logs`, `up -d artex`, `down`). Unter Windows legt
`./install.sh` (Git Bash) das Overlay selbst über, indem es `COMPOSE_FILE` in `.env` setzt, was spätere `docker compose`-
Befehle und `./update.sh` übernehmen. Wenn `./keys` bereits die Schlüssel einer Bind-Mount-Bereitstellung enthält,
lässt es `COMPOSE_FILE` ungesetzt: Befülle die Volumes wie im README-Abschnitt unten beschrieben und setze es dann. Docker Engine in WSL2
mit dem Repository unter `/mnt/c` hat dasselbe Problem: Verwende das Overlay oder verschiebe den Checkout auf das
native WSL2-Dateisystem. Siehe den README-Abschnitt
[Docker Desktop on Windows and macOS](README.md#docker-desktop-on-windows-and-macos) für die
Migration eines bestehenden Verzeichnisses `keys` und `data`.

### Zugriff von einem anderen Rechner

Die Konsole bindet standardmäßig `127.0.0.1`. Um sie von Windows aus zu erreichen, wenn ARTEX in WSL läuft, von einem
Remote-Server oder einem anderen Host, behalte entweder die Loopback-Bindung und verwende einen Tunnel:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

und öffne dann <http://localhost:8787> auf deinem Rechner, oder mache sie bewusst öffentlich:

```bash
# .env
ARTEX_BIND_ADDR=0.0.0.0
```

```bash
docker compose up -d artex
```

Mache sie nur hinter einer Firewall oder einem Reverse-Proxy öffentlich. Das Setup-Token schützt die Erstinanspruchnahme,
nicht die Konsole danach.

## Weitere Installationswege

- Vorgefertigte Binaries und Release-Archive: Siehe [Installation](README.md#installation), Optionen 3 und 5.
- Die Binary aus dem Quellcode bauen: Siehe Option 4 im selben Abschnitt.
- Vorgefertigte GHCR-Images: `0.7.1` und später sind veröffentlicht und lassen sich anonym pullen; siehe
  [Compose-Stack aus dem vorgefertigten Image](README.md#compose-stack-from-the-prebuilt-image).
- Kubernetes: Das Helm-Chart in [`deploy/helm/artex`](deploy/helm/artex/README.md) betreibt Panel,
  PostgreSQL und den Sandbox-Runner mit seinem Kubernetes-Backend: Jede Aufgabe läuft in eigenen Pods, und
  kein Container-Runtime-Socket wird eingebunden. Es benötigt Kubernetes 1.31 oder neuer, ein CNI, das
  NetworkPolicy durchsetzt, und Images ab 0.7.2.

## Fehlerbehebung

### `required variable ARTEX_RUNNER_TOKEN is missing a value`

Compose stoppt, bevor es etwas baut oder startet, weil `.env` fehlt oder seine
Zeile `ARTEX_RUNNER_TOKEN=` leer ist. `.env.example` liefert kein Token, und nur `install.sh` und
`update.sh` erzeugen eines. Führe Compose aus dem Checkout aus, erstelle `.env`, falls es nicht existiert, und setze
das Token wie in [Option 2](#option-2-docker-compose-manuell) gezeigt, das die PowerShell-Befehle
für Windows enthält. Füge den ausgegebenen Wert selbst ein: Compose führt keinen Befehl aus, den es in `.env` findet, daher wird eine Zeile
wie `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` beim Start abgelehnt.

Enthält `.env` ein Token und bleibt die Meldung bestehen, hat die Shell eine eigene leere Variable `ARTEX_RUNNER_TOKEN`,
und Compose liest die Shell vor `.env`. Entferne sie mit `unset ARTEX_RUNNER_TOKEN` oder
`Remove-Item Env:ARTEX_RUNNER_TOKEN` in PowerShell.

### `http://localhost:8787` antwortet nicht

1. `docker compose ps` muss `postgres` und `artex` als laufend zeigen, nicht als neu startend.
2. `docker compose port artex 8787` muss ein Mapping zeigen. Wenn nichts ausgegeben wird, hast du die falsche
   Compose-Datei gestartet oder ein Override hat die Ports entfernt.
3. `curl -sS http://127.0.0.1:8787/api/health` auf dem Docker-Host. Gibt es `{"ok":true}` zurück, läuft ARTEX
   und das Problem liegt im Netzwerk oder Browser.
4. Lies das Startlog: `docker compose logs --tail=120 artex`. Teile das Setup-Token nicht.
5. Wenn der Browser nicht auf dem Docker-Host läuft, siehe [Zugriff von einem anderen Rechner](#zugriff-von-einem-anderen-rechner).

### Der Container `artex` startet in einer Schleife neu

Suche in den Logs nach `self-test failed` oder `crash`. Unter Docker Desktop oder mit Docker Engine in
WSL2 unter `/mnt/c` verwende das [Desktop-Overlay](#docker-desktop-unter-windows-und-macos). Unter nativem Linux
prüfe, ob `./data`, `./keys` und `./skills` auf einem Dateisystem liegen, das POSIX-Eigentümer durchsetzt, und nicht auf einem
Windows- oder 9p-Mount.

### SELinux verweigert den Zugriff auf `./data`, `./keys`, `./skills` oder `/var/run/docker.sock`

Unter Fedora, RHEL, Rocky oder Alma mit SELinux im Enforcing-Modus brauchen Bind-Mounts Labels und
`artex-runner` benötigt `label=disable`, um auf `/var/run/docker.sock` zuzugreifen. Das
SELinux-Overlay ist strikt opt-in und wird von `./install.sh` und `./update.sh` nicht automatisch
aktiviert.

Beim Upgrade einer bestehenden `./data`-Installation: Stoppe zuerst `artex`
(`docker compose stop artex`) und verschiebe alle Einträge unter `./data` außer `private`,
`tasks`, `egress-audit` und `jepa` nach `./data/private/`, bevor du mit dem Overlay startest.
Details und die vollständigen Hinweise (inklusive `COMPOSE_FILE` und `docker-compose.jepa-selinux.yml`)
stehen in [`INSTALL.md`](INSTALL.md).

Lege das Opt-in-Overlay ausdrücklich darüber (es setzt private `:Z`-Labels auf `./keys` und
`./data/private`, gemeinsame `:z`-Labels nur auf `./data/tasks`, `./data/egress-audit` und
`./skills` sowie `label=disable` mit `no-new-privileges:true` und `CHOWN` nur auf `artex-runner`):

```bash
docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
```

Füge `:z` nicht zu `./data/private` oder `./keys` hinzu: Ein gemeinsames Label lässt andere Container auf dem Host
Verschlüsselungsschlüssel, Traffic-Indizes und Transkripte lesen. Halte Geheimnisse aus demselben Grund aus `./skills`,
`./data/tasks`, `./data/egress-audit` und `./data/jepa` heraus. Das gemeinsame Label lässt auch
Prozesse in anderen Containern in diese gemeinsamen Unterverzeichnisse schreiben, wo es die Dateiberechtigungen erlauben.

Eine Datei in `./skills` kann trotzdem ein Label erhalten, das die Sandbox-Worker nicht lesen können. Ein im Panel
erstellter Skill (ein neuer Skill oder eine neue Datei darin) kann das private Label des Panel-Containers bekommen, und eine
auf dem Host nach `./skills` verschobene Datei behält ihr vorheriges Label (`mv` und `cp -a` behalten es,
ebenso das Kopieren über eine bestehende Datei; nur eine dort neu erstellte oder kopierte Datei bekommt das gemeinsame
Label). Einen Container neu zu starten behebt das nicht zuverlässig: Podman überspringt das Relabeling eines Volumes, das es
bereits relabelt hat. Relabele den Baum auf dem Host (`-H` folgt `./skills`, wenn es ein Symlink ist), und
prüfe dann, ob die Dateien `container_file_t:s0` zeigen:

```bash
sudo chcon -R -H -t container_file_t -l s0 ./skills
ls -RZ ./skills/
```

### `docker buildx version` schlägt fehl

Installiere das buildx-Plugin:

- Debian/Ubuntu: `sudo apt-get install docker-buildx-plugin`
- Fedora: `sudo dnf install docker-buildx-plugin`
- macOS mit Colima: `brew install docker-buildx`

### Ein lokaler Build bleibt mit `agent isolation self-test failed` stehen

Eine außerhalb von Docker gestartete Binary (`./install.sh` Option 2, `./start.sh`, `./artex`) führt Agenten-
Prozesse als unprivilegierten Executor (UID 10001) aus, und der Start ist fail-closed, wenn diese Isolation
nicht geprüft werden kann:

- `the server is not root` oder `the privilege drop is off`: Starte ARTEX als root, zum Beispiel
  `sudo ./start.sh`.
- `the probe did not run through the Bash shim: exit status 126 ... Permission denied`: Das Schlüssel-
  verzeichnis ist das Verzeichnis der Binary `artex`, das der Server auf 0700 setzt, sodass der Executor
  die Binary nicht ausführen kann. Builds aus diesem Checkout verwenden standardmäßig `keys/` neben der Binary. Bei einem
  älteren Build starte ihn mit `ARTEX_JWT_KEY_DIR="$PWD/keys"`, nachdem du vorhandene `jwt.key` und
  `secret.key` nach `keys/` verschoben hast (ohne `secret.key` können die gespeicherten Geheimnisse nicht entschlüsselt werden), und
  setze einmal `chmod 755` auf das Verzeichnis der Binary.

### `fork/exec /usr/bin/bash: no such file or directory`

Das Bash-Tool des Agenten startet `bash`, bevor es deinen Befehl ausführt, sodass dein Befehl nie lief. Das ist ein
Host- oder Image-Problem, kein Befehlsfehler. Im Container oder auf dem Host:

```bash
ls -l /usr/bin/bash /bin/bash /bin/sh
file /usr/bin/bash
ldd /usr/bin/bash
```

Installiere bash, falls es fehlt (`apt-get install -y bash` auf Debian/Ubuntu, `apk add bash` auf Alpine).
Wenn nur `/bin/bash` existiert, erstelle den erwarteten Pfad als root mit `ln -s /bin/bash /usr/bin/bash`, oder
verwende das offizielle Docker-Image, das bash enthält. Starte ARTEX nach der Korrektur neu.

### Oben rechts steht `dev`

`dev` bedeutet, dass der Build keinen Versionsstempel trug, nicht einen anderen Branch. Ein über
`install.sh` oder `update.sh` gebauter Checkout auf aktuellem main stempelt `ARTEX_VERSION` aus `git describe` und
`ARTEX_REVISION` aus `git rev-parse HEAD`. Um einen älteren lokalen Build zu identifizieren, führe `git describe
--tags --always --dirty` oder `git rev-parse HEAD` in dem Checkout aus, aus dem er gebaut wurde. Ist der Checkout
weg, sind Image-ID und Build-Datum die einzigen verbleibenden Kennungen.

### Port 8787 oder 8788 ist bereits belegt

Stoppe den Prozess, der den Port nutzt (`ss -ltnp | grep 8787`), oder ändere die Host-Seite des Mappings in
`docker-compose.yml`. Die Container-Seite bleibt 8787.

### Ich habe das Setup-Token verloren

Das Token wird beim Start ausgegeben. Lies es erneut aus dem Log des aktuellen Containers:

```bash
docker compose logs artex | grep -i "setup token"
```

Ist die Ersteinrichtung bereits abgeschlossen, verwende stattdessen das Konsolen-Passwort. Ein Neustart des Stacks
setzt ein bestehendes Passwort nicht zurück.

### Das GHCR-Image kann nicht gepullt werden

`ghcr.io/baarai/artex:0.7.3` lässt sich ohne GHCR-Zugangsdaten pullen. Ein `denied`-Fehler bedeutet, dass der Tag
falsch geschrieben ist oder vor der ersten Veröffentlichung liegt: Setze `ARTEX_IMAGE_TAG` auf einen veröffentlichten Tag (`0.7.3` oder
`latest`), oder verwende den Checkout-Build in [Option 2](#option-2-docker-compose-manuell).

## Aktualisieren und sichern

Aktualisiere einen Checkout-Build mit `./update.sh`, oder baue nach einem `git pull` die Images mit den beiden
`docker compose … build`-Befehlen aus [Option 2](#option-2-docker-compose-manuell) neu (der
`--profile build-only`-Befehl baut auch die Sandbox-Images pro Aufgabe neu) und führe `docker compose up -d` aus.
Sichere PostgreSQL, `./data` und `./keys`: Siehe [Backups](README.md#backups). Ein Datenbank-
Dump ohne `keys/secret.key` kann die verschlüsselten Geheimnisse nicht wiederherstellen.

## Hilfe erhalten

Eröffne ein Installations-Issue mit deinem OS, Docker-Setup, der Installationsmethode, `docker compose ps`,
dem genauen Fehler und den letzten 120 Logzeilen. Entferne vorher Setup-Token, Passwörter, API-Schlüssel und Ziel-
daten. Das Issue-Formular fragt nach diesen Feldern.
