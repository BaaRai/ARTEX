<div align="center">

<img src="../../web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX

[English](../../README.md) · [Bahasa Indonesia](README.id.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md)

**Autonome Penetrationstests, die ihre Belege behalten.**


Selbstgehostete offensive Sicherheit mit mehreren Agenten. Ein Planner erkundet, Worker führen echte Tools aus,
und jeder Fund bleibt an die Assets und den HTTP-Datenverkehr gebunden, die ihn belegen.

[![Release](https://badgen.net/github/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![Downloads](https://img.shields.io/github/downloads/BaaRai/ARTEX/total?color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](../../LICENSE)
[![X](../../web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](../../go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[Schnellstart](#schnellstart) · [Installationsanleitung](INSTALL.de.md) · [Screenshots](#screenshots) · [Funktionsweise](#funktionsweise) · [Installation](#installation) · [Konfiguration](#konfiguration) · [Sicherheit](SECURITY.de.md)

[![Join us on Discord](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![Follow me on X](../../web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

> Deutsche Übersetzung von [README.md](../../README.md). Bei Abweichungen ist die englische Fassung die offizielle Referenz.

ARTEX ist eine selbstgehostete, LLM-gesteuerte Penetrationstest-Plattform. Es ist kein Chat-Wrapper um
einen Scanner: Ein Planner zerlegt ein Ziel in Intents, Worker führen sie mit echten Tools aus, und die
Ergebnisse werden in **zwei verknüpfte Graphen** zurückgeschrieben: einen für das, was du über das Ziel weißt, und einen
dafür, wie der Test voranschreitet. Jeder Fund kann die aufgezeichnete Anfrage und Antwort mitführen, die ihn
belegen, und jede autonome Aktion durchläuft Scope-Regeln, Freigabegates und Budgets.

- **Es erkundet, es chattet nicht.** Zielzerlegung, Intent-Dispatch, Worker-Ausführung und
  Write-back bilden eine geschlossene Schleife, die voranschreitet, bis das Ziel bewiesen ist.
- **Zwei Graphen, ein Prüfpfad.** Der gemeinsame Asset-Graph sagt, *was existiert*; der
  Explorationsgraph pro Aufgabe sagt, *was versucht wurde, was dabei herauskam und warum*. Anker verbinden beide.
- **Funde mit Belegen.** Ein aufzeichnender MITM-Proxy und eine Browser-Erweiterung erfassen echten Datenverkehr;
  Funde, Belegzitate und Retests sind an die exakte Anfrage/Antwort gebunden.
- **Autonomie mit Bremsen.** Human-in-the-loop-Freigaben, argv-Präfix-Regeln, Scope-/Deny-Gates,
  Token- und Turn-Budgets, ein Rausch-Governor für Ziele und Prompt-Injection-Kapselung von Tool-Ausgaben.
- **Selbstgehostet und modellagnostisch.** Eine Go-Binary mit eingebetteter Next.js-UI, PostgreSQL,
  dein eigener Anthropic-/OpenAI-kompatibler Endpunkt oder ein lokales Ollama.

---

> **Installierst du ARTEX zum ersten Mal?** [INSTALL.md](../../INSTALL.md) enthält das Docker-Setup mit drei Befehlen,
> den ersten Login mit dem Setup-Token und Lösungen für die häufigsten Installationsfehler.

## Schnellstart

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (and optionally an LLM key)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d            # starts PostgreSQL, the panel and the runner
```

Die Images `artex-worker` und `artex-egress-proxy` sind reine Build-only-Services: Der Runner
erzeugt sie pro Aufgabe über den Docker-Socket, und ein einfaches `docker compose up -d --build`
baut sie nicht, sodass die erste Aufgabe einer frischen Installation mit
`No such image: artex-egress-proxy:local` fehlschlagen würde (#900).

Öffne **http://localhost:8787**. Beim ersten Besuch fragt `/setup` nach dem einmaligen Setup-Token,
das beim Start ausgegeben wird:

```bash
docker compose logs artex | grep "Setup token"
```

> **Unter Docker Desktop für Windows oder macOS** fügst du das Desktop-Overlay hinzu, damit die Agent-Isolation erhalten bleibt:
> Führe die beiden Build-Befehle oben aus und starte dann mit
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d`. Ohne das Overlay
> gerät der Container `artex` wegen des Isolation-Self-Tests in eine Crash-Schleife. Siehe
> [Docker Desktop unter Windows und macOS](#docker-desktop-unter-windows-und-macos).

> Multi-Arch-Release-Images (`linux/amd64`, `linux/arm64`) werden in der GitHub Container
> Registry unter `ghcr.io/baarai/artex` veröffentlicht; `0.7.1` und später lassen sich anonym pullen. Für das Pullen des
> vorgefertigten Images und alle anderen Installationswege (Skript, Binaries, Quellcode, Release-Archive)
> siehe [Installation](#installation).

---

## Multi-Provider-Worker

Konfiguriere in **System → LLM** die Profile, die du verwenden möchtest. Setze in **System → Settings**
die Zahl der gleichzeitigen Worker auf mindestens **2**, bevor du eine Aufgabe startest (die Zahl
gilt für danach gestartete Aufgaben). Lasse in **System → Agents → Worker** das
Modell auf „folgt der Aufgabe“; ein festes Worker-Modell hat Vorrang vor der Rotation.

Lege beim Erstellen einer Aufgabe beide Profile in der **LLM config chain** fest, ordne ihre
Reihenfolge und aktiviere **Enable multi-LLM worker rotation**. Öffne bei einer bestehenden Aufgabe
ihre LLM-Konfiguration, ändere den Schalter oder die Profilreihenfolge und speichere.

Die Rotation weist aufeinanderfolgende Worker-Intents A, B, A, B zu, unabhängig von der Reihenfolge
des Abschlusses. Getrennte Intents können gleichzeitig bei verschiedenen Providern laufen; jeder Intent
behält seinen gewählten Provider, sofern kein Failover eintritt. Planner und andere ungebundene Rollen
verwenden weiterhin das aktuelle Profil der Aufgabe. Das Ausschalten der Rotation stellt das geordnete
Failover auf Aufgabenebene wieder her. Die Rotation überspringt einen ausgeschlossenen Provider, sodass
neue Intents gleichmäßig auf die übrigen verteilt werden. Ein Intent, der einem Provider bei dessen
Ausschluss bereits zugewiesen war, fällt auf das aktuelle Profil der Aufgabe zurück, statt ihn erneut zu
versuchen. Das Speichern der Chain setzt den Fehlerzustand zurück, und alle Provider sind wieder an der
Reihe. Änderungen unterbrechen laufende Aufrufe nicht. Der Rotationszeiger beginnt nach einem
Server-Neustart von vorn, und das Speichern der Chain setzt ihn nicht zurück; Profilreihenfolge und
Schalter bleiben gespeichert.

Die APIs zum Erstellen von Aufgaben und `PUT /api/tasks/{id}/llm` akzeptieren `llm_rotate: true` zusammen mit
den geordneten `llm_profile_ids`. Wird `llm_rotate` bei einer Aktualisierung weggelassen, bleibt sein Wert erhalten.

## Screenshots

| Aufgaben | Funde |
| :---: | :---: |
| ![Tasks](../../screenshots/tasks.png) | ![Findings](../../screenshots/findings.png) |

| Aufgabenausführung: Sitzungen und Tool-Aufrufe | Explorationsgraph |
| :---: | :---: |
| ![Execution](../../screenshots/sessions.png) | ![Exploration graph](../../screenshots/graph.png) |

| Asset-Abdeckungsgraph | Verkehrsaufzeichnung |
| :---: | :---: |
| ![Asset coverage graph](../../screenshots/assets_test.png) | ![Traffic](../../screenshots/traffic.png) |

| Human-in-the-loop-Chat | Interception-Freigaben |
| :---: | :---: |
| ![Chat](../../screenshots/chat.png) | ![Interception](../../screenshots/intercept.png) |

<details>
<summary>Weitere Screenshots (Assets, Agenten, LLM, Logs)</summary>

| Assets | Agent-Verwaltung |
| :---: | :---: |
| ![Assets](../../screenshots/assets.png) | ![Agent](../../screenshots/agents.png) |

| LLM-Konfiguration | Backend-Logs |
| :---: | :---: |
| ![LLM](../../screenshots/llm.png) | ![Logs](../../screenshots/logs.png) |

</details>

---

## Funktionsweise

### Duale Graph-Architektur: Explorationsgraph + Asset-Graph

ARTEX trennt *was die Ziele sind* von *wie weit der Test fortgeschritten ist* in zwei unabhängige
Graphen, die durch Anker verbunden sind:

- **Asset-Graph (aufgabenübergreifend gemeinsam genutzt).** Eine einzige Quelle der Wahrheit für `root_domain / subdomain / ip /
  service / app / endpoint`, Eigentum von Companies. Eltern-Kind-Beziehungen und Deduplizierungsschlüssel
  berechnet das Programm; Agenten liefern nur rohe Beobachtungen.
- **Explorationsgraph (pro Aufgabe).** Argumentation und Fortschritt der Aufgabe: Knoten `goal / intent / fact /
  finding / hint`, verbunden durch Kanten `spawns / derived_from / yields / proves` zu einer Lineage-Kette.
- **Anker verbinden sie.** `exploration_anchors(node_id, asset_id)` bindet Intents, Fakten und Funde
  an konkrete Assets: welche Assets eine Richtung berührt hat und welche Intents ein bestimmtes Asset getestet haben.
  Das treibt auch die **Asset-Testabdeckung** und den Abdeckungsgraphen an.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

Der **Planner** liest den Explorationsgraphen, beurteilt Ziele und verschickt Intents nur dann, wenn es
eine noch nicht abgedeckte Richtung gibt; ein **Worker** beansprucht einen Intent, führt ihn aus, schreibt Assets/Fakten/Funde
in beide Graphen zurück und stoppt dann.

### Die Engine-Schleife

Die Engine ist ereignisgesteuert: Jede Graphänderung weckt den Planner, Worker beanspruchen und führen Intents aus,
das Write-back löst die nächste Runde aus, bis `prove_goal` die Aufgabe abschließt.

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

### Dauerhafte Angriffsketten, gemeinsamer Worker-Speicher

Echte Angriffsketten laufen mehrstufig und geordnet ab (Injection finden → Zugangsdaten erbeuten → lateral
bewegen). Der Planner führt eine **pro Aufgabe über Wake-ups hinweg erhaltene Todoliste**: Er hält
die Kette einmal fest und verschickt den nächsten Schritt erst, wenn seine Voraussetzungen durch Fakten erfüllt sind.

Worker können auch **die Ausführungsspuren der jeweils anderen durchsuchen** (`search_all_worker_traces`,
`list_worker_traces`, `get_worker_trace`). Beobachtungen, die nie zu formalen Fakten wurden (eine Fehlermeldung,
ein Antwortausschnitt, ein versteckter Parameter), bleiben für den nächsten Worker wiederverwendbar, während jeder
Worker auf den Intent beschränkt bleibt, den er beansprucht hat.

---

## Funktionen

### Belege, keine Chat-Protokolle

- **Aufzeichnender MITM-Proxy** (`:8788`) mit generierter CA: Jeder Bash-/HTTP-Tool-Aufruf wird verfolgt, und
  Anfrage-/Antwortbelege können an einen Fund gebunden werden. Im Sandbox-Modus wird auch der proxied HTTP(S)-Datenverkehr
  eines Workers aufgezeichnet: Der Egress-Proxy der Aufgabe prüft jede Anfrage gegen den Aufgaben-Scope und
  reicht sie dann an den Aufzeichnungs-Proxy weiter ([docs/SANDBOX.md](../SANDBOX.md#traffic-capture-of-worker-commands)).
- **Browser-Erweiterung** (`extension/`) für authentifizierte Ziele: Einmal einloggen (inklusive Captcha, E-Mail-OTP
  und 2FA), die Sitzung erfassen, und Anfragen/Antworten landen im selben Verkehrsspeicher.

  <details>
  <summary>Die Traffic-Capture-Erweiterung verwenden</summary>

  - Lade die entpackte Erweiterung aus `extension/` (Chrome/Edge: Entwicklermodus → „Entpackte Erweiterung laden“);
  - Lege im Popup deine ARTEX-URL und dein Token fest und drücke dann im Tab, den du gerade
    durchsuchst, auf **Start capture**;
  - Nutze die Seite wie gewohnt; Textanfragen und -antworten werden gebündelt an `POST /api/traffic/ingest`
    (authentifiziert) auf dem konfigurierten ARTEX-Server geschickt. Binäre Bodies (Bilder, Fonts) werden übersprungen,
    Bodies bei 256 KiB abgeschnitten, Stapel auf 50 Einträge begrenzt;
  - Aufgezeichnete Anfragen können Sitzungsdaten enthalten. Zeichne nur den beabsichtigten Tab auf und drücke **Stop**,
    wenn du fertig bist, auch wenn Traffic Capture in den Systemeinstellungen ausgeschaltet ist.

  </details>
- **Opt-in gemeinsamer Browser mit Live-Ansicht und Übernahme** (Function → Browser): standardmäßig deaktiviert
  (jeder Agentenlauf startet seinen eigenen privaten Headless-Browser). Aktiviere ihn mit `-shared-browser` oder
  `ARTEX_SHARED_BROWSER=true`, um den Browser live zu sehen und bei CAPTCHAs, E-Mail-/SMS-Codes, 2FA
  oder Logins einzugreifen. Es werden keine Anti-Bot-Stealth-Flags (`AutomationControlled` oder Umbenennung des
  User-Agents auf `HeadlessChrome`) gesetzt: Taucht eine menschliche Verifizierungsaufgabe auf, werden handelnde Tools abgelehnt und der Agent übergibt
  per `ask_operator`; drücke **Take over**, löse die Aufgabe in der Ansicht und drücke **Hand back**, damit der Agent
  im selben Tab weitermacht (eine inaktive Bediener-Sperre oder ein `ask_operator`-Hold läuft automatisch nach
  `-shared-browser-lock-timeout` / `ARTEX_SHARED_BROWSER_LOCK_TIMEOUT` ab, standardmäßig `15m`). Standardmäßig läuft der
  gemeinsame Browser headless. Damit ein Bediener einen interaktiven Login abschließen kann, der ein echtes
  Browserfenster braucht (MFA, SSO, WebAuthn, Anti-Automation-Widgets), starte ARTEX mit
  `-shared-browser-headed` oder `ARTEX_BROWSER_HEADED=true` und stelle ein `DISPLAY` auf dem Serverhost bereit
  (einen X-Socket-Mount oder einen Xvfb-+-VNC/noVNC-Sidecar). Der Headed-Modus schlägt beim Start fehl, wenn `DISPLAY`
  leer ist, statt auf Headless zurückzufallen. Das native Fenster liegt außerhalb der Übernahme-Sperre von ARTEX:
  Eingaben in diesem Fenster verlängern die Sperre nicht, und Hand back schließt das Fenster nicht. Verwende die Web-
  Übernahme-Schaltfläche, wenn der Agent während der nativen Interaktion pausiert bleiben muss. Profile sind
  pro Aufgabe oder Chat-Sitzung unter `<data>/browser-profiles/<scope>` isoliert, CDP ist über
  `--remote-debugging-pipe` (Unix) hinter einem pro Lauf token-authentifizierten Server-Proxy isoliert, sodass Agent-`Bash`
  Chromium nicht direkt steuern kann, und die Verkehrsaufzeichnung vertraut nur dem SPKI-Pin der ARTEX-Aufzeichnungs-CA, statt
  die Zertifikatsprüfung zu deaktivieren. Restrisiko: Da Playwright MCP unter derselben Executor-UID wie Agent-`Bash`
  läuft, ist das pro Lauf erzeugte Token in der `--cdp-endpoint`-Kommandozeile von Playwright MCP für Agent-Prozesse
  derselben UID lesbar, solange der Lauf aktiv ist; das Token wird sofort widerrufen, wenn der Lauf endet, Chromium bindet unter Unix
  keinen TCP-Port, und der Server-CDP-Proxy erzwingt die Bediener-Sperre und das aktive Lease bei jeder HTTP-Anfrage und
  WebSocket-Nachricht, sodass die Bedienerübernahme nicht umgangen werden kann.
  Bekannte Einschränkung: Unter Linux betreibt der gemeinsame Browser, wie Playwright MCP und `playwright-cli`, Chromium
  mit `--no-sandbox`. Das Image enthält keinen setuid-Sandbox-Helfer (setuid-Bits sind entfernt und
  das Panel läuft mit `no-new-privileges`), und das Standard-seccomp-Profil von Docker gibt dem Executor keine
  User-Namespaces. Ein Renderer-Exploit ist daher nur durch den Container und die Executor-UID begrenzt, die
  die Transkripte und Arbeitsbereiche jeder Aufgabe lesen kann: Öffne nur Seiten, die du dem aussetzen möchtest,
  und halte das Image mit den Chromium-Sicherheitsupdates aktuell.
- **Verifizierte Funde**: Funde tragen eine POE-Stufe, einen Verifizierungsstatus und eine Notiz; Ein Fund ist
  nur dann `verified`, wenn ein gebundener Proof/eine Antwort und wörtliche Belegzitate ihn stützen. Gzip-/Deflate-
  Bodies werden vor der Zitatprüfung dekodiert. Die Fundtabelle unterstützt Massenstatusaktualisierungen, und
  Bericht und Export zeigen die Proof-Stärke jedes Fundes neben seinem Status.
- **Traffic-Replay**: Öffne einen aufgezeichneten Austausch und spiele die aufgezeichnete Anfrage (Methode, URL,
  Header und gespeicherter Body) aus der Traffic-Detailansicht erneut ab; Replay bleibt deaktiviert, solange nur die Body-
  Vorschau geladen ist.
- **Schwachstellen-Retest-Schleife**: Ein eigener `retester`-Agent führt einen Fund mit optionaler fester
  Version/Umgebung erneut aus, hält `Still reproducible / Fixed / Cannot confirm` fest und kann den
  Fund automatisch auf `Fixed` setzen. Ursprüngliche Belege und Berichte bleiben erhalten.
- **Berichte und Exporte**: Funde, Belege und Aufgabenarchive, wobei Verkehrssnapshots im Ruhezustand verschlüsselt
  aufbewahrt werden.

### Kontrolle, ohne auszubremsen

- **Interception-Gate**: Jeder Tool-Aufruf kann menschliche Freigabe erfordern, mit Regeln nach `string`,
  `regex` oder **argv-Präfix**. Eine argv-Regel ist ein JSON-Array aus 1 bis 8 Tokens (nur Bash, zum
  Beispiel `["git","push"]`); sie passt nur auf einen einzelnen einfachen Befehl, dessen geparstes Präfix exakt
  dem Muster entspricht. Pipes, Listen, Umleitungen, Präfix-Zuweisungen, Subshells, Hintergrundjobs,
  Wrapper-Programme sowie Befehls-/Parameter-Substitutionen passen nicht; Flags werden konstruktionsbedingt ignoriert
  (`["git","push"]` deckt `git push --force` ab, `git -C /repo push` passt aber auf nichts). Jede Freigabe hält fest, wer entschieden hat: `human`, `rule`, `model`, `system` oder `turbo`.
- **Scope- und Ziel-Gate**: Scope-Zeilen definieren den Abdeckungsnenner; Assets außerhalb des
  erklärten Scopes werden nicht erkundet. Das Ziel-Gate (standardmäßig an für eine Aufgabe mit verknüpfter Company
  oder Asset-Regeln, sonst aus; festgelegt bei der Erstellung oder in der Aufgabenübersicht) kann erklärte
  Ziele ablehnen, die nicht freigegeben wurden. Es regelt die Ziele, die ein Tool-Aufruf erklärt, nicht die Sockets eines
  gesandboxten Workers – darüber entscheidet die Sandbox-Egress-Liste. Jede Umschaltung wird im Aktivitätsverlauf der Aufgabe
  mit dem Bediener, der Client-Adresse sowie der alten und neuen Einstellung festgehalten.
- **Turbo-Modus**: Ein Schalter pro Aufgabe, gesetzt bei der Erstellung oder in der Aufgabenübersicht. Er ist standardmäßig an
  für eine Aufgabe, die in der Web-UI oder mit `POST /api/tasks` erstellt wurde; um Anfragen selbst zu prüfen, schalte ihn
  im Formular aus oder sende `"turbo": false`. Der gebündelte MCP-Server ist die Ausnahme:
  `artex_create_task` lässt ihn aus, sofern der Aufruf nicht `turbo: true` übergibt.
  Solange er an ist, werden die Freigabeanfragen dieser Aufgabe (Zielfreigaben und Interception-Freigaben)
  automatisch angenommen, statt auf einen Bediener zu warten. Jede davon durchläuft dieselbe Entscheidung
  wie ein Klick eines Bedieners und wird mit `decided_by: turbo` festgehalten; eine Zielfreigabe pinnt die
  Adressen für die Aufgabe, wie es ein Klick tut, und legt keine Regel und keine Ausnahme an. Turbo ist nicht
  der Schalter des Ziel-Gates: Das Gate bleibt an, ein Ziel oder ein Aufruf, den eine Block- oder Deny-Regel ablehnt, bleibt
  abgelehnt, und Sandbox-Egress, Plattform-Ausnahmen und alle anderen Netzwerkkontrollen bleiben unverändert.
  Turbo genehmigt einen Task-Scope-Eintrag nur, wenn er innerhalb des vom Bediener freigegebenen Scopes liegt: eine
  Subdomain einer freigegebenen Domain, eine Adresse oder ein Bereich innerhalb eines freigegebenen Bereichs, eine Company, die
  der Bediener gewährt hat. Alles andere, was der Agent anfordert, wartet auf einen Bediener, denn der Agent liest
  Inhalte, die das Ziel kontrolliert, und darf den Scope des Engagements nicht eigenmächtig erweitern.
  Zwei Arten von Anfragen warten weiterhin auf einen Bediener: die Freigabe eines Befehls, auf den eine Deny-Regel
  passt oder passen könnte (die Anfrage steht für die Deny-Regel oder hat Vorrang vor ihr), und die eingebauten
  Freigaben für dauerhafte Änderungen (benutzerdefinierte Tools, MCP-Server, Skills).
  Das Ausschalten von Turbo stoppt weitere automatische Entscheidungen; die aufgezeichneten und ihre Pins bleiben
  bis zum Widerruf bestehen. Jede Umschaltung wird wie eine Gate-Änderung im Aktivitätsverlauf der Aufgabe festgehalten.
- **Budgets**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` begrenzen eine ganze Aufgabe (Planner und
  Worker); `ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` begrenzen einen Worker-Lauf. Nahe dem
  Limit geht die Aufgabe in einen erzwungenen Abschluss über; ein Worker wird nicht gestartet, wenn das verbleibende Budget ihn nicht
  abdecken kann. Eine normale Planner-Runde startet nur, wenn das verbleibende Budget die Planner-Schätzung
  und den nächsten Worker abdeckt; jenseits des Aufgabenbudgets plus Reserve wird die letzte Zielbeurteilung
  übersprungen, sodass eine Aufgabe über dem Budget nicht mehr ausgeben kann. Bereits in `llm_usage` erfasste Ausgaben werden
  nach einem Neustart wiederhergestellt. Eine Aufgabe, die sich bereits innerhalb der
  Abschlussreserve befindet, hat nur noch diese Reserve übrig, sodass der wiederbelebte Lauf abschließt, statt einen
  weiteren Worker zu starten. Die Kostenschätzung pro Worker startet wieder bei den Standardwerten (50.000 Tokens und
  10 Turns), bis ein Worker in diesem Prozess fertig wird.
- **Rausch-Governor**: `ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` taktet Anfragen, die ARTEX an
  Ziele sendet (Rate pro Host, Burst, In-Flight-Limit, Jitter, Backoff bei 429/503, kurzes GET-Caching).
  Mit gesetztem Profil erhalten Agenten außerdem Low-and-Slow-Flags für die installierten Scanner.
- **Grenze für nicht vertrauenswürdige Ausgaben (standardmäßig an)**: Tool-Ergebnisse werden zwischen mit Nonces markierten
  Markern gerahmt, damit das Modell sie als Daten und nicht als Anweisungen behandelt. Deaktiviere die Grenze mit
  `ARTEX_UNTRUSTED_BOUNDARY=0`.

### Assets und Abdeckung

- **Coverage-Ledger und kraftgerichteter Abdeckungsgraph**: Assets im Scope werden als getestet
  oder ungetestet hervorgehoben, mit verknüpften Intents, Fakten und Funden pro Knoten.
- **Company-beschränkter Asset-Graph**: aufgabenübergreifend gemeinsam genutzt, vom Programm dedupliziert, mit
  Domain → Subdomain → Service → Endpoint-Enthaltensein.
- **ScopeSentry-Sync**: Asset-Daten aus einer
  [ScopeSentry](https://github.com/Autumn-27/ScopeSentry)-Instanz nach Projekt oder Aufgabe ziehen, nach
  Company-Scope zusammengeführt in den Asset-Graphen, damit Agenten sie erkunden können.

  <details>
  <summary>Aus ScopeSentry synchronisieren</summary>

  - Gib auf der Seite **Asset Sync** die ScopeSentry-Adresse und den API-Schlüssel ein;
  - Wähle die Ziele und Asset-Typen nach **Projekt** oder **Aufgabe** (Domains / Subdomains / IPs /
    Ports / Sites / Endpunkte …);
  - Importiere: Zeilen werden nach dem Company-Asset-Scope zusammengeführt und Teil des Asset-Graphen.

  </details>
- **Aufgabekategorien, Vorlagen, Beziehungen und Archive** für wiederholbare Engagements.

### Plattform

- **LLM-Profile mit Failover**: Anthropic, OpenAI, OpenAI-kompatible Relays und schlüsselloses Ollama;
  mehrere Profile pro Aufgabe mit automatischem Failover.
- **Token-Abrechnung**: Nutzung pro Aufgabe und pro Sitzung, Cache-Lese-/Schreibvorgänge und eine LLM-Datensatzansicht
  für jeden Aufruf.
- **MCP-Server, Skills, Gedächtnis und ein Arbeitsbereich**: Erweitere den Agenten um Remote-Tools und wiederverwendbares
  Prompt-/Playbook-Material.
- **Optionale statische Ghidra-Analyse**: Ein selbstgehosteter Sidecar gibt dem Agenten `ghidra_*`-Tools zum
  Dekompilieren von Funktionen, Extrahieren von Strings und Priorisieren der Angriffsfläche in nativen Binaries; siehe
  [`docs/ghidra.md`](../ghidra.md).
- **Websuche**: Das Suchtool des Agenten nutzt Brave, Tavily oder das Opt-in-Backend Keenable,
  konfiguriert in **System → Settings** mit im Ruhezustand verschlüsseltem Schlüssel; die Suche kann auch über einen eigenen Proxy
  nach außen gehen.
- **Einzelne Binary**: Die Next.js-UI ist mit `go:embed` eingebettet; PostgreSQL ist die einzige externe
  Abhängigkeit.

---

## Installation

> Erfordert **PostgreSQL**; die Erkundung erfordert ein **LLM** (`ANTHROPIC_API_KEY` oder
> `OPENAI_API_KEY`, auch in der UI konfigurierbar).

### Option 1: Ein-Klick-Installationsskript (empfohlen)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Das Skript erkennt oder installiert Docker und bietet dann **① all-Docker** (schreibt `.env`, baut
Panel, Runner und Sandbox-Images, startet den Stack) oder **② lokalen Build und Start** (erzeugt
`config.json`, baut die eingebettete Binary, startet sie) an.

Öffne **http://localhost:8787**; `/setup` fragt nach dem einmaligen Setup-Token, das beim Start ausgegeben wird
(`docker compose logs artex | grep "Setup token"`).

Die UI lauscht standardmäßig auf `127.0.0.1`. Um sie von einem anderen Rechner (oder unter Windows, wenn
ARTEX in WSL läuft) zu erreichen, setze `ARTEX_BIND_ADDR=0.0.0.0` in `.env` (das Setup-Token schützt weiterhin die
Erstinanspruchnahme), oder bleib bei Loopback und verwende einen Reverse-Proxy oder SSH-Tunnel.

### Option 2: Docker (Compose-Build aus dem Checkout oder vorgefertigtes GHCR-Image)

Mit Docker Compose aus einem Checkout bauen:

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (openssl rand -hex 32), optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
# → http://localhost:8787
```

Beide Build-Befehle sind nötig: `artex-worker` und `artex-egress-proxy` sind Build-only-Services, die der Runner
pro Aufgabe erzeugt, und ein einfaches `docker compose up -d --build` überspringt sie
(die erste Aufgabe schlägt dann mit `No such image: artex-egress-proxy:local` fehl, #900).

Der Build aus dem Checkout benötigt das Docker-**buildx**-Plugin (BuildKit). Docker Desktop und
get.docker.com enthalten es; Distributionspakete und die Docker-CLI von Homebrew (Colima) möglicherweise nicht. Wenn
`docker buildx version` fehlschlägt, installiere `docker-buildx-plugin` oder `docker-buildx`, oder unter macOS
`brew install docker-buildx`. Ohne es bleibt der Build in der ersten Stufe mit
`failed to parse platform` stehen.

Der Release-Workflow veröffentlicht bei jedem `v*`-Tag ein Multi-Arch-Image (`linux/amd64`, `linux/arm64`) in der GitHub
Container Registry, mit den Tags `:latest`, `:v<version>` und `:<version>`.
`0.7.1` ist veröffentlicht und das `docker pull` unten funktioniert ohne GHCR-Zugangsdaten; der Release-
Workflow prüft, dass jedes veröffentlichte Image anonym gepullt werden kann, und lässt den Job sonst fehlschlagen.

Der eigenständige Container benötigt eine vorhandene PostgreSQL-Datenbank, die vom Container aus erreichbar ist.
Setze die `ARTEX_PG_*`-Variablen unten. Das Beispiel nutzt `host.docker.internal` von Docker Desktop,
um PostgreSQL auf dem Host zu erreichen. Bei nativem Linux Docker Engine füge für eine Host-Datenbank
`--add-host=host.docker.internal:host-gateway` zu `docker run` hinzu, oder verwende
den erreichbaren Hostnamen deines Datenbankservers.

```bash
docker pull ghcr.io/baarai/artex:latest

mkdir -p data keys
docker run -d --name artex \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8787:8787 \
  -p 127.0.0.1:8788:8788 \
  -e ARTEX_PG_HOST=host.docker.internal \
  -e ARTEX_PG_PORT=5432 \
  -e ARTEX_PG_USER=artex \
  -e ARTEX_PG_PASSWORD='yourpass' \
  -e ARTEX_PG_DBNAME=artex \
  -e ARTEX_PG_SSLMODE=disable \
  -e ARTEX_JWT_KEY_DIR=/app/keys \
  -v "$PWD/data:/app/data" \
  -v "$PWD/keys:/app/keys" \
  ghcr.io/baarai/artex:latest
# → http://localhost:8787  (docker logs artex | grep "Setup token")
```

In `docker-compose.yml` und `docker-compose.ghcr.yml` wird `POSTGRES_PASSWORD` als eigene Variable an ARTEX übergeben.
Der Server prozent-kodiert es in die Verbindungs-URL, sodass ein Passwort `/`, `?`, `%`, `@`, `:` oder Leerzeichen enthalten darf.
In `.env` setze einen Wert mit `#` in Anführungszeichen und schreibe `$$` für ein
wörtliches `$`. Die `ARTEX_PG_*`-Variablen übernehmen das Passwort roh; setze es in einer Shell in Anführungszeichen.

Das Image enthält eine Scanner-Toolchain (`nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `dalfox`,
`sqlmap`, `ripgrep`, `curl`, `npm`, …), eingebackene nuclei-Templates
(`$NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`), gebündelte ffuf-Wortlisten
(`$WORDLISTS_DIR=/opt/wordlists`: `common.txt`, `api.txt`, `subdomains.txt`,
`params.txt` – siehe `wordlists/README.md`; größere Upstream-Sets über
`wordlists/fetch-seclists.sh`) und eingebaute `/app/skills`. Die GHCR-Compose-Datei unten
persistiert `./keys` und `./data`; sie bindet kein Host-Verzeichnis `skills/` ein, daher werden die
eingebauten Skills des Images verwendet.

#### Compose-Stack aus dem vorgefertigten Image

`docker-compose.ghcr.yml` betreibt denselben ARTEX-+-PostgreSQL-Stack aus dem veröffentlichten Image, ohne
Build aus dem Checkout. Es pinnt `0.7.3`, sofern `ARTEX_IMAGE_TAG` nichts anderes vorgibt. Lade die Datei und
`.env.example` für die Erstinstallation herunter:

```bash
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/docker-compose.ghcr.yml
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/.env.example
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (openssl rand -hex 32)
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also pulls artex-worker and artex-egress-proxy. The runner
# starts them per task; without them the stack looks healthy but the first task fails.
docker compose -f docker-compose.ghcr.yml up -d
# → http://localhost:8787  (docker compose -f docker-compose.ghcr.yml logs artex | grep "Setup token")
```

Führe vor einem Image-Upgrade die Änderungen aus der `docker-compose.ghcr.yml` der Zielversion in deine lokale Kopie
zusammen. Behalte deine `.env` und lokalen Overrides bei. Für Landlock braucht die Umgebung von `artex-runner`
`ARTEX_LANDLOCK: ${ARTEX_LANDLOCK:-enforce}`. Nur das Pullen von Images lässt
ältere Compose-Dateien unverändert. Das Startlog des Runners zeigt den konfigurierten
Modus. [Interaktive Ergebnisse](../LANDLOCK.md#interactive-sessions) enthalten
`landlock_warning`, wenn der Worker eine eingeschränkte Durchsetzung meldet. Setze
`ARTEX_LANDLOCK=required`, wenn Worker den Start ohne Landlock verweigern sollen.

Ein Moduswechsel ersetzt bestehende Worker beim nächsten Befehl jeder Aufgabe.
Für sofortige Durchsetzung stoppe und entferne die betroffenen Worker während des
Upgrades. Andernfalls behalten ihre Hintergrundprozesse und interaktiven Sitzungen die alte Richtlinie.
Siehe die [Landlock-Upgrade-Schritte](../LANDLOCK.md#upgrading).

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also updates artex-worker and artex-egress-proxy, which the
# runner starts per task; a plain pull leaves the old sandbox images in place.
docker compose -f docker-compose.ghcr.yml up -d
```

`ARTEX_IMAGE_TAG` ist in `docker-compose.ghcr.yml` standardmäßig `0.7.3`; setze es auf einen veröffentlichten Tag (zum
Beispiel `ARTEX_IMAGE_TAG=0.7.3`), um explizit zu pinnen, oder auf `latest`, um mitzuschwimmen. Um
eigene Skills zu verwenden, kopiere sie in ein Host-Verzeichnis und füge `- ./skills:/app/skills` zu den `artex`-
Volumes hinzu, was die eingebauten `/app/skills` überschreibt, sowie `- ./skills:/app/skills:ro` zu den
`artex-runner`-Volumes, damit sandboxed Befehle dieselben Skills lesen.

#### Docker Desktop unter Windows und macOS

Docker Desktop betreibt Container innerhalb einer Linux-VM und stellt die Host-Verzeichnisse `./data`, `./keys` und
`./skills` des Projekts als Bind-Mounts in den Container bereit, die der Server nicht sperren kann. Der
Agent-Isolation-Self-Test (der fail-closed Privilege-Drop) verweigert dann den Start, sodass der Container `artex`
beim Start mit `self-test failed ... Bash can create files in /app/data` in eine Crash-Schleife gerät. Beim
Start läuft der Server als root und setzt per `chown`/`chmod` die Rechte dieser Pfade, sodass der Agent-Executor mit UID 10001
nicht hineinschreiben kann; unter Docker Desktop kann er das nicht: Windows/WSL erzwingt einen weltbeschreibbaren Bind-Mount
(`0777`) und ignoriert `chown`/`chmod`, während macOS ihn als `fakeowner`-Dateisystem bereitstellt, das im
Container `root:root 0755` meldet, aber nicht durchsetzt, sodass UID 10001 weiterhin Dateien anlegen kann.
(Aus demselben Grund hilft der Workaround `chmod -R go-w` unter WSL, bewirkt auf einem Mac aber nichts.)

Lege `docker-compose.desktop.yml` über die Basisdatei, um diese drei Host-Bind-Mounts durch
von Docker verwaltete Named Volumes zu ersetzen. Diese liegen im Dateisystem der VM selbst, wo die
Rechte-Härtung des Servers greift, sodass die Isolation **aktiviert** bleibt (kein `-dev-insecure-no-isolation`):

Wenn du eine **bestehende Bind-Mount-Bereitstellung** migrierst, deren Postgres-Datenbank bereits
verschlüsselte Geheimnisse enthält, befülle die Named Volumes `keys` und `data` **vor dem ersten `up`** (oder setze
`ARTEX_SECRET_KEY`), sonst verweigert ARTEX den Start gegen eine Datenbank mit versiegelten Geheimnissen und
einem leeren `keys`-Volume:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml create artex
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./keys/. artex:/app/keys
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./data/. artex:/app/data
```

Starte dann den Stack:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
# or, from the prebuilt image (use -f docker-compose.ghcr.yml in the migration commands above too):
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml up -d
```

Verwende bei jedem späteren `docker compose`-Befehl (`logs`, `up -d artex`, `down`,
`cp`) dasselbe `-f`-Paar: `-f docker-compose.yml -f docker-compose.desktop.yml` für lokale Builds oder
`-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` beim Betrieb des vorgefertigten GHCR-Images. Die
Named Volumes bleiben über Rebuilds hinweg erhalten, aber `data` und `keys` sind unter dem Projektpfad nicht mehr
direkt einsehbar – prüfe oder sichere sie mit
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data` (und
dasselbe für `/app/keys`, wobei du bei GHCR `-f docker-compose.ghcr.yml` einsetzt). `/app/skills` wird beim ersten
Anlegen des Volumes aus den eingebauten Skills des Images befüllt; mit einem lokalen Checkout kannst du es mit
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./skills/. artex:/app/skills` aktualisieren,
während reine GHCR-Installationen ohne Checkout entweder den Stack stoppen (`down`) und das Volume `skills`
entfernen können, damit der nächste Start die eingebauten Skills aus dem neuen Image neu einspielt, oder ein Host-
Verzeichnis mit eigenen Skills bind-mounten. **Native Linux-Installationen auf einem Linux-Dateisystem brauchen dieses Overlay nicht**
– dort setzen Host-Bind-Mounts POSIX-Eigentümer und -Modi durch, sodass die Standard-`docker-compose.yml`
den Self-Test bereits besteht und `./data`, `./keys` und `./skills` auf dem Host bleiben. (Hinweis: Docker
Engine in WSL2 mit dem Repository unter `/mnt/c` stößt auf dieselbe `0777`-Bind-Mount-Einschränkung wie
Docker Desktop – verwende entweder dieses Overlay oder verschiebe das Repository auf das native Linux-ext4-
Dateisystem von WSL2.)

Für Remote-MCP kannst du in den Systemeinstellungen `http` (Streamable HTTP) oder `sse` (Legacy-SSE) wählen.
Legacy-SSE-Server bauen den Ereignisstrom üblicherweise mit `GET /sse` auf und empfangen JSON-RPC über
`/message?sessionId=...`; konfiguriere die URL als `/sse` und sende `Authorization: Bearer <token>`.

### Optional: statische Ghidra-Binäranalyse

Ein optionaler Sidecar ergänzt Ghidras `analyzeHeadless` hinter den eingebauten `ghidra_*`-Tools und dem
Skill `ghidra`: Lade eine Binary aus dem Laufverzeichnis hoch, frage den Analysefortschritt ab und dekompiliere dann Funktionen,
liste Strings auf und priorisiere die Angriffsfläche. Binaries werden analysiert, nie ausgeführt.

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

Das Opt-in-Overlay startet das digest-gepinnte Image `ghidra-headless-rest` in einem isolierten
Compose-Netzwerk (`internal: true`) (kein Host-Port, kein ausgehender Egress, `read_only`, `cap_drop: ALL`,
`no-new-privileges`, `pids_limit`/`mem_limit`/`cpus`) und hängt `artex` an `default` und
`ghidra-internal` (`ARTEX_GHIDRA_URL=http://ghidra:9090`). Ohne das Overlay ändert sich nichts und
kein Agent erhält diese Tools. Siehe [`docs/ghidra.md`](../ghidra.md) für die
Vertrauensgrenze, Tool-Liste, Ressourcennutzung und Fehlerbehebung.

### Option 3: vorgefertigte Binaries (Releases)

Lade das Zip für deine Plattform von [Releases](https://github.com/BaaRai/ARTEX/releases) herunter. Es
enthält `artex`, `start.sh` (`start.bat` unter Windows), `skills/` und `config.example.json`:

```bash
cp config.example.json config.json   # fill in the database connection
./start.sh                           # → http://localhost:8787
```

Starte mit `start.sh` / `start.bat`, nicht mit `./artex`: Es ist ein Daemon-Skript, das den Prozess
nach einem Backoff neu startet. Für den Betrieb im Hintergrund: `nohup ./start.sh >artex.log 2>&1 &`.

#### Ein Release verifizieren

Jedes Release hängt `SHA256SUMS` und eine CycloneDX-SBOM, `artex-<tag>.cdx.json` (Go-Module in der
linux/amd64-Binary, die Frontend-`package-lock.json`, `go.mod`/`go.sum`), neben die Zips. Die Zips
tragen außerdem eine GitHub-Build-Provenance-Attestierung. Releases, die vor Einführung davon veröffentlicht wurden, haben
beides nicht.

```bash
sha256sum -c SHA256SUMS                           # add --ignore-missing if you downloaded only some zips
gh attestation verify <zip> --repo BaaRai/ARTEX   # built by this repository's release workflow
```

Für ein Release-ZIP, das unter Windows zur Prüfung verfügbar ist, öffne PowerShell in dem Verzeichnis
mit dem ZIP und `SHA256SUMS`:

```powershell
$zip = 'artex-<version>-windows-amd64.zip' # replace with the exact downloaded asset filename
Get-FileHash -LiteralPath $zip -Algorithm SHA256
Get-Content -LiteralPath 'SHA256SUMS'
```

Vergleiche den `Hash`-Wert mit der Prüfsumme neben genau diesem Dateinamen in `SHA256SUMS`
(Groß-/Kleinschreibung von Hexadezimalbuchstaben spielt keine Rolle). Fehlt der Eintrag, weichen die Hashes ab oder
schlägt die Attestierungsprüfung fehl, behandle das Archiv als unverifiziert, bis es untersucht wurde.

Die Prüfsummen und Attestierungen aus dem [Release-Workflow](../../.github/workflows/release.yml)
decken dessen gebaute ZIP-Dateien ab. GitHub erzeugt separat Quellarchive wie
`ARTEX-main.zip` sowie „Source code (zip)“ und „Source code (tar.gz)“ auf der Release-Seite.
Ein Branch-Snapshot ändert sich, wenn der Branch fortschreitet, und selbst ein Archiv eines festen Commits
kann über die Zeit andere komprimierte Bytes haben. Siehe [GitHubs Hinweise zu Quellarchiven](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives).

**Wenn Antivirus-Software einen Download meldet**, höre auf, die gemeldete Datei zu verwenden, belasse in Quarantäne
verschobene oder entfernte Dateien in diesem Zustand und lass den Antivirus-Schutz aktiviert. Ein Prüfsummen-
vergleich prüft das Archiv gegen das veröffentlichte Manifest, und eine verifizierte Attestierung
belegt die Build-Herkunft. Die Meldung selbst muss trotzdem gesondert bewertet werden.
Unter Windows kann die Seite [Protection History](https://support.microsoft.com/en-us/windows/security/windows-security/protection-history-in-the-windows-security-app)
die Alarmdetails liefern. Bei einem vermuteten Kompromittierungsfall melde ihn vertraulich über
[SECURITY.md](../../SECURITY.md#reporting-a-vulnerability). Gib die genaue Download-URL,
den Release-Tag oder Commit an, falls bekannt, außerdem Erkennungsname, Zeitpunkt, Sicherheitssoftware und Signatur-
version sowie den SHA-256, falls ohne Wiederherstellung der Datei verfügbar. Schwärze sensible
Informationen vor der Meldung.

### Option 4: die einzelne Binary aus dem Quellcode bauen

Erfordert Node.js >= 20.9 (Node 22 LTS empfohlen; das Frontend nutzt Next.js 16) und Go. `./build.sh` prüft die Node-Version vorab.

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

Nur `-tags embedui` bettet das Frontend in die Binary ein.

### Option 5: plattformübergreifende Release-Archive

`build.sh` baut und bettet das Frontend ein, entfernt Debug-Informationen und schreibt standardmäßig Zips für Linux
amd64/arm64, macOS amd64/arm64 und Windows amd64:

```bash
./build.sh --release
# output: dist/artex-<version>-*.zip

ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

UPX ist standardmäßig deaktiviert: Selbstentpackende Binaries können mit manchen Kernels,
Virtualisierungsumgebungen oder Sicherheitsrichtlinien unvereinbar sein. Übergib `--upx` erst, nachdem du bestätigt hast, dass die Ziel-
Laufzeitumgebung es unterstützt.

---

## Konfiguration

**Datenbank** (`config.json`, `ARTEX_PG_DSN` oder `ARTEX_PG_*`-Umgebungsvariablen – siehe [Externes PostgreSQL](#externes-postgresql)):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (oder `OPENAI_API_KEY`), oder konfiguriere es in der Seite
„LLM Configuration“ der UI, die auch einen lokalen Ollama-Server als schlüssellosen Provider hinzufügen kann (Format
„Ollama“, Standard-Base-URL `http://127.0.0.1:11434/v1`). Optional:
`ARTEX_LLM_PROVIDER` (`anthropic | openai | openai-responses | ollama | bedrock-gateway`), `ARTEX_LLM_MODEL`,
`ARTEX_LLM_BASE_URL`, `ARTEX_LLM_PROXY`. Die Modellliste und der Verbindungstest erreichen nur öffentliche Adressen; um einen lokalen Server zu testen, füge dessen genaues `host:port` zu `ARTEX_LLM_PRIVATE_ENDPOINTS` hinzu (kommagetrennt, zum Beispiel `host.docker.internal:11434`). Bei einem selbstgehosteten Modell siehe [docs/local-models.md](../local-models.md) für die vier Einstellungen, die darüber entscheiden, ob eine Aufgabe per Proof abgeschlossen werden kann.

Siehe [LLM-Datenaufbewahrung](../llm-data-retention.md) dazu, was ARTEX speichert und wie man es entfernt.

**Base-URL-Falle**: Für das Anthropic-Format gibst du den Host **ohne** `/v1` ein (zum Beispiel
`https://api.anthropic.com`); ARTEX hängt `/v1/messages` an. OpenAI-Format-Provider hängen
`/chat/completions` an (oder `/responses` für `openai-responses`), daher endet ihre Basis **mit** `/v1`
(zum Beispiel `https://api.openai.com/v1`).

**Zusätzliche Responses-Argumente**: Gib für ein **OpenAI (Responses API)**-Profil ein JSON-
Objekt in **Extra arguments (JSON)** ein, um jeder Anfrage Felder auf oberster Ebene hinzuzufügen. ARTEX lehnt
Felder ab, die es selbst kontrolliert, darunter `store` und `prompt_cache_key`. Ein zum Beispiel
freigegebenes [Daybreak Blue](https://developers.openai.com/api/docs/guides/daybreak)-Projekt
mit `gpt-5.6-sol` kann `{"access_programs":{"cyber":"daybreak_blue"}}` eingeben.
Wähle Modell und Access-Program-Wert aus der verlinkten Anleitung; die UI leitet kein
Programm aus einem Modellnamen ab. Teste die Verbindung, bevor du das Profil verwendest.

**OpenAI-kompatible Gateways**: Jeder Provider, der einen OpenAI-artigen
`/v1/chat/completions`-Endpunkt anbietet, funktioniert über das Format **OpenAI** – ein eigenes Format ist nicht
nötig. Erstelle ein Profil mit Format **OpenAI**, setze **Base URL** auf die `/v1`-
Wurzel des Gateways, füge den Schlüssel ein und klicke dann auf den Button **↻** neben *Model*, um den Katalog des Providers
zu laden (`GET /v1/models`) und ein Modell zu wählen; Modelle, die der Provider später hinzufügt, erscheinen beim
nächsten Aktualisieren. Ein Gateway unter `https://api.example.com/v1` verwendet zum Beispiel einen API-Schlüssel aus seiner
Konsole.

**Bedrock-Gateway**: Wähle in System → LLM **Bedrock gateway** für ein Gateway, das
die Bedrock-Pfade `InvokeModel` und `InvokeModelWithResponseStream` bereitstellt und
Bearer-Token-Authentifizierung akzeptiert. Gib die Basis-URL des Gateways ein (zum Beispiel
`https://gateway.example.com/bedrock`), die vollständige Bedrock-Modell-ID und das Token
in **Bearer token**. Falls nötig, gib statische Header als ein `Name: Value` pro Zeile
in **Custom gateway headers** ein. ARTEX hängt `/model/{model}/invoke` an (oder
`/invoke-with-response-stream`), sendet `anthropic_version: bedrock-2023-05-31`
und dekodiert den binären Ereignisstrom von Bedrock. InvokeModel kann entweder eine
Anthropic-Nachricht oder eine OpenAI-Chat-Completion zurückgeben (`choices[].message.content`,
mit Reasoning in `message.reasoning`); ARTEX passt die Chat-Completion an
dieselbe Nachrichtenform an, auch wenn sie als `chat.completion.chunk`-Frames
eintrifft. Weist das Gateway den Anthropic-Anfragetext mit HTTP 400 zurück, wiederholt ARTEX den Versuch einmal
mit einem OpenAI-Chat-Completion-Body und behält dieses Format für spätere
Anfragen bei. Gib die Modell-ID manuell ein; dieses
Gateway-Format hat keine Modelllisten-Operation. Token und Werte benutzerdefinierter Header
werden in der Datenbank verschlüsselt und sind in der UI nur schreibbar (write-only). Eine Änderung der
Gateway-URL erfordert die erneute Eingabe des Tokens, sodass gespeicherte Zugangsdaten nicht durch Ändern der URL an
einen anderen Host gesendet werden können. Dieses Format ist für bearer-authentifizierte
Gateways gedacht; direktes AWS Bedrock mit SigV4-Zugangsdaten wird nicht unterstützt.

Für die Einrichtung per Umgebung setze `ARTEX_LLM_PROVIDER=bedrock-gateway`,
`ARTEX_LLM_BASE_URL`, `ARTEX_LLM_MODEL` und `ARTEX_LLM_API_KEY`. Das optionale
`ARTEX_LLM_CUSTOM_HEADERS` nutzt dasselbe zeilengetrennte Format `Name: Value`.

**Aufgabenarchiv-Speicher**: standardmäßig lokale Festplatte. Setze `ARTEX_ARCHIVE_STORAGE=s3`, um
kalte Aufgabenpakete in einem S3-kompatiblen Bucket zu speichern und ihren lokalen
Speicherplatz nach der Prüfung freizugeben. Bestehende lokale Archive bleiben nutzbar. Siehe
[Aufgabenarchiv-Speicher](../task-archive-storage.md) für Konfiguration, Berechtigungen,
Integritätsprüfungen, temporären Festplattenbedarf und Wiederherstellung.

**Nebenläufigkeit**: Arbeitsagenten pro Aufgabe in „System Settings“ (Standard 3).

**Grenze für nicht vertrauenswürdige Ausgaben (standardmäßig an)**: Tool-Ergebnisse für Worker, Planner, Chat und Main
Agent werden zwischen mit Nonces markierten Markern gerahmt, damit das Modell sie als Daten und nicht als Anweisungen behandelt.
Nicht gesetzt oder leer ist die Grenze an; setze `ARTEX_UNTRUSTED_BOUNDARY=0` (oder `false` / `off` / `no`), um
sie zu deaktivieren. Kosten: etwa 154 Bytes pro Tool-Ergebnis plus eine Systemnotiz.

**Polling- und Fehlerschleifen**: Ein Worker, der denselben schreibgeschützten Bash- oder WebFetch-Aufruf mit
einer Pause zwischen den Aufrufen wiederholt und dieselbe Antwort erhält, pausiert für Bedienereingaben. Dieselbe Schutzmaßnahme
gilt für `ExecuteExtraTool` (jedes zurückgestellte benutzerdefinierte Tool und jedes MCP-Tool) und einen direkten `mcp__…`-
Aufruf. Die Signatur ist der Tool-Name plus ein kanonischer JSON-Fingerabdruck seiner Parameter, sodass Schlüssel-
reihenfolge und Leerzeichen eine Wiederholung nicht verbergen, und ein gewrappelter Bash- oder WebFetch-Aufruf die bestehende Regel dieses Tools behält. Standardmäßig beginnt bei einer geänderten Antwort eine neue Serie, auch bei Browser-Lesevorgängen.
Die automatische Klassifizierung nutzt nur den Tool-Teil von `mcp__<server>__<tool>`, um
Waits und Writes zu erkennen. Ein zusätzliches `__` macht die Grenze mehrdeutig und setzt die Serie zurück.
Writes (wie `click`, `type`, `fill`, `submit` oder ein HTTP-
`POST` / `PUT` / `PATCH` / `DELETE`) unterbrechen die Serie. `SearchExtraTools`, `ask_operator`,
`record_fact` und die anderen Plattform-Tools setzen sie weiterhin zurück. Drei Wiederholungen sind der Standard
(`ARTEX_ANTIPOLL_REPEAT`, Integer 2–100; nicht gesetzt oder ungültig bleibt 3).
Setze `ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH=0` (oder `false` / `off` / `no`), um Extra-Tool-Lesevorgänge
nur anhand der Aufrufsignatur zu zählen. Andernfalls müssen die Antworten übereinstimmen.
`ARTEX_ANTIPOLL_EXTRA_TOOLS` ist eine kommagetrennte Liste zusätzlicher exakter Tool-Namen oder Präfixe
mit abschließendem `*` (`browser_*`) für Tools, die außerhalb von `ExecuteExtraTool` und `mcp__…` laufen.
Um die automatische Klassifizierung zu überschreiben, liste vollständige Tool-Namen kommagetrennt auf. Diese Listen sind
standardmäßig leer, ignorieren Groß-/Kleinschreibung und akzeptieren keine Wildcards. Verwende denselben Namen für einen direkten Aufruf
und für das Tool innerhalb von `ExecuteExtraTool`. Ein separater `ARTEX_ANTIPOLL_EXTRA_TOOLS`-Eintrag ist nicht nötig.

```dotenv
ARTEX_ANTIPOLL_READ_TOOLS=mcp__foo__get_status
ARTEX_ANTIPOLL_WAIT_TOOLS=mcp__foo__wait
ARTEX_ANTIPOLL_MUTATE_TOOLS=mcp__foo__custom_action
```

Ein Read nutzt die normale Antwortprüfung. Ein Wait verhält sich wie `Sleep`: Sein Ergebnis, selbst `OK` oder eine leere
Zeichenkette, ersetzt nicht den vorherigen Read. Ein Write setzt die Serie zurück. Erscheint ein Name in mehreren
Listen, hat ein Write Vorrang vor einem Wait und ein Wait vor einem Read. Die festen Regeln für `Bash`,
`WebFetch`, `Sleep` und reservierte Namen wie `record_fact` und `knowledge_lookup` gelten weiterhin.

Eine getrennte Fehlerschleife pausiert den Worker, nachdem derselbe
Aufruf dreimal mit demselben Fehler fehlgeschlagen ist (`ARTEX_FAILLOOP_REPEAT`, gleicher Standard und Bereich), und
ein `ExecuteExtraTool`- oder MCP-Fehler wird unter dem inneren Tool-Namen gezählt. Kein Schalter ändert die
Bash- oder WebFetch-Erkennung.

**Rauschprofil (standardmäßig aus)**: `ARTEX_NOISE_PROFILE` taktet die Anfragen, die ARTEX an Ziele sendet
(WebFetch, benutzerdefinierte HTTP-Tools, die Enrichment-Probe). Nicht gesetzt oder `off` behält das heutige Verhalten: kein Limit,
kein Cache. `quiet` = 2 req/s pro Host (Burst 4, 1 in flight), `balanced` = 5 req/s (Burst 10, 2 in
flight), `aggressive` = 20 req/s (Burst 40, 4 in flight). Ein Profil fügt Jitter hinzu, geht bei
429/503 in Backoff (beachtet `Retry-After`, begrenzte Wiederholungen, nur GET/HEAD/OPTIONS), dedupliziert identische
laufende GETs und cached sie kurz (60/30/10 s; nie POST/PUT/PATCH/DELETE) und schreibt jede Minute eine
Rauschzeile pro Host. `ARTEX_TARGET_USER_AGENT` setzt einen User-Agent für Zielanfragen,
die keinen mitbringen. Bei aktiver Verkehrsaufzeichnung werden auch Bash-Befehle, die den Proxy nutzen (curl, wget,
python-requests), pro Host mit derselben Rate und demselben Jitter getaktet und in denselben
Pro-Host-Zeilen gezählt. Die In-Flight-Limits, Wiederholungen und der Cache gelten nur für die eigenen Anfragen von ARTEX. Das ist
Best Effort, keine Sicherheitsgrenze. Rohe Scanner wie nmap werden nicht getaktet, ebenso wenig ein
Befehl, der den Proxy umgeht (`--noproxy`, eine entfernte Proxy-Variable). Bei ausgeschalteter Aufzeichnung
wird nichts getaktet, was aus Bash gestartet wird. Der Low-and-Slow-Prompt-Block liefert die Rate-Flags in
jedem Fall.
Die Karte **Target noise** in den Systemeinstellungen setzt das Profil zur Laufzeit (ohne Neustart) und zeigt die
Pro-Host-Zähler; nach dem Speichern hat diese Einstellung Vorrang vor `ARTEX_NOISE_PROFILE`.

**Ziel-Backoff und sterile Sweeps (standardmäßig an, bei aktiver Verkehrsaufzeichnung)**: Unabhängig vom Rausch-
profil bekommt ein Host, der auf eine proxied Anfrage mit einem Rate-Limit antwortet (429, 503 mit `Retry-After`,
eine Bot-Prüfung), eine Pause (`Retry-After`, höchstens 30 s), dann eine Anfrage nach der anderen und wieder volle
Geschwindigkeit, sobald er normal antwortet. `ARTEX_TARGET_BACKOFF=off` schaltet das ab. Erhält ein Worker auf verschiedenen Pfaden eines Hosts 400
„not found“-Antworten in Folge, ohne eine neue Route, sagt ihm sein Bash-Ergebnis das; bei 1600 wird der Befehl gestoppt. Eine neue Route
startet den Zähler neu. Ein Host, der jeden unbekannten Pfad mit derselben Seite beantwortet, zählt als „not found“. `ARTEX_NOT_FOUND_STORM` legt die 400 fest,
und `off` schaltet die Erkennung ab.

**CTF-/Lab-Modus (Opt-in pro Aufgabe)**: `"task_mode": "ctf"` oder **CTF / lab** im Aufgabenformular schaltet
die Taktregeln für Produktionsziele für eine Aufgabe auf einem isolierten Ziel in deinem Besitz ab. Scope,
Netzwerkrichtlinie, Umgang mit Zugangsdaten und die Sandbox bleiben. Siehe [docs/ctf-mode.md](../ctf-mode.md).

**Tool-Hinweise (standardmäßig an, bei aktiver Verkehrsaufzeichnung)**: Wenn ein Worker in Bash von Hand das tut, was ein
kompiliertes Tool exakt tut, nennt das Ergebnis des Befehls das Tool. Drei verschiedene Anfragen, die
eine WAF an einem Endpunkt ablehnt (403/406), deuten auf RawHTTP `waf_differential` hin; parallele Kopien einer
sich ändernden Anfrage oder drei sich ändernde Anfragen an eine Route wie `/redeem` oder `/transfer` deuten auf
RaceHTTP hin; widersprüchliches Framing, von Hand in einer Anfrage geschrieben (`Transfer-Encoding` zusammen mit
`Content-Length` oder eines von beiden doppelt), deutet auf RawHTTP `desync_probe` hin. Jeder Hinweis wird einmal pro
Intent gegeben (pro Endpunkt für die WAF) und stoppt nie einen Befehl. `ARTEX_BASH_PREEMPT_REPEAT=off` schaltet
die Hinweise zusammen mit der Schleifenerkennung ab.

**DNS-Enrichment-Egress (eigene Grenze)**: Die asynchrone Enrichment-Engine fragt DNS direkt ab, nicht
über den Aufzeichnungs-Proxy, daher trägt oder verbirgt ein konfigurierter HTTP-Proxy diese Lookups weder noch.
`ARTEX_DNS_RESOLVERS` wählt die Resolver: nicht gesetzt verwendet die Bereitstellung `/etc/resolv.conf`,
`off` deaktiviert DNS-Enrichment, und eine kommagetrennte Liste aus `IP`-, `IP:port`- oder `host:port`-
Einträgen beschränkt es auf diese Resolver. Ohne nutzbaren Resolver bleibt Enrichment deaktiviert,
statt auf einen öffentlichen Resolver zurückzufallen.

**Scanner-User-Agent (Opt-in pro Aufgabe)** fügt unterstützten Zielanfragen einen stabilen ARTEX-User-Agent hinzu,
damit Defender sie einer freigegebenen Assessment-Aktion zuordnen können. Siehe die
[Konfigurations- und WAF-Triage-Anleitung](../scanner-user-agent.md).

**Low-and-Slow-Agentenleitung (standardmäßig aus)**: Ist ein Rauschprofil gesetzt, erhalten Planner, Worker,
Main Agent und Chat-Agenten einen codeeigenen Prompt-Block mit den Pro-Host-Limits des Profils und
exakten Rate-/Delay-Flags für die installierten Scanner. Er weist sie an, jeweils einen Host zu testen, bei 429/503
zurückzufahren und die Rate nie zu erhöhen, um eine Frist einzuhalten.

**Laufbudgets (standardmäßig aus)**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` begrenzen die
Gesamtausgaben einer Aufgabe (Planner-Runden und Worker); `ARTEX_INTENT_BUDGET_TOKENS` /
`ARTEX_INTENT_BUDGET_TURNS` begrenzen einen Worker-Lauf. Nicht gesetzt oder `0` bedeutet unbegrenzt. Ein Worker wird nicht
gestartet, wenn das verbleibende Aufgabenbudget seine geschätzten Kosten nicht abdeckt (der Durchschnitt der beendeten
Worker, sonst 50.000 Tokens und 10 Turns). Nahe der Abschlussreserve (das Größere aus 5 % und 20.000
Tokens sowie 2 Turns) geht die Aufgabe in einen erzwungenen Abschluss über: Der Planner schreibt eine Zusammenfassung und die endgültige Ziel-
beurteilung, und Worker dürfen nur noch zurückschreiben. Die Aufgabe endet dann mit `done`, wenn ihre Ziele erreicht sind, sonst mit
`timeout`. Eine normale Planner-Runde startet nur, wenn das verbleibende Budget die Planner-
Schätzung und die des nächsten Workers abdeckt; überschreiten die Ausgaben das Aufgabenbudget plus Reserve, wird die letzte
Planner-Runde übersprungen und die Aufgabe schließt ohne endgültige Zielbeurteilung ab (`timeout`).
Praktische Untergrenze: Unter 50.000 Tokens startet kein Worker; 50.000–70.000 ergibt typischerweise einen
Worker und danach den Abschluss; wähle deutlich über 70.000 für echte Erkundung. Planner-, Worker-, Judge- und
Compactor-Zeilen in `llm_usage` werden bei der Erstellung eines Ledgers wieder auf das Limit angerechnet, auch
nach einem Neustart und nachdem ein wiederbelebter Lauf sein Ledger fallen gelassen hat. Eine wiederhergestellte Aufgabe, die sich bereits in der
Abschlussreserve befindet, erhält keinen weiteren Worker: Es bleibt nur diese Reserve, und der Lauf schließt ab.
Die automatische Wiederbelebung durch Agenten-Tools (`set_goals`, `add_intent`) lehnt zeitüberschrittene, abschließende und
budgeterschöpfte Aufgaben ab; ein Bediener-Resume aus der Konsole oder dem Chat funktioniert weiterhin, solange kein Lauf-
budget erschöpft ist.
Chat, Zielzerlegung und Seitenfragen werden an derselben Aufgabe gespeichert und nicht gezählt.
Der Durchschnitt pro Worker wird nicht wiederhergestellt (Nutzungszeilen haben keine Laufgrenze), daher startet die Schätzung
mit den Standardwerten, bis in diesem Prozess ein Worker fertig wird.

**World-Model-Sidecar (standardmäßig aus)**: `ARTEX_JEPA_MODE` (`off | shadow | active`) lässt das
Panel den optionalen Sidecar `artex-jepa` bitten, den vom Aufzeichnungs-Proxy einer Aufgabe erfassten Datenverkehr
anhand geheimnisfreier struktureller Beschreibungen zu bewerten. Er erweitert nie den Scope und verbietet keine Anfrage, und ein langsamer oder
toter Sidecar blockiert nie eine Aufgabe. Das Modell startet untrainiert: Zeichne Übergänge mit
`ARTEX_JEPA_RECORD=true` auf und trainiere es zuerst, oder lade einen veröffentlichten Checkpoint herunter. Starte ihn mit
dem Overlay `docker-compose.jepa.yml` (oder `jepa.enabled` in Helm); siehe [docs/jepa.md](../jepa.md).

**Häufige Flags**: `./start.sh -addr :8787 -proxy :8788` (`-addr` Frontend/API, `-proxy` Verkehrs-
aufzeichnungs-Proxy).

### Externes PostgreSQL

ARTEX unterstützt bereits eine externe PostgreSQL-16+-Instanz – der Dienst `postgres` in
`docker-compose.yml` ist nur der gebündelte Standard. Da die Datenbank Startkonfiguration und
die einzige Quelle der Wahrheit des Systems ist, gibt es keinen Datenbank-Umschalter zur Laufzeit in der UI: Ändere die
Umgebungsvariablen und starte den Server neu, um auf eine andere Instanz zu zeigen.

Konfiguriere die Verbindung entweder mit einer vollständigen Verbindungszeichenkette oder mit einzelnen Teilen:

- **`ARTEX_PG_DSN`**: vollständige PostgreSQL-Verbindungs-URL (zum Beispiel
  `postgres://artex:pass@db.example.internal:5432/artex?sslmode=require`). Wenn gesetzt, hat sie
  Vorrang vor den `ARTEX_PG_*`-Variablen, und du bist für die Prozentkodierung aller URL-Sonderzeichen
  in Benutzername oder Passwort verantwortlich.
- **`ARTEX_PG_*`-Teile** (empfohlen, wenn Passwörter `/`, `?`, `%`, `@`, `:` oder Leerzeichen enthalten –
  ARTEX prozent-kodiert Benutzer und Passwort und entfernt `ARTEX_PG_PASSWORD` beim Start aus der Umgebung):
  - `ARTEX_PG_HOST` – PostgreSQL-Host
  - `ARTEX_PG_PORT` – PostgreSQL-Port (Standard `5432`)
  - `ARTEX_PG_USER` – Datenbankbenutzer
  - `ARTEX_PG_PASSWORD` – Datenbankpasswort (roh, nicht URL-kodiert)
  - `ARTEX_PG_DBNAME` – Datenbankname
  - `ARTEX_PG_SSLMODE` – TLS-Modus (`disable`, `require`, `verify-ca`, `verify-full`)

#### Compose ohne den gebündelten `postgres`-Dienst

Um ARTEX mit Docker Compose gegen einen externen PostgreSQL-Server zu betreiben, entferne den Dienst `postgres`,
den `depends_on`-Block und das Volume `pgdata` aus `docker-compose.yml` und richte `artex` auf deine Datenbank aus:

```yaml
services:
  artex:
    image: ghcr.io/baarai/artex:latest
    security_opt:
      - "no-new-privileges:true"
    environment:
      # Option A: individual parts (recommended; percent-encodes special characters)
      ARTEX_PG_HOST: ${ARTEX_PG_HOST:?Set ARTEX_PG_HOST in .env}
      ARTEX_PG_PORT: ${ARTEX_PG_PORT:-5432}
      ARTEX_PG_USER: ${ARTEX_PG_USER:-artex}
      ARTEX_PG_PASSWORD: ${ARTEX_PG_PASSWORD:?Set ARTEX_PG_PASSWORD in .env}
      ARTEX_PG_DBNAME: ${ARTEX_PG_DBNAME:-artex}
      ARTEX_PG_SSLMODE: ${ARTEX_PG_SSLMODE:-require}
      # Option B: full DSN (overrides ARTEX_PG_* when set)
      # ARTEX_PG_DSN: ${ARTEX_PG_DSN}
      ARTEX_JWT_KEY_DIR: /app/keys
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"
      - "127.0.0.1:8788:8788"
    volumes:
      - ./data:/app/data
      - ./keys:/app/keys
    restart: unless-stopped
```

#### Lokale Festplattennutzung (`data/`)

PostgreSQL auf einen externen Host zu verschieben, verschiebt das Laufzeitverzeichnis `data/` **nicht** von der lokalen
Festplatte. `data/` speichert weiterhin ausgelagerte HTTP-/TCP-Verkehrsblobs (`data/traffic/_blobs`), LLM-
Transkripte, Arbeitsdateien von Aufgaben und lokale Aufgabenarchive, sodass schwere Lasten weiterhin die
Host-Festplatte füllen können, wenn `data/` auf einem kleinen Volume liegt. Binde `data/` an ein ausreichend großes Volume und erwäge,
`ARTEX_ARCHIVE_STORAGE=s3` zu setzen (siehe [Aufgabenarchiv-Speicher](../task-archive-storage.md)), um
kalte Aufgabenarchive in Objektspeicher auszulagern.

### Reverse-Proxy-Bereitstellung (HTTPS / nur 443 exponieren)

Frontend, API und SSE-Stream teilen sich Port 8787 (die Binary lauscht standardmäßig auf `127.0.0.1:8787`;
der Docker-Container veröffentlicht auf `127.0.0.1`), und der Aktivitätsstream ist standardmäßig same-origin,
daher ist **kein `NEXT_PUBLIC_SSE_BASE` nötig**: Exponiere 443 und halte 8787 intern.

SSE hält eine langlebige Verbindung mit kontinuierlichen Pushes, daher **muss** der Proxy **Buffering deaktivieren**;
sonst verbindet sich der Browser, erhält aber nie Ereignisse.

Leite zuerst unverschlüsseltes HTTP um, damit eine als Lesezeichen gespeicherte `http://`-URL nie unverschlüsselt die App erreicht:

```nginx
server {
    listen 80;
    server_name your.domain.com;
    return 301 https://$host$request_uri;
}
```

Dann der TLS-Server:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        # 512 MiB combined file limit plus 1 MiB of multipart metadata.
        client_max_body_size 513m;
        proxy_request_buffering off;

        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # SSE essentials: buffering off, long timeouts, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

**Login-Rate-Limit hinter einem Proxy**: Der Login erlaubt 10 Versuche pro Minute pro Client-IP. Hinter einem
Proxy kommt jede Anfrage von der Adresse des Proxys, daher teilen sich ohne weitere Einrichtung alle Nutzer ein
Budget, und ein Angreifer, der 10 Logins scheitern lässt, blockiert alle, auch Admins, für bis zu 15 Minuten.
Behalte die `X-Forwarded-For`-Zeile und setze `ARTEX_TRUSTED_PROXIES` (kommagetrennte CIDRs, standardmäßig leer)
auf die Adresse, von der ARTEX die Proxy-Verbindung eingehen sieht:

- **nginx und ARTEX beide auf dem Host** (Binary, `./start.sh`): Der Peer ist `127.0.0.1`; starte ARTEX
  mit `ARTEX_TRUSTED_PROXIES=127.0.0.1/32`.
- **nginx auf dem Host, ARTEX in Docker** (`docker-compose.yml`): Die Verbindung erreicht den
  Container vom Docker-Bridge-Gateway (einer `172.x`-Adresse), nicht von `127.0.0.1`. Finde es mit
  `docker network inspect artex_default --format '{{(index .IPAM.Config 0).Gateway}}'` (das Netzwerk
  heißt `<project directory>_default`), trage `ARTEX_TRUSTED_PROXIES=<gateway>/32` in `.env` ein und führe dann
  `docker compose up -d` aus.

Für einen Peer in dieser Liste liest ARTEX `X-Forwarded-For` von rechts und nimmt die erste Adresse,
die kein vertrauenswürdiger Proxy ist; bei jedem anderen Peer wird der Header ignoriert. Vertraue nur Proxys, die du selbst betreibst:
Ein vertrauenswürdiger Peer kann jede Client-Adresse behaupten.

**Sicherheitsheader**: Jede Antwort trägt `X-Content-Type-Options: nosniff`, eine Same-Origin-
Referrer-Policy und eine CSP mit `frame-ancestors 'self'`; Konsolendokumente erhalten zusätzlich eine
`Permissions-Policy` und COOP/CORP. `Strict-Transport-Security` wird nur gesendet, wenn die Anfrage
nachweislich HTTPS ist: direkt über TLS oder über `X-Forwarded-Proto: https` von einem vertrauenswürdigen Proxy. Die
obige Liste aktiviert es ebenfalls, sodass mit nginx davor der 443-Server nach dem Setzen von
`ARTEX_TRUSTED_PROXIES` mit HSTS antwortet.

**Einbetten der Konsole**: Setze `ARTEX_FRAME_ANCESTORS` auf eine kommagetrennte Liste von HTTPS-Eltern-
Origins (zum Beispiel `https://console.example.com`), damit eine Control Plane die Konsole in einem
iframe anzeigen kann. Ist die Liste nicht leer, enthält die CSP `frame-ancestors` diese Origins und
`X-Frame-Options` wird weggelassen. Leer (der Standard) behält `frame-ancestors 'self'` und
`X-Frame-Options: SAMEORIGIN`. Liste nur Origins auf, die du kontrollierst: Eine Seite auf einem davon kann die
Konsole mit der Sitzung des angemeldeten Bedieners einbetten. Reines HTTP wird nicht akzeptiert (die CSP würde auch dessen
HTTPS-Upgrade abgleichen).

> Setze `NEXT_PUBLIC_SSE_BASE` nur dann, wenn SSE einen anderen Origin als die Seite braucht (z. B. eine dedizierte Subdomain),
> und zwar **zur Build-Zeit** (es wird während `next build` in das statische Bundle eingebettet;
> es zur Container-Laufzeit zu setzen hat keine Wirkung).

---

## Betrieb

### Fehlersuche bei einem leeren Tool-Aufruf

Klappe im Sitzungstranskript der Aufgabe den betroffenen Tool-Aufruf auf und vergleiche **Command** und
**Output**. Die `UNTRUSTED_OUTPUT`-Marker kennzeichnen die Grenze um die Tool-Ausgabe. Sie sind
erwartet und sollten bei der Fehlersuche aktiviert bleiben.

- **Command zeigt `{}`.** Die aufgezeichnete Tool-Eingabe ist ein leeres JSON-Objekt. Bei einem Tool, das
  einen Befehl erfordert, bedeutet das, dass sein Befehlsargument fehlte. Prüfe, welches Modell und welche Version
  den Aufruf erzeugt hat.
- **Command zeigt `(empty)` oder `(failed to load)`.** Das Transkript hat keine Eingabedetails zur Anzeige
  oder konnte sie nicht abrufen. Enthält der Sitzungsdatensatz einen Befehl, nimm diese Abweichung in einen
  Bericht auf.
- **Output zeigt `[]`.** Das ist der aufgezeichnete Ergebnis-Body. Prüfe die Erfolgs- oder Fehler-
  Anzeige der Zeile und ihre Eingabe getrennt, bevor du Schlüsse darüber ziehst, was gelaufen ist.

Bei einem wiederkehrenden Problem teile die ARTEX-Version oder den Commit, das Modell und die Version sowie einen bereinigten
Ausschnitt der betroffenen Eingabe und des Ergebnisses. Entferne Zugangsdaten, Zieldaten und andere sensible
Inhalte, bevor du sie teilst.

### Eine veröffentlichte Schwachstellenberatung prüfen

Siehe [Eine veröffentlichte Schwachstellenberatung prüfen](../operator-advisory-review.md) für den
CVE- und GHSA-Review-Workflow.

### Backups

`scripts/backup.sh` erstellt einen Dump der Postgres-Datenbank (und optional des Datenverzeichnisses) mit
zeitgestempelter Ausgabe und Rotation:

```bash
scripts/backup.sh --with-data          # db dump + host data/ archive, keep 14
scripts/backup.sh --keep 7             # db only, keep 7
```

> **Mit `docker-compose.desktop.yml` (Named Volumes):** `--with-data` archiviert das Host-Verzeichnis `./data`,
> nicht das Docker-verwaltete Volume `data`. Sichere das Named Volume direkt über
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data`
> (für GHCR `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` verwenden), oder archiviere es mit
> `docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .`
> (wobei `<project>_data` das `data`-Volume des Compose-Projekts ist – prüfe die Volume-Namen mit
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes` und
> `docker volume ls`; sichere das `keys`-Volume des Projekts auf dieselbe Weise).

Wenn der Dienst `postgres` läuft und die Zieldatenbank leer ist, stelle den Dump wieder her:

```bash
gunzip -c backups/artex-db-<timestamp>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Gespeicherte Geheimnisse (LLM-API-Schlüssel, Proxys und Gateway-Custom-Header, MCP-Umgebung, Aufgaben-Zugangsdaten, Benachrichtigungskanal-Konfiguration,
das Chat-Bot-Token,
Brave-/Tavily-Suchschlüssel, Web-Suche und globale Proxys, die Ausführungsspezifikation benutzerdefinierter Tools, die
Capture-Proxy-Rewrite-Regeln) werden
in der Datenbank mit dem Schlüssel in `keys/secret.key` verschlüsselt (beim ersten Start erzeugt, Modus 0600,
neben `jwt.key`). **Ein Datenbank-Backup ohne diesen Schlüssel kann diese Geheimnisse nicht wiederherstellen**: Sichere
`keys/` getrennt vom Dump. Bereitstellungen ohne persistente Festplatte setzen
`ARTEX_SECRET_KEY` (32 Bytes, Base64 oder Hex, z. B. `openssl rand -base64 32`). ARTEX verweigert den Start,
wenn die Datenbank verschlüsselte Geheimnisse enthält und kein Schlüssel verfügbar ist.

Beispiel für einen täglichen Cron-Job (03:20, Crontab des Bedieners):

```
20 3 * * * cd /path/to/ARTEX && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

### Aktualisieren und Upgraden

> Ein Upgrade tauscht das Programm aus und berührt nie die Daten: Das Postgres-Volume `pgdata`, `./data`
> (Traffic-Index, Aufgabendateien, Transkripte), `./keys` (`jwt.key`, `secret.key`) und `./skills` bleiben
> erhalten. **Kein manueller Datenbankschritt ist nötig**: Bei jedem Start wendet ARTEX seine eingebettete
> `schema.sql`-Basis an und dann die [ausstehenden Migrationen](../ARCHITECTURE.md#database-migrations) in Abhängigkeitsreihenfolge, jede
> in ihrer eigenen Transaktion. Das Neustarten der neuen Binary ist das Upgrade. Sichere `./data`, `keys/` und
> die Datenbank vor dem Upgrade.

> **Beim [Docker-Desktop-Overlay](#docker-desktop-unter-windows-und-macos) (Windows/macOS)** sind `data`,
> `keys` und `skills` Named Volumes statt Host-Verzeichnisse. `data` und `keys` bleiben über
> Upgrades hinweg erhalten, aber das Volume `skills` wird nur beim ersten Anlegen aus dem Image befüllt, sodass aktualisierte
> eingebaute Skills eines neueren Images ein bestehendes Volume nicht erreichen. Aktualisiere es nach dem
> Upgrade entweder aus einem lokalen Checkout mit `docker compose -f docker-compose.yml -f
> docker-compose.desktop.yml cp ./skills/. artex:/app/skills`, oder – bei GHCR-Installationen ohne
> Checkout – stoppe zuerst den Stack (`docker compose -f docker-compose.ghcr.yml -f
> docker-compose.desktop.yml down`, oder `-f docker-compose.yml` für lokale Builds), bevor du das
> Volume entfernst (`docker volume rm <project>_skills`, prüfe den Volume-Namen des Projekts mit `docker compose ... config --volumes` / `docker volume ls`), damit der nächste Start die eingebauten Skills aus dem neuen
> Image neu einspielt (alternativ ein Host-Verzeichnis mit eigenen Skills bind-mounten).

**Update-Banner (Opt-in, standardmäßig aus)**: Starte ARTEX mit `ARTEX_UPDATE_CHECK=1`, um die öffentliche
GitHub-Releases-API nach dem neuesten Tag zu fragen, höchstens einmal pro 24 Stunden (im Speicher gecacht; eine
fehlgeschlagene Prüfung wird in diesem Fenster nicht wiederholt). Ist das Release neuer, zeigt die Web-UI einen
ausblendbaren Streifen mit Link zu Releases. Die Anfrage sendet nur `User-Agent: artex-update-check`.
Nicht gesetzt stellt ARTEX keine Update-Anfrage und zeigt kein Banner.

#### Upgrade von einem Clone, der vor dem 23.10.2026 erstellt wurde

Die Repository-Historie wurde an diesem Tag neu geschrieben, um eine persönliche E-Mail-Adresse aus den Commit-
Metadaten zu entfernen. Ein davor erstellter Clone kann nicht fast-forwarden, und `./update.sh` stoppt jetzt, statt
still veralteten Code neu zu bauen. Stelle es einmal wieder her und aktualisiere dann normal:

```bash
git stash                 # only if you have local changes
git fetch origin
git reset --hard origin/main
git stash pop             # only if you stashed
```

Deine Daten sind nicht betroffen: `./data`, das Volume `pgdata` und `./skills` sind nicht Teil der Git-Historie.

#### Option 1: Ein-Klick-Update-Skript

```bash
cd ARTEX
./update.sh
```

Das Skript führt optional `git pull` aus und bietet dann **① Docker-Update** (baut Panel, Runner und
Sandbox-Images neu und erstellt `artex` und `artex-runner` neu) oder **② lokales Build-Update** (baut die
statischen Frontend-Assets neu und kompiliert dann `./artex` neu; starte den Prozess neu, damit es wirkt).

#### Option 2: Docker (Compose oder GHCR-Image)

```bash
cd ARTEX
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d artex artex-runner
docker image prune -f            # optional
```

Der Build mit `--profile build-only` hält die Sandbox-Images pro Aufgabe mit dem Checkout aktuell,
wie es auch `./update.sh` tut; ohne ihn würde ein Pull, der `Dockerfile.worker` oder
`Dockerfile.egress-proxy` geändert hat, den laufenden Stack auf den alten Images lassen (#900).

Wenn du den vorgefertigten Container `ghcr.io/baarai/artex` direkt betreibst, ziehe den neuen Tag (`docker pull
ghcr.io/baarai/artex:latest` oder ein gepinntes `:v<version>`) und erstelle den Container mit denselben
`/app/data`- und `/app/keys`-Mounts neu. Wenn du den vorgefertigten Compose-Stack betreibst, lautet das Update:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

#### Option 3: vorgefertigte Binaries

Lade das neue Zip herunter, stoppe den alten Prozess, überschreibe `artex` und `skills/` (behalte `config.json` und
`data/`) und starte dann neu:

```bash
cp -r <extracted dir>/skills ./ && cp <extracted dir>/artex ./
./start.sh
```

#### Option 4: aus dem Quellcode bauen

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# restart ./start.sh
```

---

## Entwicklung

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/artex` (ohne `-tags embedui` wird das Frontend nicht eingebettet)
- Frontend: `cd web && npm run dev` (`/api` wird per Reverse-Proxy an das Backend geleitet, mit Hot Reload)
- Tests: `go test ./...`
- Die schnellen CI-Prüfungen lokal reproduzieren: `./scripts/verify.sh` (`--full` für `-race` und den statischen Web-Build; `--security` für `govulncheck`)
- Sicherheits-Scan: `govulncheck` installieren und `./scripts/verify.sh --security` ausführen (CI führt dies bei jedem Push und Pull Request aus)
- Mock-Vorschau (ohne Backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## Architektur

ARTEX ist ein **LLM-Multi-Agent-gesteuertes autonomes Penetrationstestsystem**: ein monolithisches Go-
Backend (mit eingebetteter Next.js-UI) + PostgreSQL. Agenten-Fähigkeiten kommen aus dem
[`norma`](https://github.com/Autumn-27/norma)-SDK (`agentcore` / `tool` / `permission` / `harness` /
`memory` / `transcript`). Im Kern stehen die **duale Graph-Architektur** sowie zwei Autonomie-
mechanismen: **Informationsaustausch auf Prozessebene zwischen Workern** und die **über mehrere Runden geteilte Todoliste des
Planners**.

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed embedded single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*  JWT auth  SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager  task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals  goal decomposition + scope extraction"]
    PL["planner  the planner (sole intent generator)"]
    WK["worker  executor ×N"]
    MA["mainagent  human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph  assets / companies / task_scope"]
    EGRAPH["Exploration graph  exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Traffic recording proxy  MITM + CA tracing"]
    GUARD["guard / intercept  tool approval gate"]
    ENR["enrich  DNS / HTTP async enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully traced"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Schicht | Verantwortung |
| --- | --- |
| **Frontend** | Über `go:embed` eingebetteter statischer Next.js-Export; Aufgaben, Assets, Explorations- und Abdeckungsgraphen, Verkehr, Human-in-the-loop-Chat |
| **server** | `net/http`-Routing, JWT-Authentifizierung, SSE; `Manager` verwaltet Aufgaben, Engines und DB-Stores |
| **engine** | Eine `plannerLoop` + N Worker-Goroutinen pro Aufgabe; Intent-Clearing, Timeout/Pause/Drain |
| **agent** | goals / planner / worker / mainagent; `ToolSet` stellt die dualen Graphen als LLM-Tools bereit |
| **db** | PostgreSQL-Persistenz (pgx); eingebettetes Schema und Migrationen, die beim Start angewendet werden |
| **Supporting** | Aufzeichnender MITM-Proxy, Freigabe-Gate, asynchrones Enrichment, MCP/Skills/Gedächtnis/Bericht |

Für die Code-Landkarte (Ausführungsfluss, Vertrauensgrenzen, Entscheidungen) siehe
[docs/ARCHITECTURE.md](../ARCHITECTURE.md); für Start, Konfigurationsrangfolge,
Backup und Schlüsselrotation siehe [docs/OPS.md](../OPS.md).

---

## Sicherheit

Bitte melde Schwachstellen vertraulich über GitHub Security Advisories; siehe
[SECURITY.md](../../SECURITY.md).

Betriebliche Sicherheitseigenschaften:

- **Geheimnisse im Ruhezustand**: LLM-Schlüssel/Proxys/Gateway-Header, MCP-Umgebung, Aufgaben-Zugangsdaten, Benachrichtigungskonfiguration,
  das Chat-Bot-Token,
  Suchschlüssel, Proxys, Ausführungsspezifikationen benutzerdefinierter Tools, Capture-Proxy-Rewrite-Regeln und Verkehrs-
  beleg-Snapshots werden mit AES-256-GCM und `keys/secret.key` (oder `ARTEX_SECRET_KEY`) verschlüsselt. ARTEX verweigert den Start,
  wenn verschlüsselte Daten existieren und kein nutzbarer Schlüssel verfügbar ist.
- **Erstinanspruchnahme**: `/setup` erfordert ein einmaliges Token, das beim Start ausgegeben wird; die UI bindet standardmäßig an
  `127.0.0.1`.
- **Login-Schutz**: 10 Versuche pro Minute pro Client-IP, mit `ARTEX_TRUSTED_PROXIES` für
  korrekte Client-Zuordnung hinter einem Reverse-Proxy.
- **Nicht vertrauenswürdige Tool-Ausgaben**: standardmäßig für jeden Agenten als Daten gerahmt (Prompt-Injection-Grenze).
- **Release-Integrität**: SHA-256-Summen, CycloneDX-SBOM und GitHub-Build-Provenance-Attestierungen für
  Release-Archive.

---

## Über dieses Projekt

Dieses Repository ist die aktiv gepflegte Community-Fortsetzung von ARTEX, ursprünglich von [Autumn-27](https://github.com/Autumn-27). Es weicht mit eigenen Funktionen und Fixes vom Original ab, dokumentiert in [CHANGELOG.md](../../CHANGELOG.md), unter derselben AGPL-3.0-Lizenz. Das ursprüngliche Repository ist nicht mehr öffentlich, daher zeigt der Link auf das Profil des Autors.

---

## Referenzen und Vorarbeiten

- [Cairn](https://github.com/oritera/Cairn)
- Approval-Details-UI inspiriert von [AegisHook](https://github.com/RuoJi6/AegisHook)

---

## Lizenz und Haftungsausschluss

### Open-Source-Lizenz

Dieses Projekt ist unter der **GNU Affero General Public License v3.0 (AGPL-3.0)** lizenziert; siehe die
Datei [LICENSE](../../LICENSE) für die vollständigen Bedingungen.

Jede Person darf dieses Projekt nutzen, ändern und verbreiten, aber **abgeleitete Werke müssen ebenfalls unter AGPL-3.0
open source sein**; insbesondere gilt: **Wenn du dieses Projekt änderst und es Nutzern über ein
Netzwerk bereitstellst (zum Beispiel als Online-Dienst), musst du den entsprechenden vollständigen Quellcode
für diese Nutzer verfügbar machen**.

> **Wichtig**: Die Open-Source-Lizenz beschränkt nicht, wie die Software verwendet wird. Die Nutzungs-
> beschränkungen und der Haftungsausschluss unten sind zusätzliche Bedingungen der Maintainer.

**ARTEX ist ein Offensive-Security-Tool. Verwende es nur gegen Systeme, die dir gehören oder die du
ausdrücklich testen darfst (dein eigenes Labor, die Assets deiner Organisation oder Ziele eines Bug-Bounty-/
Vulnerability-Disclosure-Programms innerhalb seines veröffentlichten Scopes und seiner Rules of Engagement).
Jede Nutzung ohne Autorisierung verstößt gegen diese Bedingungen.**

### Erlaubte Nutzung

- Den Quellcode dieses Projekts lesen, lernen und studieren;
- Ihn gegen Systeme in deinem Besitz oder in isolierten Laborumgebungen ausführen;
- Ihn gegen autorisierte Bug-Bounty-/Vulnerability-Disclosure-Ziele innerhalb ihres veröffentlichten
  Scopes und ihrer Rules of Engagement ausführen;
- Akademische Forschung und Code-Review.

### Verbotene Handlungen

- Websites, Online-Dienste oder vernetzte Systeme ohne ausdrückliche Autorisierung ihres Eigentümers
  scannen, sondieren, ausnutzen oder angreifen;
- Außerhalb des veröffentlichten Scopes eines Programms oder gegen dessen Rules of Engagement testen;
- Illegales Eindringen, Datendiebstahl, Erpressung, Denial of Service oder jede zerstörerische oder kriminelle
  Handlung;
- Jede Nutzung, die gegen Gesetze und Vorschriften deines Landes oder deiner Region verstößt.

### Verantwortung für die Einhaltung

Nutzer müssen alle Gesetze und Vorschriften ihres Landes oder ihrer Region zu Cybersicherheit,
Datenschutz und Computerkriminalität einhalten. **Alle rechtlichen Haftungen und Folgen aus der Nutzung
dieses Tools trägt der Nutzer.**

### Haftungsausschluss

Dieses Projekt wird „wie besehen“ („as is“) ohne ausdrückliche oder stillschweigende Gewährleistung bereitgestellt. Die Autoren und
Mitwirkenden haften nicht für direkte oder indirekte Verluste, Datenverluste, Systemschäden oder Rechtsstreitigkeiten,
die durch die Nutzung dieses Tools entstehen (ob ordnungsgemäß genutzt oder nicht). **Das Herunterladen, Installieren oder
Nutzen dieses Projekts bedeutet, dass du alle oben genannten Bedingungen gelesen, verstanden und akzeptiert hast.**

## Container-Sandbox (`ARTEX_SANDBOX=required` als Standard)

> **Breaking Change:** `ARTEX_SANDBOX` ist standardmäßig `required`. Agentenbefehle
> (`Bash`, Shell, benutzerdefinierte Befehls-/Skript-Tools) laufen in wegwerfbaren `artex-worker`-Containern
> pro Aufgabe über `artex-runner` statt im Panel-Container.
> Ist `artex-runner` nicht verfügbar, verweigert ARTEX den Start von Aufgaben und pausiert
> laufende Aufgaben ohne lokalen Fallback. Um explizit für die lokale
> Entwicklung abzuweichen, setze `ARTEX_SANDBOX=off` (protokolliert ein auffälliges Startbanner und schreibt
> `sandbox=off` in das Ereignisprotokoll jeder Aufgabe).

Die Dienste Runner, Worker und Proxy sind Teil von `docker-compose.yml` und der
GHCR-Compose-Datei. `install.sh` und `update.sh` erzeugen `ARTEX_RUNNER_TOKEN` und
bauen die drei Images:

```bash
./install.sh          # first install
./update.sh           # existing checkout
```

Manuell aus einem Quellcode-Checkout:

```bash
# Set ARTEX_RUNNER_TOKEN in .env once: paste after ARTEX_RUNNER_TOKEN= what the
# next command prints. Compose runs no command it finds in .env.
openssl rand -hex 32
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

Eine `.env`-Zeile wie `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` würde genau diese
Zeichen zum Token machen, bei jeder Installation gleich. Panel und
`artex-runner` verweigern den Start mit einem Token, das `$(` oder `${` enthält.

Aus den veröffentlichten Images:

```bash
# ARTEX_RUNNER_TOKEN must be set in .env.
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` bleibt als Kompatibilitäts-Overlay für bestehende
Befehle erhalten; es ist nicht mehr erforderlich.

Siehe [`docs/SANDBOX.md`](../SANDBOX.md) für die Runner-API, das interne Netzwerk pro Aufgabe,
den HTTP/SOCKS5-Egress-Allowlist-Proxy und die Sicherheitsgrenze.
