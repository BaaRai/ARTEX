# Sicherheitsrichtlinie

[English](../../SECURITY.md) · [Deutsch](SECURITY.de.md) · [日本語](SECURITY.ja.md) · [Русский](SECURITY.ru.md) · [简体中文](SECURITY.zh-CN.md)

> Deutsche Übersetzung von [SECURITY.md](../../SECURITY.md). Bei Abweichungen ist die englische Fassung die offizielle Referenz.

## Unterstützte Versionen

ARTEX ist ein autonomes Penetrationstest-Tool. Sicherheitskorrekturen werden nur für die neueste offizielle Release-Linie bereitgestellt. Der Branch `main` gilt nicht als stabiles Release und kann sich jederzeit ändern.

Nur die neueste Release-Linie erhält Sicherheitskorrekturen. Ältere Releases erhalten keine Korrekturen; bitte aktualisiere auf das neueste Release.

Hinweise:
- Bitte aktualisiere auf das neueste Release, bevor du eine Sicherheitslücke meldest.
- Forks, benutzerdefinierte Builds aus beliebigen Commits und veränderte Versionen fallen nicht unter den offiziellen Support.

## Meldung einer Sicherheitslücke

**Eröffne kein öffentliches Issue für eine Sicherheitslücke.**

Melde dich bei GitHub an und verwende das [private Formular für Sicherheitslückenmeldungen](https://github.com/BaaRai/ARTEX/security/advisories/new). Du erreichst es auch über den Tab **Security and quality** des Repositorys unter **Advisories** → **Report a vulnerability**. Dies ist der einzige Meldeweg.

Bitte gib Folgendes an:
- Eine Beschreibung der Sicherheitslücke und ihre erwartete Auswirkung.
- Die ARTEX-Version und/oder den Commit-Hash.
- Die Laufzeitumgebung (Betriebssystem, Docker/lokal, PostgreSQL, LLM-Provider usw.).
- Minimale Schritte zur Reproduktion (PoC).
- Logs, Screenshots oder Beispielverkehr mit **entfernten sensiblen Daten**.
- Eine vorgeschlagene Behebung, falls verfügbar.

**Sende keine** echten Daten Dritter, Zugangsdaten, Tokens, Kundendaten oder unredigierte sensible Inhalte.

## Geltungsbereich und autorisierte Tests

ARTEX ist ein Offensive-Security-Tool. Teste nur:
- Deine eigene ARTEX-Bereitstellung in einem Labor oder in einer lokalen Umgebung;
- Systeme, die dir gehören;
- Ziele, für die eine ausdrückliche schriftliche Autorisierung vorliegt (Bug Bounty, Pentest-Vertrag usw.).

Das Testen, Scannen oder Ausnutzen von Systemen Dritter ohne ausdrückliche Autorisierung ist streng verboten. Meldungen, die gegen diesen Grundsatz verstoßen, können ohne weitere Bearbeitung geschlossen werden.

## Vertrauenswürdige Eingaben und Scope-Durchsetzung

ARTEX vertraut der Scanner-Ausgabedatei (`output.json`), die `ingest_bbot` liest. Das Feld `scope_distance`, das an scope-relevanten Ereignissen mitgeführt wird, ist das Urteil des Scanners selbst und wird unverändert übernommen: Ein Ereignis, das der Scanner als im Scope markiert (gemäß seiner eigenen `-s`/`--no-scope`-Konfiguration), wird als im Scope behandelt, ohne gegen das Regelwerk von ARTEX geprüft zu werden.

Die durchgesetzte Vertrauensgrenze für das Einfügen von Assets ist `insert_assets`, das jeden Kandidaten durch `EvaluateAssetGate` laufen lässt: Block-Regeln gelten immer, und eine Aufgaben-Allowlist wird durchgesetzt, wenn eine konfiguriert ist. Ein abgelehnter Kandidat wird für dieses Asset als Fehler `insertion forbidden` zurückgegeben und nie eingefügt, sodass er die Aufgabenausführung nicht erreichen kann. `in_scope_not_asset` im Ergebnis von `ingest_bbot` ist ein anderer Zähler: Ereignisse im Scope, die keine Asset-Typen sind (Funde und Ähnliches).

Akzeptierte Lücke: Hat eine Aufgabe keine Allowlist, gibt es keine Allow-Regel anzuwenden (Block-Regeln laufen weiterhin), und jeder Host, der an einem im Scope liegenden Ereignis mitgeführt wird und nicht blockiert ist, gelangt als Asset in den Graphen. Bediener, die sich allein auf die Scope-Regeln des Scanners verlassen, sollten eine Allowlist pro Aufgabe konfigurieren oder `output.json` prüfen, bevor sie es in ARTEX einspeisen. Das Gegenprüfen eingespeister Ereignisse gegen das eigene Regelwerk von ARTEX würde die Bedeutung bestehender Scanner-Konfigurationen für diese Bediener ändern, daher wird es als bewusste Designfrage behandelt (siehe #317), nicht als akzeptierte Sicherheitslücke.

## Ausgehende Modellauflistung (`POST /api/llm/models`)

`POST /api/llm/models` ruft Modelllisten vom Provider-Endpunkt und einem optionalen HTTP-Proxy ab, die in der Anfrage angegeben wurden. Standardmäßig erlaubt ARTEX nur `http`- und `https`-URLs, deren Hosts ausschließlich zu öffentlichen IP-Adressen auflösen (blockiert sind Loopback, private RFC1918-Netze, IPv6 Unique Local `fc00::/7`, Link-Local/Cloud-Metadaten wie `169.254.169.254`, unspezifizierte und Multicast-Adressen, Carrier-Grade NAT `100.64.0.0/10`, der Benchmark-Bereich `198.18.0.0/15`, `192.0.0.0/24` und der reservierte Block `240.0.0.0/4`; eine NAT64-Adresse `64:ff9b::/96` oder 6to4-Adresse `2002::/16` wird nach der enthaltenen IPv4-Adresse beurteilt), und setzt dieselben Prüfungen bei Weiterleitungen und beim Verbindungsaufbau durch. Eine Nicht-200-Antwort des Endpunkts wird nur über ihren Status gemeldet; ihr Body wird nicht zurückgegeben. Der eingebaute lokale Ollama-Standard (`http://127.0.0.1:11434/v1`) ist nur zulässig, wenn die Anfrage `base_url` für den Provider `ollama` leer lässt.

Bediener, die selbstgehostete LLM-Gateways oder Ollama in einem LAN oder Docker-Bridge-Netz betreiben, können bestimmte Endpunkte mit `ARTEX_LLM_PRIVATE_ENDPOINTS` erlauben, einer kommagetrennten Liste exakter `host:port`-Einträge (zum Beispiel `127.0.0.1:11434,host.docker.internal:11434,192.168.1.10:11434`). Eine URL, deren `host:port` zu einem Eintrag passt, darf zu einer Loopback- oder privaten Adresse oder zu einer Adresse in `100.64.0.0/10` oder `198.18.0.0/15` auflösen (Overlay-Netz, Fake-IP-Resolver), während Schema-Beschränkungen, Link-Local-/Cloud-Metadaten-Sperren, die anderen oben genannten reservierten Bereiche und die Weiterleitungsprüfung weiterhin gelten; alles andere bleibt abgelehnt. Lässt man `ARTEX_LLM_PRIVATE_ENDPOINTS` ungesetzt oder leer, bleibt die strikte Nur-öffentlich-Richtlinie bestehen. `0.0.0.0/8` wird sonst ebenfalls abgelehnt, aber ein gelisteter Endpunkt darf zur einen Adresse `0.250.250.254` darin auflösen, die OrbStack `host.docker.internal` gibt.

## Prozessisolation der Agenten

### Ziele in Management-Netzen

Task-Egress in `ARTEX_SANDBOX=required` lehnt `100.64.0.0/10` und
`fd7a:115c:a1e0::/48` ab, einschließlich IPv4-gemappter und standardmäßiger NAT64-/6to4-Formen.
Selbst ein exakter Task-CIDR oder `0.0.0.0/0` / `::/0` kann diese Bereiche nicht öffnen.
Das gilt für den Worker-Proxy und Panel-Tools, die `sandbox.EgressPolicy` nutzen;
es fügt der Ausführung ohne Sandbox oder einem externen Browser-/MCP-Dienst keine Netzwerkisolierung hinzu. Halte diese Dienste hinter ihrer eigenen Netzwerkrichtlinie.

Benachrichtigungs-HTTP/SMTP und die Telegram-Chat-Bridge lehnen dieselben Bereiche
zum Verbindungszeitpunkt ab. Für eine selbstgehostete Integration setze
`ARTEX_NOTIFY_PRIVATE_ENDPOINTS` auf kommagetrennte exakte `host:port`-Einträge,
zum Beispiel `relay.example:443,[fd7a:115c:a1e0::42]:8443`. Starte das Panel mit
der aktualisierten Umgebung neu, nachdem du Einträge hinzugefügt oder entfernt hast. Bei Compose
erstelle den Panel-Container neu: `docker compose restart` behält seine alte Umgebung.
Ausnahme-Hostnamen müssen ASCII sein (verwende Punycode für internationalisierte Domains)
und sind case-insensitiv; ein abschließender Punkt muss übereinstimmen, weil er das DNS-
Suchverhalten ändert. Ports sind erforderlich, einschließlich Standardports.
IPv6-Literale dürfen eine Interface-Zone enthalten, zum Beispiel
`[fd7a:115c:a1e0::42%eth0]:443` (verwende wörtliches `%`, nicht URL-kodiertes `%25`).
Die Zone ist case-sensitiv und muss exakt passen; ein Eintrag mit Zone gewährt keinen
Zugriff auf die zonenfreie Adresse oder eine andere Schnittstelle.
Ungültige Einträge gewähren nichts. Diese Einstellung öffnet nur die Management-Bereiche,
nicht Loopback-/Link-Local-/Metadaten-Ziele. `ARTEX_NOTIFY_ALLOW_LOCAL` öffnet
keine Management-Bereiche. DNS-Auflösung über den konfigurierten Resolver und
Dashboard-Links in Nachrichten funktionieren weiterhin.

LLM-Integrationen behalten ihre separate `ARTEX_LLM_PRIVATE_ENDPOINTS`-Richtlinie.
Keine der beiden Dienst-Allowlists gewährt Task-Tools Zugriff. Zuvor im Scope liegende
Management-Netz-Ziele werden nach Anwendung des Upgrades abgelehnt.

Für ein Upgrade stoppe die betroffene Aufgabenausführung und beende ihre alten Worker- und
Proxy-Container/Pods und bestätige, dass sie beendet sind; bewahre Workspace-Volumes auf. Aktualisiere alle Panel-Replikas, den Runner, Proxy-Images und das Kubernetes-
Chart gemeinsam und bestätige, dass kein alter Panel-Prozess übrig bleibt.
Ein Neustart des Runners allein genügt nicht: Kubernetes kann laufende Proxys
mit ihrem vorherigen Image und ihrer vorherigen Umgebung übernehmen, und die Docker-Recovery-Bereinigung kann fehlschlagen.
Bevor du die betroffenen Task-Befehle fortsetzt, erstelle ihre Sandboxes neu und prüfe sie:
Der Proxy muss das aktualisierte Image verwenden, und `ARTEX_NEVER_CIDRS` muss die
Management-Bereiche und die oben genannten eingebetteten Formen enthalten. Prüfe unter Kubernetes außerdem,
dass die NetworkPolicy pro Aufgabe diese Bereiche ausschließt; die Helm-Admission prüft Objekt-
Schreibvorgänge und aktualisiert keine bestehenden Pods. Bereitschaft allein prüft diese
Ablehnungen nicht: Teste sie gegen kontrollierte Fixtures. Prüfe außerdem, dass ein Panel-Tool ein
kontrolliertes Management-Ziel ablehnt, selbst wenn der Aufgaben-Scope es enthält, und
prüfe die Ablehnung von Panel-Benachrichtigungen ohne passende Endpunkt-Ausnahme.
Halte Aufgaben gestoppt, wenn Ersetzung oder Prüfung fehlschlägt.

CGNAT wird mit anderen Netzen geteilt; diese Bereiche identifizieren nicht jede Tailnet-
Route. Subnet-Router können andere Präfixe exponieren. Benutzerdefinierte geschützte CIDRs und
aufgabenspezifische Ausnahmen liegen außerhalb dieser ersten Richtlinie; unabhängiges RFC1918-
Scope- und Benachrichtigungsverhalten bleiben unverändert.

### Executor-Isolation

Der Server läuft als root, aber die Prozesse, die ein Agent startet (Bash, die interaktive Shell, benutzerdefinierte Tools und stdio-MCP-Server), laufen unter der unprivilegierten UID und GID, die durch `-exec-uid` und `-exec-gid` festgelegt sind (Standard 10001). Nur die Laufverzeichnisse und ihr eigenes Home (`<data>/exec-home`) sind für sie beschreibbar. Kein Agenten-Arbeitsverzeichnis ist Vorfahre eines anderen: Hauptagent und Planner arbeiten in `tasks/<id>/main`, ein Worker in `tasks/<id>/i<N>`, ein Chat in `sessions/<id>`. Ihre Eltern (`tasks/`, `sessions/` und `tasks/<id>`) gehören root:root mit 0755, sodass der Executor dort keinen Eintrag erstellen, umbenennen oder entfernen kann, und nur die Blätter mit der Executor-Gruppe geteilt werden (setgid, 0775); bei aktivem Drop erstellt der Server jede Ebene, ohne einem Symlink zu folgen. Mit `ARTEX_SANDBOX=required` ist `tasks/<id>` auch das `/workspace` der Container der Aufgabe, die unter der Executor-UID laufen: Wenn ein Agent der Aufgabe startet, macht der Server es zu root mit der Executor-Gruppe, 3775 (setgid und sticky), sodass ein Container dort Einträge hinzufügen und kein Laufverzeichnis umbenennen oder entfernen kann. `artex-runner` übergibt das Verzeichnis weiterhin an diese UID, wenn er einen Container startet, und bis der nächste Agent der Aufgabe startet, können dessen Prozesse auch Laufverzeichnisse umbenennen. Einträge, die eine Aufgabe bereits direkt unter `tasks/<id>/` hatte, bevor es dieses Layout gab (Uploads, Dateien, die der Hauptagent dort geschrieben hat), werden nicht verschoben und wieder mit der Executor-Gruppe geteilt, beim Start und bei der Archivwiederherstellung, also auch für laufende Aufgaben, während `tasks/<id>` selbst root:root 0755 bleibt: Das neue Laufverzeichnis `main/` des Hauptagenten ist in seinem ersten Turn leer, und die früheren Artefakte bleiben unter `tasks/<id>/` und sind nur über Bash erreichbar. `keys/` (`jwt.key`, `secret.key`), die Konfigurationsdatei und der MITM-CA-Schlüssel sind nur für root zugänglich, und der Umgebungsblock des Servers enthält nicht mehr `ARTEX_PG_DSN`, `ARTEX_SECRET_KEY`, die LLM-API-Schlüssel oder die LLM-Proxy- und Basis-URLs (Linux). Die Datei-Tools des Agenten (Read, Write, Edit, MultiEdit, LS, Glob, Grep) laufen im Server, erreichen aber nur das Arbeitsverzeichnis des Laufs, bei einem Worker auch das Verzeichnis `shared` seiner Aufgabe, und nur für Read, LS und Grep das Spill-Verzeichnis der eigenen Aufgabe oder Chat-Sitzung des Laufs (siehe unten): Pfade werden über `os.Root` geöffnet, sodass absolute Pfade anderswo, `..` und herausführende Symlinks abgelehnt werden, und ein über einen Symlink erreichtes Arbeitsverzeichnis wird abgelehnt. Der Executor kann ein Laufverzeichnis oder eines seiner Elternteile nicht ersetzen, daher bleibt als Race der Tausch zwischen einer `EvalSymlinks`-Prüfung und dem Öffnen einer Datei innerhalb eines Laufverzeichnisses, was der Executor nur innerhalb eines Blatts tun kann (jeder Executor-Prozess hat dieselbe Identität, es ist also jedes Blatt, nie ein Blatt selbst oder seine Elternteile). `ingest_bbot` liest seine Datei durch dieselbe Kapselung. Benutzerdefinierte Tool-Skripte sind nur geschützt, wenn der Privilege-Drop des Executors aktiv ist: Dann werden sie nach `<data>/exec-scripts` geschrieben, ein root-eigenes Verzeichnis, das der Executor lesen und nicht ändern kann; bei deaktiviertem Drop landen sie weiterhin in `.tools/` unter dem Laufverzeichnis. Befehlsausgaben-Spills (die vollständige Ausgabe eines Tool-Aufrufs oberhalb der Größenobergrenze, geschrieben von Norma im Server) folgen derselben Regel: Bei aktivem Drop gehen sie in ein root-eigenes Verzeichnis pro Aufgabe oder Chat-Sitzung außerhalb des Laufverzeichnisses, `<data>/spill/tasks/<id>` oder `<data>/spill/sessions/<id>` (root mit der Executor-Gruppe, 0750, unter root:root-0755-Eltern), das mit der Aufgabe gelöscht und archiviert oder mit der Konversation gelöscht wird. Der Executor kann dort keinen Eintrag erstellen, umbenennen oder entfernen. Norma schreibt eine Spill-Datei mit 0600, und der Server macht sie root mit der Executor-Gruppe, 0640, wenn der Tool-Aufruf zurückkehrt: Der Agent liest sie mit Read, LS oder Grep über ihren absoluten Pfad oder mit Bash, wo seine Shell das Datenverzeichnis sieht. Die Datei-Tools nehmen Aufgabe oder Sitzung vom Lauf, nicht vom Pfad, sodass der Spill einer anderen Aufgabe oder Sitzung abgelehnt wird und Write, Edit, MultiEdit und Glob dort abgelehnt werden. Alle Agenten einer Aufgabe teilen ihr Spill-Verzeichnis. Bei deaktiviertem Drop gehen Spills weiterhin nach `cmd-output/` unter dem Laufverzeichnis. Restrisiko, hier nicht geschlossen: Die übrigen root-Lese- und Schreibzugriffe per Pfad bleiben offen, und ein vom Executor platzierter Symlink kann sie umleiten, sodass root außerhalb des Arbeitsbereichs lesen oder schreiben kann. Es sind `ingest_scan_output` (ein root-Lesezugriff per Pfad), Chat-Uploads unter den Verzeichnissen `tasks/<id>/main/uploads/` oder `sessions/<id>/uploads/`, das Paketieren von Aufgabenarchiven (`lstat`, dann Öffnen per Pfad) und die Hintergrundaufgaben-Ausgabe, die Norma im Server unter `os.TempDir()/norma` (`<tmp>/norma/<session>/tasks/`) schreibt, ein Pfad, den ARTEX nicht wählt: Bei aktivem Drop erstellt der Server dieses Verzeichnis root:root 0755 beim Start, bevor ein Agentenprozess läuft, und verweigert den Start, wenn es ein Symlink oder kein Verzeichnis ist oder wenn ein bereits vorhandenes `<tmp>/norma` eines ist, in das der Executor schreiben kann (das kann einen zuvor funktionierenden Start verweigern; die Abhilfe für den Bediener ist, das Verzeichnis zu entfernen oder `TMPDIR` auf ein Verzeichnis zu setzen, in das der Executor nicht schreiben kann; ARTEX ändert oder löscht das Verzeichnis nie), aber ein bereits dort vorhandenes Verzeichnis unter einem anderen Eigentümer wird wie vorgefunden verwendet, mit einer Warnung im Log. `TMPDIR` muss ein root-kontrollierter Pfad sein: Die Startprüfung folgt `TMPDIR` und untersucht `<tmp>/norma` und sein unmittelbares Elternteil, sodass ein Symlink oder ein Vorfahre unterhalb eines Verzeichnisses, in das der Executor schreiben kann, nicht erkannt wird und POSIX-ACLs nicht geprüft werden. Die Bildbereitstellung von `ask_operator` ist enger. Sie erstellt `tasks/<id>/uploads` mit `Mkdir` und prüft es mit `Lstat` (ein Symlink oder alles, was kein Verzeichnis ist, wird abgelehnt), gibt der Kopie einen zufälligen Namen `ask-operator-<unixnano>-<8 hex>.<ext>`, erstellt mit `O_EXCL` und Modus 0640, sodass sie nie eine Datei überschreibt, und öffnet die Quelle nur, wenn das `Lstat` des Pfads und das `Stat` der geöffneten Datei übereinstimmen (`os.SameFile`). Was dort bleibt: Eine Verzeichniskomponente innerhalb des Laufverzeichnisses kann zwischen Prüfung und Öffnen gegen einen Symlink getauscht werden, sodass root weiterhin eine Datei außerhalb des Laufverzeichnisses lesen und eine Kopie davon bereitstellen kann; ein `uploads/`-Verzeichnis, das vor dem Start oder einer Archivwiederherstellung existierte, wird mit der Executor-Gruppe geteilt und bleibt gruppenbeschreibbar, sodass eine bereitgestellte Kopie nach dem Schreiben ersetzt werden kann und der Bediener ein anderes Bild sehen kann; mit `fs.protected_hardlinks=0` wird ein Hardlink auf eine Datei, die der Executor nicht lesen kann, kopiert; und eine nach dem `Lstat` eingesetzte FIFO blockiert den Aufruf. Das Docker-Image enthält keine setuid-Programme und `docker-compose.yml` setzt `no-new-privileges`. Dies ist eine Kapselungsschicht, keine Sandbox: Ein Executor kann weiterhin weltlesbare Dateien unter dem Datenverzeichnis lesen, die Loopback-API und die Datenbank erreichen, wenn das Netzwerk es erlaubt, und jede ihm über die Plattform gegebene Zugangsdaten nutzen. Persistenz-Tools (benutzerdefinierte Tools, MCP-Server, Skills) benötigen standardmäßig die Freigabe des Bedieners.

### Eingebaute Regeln für destruktive Befehle

Die vorbefüllten Intercept-Regeln `[built-in]` für destruktive Befehle (für `rm -rf`, kritische Systempfade, `find -delete`, `shutil.rmtree`, Festplattenlöschungen, SQL-Drops und destruktive HTTP-Anfragen) sind eine Defense-in-Depth-Falle gegen übliche und versehentliche Schreibweisen destruktiver Befehle, keine vollständige Sicherheitsgrenze auf Syscall-Ebene. Ein Befehl in einem uneingeschränkten Interpreter oder über beliebiges Skripting kann äquivalente Dateisystem- oder Zustandsänderungen vornehmen, ohne auf jedes Muster zu passen. Bediener, die sich auf feste Dateisystem- und Prozesskapselung verlassen, müssen mit `ARTEX_SANDBOX=required` laufen (isolierter Worker-Container pro Aufgabe mit schreibgeschütztem Root-Dateisystem und beschreibbarem `/workspace`). Die Landlock-Durchsetzung wird separat auf `artex-runner` über `ARTEX_LANDLOCK` konfiguriert: Der Standardmodus `enforce` fällt auf ungekapselte Ausführung mit Warnung zurück, wenn ein Worker Landlock nicht durchsetzen kann; Bediener, die eine fail-closed-Landlock-Kapselung benötigen, müssen daher zusätzlich `ARTEX_LANDLOCK=required` auf dem Runner setzen und die Landlock-Unterstützung von Kernel und Laufzeitumgebung im Worker prüfen.

## Was du erwarten kannst

Dies ist ein Open-Source-Projekt, das nach bestem Bemühen gepflegt wird. Wir versuchen, eine Meldung innerhalb von etwa einer Woche zu bestätigen und dich auf dem Laufenden zu halten, können aber keine bestimmten Antwort- oder Behebungsfristen garantieren.

## Wenn ein Bericht angenommen wird

- Wir eröffnen eine private **GitHub Security Advisory** zur Koordination.
- Wir benennen das Release, das die Behebung enthält, sobald es veröffentlicht ist.
- Wir können eine **CVE** beantragen, wenn die Sicherheitslücke die Voraussetzungen erfüllt.
- Wir nennen dich oder deine Organisation in der Advisory, wenn du möchtest.
- Standardmäßiger Offenlegungszeitpunkt: **90 Tage**, nachdem eine Behebung verfügbar ist, oder früher nach gegenseitiger Vereinbarung. Wird die Sicherheitslücke in freier Wildbahn ausgenutzt, können wir früher offenlegen.

## Wenn ein Bericht abgelehnt wird

Wir erklären den Grund, zum Beispiel:
- Es ist keine Sicherheitslücke, sondern beabsichtigtes Verhalten.
- Es liegt außerhalb des Geltungsbereichs von ARTEX (z. B. ein Problem in einem LLM-Provider, PostgreSQL, Docker oder einem Browser).
- Es gibt nicht genügend Informationen zur Reproduktion.
- Der Bericht stellt nur fest, dass „das Tool missbraucht werden kann“, ohne eine konkrete technische Schwäche in ARTEX zu benennen.

Wo angemessen, können wir den Bericht in ein öffentliches Hardening-Issue oder eine Feature-Anfrage umwandeln.

## Außerhalb des Geltungsbereichs

Folgendes gilt im Allgemeinen **nicht** als Sicherheitslücke in ARTEX:
- Angriffe oder Scans gegen Systeme, die dir nicht gehören oder die du nicht testen darfst.
- Self-XSS, Spam oder Brute-Force ohne reale Auswirkung.
- Großflächige DoS/DDoS- oder Ressourcenerschöpfungsangriffe.
- Social Engineering gegen Maintainer oder Nutzer.
- Probleme, die nur in Abhängigkeiten Dritter bestehen und ARTEX nicht betreffen.
- Meldungen, dass „ARTEX zum Angreifen von Systemen genutzt werden kann“, wenn der Nutzer eine gültige Autorisierung besitzt – das ist die Natur eines Penetrationstest-Tools, keine Sicherheitslücke.
- Fehlende Header oder Hardening-Konfiguration ohne konkrete Sicherheitsauswirkung.

## Safe Harbor

Wir begrüßen ethische Sicherheitsforschung. Wenn du diese Richtlinie befolgst und nur innerhalb des autorisierten Geltungsbereichs testest, verfolgen wir keine rechtlichen Schritte wegen gutgläubiger Forschung. Dies befreit dich nicht von geltenden Gesetzen in deiner Rechtsordnung.

## Offenlegungsrichtlinie

- Lege Details zu einer Sicherheitslücke nicht öffentlich offen, bevor eine Behebung verfügbar ist oder der koordinierte Offenlegungszeitraum endet.
- Veröffentliche keinen öffentlichen PoC ohne Zustimmung der Maintainer.
- Erhältst du innerhalb angemessener Zeit keine Antwort, melde dich über den oben genannten Kontaktkanal, bevor du offenlegst.

Danke, dass du hilfst, ARTEX sicherer zu machen.

## Schlüsselrotation und Fail-closed-Start

- **Fail-closed-Start**: ARTEX zieht das Schlüsselverzeichnis beim Start auf `0700` zusammen
  (als Gegenmaßnahme zu Host-Bind-Mounts, die das `0700` des Images verdecken), prüft in
  `IsolationSelfTest`, dass `keys/`, `jwt.key`, `secret.key` und `config.json`
  für die Executor-UID nicht lesbar sind, und verweigert den Start, wenn Isolationsprüfungen
  fehlschlagen, sofern nicht ausdrücklich `ARTEX_ALLOW_UNISOLATED=1` gesetzt ist.
- **Geheimnisrotation**: Verwende `scripts/rotate-secrets.sh` (siehe `docs/OPS.md`), um
  `jwt.key` und `secret.key` atomar zu rotieren, alle Datenbankgeheimnisse im Ruhezustand in einer Transaktion neu zu verschlüsseln und alle aktiven JWT-Sitzungen ungültig zu machen.
