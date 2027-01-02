# Zu ARTEX beitragen

[English](../../CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md)

## Dein erster Beitrag

- **Feedback geben.** Schau in den [offenen Issues](https://github.com/BaaRai/ARTEX/issues) nach, ob jemand das Problem oder den Vorschlag schon beschrieben hat. Ergänze neue Informationen dort. Erkläre bei einer neuen Idee, was du erreichen wolltest und was dir dabei helfen würde.
- **Ein Problem melden.** Beschreibe kurz, wie sich das Problem reproduzieren lässt und in welcher Umgebung es auftritt. Bei Problemen mit der Benutzeroberfläche helfen ein bereinigter Screenshot und die Browserversion. Entferne vor dem Veröffentlichen Zugangsdaten, private URLs und vertrauliche Aufgabendaten.
- **Eine Sicherheitslücke melden.** Eröffne dafür kein öffentliches Issue. Folge den Hinweisen in [SECURITY.de.md](SECURITY.de.md), um die Lücke vertraulich zu melden.
- **Eine kleine Änderung einreichen.** Für den Einstieg eignen sich eine Korrektur in der Dokumentation oder eine gezielte Verbesserung der Benutzeroberfläche. Prüfe, ob sich [offene Pull Requests](https://github.com/BaaRai/ARTEX/pulls) mit deiner Änderung überschneiden. Verlinke im Pull Request (PR) das zugehörige Issue, damit die Diskussion leicht zu finden ist.

## Pull Requests

- **Höchstens 7 offene Pull Requests pro Person.** Das Repository nutzt dafür das PR-Limit von GitHub. Entwürfe zählen mit. Wenn du das Limit erreicht hast, musst du erst einen PR schließen oder zusammenführen, bevor du einen neuen eröffnen kannst. Wir prüfen die Änderungen einzeln von Hand. Zu viele PRs auf einmal verlängern die Wartezeit für alle, auch für dich. Wenn du weitere Änderungen vorbereitet hast, liste sie in einem einzigen Issue auf und warte die laufenden Reviews ab.
- **Eine klar abgegrenzte Änderung pro PR.** Teile voneinander unabhängige Änderungen auf wenige PRs auf. Gib in jeder Beschreibung an, welche Abhängigkeiten zwischen den PRs bestehen.
- **Achte darauf, dass sich dein PR gut prüfen lässt.** Entscheidend ist, dass die Änderungen zusammengehören. Eine feste Zeilengrenze gibt es nicht. Auch umfangreiche, gleichartige Änderungen an Übersetzungsdateien, Dokumentation, generiertem Code oder Testdaten sind willkommen. Beschreibe, wie du sie überprüft hast, etwa durch einen Abgleich der Schlüssel, eine Schemaprüfung oder einen Test. Ist ein PR zu groß für eine verlässliche Prüfung, stellen wir ihn mit dem Label `feature` zurück und bitten dich, ihn nach Teilsystemen aufzuteilen. Wir prüfen jeden PR einzeln, auch wenn mehrere PRs zu einer Funktion gehören.
- **Halte Änderungen klein, die Sicherheit, Nebenläufigkeit oder Datenbanken betreffen.** Wir prüfen sie Zeile für Zeile und führen vor dem Zusammenführen zusätzlich eine automatisierte Prüfung durch. Teile solche Änderungen frühzeitig auf und trenne die risikoreichen Teile vom übrigen Code.
- **Jeder PR erhält eine erste Rückmeldung.** Zurückgestellte PRs bleiben offen. Teile die Änderung wie vorgeschlagen auf und bitte erneut um ein Review. Wenn wir einen doppelten oder überholten PR schließen, nennen wir den Grund und die Nummer des PRs, der ihn ersetzt.
- **Bei Überschneidungen hat der früheste PR Vorrang.** Wenn mehrere PRs dasselbe Problem lösen, poste die Ergebnisse des Reviews im ersten PR und gib der Person, die ihn eingereicht hat, Zeit für Korrekturen. Erst wenn sie den PR aufgegeben hat oder er sich nicht korrigieren lässt, kommt ein späterer PR oder ein Ersatz durch das Maintainer-Team infrage. Erkläre den Wechsel im Abschlusskommentar und würdige den ursprünglichen Beitrag.
- **Beschreibe die Änderung.** Erläutere das Problem, das geänderte Verhalten und deine Tests. Fehlt die Beschreibung, bitten wir dich, sie nachzureichen.
- **Lass „Allow edits by maintainers“ aktiviert.** Wenn du einen PR aus deinem persönlichen Fork erstellst, können die Maintainer so kleinere Konflikte lösen oder kleine Korrekturen direkt in deinem Branch vornehmen, ohne dass ihr dafür extra Rücksprache halten müsst.
- **Ändere `CHANGELOG.md` nicht.** Die Maintainer aktualisieren das Änderungsprotokoll beim Release. So vermeidest du unnötige Merge-Konflikte, während sich `main` schnell weiterentwickelt.
- **Gestalte die Anbindung anbieterneutral.** Jeder mit OpenAI oder Anthropic kompatible Endpunkt lässt sich über ein Modellprofil nutzen. Erleichtere die Einrichtung einzelner Anbieter durch eine neutrale Voreinstellung (Name und Basis-URL) oder ein Beispiel in der Dokumentation. Verzichte auf Anbieterlogos, Aktionscodes, fest im Code hinterlegte Anbieterendpunkte und anbieterspezifische Umgebungsvariablen. Für ein neues Übertragungsformat sind eine Schemamigration, ein Test zum Speichern und Laden des Profils und ein Verbindungstest mit einem echten Endpunkt erforderlich.

## Webanwendung prüfen

Verwende Node 22 und führe im Stammverzeichnis des Repositorys
`bash scripts/verify.sh --web-only --keep-going` aus. Der Befehl prüft die
TypeScript-Typen und führt die Webtests aus. Die Fehlerübersicht zeigt, wie
du fehlgeschlagene Schritte wiederholst. Ohne `--keep-going` bricht die
Prüfung ab, sobald ein Schritt oder eine Vorabprüfung der Tests fehlschlägt.

Die CI und `scripts/verify.sh` verwenden beide `web/scripts/run-tests.mjs`.
Das Skript erkennt alle `test:*`-Skripte in `web/package.json` automatisch.
In `web/` kannst du mit `node scripts/run-tests.mjs` nur die Webtests
parallel ausführen oder mit `npm run test:i18n` beispielsweise nur die
i18n-Tests wiederholen.

Mit `--full` laufen zusätzlich Biome und der statische Build. Verwende für
Biome einen Checkout mit LF-Zeilenenden und für den statischen Build eine
POSIX-Shell. Um die saubere Neuinstallation der CI nachzustellen, führe zuerst
`(cd web && npm ci)` aus. Das Prüfskript verwendet ein vorhandenes Verzeichnis
`web/node_modules` weiter, sofern die Lockdatei nicht neuer ist.

Auf Rechnern mit weniger als 4 GiB RAM kannst du in `web/` die Anzahl der
parallelen Build-Prozesse mit `NEXT_BUILD_CPUS=1 npm run build:static` begrenzen.

Mit `bash scripts/test-verify.sh` im Stammverzeichnis des Repositorys prüfst
du, ob das Prüfskript und die CI dieselben Befehle verwenden. Dabei werden
weder Abhängigkeiten installiert noch Webtests ausgeführt.

## Go-Abhängigkeiten prüfen

Der Hauptjob der CI und die Release-Builds verwenden die in `go.mod` angegebene
Go-Version. Vor dem Build prüfen die CI und `scripts/verify.sh --go-only` mit
`go mod tidy -diff`, ob die Moduldateien aktuell sind. Mit `go mod verify`
prüfen sie, ob sich die heruntergeladenen Module im Cache verändert haben.
Zeigt der erste Befehl Unterschiede an, führe `go mod tidy` mit der Go-Version
des Projekts aus und prüfe die Änderungen an `go.mod` und `go.sum` gemeinsam.
Falls in einem bestehenden Windows-Checkout jede Zeile von `go.sum` als geändert
erscheint, speichere die Datei mit LF-Zeilenenden und wiederhole die Prüfung.

Wenn `go` oder `gofmt` in Git Bash oder WSL nicht im `PATH` zu finden ist,
versucht `scripts/verify.sh` es für das fehlende Programm mit `go.exe` bzw.
`gofmt.exe`. Mit `GO_CMD` und `GOFMT_CMD` kannst du beide Programme unabhängig
voneinander auswählen. Gib jeweils den Programmnamen oder Pfad ohne Argumente
an. So wählst du ausdrücklich die Windows-Programme aus:

```bash
GO_CMD=go.exe GOFMT_CMD=gofmt.exe bash scripts/verify.sh --go-only
```

## Festgelegte Versionen von Docker-Images aktualisieren

Im Dockerfile und beim PostgreSQL-Dienst in `docker-compose.yml` steht hinter
dem lesbaren Tag ein Digest. Prüfe regelmäßig, ob es für diese Versionen
Sicherheitsupdates gibt. Führe für eine Aktualisierung
`docker buildx imagetools inspect <image>:<tag>` aus und verwende den Digest
des übergeordneten Index. Prüfe vor dem Einreichen, ob der Index sowohl
`linux/amd64` als auch `linux/arm64` enthält. Gib im PR den alten und den neuen
Digest an, damit sich die Änderung nachvollziehen lässt.

## Issues

- Beschreibe pro Issue nur ein Problem. Nenne die Version oder den Commit und gib an, was du ausgeführt und welches Ergebnis du erwartet hast.

## Sicherheit

- Eröffne für eine Sicherheitslücke in ARTEX selbst kein öffentliches Issue. Folge der [Anleitung zur vertraulichen Meldung](SECURITY.de.md#meldung-einer-sicherheitslücke).
