# Benutzeroberfläche übersetzen

[English](README.md)

Der englische Ausgangstext dient als Übersetzungsschlüssel. React-Komponenten,
Modulkonstanten, Kurzmeldungen und Hilfsfunktionen außerhalb von React verwenden
dieselbe Funktion `t(key, vars)`. Fehlt ein Schlüssel im Wörterbuch, erscheint
der englische Text. Lass beim Übersetzen die Schlüssel, Platzhalter wie `{name}`,
HTML-Tags zur Formatierung, Aktionen in Go-Templates sowie wörtliche Befehls-
und API-Beispiele unverändert.

Derzeit stehen Englisch (`en`), Deutsch (`de`), Türkisch (`tr`), Spanisch (`es`),
Französisch (`fr`), Indonesisch (`id`), brasilianisches Portugiesisch (`pt-BR`),
vereinfachtes Chinesisch (`zh-CN`), traditionelles Chinesisch (Taiwan, `zh-TW`),
Vietnamesisch (`vi`) und Arabisch (Ägypten, `ar-EG`) zur Verfügung. Die Sprachauswahl in den Einstellungen
übernimmt die Einträge direkt aus `LOCALES`.

Eine im Browser unter `artex.locale` gespeicherte Auswahl hat Vorrang.
Andernfalls prüft die Anwendung für jede bevorzugte Browsersprache zuerst
das vollständige Sprachkürzel und dann die Grundsprache. Für `zh-Hant`,
`zh-TW`, `zh-HK` und `zh-MO` sowie deren Varianten (etwa `zh-Hant-HK`)
verwendet sie das Wörterbuch `zh-TW`, für alle anderen chinesischen
Sprachkürzel `zh-CN`. Beim statischen Export und wenn keine unterstützte
Sprache gefunden wird, bleibt Englisch die Standardsprache. Da die Anwendung
die Sprache beim Laden des Moduls ermittelt, speichert sie beim Sprachwechsel
die Auswahl und lädt die Seite neu.

Jedes Wörterbuch ist eine eigene Datei, und der Browser lädt nur das der aktiven
Sprache. `index.ts` wartet darauf, bevor Module ausgeführt werden, die `t()`
aufrufen. So sind auch Modulkonstanten übersetzt. Englisch benötigt kein
Wörterbuch. Die HTML-Attribute `lang` und `dir` geben die aktive Sprache und
ihre Schreibrichtung an. Schlägt das Laden des Wörterbuchs fehl, bleibt die
Oberfläche bis zum nächsten Laden der Seite auf Englisch (`lang="en"`,
`dir="ltr"`).

Um eine Sprache hinzuzufügen, lege die Datei `locales/<code>.json` an und trage
die Sprache in `index.ts` unter `Locale`, `LOCALES`, `DICTIONARIES` und
`INTL_LOCALES` ein. Gib in `DIRECTIONS` die Schreibrichtung an: `ltr` (von links
nach rechts) oder `rtl` (von rechts nach links). Die Formatierung von
Datumsangaben und Zahlen richtet sich nach `intlLocale`.

Führe im Verzeichnis `web/` die Befehle `npm run test:i18n` und
`npm run build:static` aus. Das Prüfskript erfasst für alle Sprachen die
Aufrufe mit wörtlich angegebenen Schlüsseln. Es prüft, ob die Wörterbücher
dieselben Schlüssel enthalten, einschließlich der dynamisch verwendeten
Einträge, und ob die Platzhalter übereinstimmen. Die Laufzeittests prüfen die
Spracherkennung, das Speichern der Auswahl, den Rückgriff auf Englisch und
den Ausschluss geerbter Objekteigenschaften bei der Suche nach Übersetzungen.

Die erste Fassung des Wörterbuchs für vereinfachtes Chinesisch übernimmt
Formulierungen aus dem Stand unmittelbar vor Commit `e233c02`, mit dem das
Projekt auf Englisch umgestellt wurde. Für die aktuellen Funktionen kamen
weitere Übersetzungen hinzu. Außerdem wurde die Terminologie der Oberfläche
vereinheitlicht. Die Übersetzung betrifft nur die Oberfläche. Daten aus dem
Backend, Benutzerinhalte, Modellantworten, Protokollkennungen und Ausgaben
von Werkzeugen bleiben unverändert.

Eine Person mit Vietnamesisch als Muttersprache hat das vietnamesische
Wörterbuch anhand der englischen Schlüssel übersetzt und die Fachbegriffe
an den Sprachgebrauch vietnamesischer IT-Sicherheitsfachleute angepasst.
Auch diese Übersetzung beschränkt sich auf die Benutzeroberfläche.

Das spanische Wörterbuch basiert auf den englischen Schlüsseln und verwendet
neutrales, international verständliches Spanisch mit der in der IT-Sicherheit
üblichen Terminologie. Es übersetzt ebenfalls nur die Benutzeroberfläche.

Das deutsche Wörterbuch basiert auf den englischen Schlüsseln und übernimmt
die Fachbegriffe und die Anrede „du“ aus der deutschen Dokumentation
(`docs/i18n/README.de.md`, `docs/i18n/INSTALL.de.md`, `docs/i18n/CONTRIBUTING.de.md`). Auch diese Übersetzung
beschränkt sich auf die Benutzeroberfläche.
