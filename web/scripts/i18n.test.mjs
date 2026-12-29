import ts from "typescript";

import { duplicateDictionaryKeys, literalTranslationKeys, placeholders, preservesFormatting } from "./i18n-keys.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import vm from "node:vm";

test("literal translation keys use TypeScript escapes and allow comments before the key", () => {
  const source = String.raw`
    t('Caf\u00e9');
    t("Save\x21");
    t(/* translators */ "Open");
  `;
  assert.deepEqual(literalTranslationKeys("labels.ts", source), ["Café", "Save!", "Open"]);
});

test("TSX checks static templates and nested calls but skips examples, methods and dynamic keys", () => {
  const source = `
    // t("Removed")
    const example = 't("Example")';
    other.t("Method");
    t("Prefix " + suffix);
    t(\`Count \${n}\`);
    const view = <p>{t(\`Ready\`)}{t(key, { label: t("Name") })}</p>;
  `;
  assert.deepEqual(literalTranslationKeys("view.tsx", source), ["Ready", "Name"]);
});

test("duplicate dictionary keys are reported once, including equivalent JSON escapes", () => {
  const source = String.raw`{
    "Save": "one", "Save": "two", "Save": "three",
    "Café": "one", "Caf\u00e9": "two"
  }`;
  assert.deepEqual(duplicateDictionaryKeys("fr.json", source), ["Save", "Café"]);
});

test("only top-level dictionary keys count, regardless of repeated values or nested names", () => {
  const source = '{"Name": "Save", "name": "Save", "Nested": {"Name": "Save"}}';
  assert.deepEqual(duplicateDictionaryKeys("fr.json", source), []);
});

test("translations preserve template actions and UI placeholders, including repeated names", () => {
  const key = "{count}: {{.Title}} {{json .Value}} {{.Title}}";
  assert.equal(placeholders(key), placeholders("{{json .Value}} {{.Title}} {{.Title}} ({count})"));
  for (const value of [
    key.replace("{{.Title}}", ""),
    key.replace("{{.Title}}", "{{.Titre}}"),
    key.replace("{{json .Value}}", "{{.Value}}"),
    key.replace("{{.Title}}", "{.Title}"),
    key.replace("{count}", "{total}"),
  ]) {
    assert.notEqual(placeholders(key), placeholders(value), value);
  }
});

test("translations can reorder intact formatting spans and retain literal angle brackets", () => {
  const key = "<b>Open</b> <code>File</code>";
  assert.ok(preservesFormatting(key, "<code>Fichier</code> <b>Ouvrir</b>"));
  assert.ok(preservesFormatting(key, "<b>Ouvrir</b>\n<code>Fichier</code>"));
  assert.ok(preservesFormatting("Size < 10", "Taille < 10"));
});

test("translations must keep each formatting span intact", () => {
  const key = "<b>Open</b> <code>File</code>";
  for (const value of [
    "Ouvrir <code>Fichier</code>",
    "<b>Ou\nvrir</b> <code>Fichier</code>",
    "<b>Ouvrir</b> <b>Fichier</b>",
    "<b>Ouvrir</code> <code>Fichier</b>",
    "<b>Ouvrir <code>Fichier</code></b>",
    "<b>Ouvrir</b> <code>Fichier</code></b>",
  ]) {
    assert.equal(preservesFormatting(key, value), false, value);
  }
  assert.equal(preservesFormatting("<b>One</b> <b>Two</b>", "<b>Un et deux</b>"), false);
});

const sourceURL = new URL("../src/i18n/index.ts", import.meta.url);
const require = createRequire(sourceURL);
const code = ts.transpileModule(readFileSync(sourceURL, "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
}).outputText;

async function load({
  saved = null,
  languages = ["en-US"],
  language = "en-US",
  blocked = false,
  server = false,
  offline = false,
} = {}) {
  const writes = [];
  let reloads = 0;
  const dictionaries = [];
  const context = {
    exports: {},
    require(path) {
      dictionaries.push(path);
      if (offline) throw new Error("Failed to load chunk");
      return require(path);
    },
  };
  if (!server) {
    context.document = { documentElement: { lang: "en" } };
    context.window = {
      localStorage: {
        getItem(key) {
          assert.equal(key, "artex.locale");
          if (blocked) throw new Error("Storage blocked");
          return saved;
        },
        setItem(key, value) {
          if (blocked) throw new Error("Storage blocked");
          writes.push([key, value]);
        },
      },
      navigator: { languages, language },
      location: {
        reload: () => {
          reloads++;
        },
      },
    };
  }
  await vm.runInNewContext(`(async () => {${code}\n})()`, context, { filename: "i18n/index.js" });
  return { api: context.exports, document: context.document, writes, dictionaries, reloads: () => reloads };
}

test("static export remains English and unknown keys fall back safely", async () => {
  const { api } = await load({ server: true });
  assert.equal(api.locale, "en");
  assert.equal(api.intlLocale, "en-US");
  assert.equal(api.direction, "ltr");
  assert.equal(api.t("Unknown {value}", { value: 3 }), "Unknown 3");
});

test("saved Chinese preference wins and sets the document and Intl locale", async () => {
  const { api, document } = await load({ saved: "zh-CN", languages: ["tr-TR"] });
  assert.equal(api.locale, "zh-CN");
  assert.equal(api.intlLocale, "zh-CN");
  assert.equal(document.documentElement.lang, "zh-CN");
  assert.equal(document.documentElement.dir, "ltr");
  assert.equal(api.t("Language"), "语言");
  assert.equal(api.t("{count} tasks", { count: 3 }), "3 个任务");
  assert.equal(api.t("Task #{id}"), "任务 #{id}");
  assert.equal(api.t("constructor"), "constructor");
  assert.equal(api.t("toString"), "toString");
  assert.equal(api.t("__proto__"), "__proto__");
  assert.equal(api.t("{count} tasks", Object.create({ count: 3 })), "{count} 个任务");
});

test("Chinese browser tags, fallback languages, invalid preferences and blocked storage", async () => {
  for (const tag of ["zh", "zh-CN", "zh-SG", "zh-Hans-CN", "ZH-cn"]) {
    assert.equal((await load({ languages: [tag] })).api.locale, "zh-CN");
  }
  assert.equal((await load({ saved: "invalid", languages: ["ru-RU", "zh-CN"] })).api.locale, "zh-CN");
  assert.equal((await load({ blocked: true, languages: ["zh-CN"] })).api.locale, "zh-CN");
  assert.equal((await load({ languages: null, language: "zh-CN" })).api.locale, "zh-CN");
  assert.equal((await load({ languages: [], language: "zh-CN" })).api.locale, "en");
  assert.equal((await load({ languages: ["ru-RU"] })).api.locale, "en");
});

test("Traditional Chinese browser tags use the Taiwan dictionary", async () => {
  for (const tag of ["zh-TW", "zh-Hant", "zh-Hant-TW", "ZH-hk", "zh-MO", "zh-Hant-HK"]) {
    const { api, document } = await load({ languages: ["ru-RU", tag] });
    assert.equal(api.locale, "zh-TW");
    assert.equal(api.intlLocale, "zh-TW");
    assert.equal(document.documentElement.lang, "zh-TW");
    assert.equal(api.t("Language"), "語言");
    assert.equal(api.t("{count} tasks", { count: 3 }), "3 個任務");
  }
  assert.equal((await load({ languages: ["zh-Hans-TW"] })).api.locale, "zh-CN");
  assert.equal((await load({ saved: "zh-CN", languages: ["zh-TW"] })).api.locale, "zh-CN");
  assert.equal((await load({ saved: "zh-TW", languages: ["zh-CN"] })).api.locale, "zh-TW");
});

test("saved Brazilian Portuguese preference wins and sets the document and Intl locale", async () => {
  const { api, document } = await load({ saved: "pt-BR", languages: ["tr-TR"] });
  assert.equal(api.locale, "pt-BR");
  assert.equal(api.intlLocale, "pt-BR");
  assert.equal(document.documentElement.lang, "pt-BR");
  assert.equal(api.t("Language"), "Idioma");
  assert.equal(api.t("{count} tasks", { count: 3 }), "3 tarefas");
  assert.equal(api.t("Task #{id}", { id: 7 }), "Tarefa #7");
  assert.equal(api.t("constructor"), "constructor");
  assert.equal(api.t("__proto__"), "__proto__");
});

test("Portuguese browser tags, fallback languages and blocked storage", async () => {
  for (const tag of ["pt", "pt-BR", "pt-PT", "PT-br"]) {
    assert.equal((await load({ languages: [tag] })).api.locale, "pt-BR");
  }
  assert.equal((await load({ saved: "invalid", languages: ["ru-RU", "pt-BR"] })).api.locale, "pt-BR");
  assert.equal((await load({ blocked: true, languages: ["pt-BR"] })).api.locale, "pt-BR");
  assert.equal((await load({ languages: null, language: "pt-BR" })).api.locale, "pt-BR");
  assert.equal((await load({ languages: [], language: "pt-BR" })).api.locale, "en");
});

test("saved French preference wins and sets the document and Intl locale", async () => {
  const { api, document } = await load({ saved: "fr", languages: ["tr-TR"] });
  assert.equal(api.locale, "fr");
  assert.equal(api.intlLocale, "fr-FR");
  assert.equal(document.documentElement.lang, "fr");
  assert.equal(api.t("Language"), "Langue");
  assert.equal(api.t("{count} tasks", { count: 3 }), "3 tâches");
  assert.equal(api.t("Task #{id}", { id: 7 }), "Tâche #7");
  assert.equal(api.t("constructor"), "constructor");
  assert.equal(api.t("__proto__"), "__proto__");
});

test("French browser tags, fallback languages and blocked storage", async () => {
  for (const tag of ["fr", "fr-FR", "fr-CA", "fr-BE", "FR-ch"]) {
    assert.equal((await load({ languages: [tag] })).api.locale, "fr");
  }
  assert.equal((await load({ saved: "invalid", languages: ["ru-RU", "fr-FR"] })).api.locale, "fr");
  assert.equal((await load({ blocked: true, languages: ["fr-FR"] })).api.locale, "fr");
  assert.equal((await load({ languages: null, language: "fr-FR" })).api.locale, "fr");
  assert.equal((await load({ languages: [], language: "fr-FR" })).api.locale, "en");
});

test("saved Spanish preference wins and sets the document and Intl locale", async () => {
  const { api, document } = await load({ saved: "es", languages: ["tr-TR"] });
  assert.equal(api.locale, "es");
  assert.equal(api.intlLocale, "es-ES");
  assert.equal(document.documentElement.lang, "es");
  assert.equal(api.t("Language"), "Idioma");
  assert.equal(api.t("{count} tasks", { count: 3 }), "3 tareas");
  assert.equal(api.t("Task #{id}", { id: 7 }), "Tarea #7");
  assert.equal(api.t("constructor"), "constructor");
  assert.equal(api.t("__proto__"), "__proto__");
});

test("Spanish browser tags, fallback languages and blocked storage", async () => {
  for (const tag of ["es", "es-ES", "es-AR", "es-MX", "es-419", "ES-co"]) {
    assert.equal((await load({ languages: [tag] })).api.locale, "es");
  }
  assert.equal((await load({ saved: "invalid", languages: ["ru-RU", "es-AR"] })).api.locale, "es");
  assert.equal((await load({ blocked: true, languages: ["es-MX"] })).api.locale, "es");
  assert.equal((await load({ languages: null, language: "es-ES" })).api.locale, "es");
  assert.equal((await load({ languages: [], language: "es-ES" })).api.locale, "en");
});

test("saved German preference wins and sets the document and Intl locale", async () => {
  const { api, document } = await load({ saved: "de", languages: ["tr-TR"] });
  assert.equal(api.locale, "de");
  assert.equal(api.intlLocale, "de-DE");
  assert.equal(document.documentElement.lang, "de");
  assert.equal(document.documentElement.dir, "ltr");
  assert.equal(api.t("Language"), "Sprache");
  assert.equal(api.t("{count} tasks", { count: 3 }), "3 Aufgaben");
  assert.equal(api.t("Task #{id}", { id: 7 }), "Aufgabe #7");
  assert.equal(api.t("constructor"), "constructor");
  assert.equal(api.t("toString"), "toString");
  assert.equal(api.t("__proto__"), "__proto__");
});

test("German browser tags, fallback languages and blocked storage", async () => {
  for (const tag of ["de", "de-DE", "de-AT", "de-CH", "DE-de"]) {
    assert.equal((await load({ languages: [tag] })).api.locale, "de");
  }
  assert.equal((await load({ saved: "invalid", languages: ["ru-RU", "de-DE"] })).api.locale, "de");
  assert.equal((await load({ blocked: true, languages: ["de-AT"] })).api.locale, "de");
  assert.equal((await load({ languages: null, language: "de-DE" })).api.locale, "de");
  assert.equal((await load({ languages: [], language: "de-DE" })).api.locale, "en");
});

test("switching to German persists the locale and reloads once", async () => {
  const state = await load();
  state.api.setLocale("de");
  assert.deepEqual(state.writes, [["artex.locale", "de"]]);
  assert.equal(state.reloads(), 1);
});

test("existing English and Turkish preferences and formatting are preserved", async () => {
  const english = (await load({ saved: "en", languages: ["zh-CN"] })).api;
  const turkish = (await load({ saved: "tr", languages: ["zh-CN"] })).api;
  assert.equal(english.locale, "en");
  assert.equal(english.t("Language"), "Language");
  assert.equal(turkish.locale, "tr");
  assert.equal(turkish.intlLocale, "tr-TR");
  assert.equal(turkish.t("Language"), "Dil");
  assert.equal((await load({ languages: ["tr-TR"] })).api.locale, "tr");
});

test("switching to Spanish persists the locale and reloads once", async () => {
  const state = await load();
  state.api.setLocale("es");
  assert.deepEqual(state.writes, [["artex.locale", "es"]]);
  assert.equal(state.reloads(), 1);
});

test("switching persists the existing storage key and reloads once", async () => {
  const state = await load();
  state.api.setLocale("en");
  assert.equal(state.reloads(), 0);
  state.api.setLocale("zh-CN");
  assert.deepEqual(state.writes, [["artex.locale", "zh-CN"]]);
  assert.equal(state.reloads(), 1);
  const blocked = await load({ blocked: true });
  assert.doesNotThrow(() => blocked.api.setLocale("zh-CN"));
  assert.equal(blocked.reloads(), 1);
});

test("switching to Traditional Chinese persists the locale and reloads once", async () => {
  const state = await load();
  state.api.setLocale("zh-TW");
  assert.deepEqual(state.writes, [["artex.locale", "zh-TW"]]);
  assert.equal(state.reloads(), 1);
});

test("switching to Brazilian Portuguese persists the locale and reloads once", async () => {
  const state = await load();
  state.api.setLocale("pt-BR");
  assert.deepEqual(state.writes, [["artex.locale", "pt-BR"]]);
  assert.equal(state.reloads(), 1);
});

test("switching to French persists the locale and reloads once", async () => {
  const state = await load();
  state.api.setLocale("fr");
  assert.deepEqual(state.writes, [["artex.locale", "fr"]]);
  assert.equal(state.reloads(), 1);
});

test("only the active locale's dictionary is loaded", async () => {
  assert.deepEqual((await load({ server: true })).dictionaries, []);
  assert.deepEqual((await load({ saved: "en", languages: ["fr-FR"] })).dictionaries, []);
  const { LOCALES } = (await load()).api;
  for (const { code: saved } of LOCALES.filter((l) => l.code !== "en")) {
    const { api, dictionaries } = await load({ saved });
    assert.deepEqual(dictionaries, [`./locales/${saved}.json`]);
    assert.notEqual(api.t("Language"), "Language");
  }
});

test("a dictionary that fails to load leaves the UI in English", async () => {
  const { api, document } = await load({ saved: "fr", offline: true });
  assert.equal(api.locale, "fr");
  assert.equal(document.documentElement.lang, "en");
  assert.equal(api.t("Language"), "Language");
  assert.equal(api.t("{count} tasks", { count: 3 }), "3 tasks");
});

test("Arabic browser tags select ar-EG, set the document direction and Intl locale", async () => {
  for (const tag of ["ar", "ar-EG", "ar-SA", "AR-eg"]) {
    const { api, document } = await load({ languages: [tag] });
    assert.equal(api.locale, "ar-EG");
    assert.equal(api.intlLocale, "ar-EG-u-nu-latn");
    assert.equal(document.documentElement.lang, "ar-EG");
    assert.equal(document.documentElement.dir, "rtl");
    assert.notEqual(api.t("Language"), "Language");
  }
  assert.equal((await load({ saved: "ar-EG", languages: ["tr-TR"] })).api.locale, "ar-EG");
  assert.equal((await load({ saved: "invalid", languages: ["ru-RU", "ar"] })).api.locale, "ar-EG");
  assert.equal((await load({ blocked: true, languages: ["ar"] })).api.locale, "ar-EG");
  assert.equal((await load({ languages: [], language: "ar" })).api.locale, "en");
});

test("left-to-right locales keep dir ltr and Arabic keeps placeholders and fallbacks", async () => {
  assert.equal((await load({ saved: "fr", languages: ["ar"] })).document.documentElement.dir, "ltr");
  assert.equal((await load({ languages: ["en-US"] })).document.documentElement.dir, "ltr");
  const { api } = await load({ saved: "ar-EG" });
  assert.match(api.t("{count} tasks", { count: 3 }), /3/);
  assert.equal(api.t("constructor"), "constructor");
  assert.equal(api.t("__proto__"), "__proto__");
});

test("switching to Arabic persists the locale and reloads once", async () => {
  const state = await load();
  state.api.setLocale("ar-EG");
  assert.deepEqual(state.writes, [["artex.locale", "ar-EG"]]);
  assert.equal(state.reloads(), 1);
});
