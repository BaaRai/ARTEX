import { createElement } from "react";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { renderToStaticMarkup } from "react-dom/server";

import { CredentialsTab } from "../_tabs/credentials-tab.tsx";
import { credentialsTabReducer, initialCredentialsTabState } from "./credentials-tab.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("an error stays until it is cleared, and clearing nothing keeps the state", () => {
  const failed = credentialsTabReducer(initialCredentialsTabState, { type: "failed", error: "offline" });
  assert.equal(failed.error, "offline");
  const cleared = credentialsTabReducer(failed, { type: "errorCleared" });
  assert.equal(cleared.error, "");
  assert.equal(credentialsTabReducer(cleared, { type: "errorCleared" }), cleared);
});

test("adding a credential empties the form, including the password", () => {
  const typed = credentialsTabReducer(initialCredentialsTabState, {
    type: "formFieldChanged",
    patch: { domain: "a.example", username: "u", password: "secret", note: "n" },
  });
  assert.equal(typed.form.password, "secret");
  const added = credentialsTabReducer(typed, { type: "credentialAdded" });
  assert.deepEqual(added.form, { domain: "", username: "", password: "", note: "" });
});

test("the add form masks the password and shows where the account is sent", () => {
  const html = renderToStaticMarkup(
    createElement(QueryClientProvider, { client: new QueryClient() }, createElement(CredentialsTab, { taskId: "t1" })),
  );
  const password = html.match(/<input[^>]*placeholder="password[^>]*>/)?.[0] ?? "";
  assert.match(password, /type="password"/);
  assert.match(password, /autocomplete="new-password"/i);
  assert.match(html, /sent to the configured LLM provider/);
});
