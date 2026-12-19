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
