import { parseMcpEnv } from "./mcp-env.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("reads one KEY=VALUE per line and skips blank lines", () => {
  assert.deepEqual(parseMcpEnv("API_KEY=xxxx\r\n\n  FOO = a=b  \nEMPTY=", "stdio"), {
    ok: true,
    env: { API_KEY: "xxxx", FOO: "a=b", EMPTY: "" },
  });
  assert.deepEqual(parseMcpEnv("Authorization=Bearer abc==\nX-Url=http://host:1/", "http"), {
    ok: true,
    env: { Authorization: "Bearer abc==", "X-Url": "http://host:1/" },
  });
});

test("a header typed as Name: value is reported, not dropped", () => {
  assert.deepEqual(parseMcpEnv("X-Team=red\n\nAuthorization: Bearer abc", "http"), { ok: false, line: 3 });
});

test("a padded token does not turn Name: value into a header name", () => {
  assert.deepEqual(parseMcpEnv("Authorization: Basic dTpwYQ==", "sse"), { ok: false, line: 1 });
});

test("an environment line without a key or an equals sign is reported", () => {
  assert.deepEqual(parseMcpEnv("API_KEY xxxx", "stdio"), { ok: false, line: 1 });
  assert.deepEqual(parseMcpEnv("FOO=bar\n=baz", "stdio"), { ok: false, line: 2 });
});

test("a header value the server cannot send is reported", () => {
  for (const char of ["\r", "\0", "\x1b", "\x7f"]) {
    assert.deepEqual(parseMcpEnv(`X-Team=red\nX-Id=foo${char}bar`, "http"), { ok: false, line: 2 });
  }
  assert.deepEqual(parseMcpEnv("X-Id=foo\tbar é\r\n", "sse"), { ok: true, env: { "X-Id": "foo\tbar é" } });
});

test("a key named __proto__ reaches the request body", () => {
  const parsed = parseMcpEnv("__proto__=a\nFOO=b", "stdio");
  assert.equal(JSON.stringify(parsed), '{"ok":true,"env":{"__proto__":"a","FOO":"b"}}');
});
