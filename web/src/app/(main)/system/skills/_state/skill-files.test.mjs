import assert from "node:assert/strict";
import test from "node:test";

process.env.NEXT_PUBLIC_MOCK = "0";
const { api } = await import("@/lib/api");
const { mockHandle } = await import("@/lib/mock/handler");

test("skill file requests carry the whole file name", async (t) => {
  let sent;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    sent = {
      url: new URL(url, "https://fixture.invalid"),
      method: init?.method ?? "GET",
      body: init?.body && JSON.parse(init.body),
    };
    return Response.json({});
  });
  const calls = {
    PUT: [(f) => api.createSkillFile("demo", f), (f) => api.writeSkillFile("demo", f, "text")],
    GET: [(f) => api.readSkillFile("demo", f)],
    DELETE: [(f) => api.deleteSkillPath("demo", f)],
  };
  for (const file of ["SKILL.md", "invoice#1.txt", "invoice?1.txt", "docs#1/50% off?.txt", "笔记/été a+b.md"]) {
    for (const [method, sends] of Object.entries(calls)) {
      for (const send of sends) {
        await send(file);
        assert.equal(sent.method, method);
        assert.equal(sent.url.search + sent.url.hash, "");
        const prefix = "/api/skills/demo/files/";
        assert.ok(sent.url.pathname.startsWith(prefix));
        const segments = sent.url.pathname.slice(prefix.length).split("/");
        assert.deepEqual(segments.map(decodeURIComponent), file.split("/"));
      }
    }
    // Without the flag the server would replace an existing file with an empty one.
    await api.createSkillFile("demo", file);
    assert.deepEqual(sent.body, { content: "", create: true });
  }
});

test("the mock refuses to create a skill file that exists, like the server", async () => {
  const put = (file, body) => mockHandle("PUT", `/skills/demo/files/${file}`, JSON.stringify(body));
  await assert.rejects(put("SKILL.md", { content: "", create: true }), {
    name: "ApiError",
    status: 409,
    message: "file already exists",
  });
  await put("SKILL.md", { content: "edited" });
  await put("scripts/run.sh", { content: "", create: true });
});

test("the mock answers with the decoded skill file name", async () => {
  const { file } = await mockHandle("GET", "/skills/demo/files/docs/a%20%231.txt");
  assert.equal(file, "docs/a #1.txt");
});
