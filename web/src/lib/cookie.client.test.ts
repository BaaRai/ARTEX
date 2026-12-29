import { describe, expect, it, vi, afterEach } from "vitest";
import { getClientCookie } from "./cookie.client";

describe("getClientCookie", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("returns a normal cookie value", () => {
    vi.stubGlobal("document", {
      cookie: "token=abc123",
    });

    expect(getClientCookie("token")).toBe("abc123");
  });

  it("preserves equals signs in cookie values", () => {
    vi.stubGlobal("document", {
      cookie: "token=abc=123==",
    });

    expect(getClientCookie("token")).toBe("abc=123==");
  });

  it("returns undefined when cookie is missing", () => {
    vi.stubGlobal("document", {
      cookie: "other=value",
    });

    expect(getClientCookie("token")).toBeUndefined();
  });
});
