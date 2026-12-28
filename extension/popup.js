const $ = (id) => document.getElementById(id);

function isLoopbackHost(host) {
  let h = String(host || "").trim().toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  h = h.replace(/\.+$/, "");
  if (h === "localhost" || h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
  const m = /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  return Number(m[1]) <= 255 && Number(m[2]) <= 255 && Number(m[3]) <= 255;
}

function validateServerUrl(raw) {
  const cleaned = String(raw || "").trim().replace(/\/+$/, "");
  if (!cleaned) return { ok: true, url: "" };
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch (_) {
    return { ok: false, error: "Invalid ARTEX URL (must start with https:// or loopback http://)." };
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== "http:" && proto !== "https:") {
    return { ok: false, error: "ARTEX URL must use https:// (or http:// for loopback only)." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "ARTEX URL must not include embedded credentials." };
  }
  if (proto === "http:" && !isLoopbackHost(parsed.hostname)) {
    return {
      ok: false,
      error: "Plain http:// ARTEX URL is only allowed for loopback hosts (localhost, 127.0.0.1, [::1]); use https:// for remote servers.",
    };
  }
  return { ok: true, url: cleaned };
}

let localError = "";

async function refreshState() {
  const st = await chrome.runtime.sendMessage({ type: "getState" });
  const lines = [];
  lines.push(st.capturing
    ? `● Recording tab ${st.tabId}`
    : "○ Not recording");
  if (st.capturing && Array.isArray(st.allowedHosts) && st.allowedHosts.length > 0) {
    lines.push(`scope: ${st.allowedHosts.join(", ")}`);
  }
  lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed} · skipped: ${st.dropped || 0}`);
  if (st.lastError) lines.push(st.lastError);
  $("status").textContent = lines.join("\n");
  const err = localError || (st.capturing ? "" : (st.lastError || ""));
  if ($("error").textContent !== err) $("error").textContent = err;
}

$("save").addEventListener("click", async () => {
  const check = validateServerUrl($("serverUrl").value);
  if (!check.ok) {
    localError = check.error;
    $("error").textContent = localError;
    return;
  }
  localError = "";
  $("error").textContent = "";
  await chrome.storage.local.set({
    serverUrl: check.url,
    token: $("token").value.trim(),
    allowedHosts: $("allowedHosts").value.trim(),
    redactHeaders: $("redactHeaders").checked,
  });
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
});

$("start").addEventListener("click", async () => {
  const out = await chrome.runtime.sendMessage({
    type: "start",
    allowedHosts: $("allowedHosts").value.trim(),
    redactHeaders: $("redactHeaders").checked,
  });
  if (out && out.ok === false) {
    localError = out.error || "failed to start";
    $("error").textContent = localError;
  } else {
    localError = "";
    $("error").textContent = "";
  }
  refreshState();
});

$("stop").addEventListener("click", async () => {
  localError = "";
  await chrome.runtime.sendMessage({ type: "stop" });
  refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow" });
  refreshState();
});

(async () => {
  const { serverUrl = "", token = "", allowedHosts = "", redactHeaders = false } =
    await chrome.storage.local.get(["serverUrl", "token", "allowedHosts", "redactHeaders"]);
  $("serverUrl").value = serverUrl;
  $("token").value = token;
  $("allowedHosts").value = allowedHosts;
  $("redactHeaders").checked = Boolean(redactHeaders);
  refreshState();
  setInterval(refreshState, 1500);
})();
