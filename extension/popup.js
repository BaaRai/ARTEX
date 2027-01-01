const $ = (id) => document.getElementById(id);

const LABEL_RE = /^[A-Za-z0-9_-]{1,24}$/;
const RESERVED_LABELS = new Set(["anon", "signed_out", "signed-out"]);

function defaultLabelForJar(jar) {
  return jar === "incognito" ? "account_b" : "account_a";
}

function validateLabel(raw, jar) {
  const trimmed = String(raw || "").trim();
  const label = trimmed || defaultLabelForJar(jar);
  if (!LABEL_RE.test(label)) {
    return {
      ok: false,
      error: "Account label must be 1-24 characters using letters, numbers, '_' or '-'.",
    };
  }
  if (RESERVED_LABELS.has(label.toLowerCase())) {
    return {
      ok: false,
      error: `Account label "${label}" is reserved; choose another label (e.g. ${defaultLabelForJar(jar)}).`,
    };
  }
  return { ok: true, label };
}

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

function formatMode(mode) {
  return mode === "webRequest" ? "webRequest fallback" : mode || "debugger";
}

function formatJarCompact(j) {
  const parts = [];
  if (j.capturing) {
    parts.push(`recording [${formatMode(j.mode)}]`);
  } else {
    parts.push("idle");
  }
  if (j.syncSession && j.sessionSynced) {
    const tokenCount = Array.isArray(j.syncedTokenHeaders) ? j.syncedTokenHeaders.length : 0;
    const tokenSuffix = tokenCount > 0 ? `, ${tokenCount} token hdr${tokenCount === 1 ? "" : "s"}` : "";
    parts.push(`synced ${j.syncedCookieCount} cookie${j.syncedCookieCount === 1 ? "" : "s"}${tokenSuffix}`);
  } else if (j.syncSession && j.lastSyncError) {
    parts.push("sync error");
  }
  return `${j.label} (${j.jar}): ${parts.join(", ")}`;
}

let currentJar = "normal";
let localError = "";
let retryError = "";

function updateJarBadge(jar) {
  currentJar = jar === "incognito" ? "incognito" : "normal";
  const badge = $("jarBadge");
  if (currentJar === "incognito") {
    badge.textContent = "Incognito window";
    badge.className = "badge badge-incognito";
    $("accountLabel").placeholder = "account_b";
  } else {
    badge.textContent = "Normal window";
    badge.className = "badge badge-normal";
    $("accountLabel").placeholder = "account_a";
  }
}

function renderState(st) {
  if (!st) return;
  if (st.jar) updateJarBadge(st.jar);

  const lines = [];
  if (st.capturing) {
    const modeLabel = formatMode(st.mode);
    const syncPart = st.syncSession
      ? st.sessionSynced
        ? ` · synced ${st.syncedCookieCount} cookie${st.syncedCookieCount === 1 ? "" : "s"}`
        : " · syncing..."
      : "";
    lines.push(`● ${st.label} (${st.jar}): recording tab ${st.tabId} [${modeLabel}]${syncPart}`);
  } else {
    lines.push(`○ ${st.label || defaultLabelForJar(currentJar)} (${st.jar || currentJar}): not recording`);
  }
  if (st.capturing && Array.isArray(st.allowedHosts) && st.allowedHosts.length > 0) {
    lines.push(`scope: ${st.allowedHosts.join(", ")}`);
  }
  if (st.syncSession && Array.isArray(st.syncedTokenHeaders) && st.syncedTokenHeaders.length > 0) {
    lines.push(`token headers: ${st.syncedTokenHeaders.join(", ")}`);
  }
  lines.push(`ingested: ${st.ingested} · queued: ${st.queued} · failed: ${st.failed} · skipped: ${st.dropped || 0}`);
  $("status").textContent = lines.join("\n");

  const normalJar = st.jars && st.jars.normal;
  const incogJar = st.jars && st.jars.incognito;
  const bothActive = Boolean(normalJar && normalJar.capturing && incogJar && incogJar.capturing);
  const otherJar = currentJar === "incognito" ? normalJar : incogJar;
  const summaryEl = $("jarsSummary");
  if (bothActive || (otherJar && otherJar.capturing)) {
    const items = [];
    if (normalJar && normalJar.capturing) items.push(formatJarCompact(normalJar));
    if (incogJar && incogJar.capturing) items.push(formatJarCompact(incogJar));
    summaryEl.textContent = items.join(" · ");
    summaryEl.hidden = false;
  } else {
    summaryEl.textContent = "";
    summaryEl.hidden = true;
  }

  if (!st.capturing || st.mode === "debugger") {
    retryError = "";
  }

  $("retryDebugger").hidden = !(st.capturing && st.mode === "webRequest");
  $("notice").textContent = st.capturing && st.mode === "webRequest" && st.fallbackReason ? st.fallbackReason : "";

  const err = localError || retryError || st.lastSyncError || st.lastError || "";
  if ($("error").textContent !== err) $("error").textContent = err;
}

async function refreshState() {
  const st = await chrome.runtime.sendMessage({ type: "getState", jar: currentJar });
  renderState(st);
  return st;
}

$("save").addEventListener("click", async () => {
  const check = validateServerUrl($("serverUrl").value);
  if (!check.ok) {
    localError = check.error;
    $("error").textContent = localError;
    return;
  }
  const labelCheck = validateLabel($("accountLabel").value, currentJar);
  if (!labelCheck.ok) {
    localError = labelCheck.error;
    $("error").textContent = localError;
    return;
  }
  localError = "";
  $("error").textContent = retryError;
  const labelKey = currentJar === "incognito" ? "labelIncognito" : "labelNormal";
  await chrome.storage.local.set({
    serverUrl: check.url,
    token: $("token").value.trim(),
    allowedHosts: $("allowedHosts").value.trim(),
    redactHeaders: $("redactHeaders").checked,
    syncSession: $("syncSession").checked,
    [labelKey]: labelCheck.label,
  });
  $("accountLabel").value = labelCheck.label;
  $("save").textContent = "Saved ✓";
  setTimeout(() => ($("save").textContent = "Save settings"), 1200);
});

$("start").addEventListener("click", async () => {
  const labelCheck = validateLabel($("accountLabel").value, currentJar);
  if (!labelCheck.ok) {
    localError = labelCheck.error;
    $("error").textContent = localError;
    return;
  }
  const out = await chrome.runtime.sendMessage({
    type: "start",
    jar: currentJar,
    label: labelCheck.label,
    allowedHosts: $("allowedHosts").value.trim(),
    redactHeaders: $("redactHeaders").checked,
    syncSession: $("syncSession").checked,
  });
  if (out && out.ok === false) {
    localError = out.error || "failed to start";
    $("error").textContent = localError;
  } else {
    localError = "";
    retryError = "";
    $("error").textContent = "";
  }
  refreshState();
});

$("stop").addEventListener("click", async () => {
  localError = "";
  retryError = "";
  await chrome.runtime.sendMessage({ type: "stop", jar: currentJar });
  refreshState();
});

$("flush").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "flushNow", jar: currentJar });
  refreshState();
});

$("retryDebugger").addEventListener("click", async () => {
  const out = await chrome.runtime.sendMessage({ type: "retryDebugger", jar: currentJar });
  if (out && out.ok === false && out.error) {
    retryError = `Debugger retry failed: ${out.error}`;
  } else {
    retryError = "";
  }
  refreshState();
});

(async () => {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    updateJarBadge(tab && tab.incognito ? "incognito" : "normal");
  } catch (_) {
    updateJarBadge("normal");
  }
  const {
    serverUrl = "",
    token = "",
    allowedHosts = "",
    redactHeaders = false,
    syncSession,
    labelNormal = "",
    labelIncognito = "",
  } = await chrome.storage.local.get([
    "serverUrl",
    "token",
    "allowedHosts",
    "redactHeaders",
    "syncSession",
    "labelNormal",
    "labelIncognito",
  ]);
  $("serverUrl").value = serverUrl;
  $("token").value = token;
  $("allowedHosts").value = allowedHosts;
  $("redactHeaders").checked = Boolean(redactHeaders);
  $("syncSession").checked = syncSession != null ? Boolean(syncSession) : true;
  $("accountLabel").value =
    (currentJar === "incognito" ? labelIncognito : labelNormal) || defaultLabelForJar(currentJar);
  const initialState = await refreshState();
  if (initialState && initialState.capturing && initialState.label) {
    $("accountLabel").value = initialState.label;
  }
  setInterval(refreshState, 1500);
})();
