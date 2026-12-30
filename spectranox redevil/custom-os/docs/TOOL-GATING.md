# Turning tools on and off, and the files the cloud owns

This covers two owner changes:

- **Change 14** — the admin can switch any tool on or off, for everyone on a device or for one
  account.
- **Changes 10 and 15** — the guardrails and the knowledge/training data are not editable by
  users and refresh from the cloud on a normal update.

Everything here is read on the device by `spectranox_policy` and `spectranox_control`. The admin
side (the console that writes the signed config, and the cloud that builds the update bundle) is
the owner's and is not built here.

## Turning a tool on or off (change 14)

The device reads a `tools` map from the **signed control-plane config** (the same signed document
that already carries `editions`, `policy`, `guardrails` and `prices`). The admin panel publishes
it in this exact shape:

```json
"tools": {
  "global": { "run_nmap": false, "manage_packages": true },
  "users":  { "1000": { "run_nmap": true }, "1001": { "web_browser": false } }
}
```

- `global` turns a tool off (`false`) or on (`true`) for **every account** on the device.
- `users` turns a tool off or on for **one account**, keyed by the account id (uid) the device
  knows. A per-account entry **wins** over the global one.
- `true` means on, `false` means off.
- A tool that is **not named** is **on**. So nothing breaks before the admin sets the map.
- A value that is not a boolean, or a tool id or uid that is not well formed, is ignored, so a
  record from a newer console (or from someone who got into the database) can never do more than
  this.

Tool ids are the ids the OS already uses for its tools (for example `run_nmap`, `web_browser`,
`manage_packages`; see `llm/guardrails.default.json`).

### How the device uses it

`spectranox_policy.tool_status(tool_id, uid=None)` returns:

```json
{ "allowed": true,  "reason": "" }
```

or, when the tool is off:

```json
{ "allowed": false, "reason": "This tool is temporarily disabled for you. Contact our team to activate it." }
```

That refusal sentence is fixed and is the only one shown. The CLI tool runner and the desktop
launcher call `tool_status` before they run or open a tool; when it is not allowed they show that
sentence and do nothing. The root service also answers it over its socket as `tools.status`
(argument `tool`, and the account is the one that asked).

## Guardrails and knowledge are owned by the cloud (changes 10 and 15)

These files are **not editable by users**. They ship owned by root and writable only by root (the
file permissions are set where the files are shipped, in the build/package step), and nothing in
the OS offers a user a way to change them. They are part of what the **signed update bundle** from
the cloud replaces, so they refresh on a normal OS update as the admin configures.

`spectranox_control.cloud_managed_files()` lists them for the updater:

- **Guardrails / legal:** `/etc/spectranox/guardrails.json`,
  `/etc/spectranox/ethics-legal-policy.json`.
- **Knowledge / training data:** the customization topic files under
  `/mnt/spectranox-knowledge/customization/` (`01_identity_and_persona.json` …
  `11_local_captures_and_memory.json`, which include the ethics-and-legalities file and the
  training-config file).

This governs only **who may edit** the files and **how they refresh**. The guardrail content and
what it blocks are unchanged.
