# Finding API exports

On **Findings → Export**, choose **Service API**, then select a saved service or
click **Add service**. Each service stores a name, URL, HTTP method
(`POST`, `PUT` or `PATCH`), request headers as a JSON object, and an optional
JSON body template. Save multiple services and select the appropriate one for
each export. Use **Edit** to update a saved service.

The export scope is the current filter (including company and asset scope), all
findings, or checked findings across pages, just as with file downloads. The
server sends one request containing the complete selection. Successful delivery
means the receiver returned a 2xx HTTP status; findings keep their existing
status and report stage. There is no automatic retry. After a timeout or network
error, check the receiver before sending again because it may have accepted the
request already.

Choose **Export grouping → By asset** to group by each linked asset ID (domain,
IP, service or other concrete asset), rather than merging assets by root domain.
A finding linked to multiple assets appears in each corresponding group, once
per asset. Findings with no surviving linked asset go to **Unassigned**. The
scope still selects findings; grouping retains all of their linked assets.

Grouped Markdown contains one report section per asset; grouped ZIP files use
one directory per asset with complete reports and their evidence attachments.
Grouped CSV adds Asset ID, Asset Type and Asset columns. Grouped JSON downloads
contain an array of `{asset, count, findings}` objects, with `asset: null` for
Unassigned. Asset grouping is optional; file formats remain unchanged when
**No grouping** is selected.

## Request body

With no template, the JSON body has this shape:

```json
{
  "source": "artex",
  "count": 1,
  "findings": [
    {
      "finding_id": "42",
      "name": "Example finding",
      "severity": "high",
      "summary": "Finding summary",
      "evidence": "Recorded evidence",
      "report": "# Complete detailed report"
    }
  ]
}
```

Each entry uses the same full finding DTO as the JSON download, including task,
assets, verification and traffic-evidence metadata when available. Captured
request/response header blocks and binary traffic attachments are excluded, as
in the JSON download. Use the Markdown ZIP download for traffic attachments.
Report and evidence text are sent as stored and may themselves contain sensitive
material; choose a receiver authorized to store those reports.

Templates use Go `text/template`. The context contains `.Count` and `.Findings`;
each finding exposes the exported Go field names in `server/dto.go`, for example
`.FindingID`, `.Name`, `.Severity`, `.Summary`, `.Report`, `.Evidence` and `.Assets`.
The `json` helper serializes and escapes a value; do not put extra quotes around
its output. A receiver that expects a different envelope or field names can use:

```gotemplate
{
  "source": "dast",
  "test_title": "Example engagement",
  "findings": [
    {{- range $i, $finding := .Findings }}{{if $i}},{{end}}
    {
      "title": {{json $finding.Name}},
      "description": {{json $finding.Report}},
      "severity": {{json $finding.Severity}},
      "poc": {{json $finding.Evidence}},
      "vuln_id_from_tool": {{json $finding.FindingID}}
    }
    {{- end }}
  ]
}
```

For grouped API exports, the default body is
`{"source":"artex","count":N,"groups":[{"asset":{"id":"…","type":"…","label":"…"},"count":M,"findings":[…]}]}`.
The top-level count is the number of distinct exported findings; the sum of group
counts can be larger when findings are linked to several assets. Templates also
receive `.GroupBy` and `.Groups`. Each group exposes `.Asset`, `.Count` and
`.Findings`; `.Asset` is nil for Unassigned. For example:

```gotemplate
{"total": {{.Count}}, "groups": {{json .Groups}}}
```

Existing custom templates remain unchanged. A template using `.Findings`
continues to render a flat list; use `.Groups` to render the grouped structure.

Syntax is checked when saving; rendering and JSON validity are checked against
the selected findings before sending. Rendered API request bodies are limited
to 16 MiB; export fewer findings or simplify the template if this is exceeded.
Adapt the template to the receiver's schema, including any severity mapping or
required fields. Application-level
success fields inside the receiver's response are not interpreted.

## Credentials and delivery

Service configurations are encrypted at rest with ARTEX's existing secret key.
Configuration keys are case-sensitive: only `url`, `method`, `headers` and
`body_template` are accepted.
Previously saved mixed-case keys are normalized when read, before masking and
destination checks, without rewriting the stored configuration. Saving an edit
persists the standard keys. Other legacy keys are excluded from API responses.
API responses mask URLs and headers. When editing, keep masked values unchanged
to preserve the stored credentials, or enter replacements. Changing the URL
requires re-entering the headers (use `{}` when no credentials are needed), so
old credentials cannot silently be forwarded to a new receiver. Put credentials
in request headers rather than the body template, which remains visible in the
editor. Masking placeholders are accepted only for an entire saved field when
editing; they cannot be embedded inside header names or values on create or
update. Existing notification channels and configuration are independent.

Delivery uses the existing notification HTTP guard: intranet services are
supported, loopback/link-local targets require the existing
`ARTEX_NOTIFY_ALLOW_LOCAL=1` opt-in, and address checks also run at connection
time. Export requests have a 30-second timeout and do not follow redirects.
Receiver bodies and full destination URLs are not echoed in delivery errors.

Authenticated API routes:

- `GET /api/finding-export-services` lists masked service configurations.
- `POST /api/finding-export-services` creates a service with `{name, config}`.
- `PUT /api/finding-export-services/{id}` updates a service with `{name, config}`.
- `DELETE /api/finding-export-services/{id}` removes a saved service.
- `POST /api/exploration/findings/export?scope=selected&ids=42` sends to the saved
  service specified by `{"service_id": 1}` and returns `{count, status}`.

The last route also accepts `scope=filtered` with the existing finding filters,
or `scope=all`. Both file and API exports accept optional `group_by=asset`.
