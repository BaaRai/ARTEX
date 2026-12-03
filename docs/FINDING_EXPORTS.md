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

Syntax is checked when saving; rendering and JSON validity are checked against
the selected findings before sending. Adapt the template to the receiver's
schema, including any severity mapping or required fields. Application-level
success fields inside the receiver's response are not interpreted.

## Credentials and delivery

Service configurations are encrypted at rest with ARTEX's existing secret key.
API responses mask URLs and headers. When editing, keep masked values unchanged
to preserve the stored credentials, or enter replacements. Changing the URL
requires re-entering the headers (use `{}` when no credentials are needed), so
old credentials cannot silently be forwarded to a new receiver. Put credentials
in request headers rather than the body template, which remains visible in the
editor. Existing notification channels and configuration are independent.

Delivery uses the existing notification HTTP guard: intranet services are
supported, loopback/link-local targets require the existing
`ARTEX_NOTIFY_ALLOW_LOCAL=1` opt-in, and address checks also run at connection
time. Export requests have a 30-second timeout and do not follow redirects.
Receiver bodies and full destination URLs are not echoed in delivery errors.

Authenticated API routes:

- `GET /api/finding-export-services` lists masked service configurations.
- `POST /api/finding-export-services` creates a service with `{name, config}`.
- `PUT /api/finding-export-services/{id}` updates a service with `{name, config}`.
- `POST /api/exploration/findings/export?scope=selected&ids=42` sends to the saved
  service specified by `{"service_id": 1}` and returns `{count, status}`.

The last route also accepts `scope=filtered` with the existing finding filters,
or `scope=all`. The existing `GET` file-export endpoint is unchanged.
