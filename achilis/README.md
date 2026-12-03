# Achilis

Achilis is a self-hosted engineering collaboration, document-control, CAD analysis,
and human-approved AI platform for electrical engineering projects.

The current implementation establishes the first domain boundary:

- Organizations
- Users and secure credentials
- Project and organization membership
- User-created project and discipline groups
- Project, organization, and group roles
- Permission bundles
- Invitations and membership lifecycle
- Append-only audit events
- Transaction-safe PostgreSQL repositories
- Content-addressed CAD file storage and project document registration
- HTTP APIs for the foundation and CAD document domains

## CAD document test slice

The API accepts DWG uploads for a project, records the source filename, revision,
SHA-256, byte size, DWG version, and optional local-parser inspection metadata.
Files are stored outside the database in a content-addressed directory. The
default location is the user's Achilis configuration directory; set
`ACHILIS_FILE_STORE` to choose another location.

```text
POST /api/projects/{projectID}/cad-documents
GET  /api/projects/{projectID}/cad-documents
GET  /api/cad-documents/{documentID}/file
```

Upload as `multipart/form-data` with `document_number`, `revision`, `file`, and
optionally an `inspection` JSON field. Inspection metadata is provenance-tagged
and always marked `needs_review`; it is not an engineering approval. The API
currently accepts DWG versions AC1014 through AC1032 and limits each file to
100 MiB. The API stores, but does not itself generate, inspection data; run a
local parser such as the DWG Previewer and submit its report without sending
drawings to a cloud converter.

To exercise the upload handler with a local DWG:

```sh
ACHILIS_TEST_DWG=/path/to/drawing.dwg \
  go test ./internal/server -run '^TestCADDocumentUploadInspectionAndDownload$'
```

The current Achilis API has no authentication or authorization middleware yet.
Keep this development slice bound to localhost; it is not safe to expose as a
production service.

The existing ARTEX checkout is a reference implementation and is not imported into
the Achilis module.
