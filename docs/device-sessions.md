# Signed-in devices

Each successful login has a separate session. A phone and a browser can sign
in to the same account, and either can sign the other out. Two logins on one
phone also appear separately. Use the existing bearer session for both calls.

## List active sessions

`GET /api/me/sessions` returns up to 100 entries in `items`, ordered by an
opaque, stable `ref`. If `next` is nonempty, request the next page with
`?after=<next>`. Refresh from the beginning to see new logins.

Each entry contains `ref`, `current`, `user_agent`, `created_at`, `last_seen_at`
and `expires_at`. The user agent is supplied by the client. Display it as plain
text and use the timestamps to distinguish similar devices. Last seen is
approximate because the server throttles session touches. The list omits
client IPs, bearer tokens and raw session IDs.

## Sign out one other device

Send `DELETE /api/me/sessions/{ref}` using a reference from the list. A 204
means the session was revoked. The server handling the request clears its
session cache entry immediately. Other replicas recheck within the usual
two-second session cache interval. In-flight requests may still finish.

A missing, inactive, foreign or current session returns 404. Use
`POST /api/auth/logout` for the current login. Refresh the list after a
timeout to check whether the change took effect.

Both calls return 400 for a malformed reference or cursor, 401 for a missing
or invalid login, 403 for a legacy login without a session row, and 503 on
a database failure. Sign in again to replace a legacy login.
