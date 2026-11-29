# ChatGPT-plan Responses stream client

This package is a standalone protocol building block, not an ARTEX or norma provider. It performs no OAuth, token refresh, model selection, tool execution, transcript storage, compaction, or automatic retries. No inference has been run to validate account-specific behavior.

Pass a complete Responses request as JSON with `input` as an array, full history, and function/custom tools grouped in namespaces. Use developer messages or `instructions`. The client forces `store: false` and `stream: true`, and rejects unsupported preview fields and tool types rather than silently discarding requested semantics. Only use a ChatGPT-account model available to the authenticated user. Web search remains subject to account/model policy.

Supply the token to `Stream`, optionally an injected HTTP client and endpoint, and consume the result only after it returns successfully. A successful result contains the complete raw terminal response and output items, including reasoning and namespaced function calls. Save those items and replay them as part of complete input alongside tool outputs, in order, including any required encrypted reasoning state. Events passed to the callback are provisional and include their raw JSON and correlation identifiers; do not execute tool calls from partial events before successful completion. Missing terminal events, failures, incomplete responses, invalid correlation, and interrupted streams return errors. No credentials or response content are logged.

A norma bridge must explicitly retain and replay full raw Responses items through transcript persistence and compaction, map namespaced tools and call IDs, and handle provider switching. Norma's opaque redacted-thinking block might serve as a tagged carrier, but preservation across every relevant path and rejection of cross-provider replay require separate verification; this package makes no such integration guarantee. It also does not provide norma's non-streaming interface.

Preview rules: https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations.md ; streaming and terminal behavior: https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference.md .

The client rejects empty tokens, does not follow redirects, and applies a ten-minute request timeout when the supplied HTTP client has no positive timeout. It copies the supplied client before applying these settings. Transport and response-body read errors are classified without exposing their underlying error strings or unwrap chains.

`ListModels` fetches the current account's catalog from the public models endpoint, retaining entries whose visibility is `list` in server order. Use each returned slug for inference and refresh the list when the account changes. It uses the same no-redirect and error-redaction protections as streaming; `ModelsEndpoint` is intended for injected test servers.


For non-2xx responses, use errors.As to inspect *HTTPError. StatusCode distinguishes HTTP 403 and 429; Code distinguishes the two subscription-sharing usage errors from rate_limit_exceeded. Code, Type, and Param are allowlisted and may be empty for unknown values. RequestID is retained only in a restricted format. Raw error messages, bodies, and transport causes are never exposed. Handle unknown or empty codes by status rather than assuming their meaning.
