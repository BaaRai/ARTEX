# Server-Side Template Injection (SSTI)

Server-side template injection happens when user input is concatenated into a
server-side template that is then rendered, so the input is evaluated as
template syntax. Depending on the engine it leads to information disclosure or
remote code execution. It maps to **WSTG-INPV-18** and **CWE-1336 / CWE-94**.

## Spotting the sink

SSTI appears where applications build a template from user data: customizable
emails, templated reports, "preview" features, and error pages that echo input.
A value that is reflected after server-side processing — not merely escaped and
printed — is the signal.

## Detecting it safely

Use the engine's arithmetic probe rather than a payload that executes commands.
A classic marker is a small expression such as `{{7*7}}`; if the response shows
`49`, the input is being evaluated. Identify the engine from the syntax that
evaluates (Jinja2, Twig, Freemarker, ERB each differ) before going further.

Stop at proof of evaluation under an authorized engagement. Do not chain to
command execution or file reads unless the engagement scope explicitly permits
it.

## Related

Both SSTI and [SQL Injection](sql-injection.md) are injection classes: untrusted
input crossing into an interpreter. The difference is the sink — a template
engine versus a SQL parser — and so is the proof you capture.
