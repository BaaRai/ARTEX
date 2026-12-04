// Package detectvalidate is the validation backend of detection engineering (issue 90, part of epic 87): it
// checks a Sigma or KQL rule against lab telemetry in one Azure Log Analytics workspace and reports hit counts.
//
// What it does, all of it decided by code and never by the model that wrote the rule:
//
//   - computes the query windows from the capture times of the finding's bound traffic (windows.go);
//   - compiles Sigma to KQL behind the SigmaCompiler interface (compile.go), with no Python in the binary;
//   - refuses KQL that leaves the configured workspace or runs anything but a read query (reject.go);
//   - runs the query through a fixed-host Log Analytics client with a cached token (client.go);
//   - stores counts only by default; sample rows are opt-in, capped and redacted (redact.go);
//   - labels baseline hits that fall inside known attack windows, so ARTEX's own earlier traffic does not make a
//     rule look noisy (validator.go).
//
// The engine calls only the Validator interface. The package imports no other ARTEX package.
package detectvalidate
