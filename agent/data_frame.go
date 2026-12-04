package agent

// DataFrame is an always-on frame for target-controlled text, for server code that builds a model message
// outside the planner and worker loops. It wraps the same envelope the planner and workers use (one nonce per
// message, forged marker stems neutralised) but, unlike that envelope, it does not follow ARTEX_DATA_ENVELOPE:
// a caller that passes untrusted text to a model must never get it unframed because of an environment switch.
// Build one per message; a DataFrame is not safe for concurrent use.
type DataFrame struct{ e *dataEnvelope }

// NewDataFrame returns a frame for one message on the named surface (a log label).
func NewDataFrame(surface string) *DataFrame {
	return &DataFrame{e: &dataEnvelope{surface: surface, nonce: dataNonceSource()}}
}

// Intro explains the frame once per message, naming its nonce.
func (f *DataFrame) Intro() string { return f.e.intro() }

// Wrap frames content as the field named field and neutralises marker stems inside it.
func (f *DataFrame) Wrap(field, content string) string { return f.e.wrap(field, content) }

// Neutralised returns how many forged marker stems were neutralised so far.
func (f *DataFrame) Neutralised() int { return f.e.neutralised }
