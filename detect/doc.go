// Package detect is the pure core of the detection engine (issue #94): routing, the time window, input selection
// with a hard byte budget, the output shapes with their strict parser, the Sigma check, the prompt builders and
// the code-computed outcome and summary.
//
// It performs no I/O and imports no other package of this module. It never calls a model: the server owns the
// model call, passes the target-controlled text in through a Framer and writes the results. That keeps one rule
// checkable by an import test: nothing in this package can reach the network, a process or the database.
package detect

// Framer wraps target-controlled or agent-controlled text as data. Intro explains the frame once per message;
// Wrap frames one field and neutralises forged markers inside content.
type Framer interface {
	Intro() string
	Wrap(field, content string) string
}

// Stages are the four stages of a detection rule, in the order they are reported.
var Stages = []string{"attempt", "success", "post_exploitation", "agent_behavior"}

// Limits shared by the shapes and the engine.
const (
	MaxModelCallsPerStep = 2 // the first call and at most one re-ask
	MaxRepairRounds      = 2
	MaxRulesFromModel    = 6
	MaxRulesPerStage     = 2
	MaxSigmaBytes        = 4096
)
