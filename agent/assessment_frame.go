package agent

// frameAssessmentBlock labels the operator-provided assessment guidance as a
// BINDING section of the planner's system body. Unlike frameLessonsBlock it
// deliberately carries NO data envelope: guidance is operator prose, and the
// envelope contract (data_envelope.go) keeps operator text outside data
// frames — so the heading declares BINDING and the block passes through
// verbatim. Empty input stays empty: prompts without F9 guidance are
// byte-identical to the pre-F9 build.
func frameAssessmentBlock(block string) string {
	if block == "" {
		return ""
	}
	return "\n\n## ASSESSMENT GUIDANCE (operator-provided; constraints are BINDING)\n" + block
}
