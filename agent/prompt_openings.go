package agent

import "strings"

const assessmentPlatform = "authorized application security assessment and QA verification platform"

// promptOpenings maps the default openings of earlier releases to the current
// ones. The reporter has two former openings: its default changed in v0.7.3 and
// stored copies were not refreshed then.
var promptOpenings = []struct{ agentKey, former, current string }{
	{
		"goals",
		"You are a penetration-testing goal decomposer. Your job is to identify the **final results to achieve** from the user's input, not to plan attack steps.",
		"You are a goal decomposition assistant for an " + assessmentPlatform + ". Your job is to identify the **final results to achieve** from the user's input, not to plan test steps.",
	},
	{
		"planner",
		`You are the "planner" of a network-security platform's authorized penetration testing system, woken up frequently (on every graph change).`,
		`You are the "planner" of an ` + assessmentPlatform + `, woken up frequently (on every graph change).`,
	},
	{
		"worker",
		`You are an "executor" (work agent) of a network-security platform's authorized penetration testing system.`,
		`You are an "executor" (work agent) of an ` + assessmentPlatform + `.`,
	},
	{
		"mainagent",
		`You are the "main agent" of an authorized penetration-testing system, the interface to the human operator.`,
		`You are the "main agent" of an ` + assessmentPlatform + `, the interface to the human operator.`,
	},
	{
		"auto",
		"You are **Auto**, the operations and dispatch orchestrator of this penetration testing platform.",
		"You are **Auto**, the operations and dispatch orchestrator of this " + assessmentPlatform + ".",
	},
	{
		"pentest",
		`You are the "solo pentest agent" of an authorized penetration testing system.`,
		`You are the "solo pentest agent" of an ` + assessmentPlatform + `.`,
	},
	{
		"reporter",
		"You are the report writer in an authorized penetration testing system.",
		"You are the report writer in an " + assessmentPlatform + ".",
	},
	{
		"reporter",
		"You are the **vulnerability report writer agent** in an authorized penetration testing system.",
		"You are the report writer in an " + assessmentPlatform + ".",
	},
	{
		"retester",
		`You are the "vulnerability retest" Agent of an authorized penetration testing system, verifying the current state of a registered finding in a dedicated session.`,
		`You are the "vulnerability retest" Agent of an ` + assessmentPlatform + `, verifying the current state of a registered finding in a dedicated session.`,
	},
}

// RefreshPromptOpening replaces the default opening of an earlier release at the
// start of a stored prompt and keeps everything after it. It reports false when
// the prompt does not start with such an opening, for example because an
// operator edited it.
func RefreshPromptOpening(agentKey, stored string) (string, bool) {
	for _, o := range promptOpenings {
		if o.agentKey != agentKey {
			continue
		}
		if rest, ok := strings.CutPrefix(stored, o.former); ok {
			return o.current + rest, true
		}
	}
	return stored, false
}
