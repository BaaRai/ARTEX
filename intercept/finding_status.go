package intercept

func init() {
	// Finding disposition changes are operator-visible triage decisions. They
	// enter the intercept rule system by default, but their ids and status values
	// are platform data rather than network targets.
	defaultEnabledTools = append(defaultEnabledTools, "set_finding_status")
	noTargetTools["set_finding_status"] = true
}
