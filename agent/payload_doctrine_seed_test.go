package agent

import "strings"
import "testing"

// The web shell / C2 payload doctrine must stay in the executor agents'
// default seeds: always register what was placed, only on in-scope targets,
// persistence recorded as evidence, cleanup recorded on wrap-up.
func TestPromptSeedsCarryPayloadDoctrine(t *testing.T) {
	for name, tmpl := range BuiltinPromptSeeds() {
		switch name {
		case "worker", "pentest":
			for _, marker := range []string{
				"register_webshell",
				"list_webshells",
				"build_implant",
				"list_implants",
				"queue_implant_job",
				"in-scope targets only",
				"Never leave shells or implants on out-of-scope assets",
			} {
				if !strings.Contains(tmpl, marker) {
					t.Errorf("%s seed missing payload-doctrine marker %q", name, marker)
				}
			}
		}
	}
}
