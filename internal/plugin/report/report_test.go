package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/plugin/store"
)

func TestMissing(t *testing.T) {
	f := store.Finding{Title: "IDOR", VerifiedByHuman: false}
	miss := Missing(f, nil)
	want := []string{"漏洞类型", "危害等级", "目标 URL", "复现步骤", "影响证明", "人工确认", "流量证据绑定"}
	for _, w := range want {
		found := false
		for _, m := range miss {
			if strings.Contains(m, w) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing list %v does not mention %q", miss, w)
		}
	}
}

func TestRenderRedactsEvidenceAndChecksElements(t *testing.T) {
	f := store.Finding{
		Title: "IDOR on /api/user", VulnType: "IDOR", Severity: "high",
		TargetURL: "https://acme.test/api/user?id=2", VerifiedByHuman: true,
	}
	binds := []store.Binding{{ExchangeID: "ex1", Role: "proof", VerbatimQuote: "user_id=2"}}
	ex := map[string]Exchange{"ex1": {
		ID:       "ex1",
		Request:  "GET /api/user?id=2 HTTP/1.1\nCookie: sid=supersecret\n",
		Response: "HTTP/1.1 200 OK\n\n{\"password\":\"hunter2\"}",
	}}
	md := Render(f, binds, ex)
	if strings.Contains(md, "supersecret") || strings.Contains(md, "hunter2") {
		t.Errorf("evidence not redacted:\n%s", md)
	}
	if !strings.Contains(md, "流量证据") || !strings.Contains(md, "ex1") {
		t.Errorf("evidence section missing:\n%s", md)
	}
	if !strings.Contains(md, "- [ ] 复现步骤") {
		t.Errorf("checklist should flag empty repro steps:\n%s", md)
	}
	if !strings.Contains(md, "- [x] 人工确认") {
		t.Errorf("verified human should be checked:\n%s", md)
	}
}
