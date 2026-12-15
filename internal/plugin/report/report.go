// Package report validates a finding against the SRC submission essentials
// and renders a human-reviewable Markdown draft with redacted evidence.
package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/internal/plugin/redact"
	"github.com/Autumn-27/artex/internal/plugin/store"
)

// Exchange is one recorded request/response pair pulled from the traffic
// store for evidence rendering.
type Exchange struct {
	ID       string
	Request  string
	Response string
}

type element struct {
	Label string
	Value func(f store.Finding) string
}

// The six essentials every SRC report must fill in.
var elements = []element{
	{"漏洞标题 (title)", func(f store.Finding) string { return f.Title }},
	{"漏洞类型 (vuln_type)", func(f store.Finding) string { return f.VulnType }},
	{"危害等级 (severity)", func(f store.Finding) string { return f.Severity }},
	{"目标 URL (target_url)", func(f store.Finding) string { return f.TargetURL }},
	{"复现步骤 (repro_steps)", func(f store.Finding) string { return f.ReproSteps }},
	{"影响证明 (impact_proof)", func(f store.Finding) string { return f.ImpactProof }},
}

// Missing lists the required items still absent from a finding. It always
// checks human verification and at least one evidence binding too.
func Missing(f store.Finding, bindings []store.Binding) []string {
	var miss []string
	for _, e := range elements {
		if strings.TrimSpace(e.Value(f)) == "" {
			miss = append(miss, e.Label)
		}
	}
	if !f.VerifiedByHuman {
		miss = append(miss, "人工确认 (verified_by_human=true)")
	}
	if len(bindings) == 0 {
		miss = append(miss, "流量证据绑定 (finding_bind_traffic)")
	}
	return miss
}

// Render produces the Markdown draft. Evidence text is redacted here so a
// caller cannot forget it.
func Render(f store.Finding, bindings []store.Binding, exchanges map[string]Exchange) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", orDash(f.Title))
	b.WriteString("| 项目 | 值 |\n| --- | --- |\n")
	fmt.Fprintf(&b, "| 漏洞类型 | %s |\n", orDash(f.VulnType))
	fmt.Fprintf(&b, "| 危害等级 | %s |\n", orDash(f.Severity))
	fmt.Fprintf(&b, "| 目标 URL | %s |\n", orDash(f.TargetURL))
	fmt.Fprintf(&b, "| 功能点 | %s |\n", orDash(f.FeaturePoint))
	fmt.Fprintf(&b, "| 状态 | %s |\n", orDash(f.Status))
	fmt.Fprintf(&b, "| 人工确认 | %s |\n\n", yesNo(f.VerifiedByHuman))

	b.WriteString("## 复现步骤\n\n")
	b.WriteString(orDash(f.ReproSteps) + "\n\n")
	b.WriteString("## 影响证明\n\n")
	b.WriteString(orDash(f.ImpactProof) + "\n\n")
	b.WriteString("## 修复建议\n\n")
	b.WriteString(orDash(f.Remediation) + "\n\n")

	b.WriteString("## 流量证据\n\n")
	if len(bindings) == 0 {
		b.WriteString("_未绑定任何流量证据。_\n\n")
	}
	for i, bind := range bindings {
		ex, ok := exchanges[bind.ExchangeID]
		fmt.Fprintf(&b, "### 证据 %d · %s · exchange `%s`\n\n", i+1, bind.Role, bind.ExchangeID)
		fmt.Fprintf(&b, "> 逐字引用：`%s`\n\n", strings.ReplaceAll(bind.VerbatimQuote, "\n", " "))
		if !ok {
			b.WriteString("_该 exchange 已不在流量库中。_\n\n")
			continue
		}
		b.WriteString("请求（已脱敏）：\n\n````http\n")
		b.WriteString(redact.Text(ex.Request))
		b.WriteString("\n````\n\n响应（已脱敏）：\n\n````http\n")
		b.WriteString(redact.Text(ex.Response))
		b.WriteString("\n````\n\n")
	}

	b.WriteString("## SRC 必填要素检查\n\n")
	miss := Missing(f, bindings)
	missSet := map[string]bool{}
	for _, m := range miss {
		missSet[m] = true
	}
	for _, e := range elements {
		if missSet[e.Label] {
			fmt.Fprintf(&b, "- [ ] %s\n", e.Label)
		} else {
			fmt.Fprintf(&b, "- [x] %s\n", e.Label)
		}
	}
	if missSet["人工确认 (verified_by_human=true)"] {
		b.WriteString("- [ ] 人工确认 (verified_by_human=true)\n")
	} else {
		b.WriteString("- [x] 人工确认 (verified_by_human=true)\n")
	}
	if missSet["流量证据绑定 (finding_bind_traffic)"] {
		b.WriteString("- [ ] 流量证据绑定 (finding_bind_traffic)\n")
	} else {
		b.WriteString("- [x] 流量证据绑定 (finding_bind_traffic)\n")
	}
	if len(miss) > 0 {
		fmt.Fprintf(&b, "\n> ⚠ 提交前请补全以上 %d 项。\n", len(miss))
	}
	b.WriteString("\n---\n\n> 本报告由 ARTEX MCP 插件生成，仅作草稿；请人工逐条复核后再提交，并遵守目标 SRC 的测试与披露规则。\n")
	return b.String()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "_(未填写)_"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "是"
	}
	return "否"
}
