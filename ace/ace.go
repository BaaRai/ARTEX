package ace

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	StatusShadow      = "shadow"
	SectionStrategy   = "strategy"
	SectionEvidence   = "evidence"
	SectionPitfall    = "pitfall"
	SignalHelpful     = "helpful"
	SignalHarmful     = "harmful"
	SignalNeutral     = "neutral"
	VerdictPlaybook   = "playbook_ready"
	VerdictNoFeedback = "no_feedback"
)

type Config struct {
	MaxBulletsPerSection int     `json:"max_bullets_per_section"`
	MaxGenerated         int     `json:"max_generated"`
	MinConfidence        float64 `json:"min_confidence"`
	MaxPromptChars       int     `json:"max_prompt_chars"`
}

type Bullet struct {
	ID         string    `json:"id"`
	Section    string    `json:"section"`
	Text       string    `json:"text"`
	Source     string    `json:"source,omitempty"`
	Confidence float64   `json:"confidence"`
	Helpful    int       `json:"helpful,omitempty"`
	Harmful    int       `json:"harmful,omitempty"`
	UseCount   int       `json:"use_count,omitempty"`
	CreatedAt  time.Time `json:"created_at,omitempty"`
}

type Feedback struct {
	ID        string    `json:"id"`
	BulletID  string    `json:"bullet_id,omitempty"`
	Section   string    `json:"section,omitempty"`
	Signal    string    `json:"signal"`
	Detail    string    `json:"detail"`
	Score     float64   `json:"score"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

type Delta struct {
	ID       string `json:"id"`
	Action   string `json:"action"`
	BulletID string `json:"bullet_id"`
	Section  string `json:"section"`
	Text     string `json:"text"`
	Reason   string `json:"reason"`
}

type Report struct {
	ID               int64     `json:"id,omitempty"`
	RunID            string    `json:"run_id,omitempty"`
	Task             string    `json:"task"`
	Config           Config    `json:"config"`
	Status           string    `json:"status"`
	Verdict          string    `json:"verdict"`
	CompiledPlaybook string    `json:"compiled_playbook"`
	PreservedCount   int       `json:"preserved_count"`
	AddedCount       int       `json:"added_count"`
	UpdatedCount     int       `json:"updated_count"`
	Deltas           []Delta   `json:"deltas"`
	Bullets          []Bullet  `json:"bullets"`
	Signals          []string  `json:"signals"`
	CreatedAt        time.Time `json:"created_at"`
}

func DefaultConfig() Config {
	return Config{
		MaxBulletsPerSection: 12,
		MaxGenerated:         8,
		MinConfidence:        0.2,
		MaxPromptChars:       8000,
	}
}

func (c Config) Validate() error {
	if c.MaxBulletsPerSection < 1 || c.MaxBulletsPerSection > 200 {
		return fmt.Errorf("max_bullets_per_section must be 1..200")
	}
	if c.MaxGenerated < 0 || c.MaxGenerated > 64 {
		return fmt.Errorf("max_generated must be 0..64")
	}
	if c.MinConfidence < 0 || c.MinConfidence > 1 {
		return fmt.Errorf("min_confidence must be 0..1")
	}
	if c.MaxPromptChars < 200 || c.MaxPromptChars > 100000 {
		return fmt.Errorf("max_prompt_chars must be 200..100000")
	}
	return nil
}

func ValidSection(section string) bool {
	return section == SectionStrategy || section == SectionEvidence || section == SectionPitfall
}

func ValidSignal(signal string) bool {
	return signal == SignalHelpful || signal == SignalHarmful || signal == SignalNeutral
}

func Evolve(cfg Config, task string, playbook []Bullet, feedback []Feedback) (Report, error) {
	if err := cfg.Validate(); err != nil {
		return Report{}, err
	}
	if sanitize(task) == "" {
		return Report{}, fmt.Errorf("task is required")
	}
	cleanBullets, err := cleanBullets(playbook)
	if err != nil {
		return Report{}, err
	}
	cleanFeedback, err := cleanFeedback(feedback, cleanBullets)
	if err != nil {
		return Report{}, err
	}
	updated, deltas, updatedCount, err := reflect(cleanBullets, cleanFeedback)
	if err != nil {
		return Report{}, err
	}
	generated, addedCount := generate(cleanFeedback, cfg, len(deltas))
	all := append(updated, generated...)
	report := Report{
		Config:         cfg,
		Task:           sanitize(task),
		Status:         StatusShadow,
		Verdict:        VerdictPlaybook,
		PreservedCount: len(cleanBullets),
		AddedCount:     addedCount,
		UpdatedCount:   updatedCount,
		Deltas:         deltas,
		Bullets:        all,
		Signals: []string{
			fmt.Sprintf("feedback=%d", len(cleanFeedback)),
			fmt.Sprintf("preserved=%d", len(cleanBullets)),
			fmt.Sprintf("added=%d", addedCount),
			fmt.Sprintf("updated=%d", updatedCount),
		},
		CreatedAt: time.Now().UTC(),
	}
	if len(cleanFeedback) == 0 {
		report.Verdict = VerdictNoFeedback
		report.Signals = append(report.Signals, "no execution feedback supplied")
	}
	report.CompiledPlaybook = truncate(compile(task, all, cfg), cfg.MaxPromptChars)
	return report, nil
}

func cleanBullets(playbook []Bullet) ([]Bullet, error) {
	cleaned := make([]Bullet, 0, len(playbook))
	seen := make(map[string]bool, len(playbook))
	for _, item := range playbook {
		item.ID = sanitize(item.ID)
		item.Section = sanitize(item.Section)
		item.Text = sanitize(item.Text)
		item.Source = sanitize(item.Source)
		if item.ID == "" {
			return nil, fmt.Errorf("bullet has no id")
		}
		if seen[item.ID] {
			return nil, fmt.Errorf("duplicate bullet id %s", item.ID)
		}
		if !ValidSection(item.Section) {
			return nil, fmt.Errorf("bullet %s has unsupported section %s", item.ID, item.Section)
		}
		if item.Text == "" {
			return nil, fmt.Errorf("bullet %s has no text", item.ID)
		}
		if item.Confidence < 0 || item.Confidence > 1 {
			return nil, fmt.Errorf("bullet %s confidence must be 0..1", item.ID)
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = time.Now().UTC()
		}
		seen[item.ID] = true
		cleaned = append(cleaned, item)
	}
	return cleaned, nil
}

func cleanFeedback(feedback []Feedback, playbook []Bullet) ([]Feedback, error) {
	known := make(map[string]bool, len(playbook))
	for _, item := range playbook {
		known[item.ID] = true
	}
	cleaned := make([]Feedback, 0, len(feedback))
	seen := make(map[string]bool, len(feedback))
	for _, item := range feedback {
		item.ID = sanitize(item.ID)
		item.BulletID = sanitize(item.BulletID)
		item.Section = sanitize(item.Section)
		item.Signal = sanitize(item.Signal)
		item.Detail = sanitize(item.Detail)
		if item.ID == "" {
			return nil, fmt.Errorf("feedback has no id")
		}
		if seen[item.ID] {
			return nil, fmt.Errorf("duplicate feedback id %s", item.ID)
		}
		if !ValidSignal(item.Signal) {
			return nil, fmt.Errorf("feedback %s has unsupported signal %s", item.ID, item.Signal)
		}
		if item.Section != "" && !ValidSection(item.Section) {
			return nil, fmt.Errorf("feedback %s has unsupported section %s", item.ID, item.Section)
		}
		if item.Detail == "" {
			return nil, fmt.Errorf("feedback %s has no detail", item.ID)
		}
		if item.Score < 0 || item.Score > 1 {
			return nil, fmt.Errorf("feedback %s score must be 0..1", item.ID)
		}
		if item.BulletID != "" && !known[item.BulletID] {
			return nil, fmt.Errorf("feedback %s references unknown bullet %s", item.ID, item.BulletID)
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = time.Now().UTC()
		}
		seen[item.ID] = true
		cleaned = append(cleaned, item)
	}
	return cleaned, nil
}

func reflect(playbook []Bullet, feedback []Feedback) ([]Bullet, []Delta, int, error) {
	byID := make(map[string]*Bullet, len(playbook))
	for i := range playbook {
		byID[playbook[i].ID] = &playbook[i]
	}
	deltas := make([]Delta, 0)
	updatedCount := 0
	for _, item := range feedback {
		if item.BulletID == "" {
			continue
		}
		bullet, ok := byID[item.BulletID]
		if !ok {
			return nil, nil, 0, fmt.Errorf("feedback %s references unknown bullet %s", item.ID, item.BulletID)
		}
		reason := ""
		switch item.Signal {
		case SignalHelpful:
			bullet.Confidence = clamp(bullet.Confidence + 0.05*item.Score)
			bullet.Helpful++
			reason = fmt.Sprintf("helpful feedback %s increased confidence", item.ID)
		case SignalHarmful:
			bullet.Confidence = clamp(bullet.Confidence - 0.10*item.Score)
			bullet.Harmful++
			reason = fmt.Sprintf("harmful feedback %s decreased confidence", item.ID)
		case SignalNeutral:
			bullet.UseCount++
			reason = fmt.Sprintf("neutral feedback %s recorded a use", item.ID)
		}
		deltas = append(deltas, Delta{
			ID:       fmt.Sprintf("ace-delta-%s", item.ID),
			Action:   "updated",
			BulletID: item.BulletID,
			Section:  bullet.Section,
			Text:     bullet.Text,
			Reason:   reason,
		})
		updatedCount++
	}
	return playbook, deltas, updatedCount, nil
}

func generate(feedback []Feedback, cfg Config, deltaCount int) ([]Bullet, int) {
	generated := make([]Bullet, 0, cfg.MaxGenerated)
	added := 0
	for _, item := range feedback {
		if item.BulletID != "" || added >= cfg.MaxGenerated {
			continue
		}
		section := item.Section
		if section == "" {
			switch item.Signal {
			case SignalHarmful:
				section = SectionPitfall
			case SignalNeutral:
				section = SectionEvidence
			default:
				section = SectionStrategy
			}
		}
		id := fmt.Sprintf("ace-generated-%s", item.ID)
		text := fmt.Sprintf("Execution feedback (%s): %s", item.Signal, truncate(item.Detail, 600))
		generated = append(generated, Bullet{
			ID:         id,
			Section:    section,
			Text:       text,
			Source:     "execution-feedback",
			Confidence: clamp(0.5 + 0.3*item.Score),
			CreatedAt:  item.CreatedAt,
		})
		added++
	}
	return generated, added
}

func compile(task string, bullets []Bullet, cfg Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Evolving playbook for: %s\n", sanitize(task))
	for _, section := range []string{SectionStrategy, SectionEvidence, SectionPitfall} {
		fmt.Fprintf(&b, "\n[%s]\n", section)
		sectionBullets := make([]Bullet, 0)
		for _, item := range bullets {
			if item.Section == section && item.Confidence >= cfg.MinConfidence {
				sectionBullets = append(sectionBullets, item)
			}
		}
		sort.Slice(sectionBullets, func(i, j int) bool {
			if sectionBullets[i].Confidence != sectionBullets[j].Confidence {
				return sectionBullets[i].Confidence > sectionBullets[j].Confidence
			}
			return sectionBullets[i].ID < sectionBullets[j].ID
		})
		if len(sectionBullets) > cfg.MaxBulletsPerSection {
			sectionBullets = sectionBullets[:cfg.MaxBulletsPerSection]
		}
		for i, item := range sectionBullets {
			fmt.Fprintf(&b, "%d. %s (confidence %.2f)\n", i+1, item.Text, item.Confidence)
		}
	}
	b.WriteString("\nPreserve all stored bullets; this view is capped, not a destructive rewrite.")
	return b.String()
}

func sanitize(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func truncate(s string, max int) string {
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

func clamp(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
