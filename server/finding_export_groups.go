package server

import (
	"cmp"
	"errors"
	"net/url"
	"slices"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

type findingExportGroup struct {
	Asset    *FindingAssetDTO `json:"asset"`
	Count    int              `json:"count"`
	Findings []FindingDTO     `json:"findings"`
	indexes  []int
}

func findingExportGrouping(q url.Values) (string, error) {
	switch q.Get("group_by") {
	case "", "none":
		return "", nil
	case "asset":
		return "asset", nil
	default:
		return "", errors.New("group_by must be asset or none")
	}
}

func groupFindingExports(findings []FindingDTO) []findingExportGroup {
	groups := []findingExportGroup{}
	byID := map[string]int{}
	for index, finding := range findings {
		assets := finding.Assets
		if len(assets) == 0 {
			assets = []FindingAssetDTO{{}}
		}
		seen := map[string]bool{}
		for _, asset := range assets {
			if seen[asset.ID] {
				continue
			}
			seen[asset.ID] = true
			groupIndex, ok := byID[asset.ID]
			if !ok {
				group := findingExportGroup{}
				if asset.ID != "" {
					group.Asset = &asset
				}
				groupIndex = len(groups)
				byID[asset.ID] = groupIndex
				groups = append(groups, group)
			}
			group := &groups[groupIndex]
			group.Findings = append(group.Findings, finding)
			group.indexes = append(group.indexes, index)
			group.Count++
		}
	}
	slices.SortFunc(groups, func(a, b findingExportGroup) int {
		if a.Asset == nil {
			if b.Asset == nil {
				return 0
			}
			return 1
		}
		if b.Asset == nil {
			return -1
		}
		if order := cmp.Compare(a.Asset.Type, b.Asset.Type); order != 0 {
			return order
		}
		if order := cmp.Compare(a.Asset.Label, b.Asset.Label); order != 0 {
			return order
		}
		return cmp.Compare(a.Asset.ID, b.Asset.ID)
	})
	return groups
}

func findingExportReportGroups(groups []findingExportGroup, findings []*db.DBFinding) []report.FindingAssetGroup {
	out := make([]report.FindingAssetGroup, 0, len(groups))
	for _, group := range groups {
		item := report.FindingAssetGroup{Label: "Unassigned"}
		if group.Asset != nil {
			item.ID, item.Type, item.Label = group.Asset.ID, group.Asset.Type, group.Asset.Label
		}
		for _, index := range group.indexes {
			item.Findings = append(item.Findings, findings[index])
		}
		out = append(out, item)
	}
	return out
}
