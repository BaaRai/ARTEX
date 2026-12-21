package db

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
)

// MigrationOverlapFocus is the label scripts/check-migration-overlap.sh writes
// for the pull request under test. The script and this constant must stay
// the same string: a different label would make every collision look like
// somebody else's.
const MigrationOverlapFocus = "this pull request"

// migrationClaim is one new migration file introduced by a named change,
// such as this pull request or another open pull request.
type migrationClaim struct {
	label string
	name  string
}

// MigrationOverlap reports when two new migration files use one version.
// lines are "label<TAB>path". The base name must be NNNN_slug.sql, the same
// rule as migrationNameRE, and the path must start with db/migrations/.
// A file in a subdirectory is accepted; an invalid name is ignored. The same
// file listed twice under one label is one claim.
//
// focus limits the report to versions claimed by that label. Collisions that
// only involve other labels are not this change's problem. An empty focus
// reports every collision.
//
// Two open pull requests can each add 0043_something.sql and still pass the
// contiguous-version test on their own. Git merges the two filenames cleanly,
// and Open then refuses to start because the version is duplicated.
func MigrationOverlap(focus string, lines []string) error {
	byVersion := map[int][]migrationClaim{}
	seen := map[string]bool{}
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		label, file, ok := strings.Cut(line, "\t")
		if !ok || label == "" || file == "" {
			return fmt.Errorf("migration overlap line %q must be label and path separated by a tab", line)
		}
		file = strings.ReplaceAll(file, "\\", "/")
		name := path.Base(file)
		match := migrationNameRE.FindStringSubmatch(name)
		if !strings.HasPrefix(file, "db/migrations/") || match == nil {
			continue
		}
		version, err := strconv.Atoi(match[1])
		if err != nil {
			continue
		}
		key := label + "\t" + name
		if seen[key] {
			continue
		}
		seen[key] = true
		byVersion[version] = append(byVersion[version], migrationClaim{label: label, name: name})
	}

	versions := make([]int, 0, len(byVersion))
	for version, claims := range byVersion {
		if len(claims) < 2 || !focusClaims(focus, claims) {
			continue
		}
		versions = append(versions, version)
	}
	sort.Ints(versions)
	if len(versions) == 0 {
		return nil
	}

	var b strings.Builder
	for i, version := range versions {
		claims := byVersion[version]
		sort.Slice(claims, func(a, b int) bool {
			if claims[a].label != claims[b].label {
				return claims[a].label < claims[b].label
			}
			return claims[a].name < claims[b].name
		})
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "migration version %04d is used by", version)
		for _, claim := range claims {
			fmt.Fprintf(&b, " %s (%s)", claim.label, claim.name)
		}
	}
	return fmt.Errorf("%s", b.String())
}

func focusClaims(focus string, claims []migrationClaim) bool {
	if focus == "" {
		return true
	}
	for _, claim := range claims {
		if claim.label == focus {
			return true
		}
	}
	return false
}
