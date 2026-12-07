//go:build !race

package hookvm

// raceAllocAllowance is 1 outside the race detector: see alloc_budget_race.go for the
// measurement that made it a named constant instead of a magic number in the test.
const raceAllocAllowance = 1
