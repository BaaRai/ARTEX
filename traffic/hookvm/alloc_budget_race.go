//go:build race

package hookvm

// raceAllocAllowance scales the ABSOLUTE allocation ceiling used by the memory-budget
// tests. Measured on 2026-12-07 during the repo audit: the very same hook run reports
// 71–72 MiB of TotalAlloc under -race and ≤16 MiB without it, because the instrumented
// runtime charges its own bookkeeping to the counter. The property under test is
// "the limit stops the run before the result is built" — that property does not move
// with the tool, so the ceiling does. 8× covers the measured 4.5× with margin.
const raceAllocAllowance = 8
