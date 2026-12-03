package budget

import (
	"errors"
	"fmt"
)

// PanicSummary describes a recovered panic value for a log line without printing its content: the
// type, plus the fixed message of this package's own errors. Any other value (a string, a foreign
// error) may hold prompt text or a query, so only its type is named.
func PanicSummary(r any) string {
	if r == nil {
		return "nil"
	}
	err, ok := r.(error)
	if ok {
		for _, own := range []error{ErrNegativeUsage, ErrUsed} {
			if errors.Is(err, own) {
				return fmt.Sprintf("%T: %s", r, own.Error())
			}
		}
	}
	return fmt.Sprintf("%T", r)
}
