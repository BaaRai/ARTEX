package db

import (
	"strings"
	"testing"
)

// port and status_code are INTEGER columns, so a value outside 32 bits must be
// rejected while the DSL is compiled, not by the database when the query runs.
func TestValidateDSLRejectsNumericValuesOutsideInt32(t *testing.T) {
	for _, field := range []string{"port", "status_code", "status"} {
		for _, op := range []string{"=", "==", "!=", ">", ">=", "<", "<="} {
			for _, value := range []string{"2147483647", "-2147483648"} {
				dsl := field + op + value
				if err := ValidateDSL(dsl); err != nil {
					t.Errorf("%s: %v, want it accepted", dsl, err)
				}
			}
			for _, value := range []string{"2147483648", "-2147483649", "99999999999999999999"} {
				dsl := field + op + value
				want := "field " + field + " value out of range: " + value
				if err := ValidateDSL(dsl); err == nil || !strings.HasPrefix(err.Error(), want) {
					t.Errorf("%s: got %v, want %q", dsl, err, want)
				}
			}
		}
	}
}
