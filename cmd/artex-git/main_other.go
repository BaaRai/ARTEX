//go:build !unix

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "artex-git requires Unix")
	os.Exit(1)
}
