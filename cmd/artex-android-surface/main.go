// Command artex-android-surface extracts a deterministic static surface from an
// Android application package for ARTEX workers. It reads only the APK file
// given on the command line and writes a versioned JSON document to stdout or
// the path given with -o. It never executes code from the package and makes no
// network connections; it runs inside the sandboxed worker like any other
// offline helper.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Rhodawk-AI/platform/android"
)

func main() {
	out := flag.String("o", "", "write the JSON document to this file instead of stdout")
	pretty := flag.Bool("pretty", true, "indent the JSON output")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [-o out.json] [-pretty=false] <app.apk>\n", os.Args[0])
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	surface, err := android.ParseAPK(flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-android-surface:", err)
		os.Exit(1)
	}
	var raw []byte
	if *pretty {
		raw, err = json.MarshalIndent(surface, "", "  ")
	} else {
		raw, err = json.Marshal(surface)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-android-surface: encode:", err)
		os.Exit(1)
	}
	raw = append(raw, '\n')
	if *out != "" {
		if err := os.WriteFile(*out, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "artex-android-surface: write:", err)
			os.Exit(1)
		}
		return
	}
	if _, err := os.Stdout.Write(raw); err != nil {
		fmt.Fprintln(os.Stderr, "artex-android-surface: write:", err)
		os.Exit(1)
	}
}
