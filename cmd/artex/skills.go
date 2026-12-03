package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/mkilijanek/artex/config"
	"github.com/mkilijanek/artex/skillsync"
)

// skillsDistDir is the directory with the skills shipped in this image or archive:
// ARTEX_SKILLS_DIST, else skills.dist next to the binary.
func skillsDistDir() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_SKILLS_DIST")); v != "" {
		return v
	}
	return filepath.Join(config.BaseDir(), "skills.dist")
}

// skillsSyncOff reports whether ARTEX_SKILLS_SYNC switches the start-up sync off.
func skillsSyncOff() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_SKILLS_SYNC"))) {
	case "off", "0", "false", "no":
		return true
	}
	return false
}

// syncSkillsAtStart runs the sync before skills are loaded. A failure is logged and never stops the
// server: the live directory is then used as it is.
func syncSkillsAtStart(live string) {
	if skillsSyncOff() {
		log.Printf("[skills-sync] off (ARTEX_SKILLS_SYNC=off)")
		return
	}
	dist := skillsDistDir()
	if fi, err := os.Stat(dist); err != nil || !fi.IsDir() {
		log.Printf("[skills-sync] no shipped skills at %s: skipped (a source checkout or release archive has none)", dist)
		return
	}
	if a, err := os.Stat(live); err == nil {
		if b, err := os.Stat(dist); err == nil && os.SameFile(a, b) {
			return
		}
	}
	rep, err := skillsync.Run(skillsync.Options{Live: live, Dist: dist, Version: version})
	if rep != nil {
		log.Printf("[skills-sync] %s", rep.Summary())
	}
	if err != nil {
		log.Printf("[skills-sync] not completed: %v (skills are used as they are)", err)
	}
}

// runSkillsCommand handles `artex skills <subcommand>`. It returns the exit code.
func runSkillsCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "sync" {
		fmt.Fprintln(stderr, "usage: artex skills sync [--dry-run] [--skills-dir DIR] [--dist DIR]")
		return 2
	}
	fs := flag.NewFlagSet("skills sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dry := fs.Bool("dry-run", false, "print what would change, write nothing")
	live := fs.String("skills-dir", "", "live skills directory (default: ARTEX_SKILL_DIR, config skill_dir, or skills next to the binary)")
	dist := fs.String("dist", "", "shipped skills directory (default: ARTEX_SKILLS_DIST or skills.dist next to the binary)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "artex skills sync: unexpected arguments")
		return 2
	}
	if *live == "" {
		d, err := config.SkillDir()
		if err != nil {
			fmt.Fprintln(stderr, "artex skills sync:", err)
			return 1
		}
		*live = d
	}
	if *dist == "" {
		*dist = skillsDistDir()
	}
	if err := runSkillsSync(*live, *dist, *dry, stdout); err != nil {
		fmt.Fprintln(stderr, "artex skills sync:", err)
		return 1
	}
	return 0
}

func runSkillsSync(live, dist string, dry bool, stdout io.Writer) error {
	if _, err := os.Stat(dist); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("no shipped skills directory at %s (set --dist or ARTEX_SKILLS_DIST)", dist)
	}
	rep, err := skillsync.Run(skillsync.Options{Live: live, Dist: dist, Version: version, DryRun: dry})
	if rep != nil {
		fmt.Fprintln(stdout, rep.Summary())
	}
	if err != nil {
		return err
	}
	if len(rep.Errors) > 0 {
		return fmt.Errorf("%d skill(s) failed", len(rep.Errors))
	}
	return nil
}
