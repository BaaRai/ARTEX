package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"
)

// The Kubernetes backend keeps its scale history, totals and cold-start samples
// in KubeConfig.StateDir/scaling.json so a runner restart (upgrade, eviction,
// node drain) does not wipe them. Only this bookkeeping is persisted: which
// tasks exist and whether they have pods is always rebuilt from the cluster by
// Recover. The file is written atomically (temp file, fsync, rename), at most
// once per kubeStateDebounce, and is bounded by the in-memory caps.
const (
	kubeStateFileName = "scaling.json"
	kubeStateVersion  = 1
	// kubeStateMaxBytes is far above what the caps can produce; a larger file
	// is treated as corrupt rather than read into memory.
	kubeStateMaxBytes = 1 << 20
)

// kubeStateDebounce delays a save after an event so a burst costs one write.
// A variable so tests can shorten it.
var kubeStateDebounce = 2 * time.Second

// kubeStateFile is the on-disk schema. Version is bumped on any incompatible
// change; a file with another version is ignored (logged), never misread.
type kubeStateFile struct {
	Version      int          `json:"version"`
	SavedAt      string       `json:"saved_at"`
	Totals       ScaleTotals  `json:"totals"`
	Events       []ScaleEvent `json:"events"`
	ColdStartsMS []int64      `json:"cold_starts_ms"`
}

func (b *KubernetesBackend) statePath() string {
	return filepath.Join(b.cfg.StateDir, kubeStateFileName)
}

// loadState reads the state file at construction. A missing file starts empty;
// an unreadable, oversized, corrupt or other-version file is logged and the
// backend starts empty (the next save replaces it).
func (b *KubernetesBackend) loadState() {
	if b.cfg.StateDir == "" {
		b.totals.Since = b.now().UTC().Format(time.RFC3339)
		return
	}
	st, err := readKubeState(b.statePath())
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("[runner] scaling state %s ignored, starting with empty history: %v", b.statePath(), err)
		}
		b.totals = ScaleTotals{Since: b.now().UTC().Format(time.RFC3339)}
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events, b.coldStarts, b.totals = st.Events, st.ColdStartsMS, st.Totals
	if b.totals.Since == "" {
		b.totals.Since = b.now().UTC().Format(time.RFC3339)
	}
	log.Printf("[runner] scaling state loaded from %s: %d events, %d cold starts", b.statePath(), len(b.events), len(b.coldStarts))
}

// readKubeState reads and sanitises a state file: entries that could not have
// been written by the runner are dropped and the history is cut to the caps.
func readKubeState(path string) (*kubeStateFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, kubeStateMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > kubeStateMaxBytes {
		return nil, fmt.Errorf("larger than %d bytes", kubeStateMaxBytes)
	}
	var st kubeStateFile
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("corrupt: %w", err)
	}
	if st.Version != kubeStateVersion {
		return nil, fmt.Errorf("schema version %d, this runner reads %d", st.Version, kubeStateVersion)
	}
	events := make([]ScaleEvent, 0, len(st.Events))
	for _, ev := range st.Events {
		if _, err := time.Parse(time.RFC3339Nano, ev.Time); err != nil || ValidateTaskID(ev.TaskID) != nil {
			continue
		}
		switch ev.Kind {
		case ScaleKindUp, ScaleKindDown, ScaleKindUpFailed:
		default:
			continue
		}
		if len(ev.Reason) > 32 || ev.DurationMS < 0 || ev.QueueMS < 0 {
			continue
		}
		if len(ev.Error) > kubeEventErrMax+8 {
			ev.Error = ev.Error[:kubeEventErrMax]
		}
		events = append(events, ev)
	}
	if len(events) > kubeScaleEventCap {
		events = events[len(events)-kubeScaleEventCap:]
	}
	cold := make([]int64, 0, len(st.ColdStartsMS))
	for _, v := range st.ColdStartsMS {
		if v >= 0 {
			cold = append(cold, v)
		}
	}
	if len(cold) > kubeColdStartCap {
		cold = cold[len(cold)-kubeColdStartCap:]
	}
	st.Events, st.ColdStartsMS = events, cold
	if st.Totals.ScaleUps < 0 || st.Totals.ScaleDowns < 0 || st.Totals.ScaleUpFailures < 0 {
		st.Totals = ScaleTotals{}
	}
	if _, err := time.Parse(time.RFC3339, st.Totals.Since); err != nil {
		st.Totals.Since = ""
	}
	return &st, nil
}

// markStateDirtyLocked schedules a debounced save. The caller holds b.mu.
func (b *KubernetesBackend) markStateDirtyLocked() {
	if b.cfg.StateDir == "" || b.saveTimer != nil {
		return
	}
	b.saveTimer = time.AfterFunc(kubeStateDebounce, func() {
		if err := b.FlushState(); err != nil {
			log.Printf("[runner] save scaling state: %v", err)
		}
	})
}

// FlushState writes the state file now (the runner calls it on shutdown). It
// is a no-op without a state directory.
func (b *KubernetesBackend) FlushState() error {
	if b.cfg.StateDir == "" {
		return nil
	}
	// saveMu before mu: the snapshot written last is always the newest.
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.Lock()
	if b.saveTimer != nil {
		b.saveTimer.Stop()
		b.saveTimer = nil
	}
	st := kubeStateFile{
		Version:      kubeStateVersion,
		SavedAt:      b.now().UTC().Format(time.RFC3339Nano),
		Totals:       b.totals,
		Events:       append([]ScaleEvent{}, b.events...),
		ColdStartsMS: append([]int64{}, b.coldStarts...),
	}
	b.mu.Unlock()
	b.hook("state-snapshot", "")
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(b.statePath(), raw)
}

// writeFileAtomic replaces path with data so a reader (or a crash) sees either
// the old or the new content, never a partial file.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
