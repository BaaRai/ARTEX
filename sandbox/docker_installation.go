package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
)

// LabelInstallation tells the containers and task networks of ARTEX
// installations on one Docker daemon apart (DockerBackend.installationID).
// Objects created before the label existed do not have it.
const LabelInstallation = "artex.installation"

var errOtherInstallation = errors.New("it belongs to another ARTEX installation on this Docker daemon (or to this one before its data directory moved: then remove it with docker)")

// installationID identifies this installation on its Docker daemon: a hash of
// the daemon-side paths of the task and audit directories. Two installations
// cannot share those, a restarted or updated runner finds the same ones, and a
// copy of the data directory gets another ID. It fails when the daemon does not
// say what the runner's own mounts are, since a guess could change the ID.
func (b *DockerBackend) installationID(ctx context.Context) (string, error) {
	if id := b.hostRoot(&b.installID); id != "" {
		return id, nil
	}
	mounts, err := b.inspectSelf(ctx)
	if err != nil {
		return "", fmt.Errorf("identify this installation: %w", err)
	}
	ws := daemonDir(mounts, b.hostRoot(&b.cfg.HostWorkspaceRoot), b.cfg.WorkspaceRoot)
	audit := daemonDir(mounts, b.hostRoot(&b.cfg.HostAuditRoot), b.cfg.AuditRoot)
	sum := sha256.Sum256([]byte(ws + "\x00" + audit))
	id := hex.EncodeToString(sum[:8])
	b.setHostRoot(&b.installID, id)
	return id, nil
}

// daemonDir returns the daemon-side path of root: the configured one, else what
// the innermost mount around root says. Without a mount the runner is not in a
// container and root is the path itself. Unlike resolveHostRoot it also accepts
// a volume and a mount of a parent directory, which name the data just as well.
func daemonDir(mounts []mountPair, configured, root string) string {
	if filepath.IsAbs(configured) && configured != root {
		return filepath.Clean(configured)
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	dir, dest := root, ""
	for _, m := range mounts {
		if m.Source == "" || len(m.Destination) <= len(dest) || !bindWithin(m.Destination, root) {
			continue
		}
		if rel, err := filepath.Rel(m.Destination, root); err == nil {
			dir, dest = filepath.Join(m.Source, m.Subpath, rel), m.Destination
		}
	}
	return dir
}

// ofOtherInstallation reports whether an object's labels name another
// installation. One without the label is not known to: it predates the label.
func (b *DockerBackend) ofOtherInstallation(ctx context.Context, labels map[string]string) (bool, error) {
	owner := labels[LabelInstallation]
	if owner == "" {
		return false, nil
	}
	id, err := b.installationID(ctx)
	return err == nil && owner != id, err
}

// removeContainerNamed removes the container that holds one of a task's fixed
// names, by its ID, if this installation created it. bind is the bind mount of
// the task's own directory that such a container has. Only a 404 proves that
// nothing holds the name: any other failed inspect is an error and removes
// nothing, since task IDs repeat between installations.
func (b *DockerBackend) removeContainerNamed(ctx context.Context, name, bind string) error {
	resp, err := b.dockerDo(ctx, http.MethodGet, "/containers/"+url.PathEscape(name)+"/json", nil)
	if err != nil {
		return fmt.Errorf("inspect container %s before removal: %w", name, err)
	}
	defer drainClose(resp)
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("inspect container %s before removal: HTTP %d", name, resp.StatusCode)
	}
	var info struct {
		ID         string `json:"Id"`
		Config     struct{ Labels map[string]string }
		HostConfig struct{ Binds []string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return fmt.Errorf("inspect container %s before removal: %w", name, err)
	}
	if info.ID == "" {
		return fmt.Errorf("inspect container %s before removal: the answer has no container ID", name)
	}
	if info.Config.Labels[LabelManagedBy] != ManagedByRunner {
		return fmt.Errorf("container %s: %w", name, errForeignNameHolder)
	}
	if info.Config.Labels[LabelInstallation] == "" {
		// From before the label: its bind mount names the installation.
		if !slices.Contains(info.HostConfig.Binds, bind) {
			return fmt.Errorf("container %s: %w", name, errOtherInstallation)
		}
	} else if other, err := b.ofOtherInstallation(ctx, info.Config.Labels); err != nil {
		return err
	} else if other {
		return fmt.Errorf("container %s: %w", name, errOtherInstallation)
	}
	return b.removeContainer(ctx, info.ID)
}

// removeTaskNetwork removes a task's network, given by name or ID, by its ID.
// A network that the runner did not create, or that another installation did,
// stays: the task has none then. As in removeContainerNamed, only a 404 proves
// that there is none, and any other failed inspect removes nothing.
func (b *DockerBackend) removeTaskNetwork(ctx context.Context, ref string) error {
	if ref == "" {
		return nil
	}
	resp, err := b.dockerDo(ctx, http.MethodGet, "/networks/"+url.PathEscape(ref), nil)
	if err != nil {
		return fmt.Errorf("inspect network %s before removal: %w", ref, err)
	}
	defer drainClose(resp)
	if resp.StatusCode == http.StatusNotFound {
		return nil
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("inspect network %s before removal: HTTP %d", ref, resp.StatusCode)
	}
	var info struct {
		ID     string `json:"Id"`
		Labels map[string]string
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return fmt.Errorf("inspect network %s before removal: %w", ref, err)
	}
	if info.ID == "" {
		return fmt.Errorf("inspect network %s before removal: the answer has no network ID", ref)
	}
	if info.Labels[LabelManagedBy] != ManagedByRunner {
		return nil
	}
	if other, err := b.ofOtherInstallation(ctx, info.Labels); err != nil || other {
		return err
	}
	return b.removeNetwork(ctx, info.ID)
}

// attributedTaskIDs lists the tracked tasks that are known to be this
// installation's, and the others. Those have an old worker, or nothing but
// objects that Recover found, without LabelInstallation, and could be another
// installation's. A task moves to the first list when it gets a new worker.
func (b *DockerBackend) attributedTaskIDs() (ids []string, others map[string]bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	others = map[string]bool{}
	for id, tc := range b.tasks {
		if tc.unattributed || tc.workerUnlabelled {
			others[id] = true
		} else {
			ids = append(ids, id)
		}
	}
	return ids, others
}
