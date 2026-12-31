package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Web Shell Manager and C2 Manager store. See migrations/0046_webshell_c2.sql.
//
// web_shells / web_shell_commands hold every web shell the operator or a task
// worker deployed: the exact payload source, where it landed and the command
// history against it. c2_implants / c2_jobs / c2_events hold the implant
// builds, the queued commands and the checkin/result activity feed.

var (
	ErrShellInvalid  = errors.New("invalid web shell")
	ErrShellNotFound = errors.New("web shell not found")
	ErrImplantInvalid  = errors.New("invalid implant")
	ErrImplantNotFound = errors.New("implant not found")
	ErrJobNotFound     = errors.New("c2 job not found")
)

// Limits.
const (
	MaxShellNameRunes      = 200
	MaxShellPayloadBytes   = 256 << 10 // a web shell is a few KB; anything bigger is not one
	MaxShellKeyRunes       = 128
	MaxImplantNameRunes    = 200
	MaxImplantCallbackLen  = 2048
	MaxC2CommandRunes      = 8000
	MaxC2OutputBytes       = 2 << 20 // base64 output of one job, capped before insert
	MaxC2EventsPerImplant  = 500
)

// Web shell statuses.
const (
	ShellStatusDeployed = "deployed"
	ShellStatusStaged   = "staged" // generated/kept on file, not on a target
	ShellStatusDead     = "dead"   // operator marked it removed or no longer working
)

// Implant build/checkin statuses.
const (
	ImplantBuildPending = "pending"
	ImplantBuildOK      = "ok"
	ImplantBuildError   = "error"
	ImplantStatusBuilt  = "built"
	ImplantStatusOnline = "online" // checked in at least once
	ImplantStatusStale  = "stale"  // no checkin within 3x sleep
)

// C2 job states.
const (
	JobQueued = "queued"
	JobSent   = "sent"
	JobDone   = "done"
	JobError  = "error"
)

// WebShell is one deployed (or staged) web shell.
type WebShell struct {
	ID            int64      `json:"id"`
	TaskID        *int64     `json:"task_id,omitempty"`
	Name          string     `json:"name"`
	Kind          string     `json:"kind"`   // php, jsp, aspx, ...
	Filename      string     `json:"filename"`
	Localization  string     `json:"localization"` // path on the target it was uploaded to
	ShellKey      string     `json:"shell_key"`
	URL           string     `json:"url"` // addressable URL once known
	FilePath      string     `json:"file_path"` // path on this server (data dir), empty when payload-only
	Payload       string     `json:"-"` // exact source; /api/webshells/{id}/payload returns it
	PayloadSHA256 string     `json:"payload_sha256"`
	PayloadBytes  int64      `json:"payload_bytes"`
	Owner         string     `json:"owner"` // operator | agent
	Status        string     `json:"status"` // deployed | staged | dead
	CommandCount  int64      `json:"command_count"`
	LastCommandAt *time.Time `json:"last_command_at,omitempty"`
	LastVerifiedAt *time.Time `json:"last_verified_at,omitempty"`
	LastVerifyOK  *bool      `json:"last_verify_ok,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// ShellCommand is one executed web shell command with its output.
type ShellCommand struct {
	ID         int64     `json:"id"`
	ShellID    int64     `json:"shell_id"`
	Command    string    `json:"command"`
	Output     string    `json:"output"`
	HTTPStatus int       `json:"http_status"`
	ElapsedMs  int64     `json:"elapsed_ms"`
	Error      string    `json:"error"`
	CreatedAt  time.Time `json:"created_at"`
}

// C2Implant is one implant build (and, once it checks in, its beacon record).
type C2Implant struct {
	ID             int64      `json:"id"`
	TaskID         *int64     `json:"task_id,omitempty"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`   // elf, pe, dll, deb, msi, ps1, vbs, jar, js, apk, sh, raw, macho
	OS             string     `json:"os"`
	Arch           string     `json:"arch"`
	CallbackURL    string     `json:"callback_url"`
	ImplantID      string     `json:"implant_id"` // id the beacon sends
	ImplantKey     string     `json:"implant_key"`
	SleepSeconds   int        `json:"sleep_seconds"`
	Filename       string     `json:"filename"`
	ArtifactPath   string     `json:"artifact_path"` // path under this server's data dir, empty when script-only
	ArtifactSHA256 string     `json:"artifact_sha256"`
	ArtifactBytes  int64      `json:"artifact_bytes"`
	BuildCommand   string     `json:"build_command"`
	BuildLog       string     `json:"build_log"`
	BuildStatus    string     `json:"build_status"` // pending | ok | error
	Hostname       string     `json:"hostname"`
	Username       string     `json:"username"`
	RemoteOS       string     `json:"remote_os"`
	RemoteArch     string     `json:"remote_arch"`
	Context        string     `json:"context"` // raw checkin ctx string
	RemoteIP       string     `json:"remote_ip"`
	Status         string     `json:"status"` // built | online | stale | dead
	Owner          string     `json:"owner"`
	JitterSeconds  int        `json:"jitter_seconds"`
	UserAgent      string     `json:"user_agent"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	FallbackURL    string     `json:"fallback_url,omitempty"`
	LastCheckinAt  *time.Time `json:"last_checkin_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// C2Job is one queued job for an implant. kind exec is a shell command;
// get_file/put_file carry a path (and base64 data for put_file); sleep
// changes the beacon interval; die stops the beacon.
type C2Job struct {
	ID        int64      `json:"id"`
	ImplantID int64      `json:"implant_id"`
	Kind      string     `json:"kind"`
	Command   string     `json:"command"`
	Path      string     `json:"path,omitempty"`
	State     string     `json:"state"` // queued | sent | done | error
	Output    string     `json:"output"` // base64 in transit; stored decoded text
	Error     string     `json:"error"`
	CreatedAt time.Time  `json:"created_at"`
	SentAt    *time.Time `json:"sent_at,omitempty"`
	DoneAt    *time.Time `json:"done_at,omitempty"`
}

// C2Event is one activity feed row (checkin, result, build, operator action).
type C2Event struct {
	ID        int64     `json:"id"`
	ImplantID *int64    `json:"implant_id,omitempty"`
	Kind      string    `json:"kind"` // checkin | result | build | delete | note
	Summary   string    `json:"summary"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

const shellCols = `s.id, s.task_id, s.name, s.kind, s.filename, s.localization, s.shell_key, s.url, s.file_path,
s.payload, s.payload_sha256, s.payload_bytes, s.owner, s.status, s.created_at, s.updated_at,
s.last_verified_at, s.last_verify_ok`
const shellFrom = ` FROM web_shells s LEFT JOIN (
    SELECT shell_id, count(*) AS n, max(created_at) AS last_at FROM web_shell_commands GROUP BY shell_id
) c ON c.shell_id = s.id`

func scanWebShell(row interface{ Scan(...any) error }) (WebShell, error) {
	var s WebShell
	err := row.Scan(&s.ID, &s.TaskID, &s.Name, &s.Kind, &s.Filename, &s.Localization, &s.ShellKey, &s.URL,
		&s.FilePath, &s.Payload, &s.PayloadSHA256, &s.PayloadBytes, &s.Owner, &s.Status,
		&s.CreatedAt, &s.UpdatedAt, &s.LastVerifiedAt, &s.LastVerifyOK)
	if err != nil {
		return s, err
	}
	return s, nil
}

func (d *DB) shellWithCounts(row interface{ Scan(...any) error }) (*WebShell, error) {
	var s WebShell
	var last sql.NullTime
	err := row.Scan(&s.ID, &s.TaskID, &s.Name, &s.Kind, &s.Filename, &s.Localization, &s.ShellKey, &s.URL,
		&s.FilePath, &s.Payload, &s.PayloadSHA256, &s.PayloadBytes, &s.Owner, &s.Status,
		&s.CommandCount, &last, &s.CreatedAt, &s.UpdatedAt, &s.LastVerifiedAt, &s.LastVerifyOK)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if last.Valid {
		t := last.Time
		s.LastCommandAt = &t
	}
	return &s, nil
}

// ShellInput creates a web shell row.
type ShellInput struct {
	TaskID       *int64
	Name         string
	Kind         string
	Filename     string
	Localization string
	ShellKey     string
	URL          string
	FilePath     string
	Payload      string
	Owner        string
	Status       string
}

func shellText(field, s string, max int, required bool) (string, error) {
	s = strings.TrimSpace(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), ""))
	switch {
	case s == "" && required:
		return "", fmt.Errorf("%w: %s is required", ErrShellInvalid, field)
	case utf8.RuneCountInString(s) > max:
		return "", fmt.Errorf("%w: %s exceeds %d characters", ErrShellInvalid, field, max)
	}
	return s, nil
}

func validShellStatus(s string) bool {
	return s == ShellStatusDeployed || s == ShellStatusStaged || s == ShellStatusDead
}

// CreateWebShell validates and inserts a web shell.
func (d *DB) CreateWebShell(in ShellInput) (*WebShell, error) {
	name, err := shellText("name", in.Name, MaxShellNameRunes, false)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = in.Filename
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = "php"
	}
	payload := in.Payload
	if int64(len(payload)) > MaxShellPayloadBytes {
		return nil, fmt.Errorf("%w: payload exceeds %d bytes", ErrShellInvalid, MaxShellPayloadBytes)
	}
	key, err := shellText("shell key", in.ShellKey, MaxShellKeyRunes, false)
	if err != nil {
		return nil, err
	}
	loc, err := shellText("localization", in.Localization, 1024, false)
	if err != nil {
		return nil, err
	}
	u, err := shellText("url", in.URL, 2048, false)
	if err != nil {
		return nil, err
	}
	if u != "" && !strings.Contains(u, "://") && !strings.HasPrefix(u, "/") {
		return nil, fmt.Errorf("%w: url must be absolute or path-absolute", ErrShellInvalid)
	}
	status := in.Status
	if status == "" {
		status = ShellStatusDeployed
	}
	if !validShellStatus(status) {
		return nil, fmt.Errorf("%w: unknown status %q", ErrShellInvalid, status)
	}
	owner := in.Owner
	if owner == "" {
		owner = "operator"
	}
	sum := sha256.Sum256([]byte(payload))
	var id int64
	err = d.QueryRow(`INSERT INTO web_shells(task_id, name, kind, filename, localization, shell_key, url, file_path,
payload, payload_sha256, payload_bytes, owner, status)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
		in.TaskID, name, kind, in.Filename, loc, key, u, in.FilePath,
		payload, hex.EncodeToString(sum[:]), int64(len(payload)), owner, status).Scan(&id)
	if err != nil {
		return nil, err
	}
	return d.GetWebShell(id)
}

// UpdateWebShell patches the mutable fields (url, localization, status, name).
func (d *DB) UpdateWebShell(id int64, name, localization, url, status *string) (*WebShell, error) {
	cur, err := d.GetWebShell(id)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, ErrShellNotFound
	}
	pick := func(v *string, old string) string {
		if v == nil || strings.TrimSpace(*v) == "" {
			return old
		}
		return strings.TrimSpace(*v)
	}
	n := pick(name, cur.Name)
	l := pick(localization, cur.Localization)
	u := pick(url, cur.URL)
	st := pick(status, cur.Status)
	if !validShellStatus(st) {
		return nil, fmt.Errorf("%w: unknown status %q", ErrShellInvalid, st)
	}
	_, err = d.Exec(`UPDATE web_shells SET name=$2, localization=$3, url=$4, status=$5 WHERE id=$1`,
		id, n, l, u, st)
	if err != nil {
		return nil, err
	}
	return d.GetWebShell(id)
}

// ListWebShells returns every shell, newest first.
func (d *DB) ListWebShells() ([]*WebShell, error) {
	rows, err := d.Query(`SELECT ` + shellCols + `, coalesce(c.n,0), c.last_at` + shellFrom + ` ORDER BY s.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*WebShell{}
	for rows.Next() {
		s, err := d.shellWithCounts(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListWebShellsByTask returns the shells of one task.
func (d *DB) ListWebShellsByTask(taskID int64) ([]*WebShell, error) {
	rows, err := d.Query(`SELECT `+shellCols+`, coalesce(c.n,0), c.last_at`+shellFrom+` WHERE s.task_id=$1 ORDER BY s.id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*WebShell{}
	for rows.Next() {
		s, err := d.shellWithCounts(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetWebShell returns nil when id does not exist.
func (d *DB) GetWebShell(id int64) (*WebShell, error) {
	s, err := d.shellWithCounts(d.QueryRow(`SELECT `+shellCols+`, coalesce(c.n,0), c.last_at`+shellFrom+` WHERE s.id=$1`, id))
	if err != nil {
		return nil, err
	}
	return s, nil
}

// DeleteWebShell removes a shell row; the caller removes the file.
func (d *DB) DeleteWebShell(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM web_shells WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// AddShellCommand records one executed command against a shell.
func (d *DB) AddShellCommand(shellID int64, command, output string, httpStatus int, elapsedMs int64, errMsg string) (*ShellCommand, error) {
	command, err := shellText("command", command, MaxC2CommandRunes, true)
	if err != nil {
		return nil, err
	}
	if len(output) > MaxC2OutputBytes {
		output = output[:MaxC2OutputBytes] + "\n…output truncated"
	}
	var c ShellCommand
	err = d.QueryRow(`INSERT INTO web_shell_commands(shell_id, command, output, http_status, elapsed_ms, error)
VALUES ($1,$2,$3,$4,$5,$6)
RETURNING id, shell_id, command, output, http_status, elapsed_ms, error, created_at`,
		shellID, command, output, httpStatus, elapsedMs, strings.ToValidUTF8(errMsg, "")).
		Scan(&c.ID, &c.ShellID, &c.Command, &c.Output, &c.HTTPStatus, &c.ElapsedMs, &c.Error, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ListShellCommands returns the newest commands of one shell.
func (d *DB) ListShellCommands(shellID int64, limit int) ([]*ShellCommand, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, shell_id, command, output, http_status, elapsed_ms, error, created_at
FROM web_shell_commands WHERE shell_id=$1 ORDER BY id DESC LIMIT $2`, shellID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ShellCommand{}
	for rows.Next() {
		var c ShellCommand
		if err := c.scan(rows); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

func (c *ShellCommand) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&c.ID, &c.ShellID, &c.Command, &c.Output, &c.HTTPStatus, &c.ElapsedMs, &c.Error, &c.CreatedAt)
}

// ---------------------------------------------------------------------------
// C2 implants
// ---------------------------------------------------------------------------

const implantCols = `i.id, i.task_id, i.name, i.kind, i.os, i.arch, i.callback_url, i.implant_id, i.implant_key,
i.sleep_seconds, i.filename, i.artifact_path, i.artifact_sha256, i.artifact_bytes, i.build_command, i.build_log,
i.build_status, i.hostname, i.username, i.remote_os, i.remote_arch, i.context, i.remote_ip, i.status, i.owner,
i.last_checkin_at, i.created_at, i.updated_at, i.jitter_seconds, i.user_agent, i.expires_at, i.fallback_url`

func scanC2Implant(row interface{ Scan(...any) error }) (*C2Implant, error) {
	var i C2Implant
	err := row.Scan(&i.ID, &i.TaskID, &i.Name, &i.Kind, &i.OS, &i.Arch, &i.CallbackURL, &i.ImplantID, &i.ImplantKey,
		&i.SleepSeconds, &i.Filename, &i.ArtifactPath, &i.ArtifactSHA256, &i.ArtifactBytes, &i.BuildCommand, &i.BuildLog,
		&i.BuildStatus, &i.Hostname, &i.Username, &i.RemoteOS, &i.RemoteArch, &i.Context, &i.RemoteIP, &i.Status, &i.Owner,
		&i.LastCheckinAt, &i.CreatedAt, &i.UpdatedAt, &i.JitterSeconds, &i.UserAgent, &i.ExpiresAt, &i.FallbackURL)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &i, nil
}

// ImplantInput creates an implant row.
type ImplantInput struct {
	TaskID      *int64
	Name        string
	Kind        string
	OS          string
	Arch        string
	CallbackURL string
	ImplantID   string
	ImplantKey  string
	SleepSecond int
	Filename    string
	Owner       string
	FallbackURL string
}

func validImplantKind(k string) bool {
	switch k {
	case "elf", "pe", "dll", "macho", "deb", "msi", "ps1", "vbs", "jar", "js", "apk", "sh", "raw":
		return true
	}
	return false
}

// CreateC2Implant validates and inserts an implant record.
func (d *DB) CreateC2Implant(in ImplantInput) (*C2Implant, error) {
	name, err := shellText("name", in.Name, MaxImplantNameRunes, false)
	if err != nil {
		return nil, err
	}
	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if !validImplantKind(kind) {
		return nil, fmt.Errorf("%w: unsupported kind %q", ErrImplantInvalid, kind)
	}
	cb := strings.TrimSpace(in.CallbackURL)
	if len(cb) > MaxImplantCallbackLen {
		return nil, fmt.Errorf("%w: callback url too long", ErrImplantInvalid)
	}
	if cb != "" && !strings.Contains(cb, "://") {
		return nil, fmt.Errorf("%w: callback url must be absolute", ErrImplantInvalid)
	}
	sleep := in.SleepSecond
	if sleep <= 0 {
		sleep = 60
	}
	owner := in.Owner
	if owner == "" {
		owner = "operator"
	}
	var id int64
	err = d.QueryRow(`INSERT INTO c2_implants(task_id, name, kind, os, arch, callback_url, fallback_url, implant_id, implant_key,
sleep_seconds, filename, build_status, status, owner)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'pending','built',$12) RETURNING id`,
		in.TaskID, name, kind, in.OS, in.Arch, cb, in.FallbackURL, in.ImplantID, in.ImplantKey, sleep, in.Filename, owner).Scan(&id)
	if err != nil {
		return nil, err
	}
	return d.GetC2Implant(id)
}

// GetC2Implant returns nil when id does not exist.
func (d *DB) GetC2Implant(id int64) (*C2Implant, error) {
	return scanC2Implant(d.QueryRow(`SELECT `+implantCols+` FROM c2_implants i WHERE i.id=$1`, id))
}

// GetC2ImplantByBeaconID finds an implant by the id its beacon sends; nil when absent.
func (d *DB) GetC2ImplantByBeaconID(implantID string) (*C2Implant, error) {
	if strings.TrimSpace(implantID) == "" {
		return nil, nil
	}
	return scanC2Implant(d.QueryRow(`SELECT `+implantCols+` FROM c2_implants i WHERE i.implant_id=$1 LIMIT 1`, implantID))
}

// ListC2Implants returns every implant, newest first.
func (d *DB) ListC2Implants() ([]*C2Implant, error) {
	return d.listC2Implants(``, nil)
}

// ListC2ImplantsByTask returns the implants of one task.
func (d *DB) ListC2ImplantsByTask(taskID int64) ([]*C2Implant, error) {
	return d.listC2Implants(` WHERE i.task_id=$1`, taskID)
}

func (d *DB) listC2Implants(where string, arg any) ([]*C2Implant, error) {
	var rows *sql.Rows
	var err error
	if arg == nil {
		rows, err = d.Query(`SELECT ` + implantCols + ` FROM c2_implants i ORDER BY i.id DESC`)
	} else {
		rows, err = d.Query(`SELECT `+implantCols+` FROM c2_implants i`+where+` ORDER BY i.id DESC`, arg)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*C2Implant{}
	for rows.Next() {
		i, err := scanC2Implant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// UpdateC2ImplantBuild records a finished build.
func (d *DB) UpdateC2ImplantBuild(id int64, filename, artifactPath string, artifactBytes int64, sha256, command, log, status string) error {
	_, err := d.Exec(`UPDATE c2_implants SET filename=$2, artifact_path=$3, artifact_bytes=$4, artifact_sha256=$5,
build_command=$6, build_log=$7, build_status=$8 WHERE id=$1`,
		id, filename, artifactPath, artifactBytes, sha256, command, log, status)
	return err
}

// TouchC2ImplantCheckin records a beacon checkin (context parts already parsed).
func (d *DB) TouchC2ImplantCheckin(beaconID, host, userName, osName, arch, ctx, remoteIP string, sleep int) (*C2Implant, error) {
	impl, err := d.GetC2ImplantByBeaconID(beaconID)
	if err != nil {
		return nil, err
	}
	if impl == nil {
		return nil, ErrImplantNotFound
	}
	if sleep <= 0 {
		sleep = impl.SleepSeconds
	}
	_, err = d.Exec(`UPDATE c2_implants SET hostname=$2, username=$3, remote_os=$4, remote_arch=$5, context=$6,
remote_ip=$7, sleep_seconds=$8, status='online', last_checkin_at=now() WHERE id=$1`,
		impl.ID, host, userName, osName, arch, ctx, remoteIP, sleep)
	if err != nil {
		return nil, err
	}
	return d.GetC2Implant(impl.ID)
}

// DeleteC2Implant removes an implant row; the caller removes the artifact.
func (d *DB) DeleteC2Implant(id int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM c2_implants WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// EnqueueC2Job queues a command for an implant.
func (d *DB) EnqueueC2Job(implantRowID int64, command string) (*C2Job, error) {
	command, err := shellText("command", command, MaxC2CommandRunes, true)
	if err != nil {
		return nil, err
	}
	var j C2Job
	err = d.QueryRow(`INSERT INTO c2_jobs(implant_id, command) VALUES ($1,$2)
RETURNING id, implant_id, command, state, output, error, created_at`,
		implantRowID, command).
		Scan(&j.ID, &j.ImplantID, &j.Command, &j.State, &j.Output, &j.Error, &j.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// NextC2Job atomically claims the oldest queued job of an implant (state→sent).
func (d *DB) NextC2Job(implantRowID int64) (*C2Job, error) {
	var j C2Job
	err := d.QueryRow(`UPDATE c2_jobs SET state='sent', sent_at=now()
WHERE id = (SELECT id FROM c2_jobs WHERE implant_id=$1 AND state='queued' ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED)
RETURNING id, implant_id, command, state, output, error, created_at`, implantRowID).
		Scan(&j.ID, &j.ImplantID, &j.Command, &j.State, &j.Output, &j.Error, &j.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

// FinishC2Job records a job result (state→done or error).
func (d *DB) FinishC2Job(jobID int64, output, errMsg string) error {
	state := JobDone
	if errMsg != "" {
		state = JobError
	}
	if len(output) > MaxC2OutputBytes {
		output = output[:MaxC2OutputBytes] + "\n…output truncated"
	}
	_, err := d.Exec(`UPDATE c2_jobs SET state=$2, output=$3, error=$4, done_at=now() WHERE id=$1`,
		jobID, state, strings.ToValidUTF8(output, ""), strings.ToValidUTF8(errMsg, ""))
	return err
}

// ListC2Jobs returns the newest jobs of one implant.
func (d *DB) ListC2Jobs(implantRowID int64, limit int) ([]*C2Job, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, implant_id, kind, command, path, state, output, error, created_at, sent_at, done_at
FROM c2_jobs WHERE implant_id=$1 ORDER BY id DESC LIMIT $2`, implantRowID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*C2Job{}
	for rows.Next() {
		var j C2Job
		if err := j.scan(rows); err != nil {
			return nil, err
		}
		out = append(out, &j)
	}
	return out, rows.Err()
}

func (j *C2Job) scan(row interface{ Scan(...any) error }) error {
	return row.Scan(&j.ID, &j.ImplantID, &j.Kind, &j.Command, &j.Path, &j.State, &j.Output, &j.Error, &j.CreatedAt, &j.SentAt, &j.DoneAt)
}

// AddC2Event appends one activity feed row.
func (d *DB) AddC2Event(implantRowID *int64, kind, summary, detail string) error {
	if utf8.RuneCountInString(summary) > 500 {
		summary = string([]rune(summary)[:500])
	}
	if len(detail) > MaxC2OutputBytes {
		detail = detail[:MaxC2OutputBytes]
	}
	_, err := d.Exec(`INSERT INTO c2_events(implant_id, kind, summary, detail) VALUES ($1,$2,$3,$4)`,
		implantRowID, kind, strings.ToValidUTF8(summary, ""), strings.ToValidUTF8(detail, ""))
	return err
}

// ListC2Events returns the newest feed rows (all implants when id is nil).
func (d *DB) ListC2Events(implantRowID *int64, limit int) ([]*C2Event, error) {
	if limit <= 0 || limit > MaxC2EventsPerImplant {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, implant_id, kind, summary, detail, created_at FROM c2_events
WHERE ($1::bigint IS NULL OR implant_id=$1) ORDER BY id DESC LIMIT $2`, implantRowID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*C2Event{}
	for rows.Next() {
		var e C2Event
		if err := rowScanEvent(&e, rows); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

func rowScanEvent(e *C2Event, row interface{ Scan(...any) error }) error {
	return row.Scan(&e.ID, &e.ImplantID, &e.Kind, &e.Summary, &e.Detail, &e.CreatedAt)
}

// ---------------------------------------------------------------------------
// ExplorationStore facade (agent tools call these; thin wrappers over *DB)
// ---------------------------------------------------------------------------

// CreateWebShellForTask registers a web shell a task agent deployed.
func (s *ExplorationStore) CreateWebShellForTask(taskID int64, in ShellInput) (*WebShell, error) {
	in.TaskID = &taskID
	if in.Owner == "" {
		in.Owner = "agent"
	}
	return s.db.CreateWebShell(in)
}

// WebShellsOfTask lists the shells a task's agents registered.
func (s *ExplorationStore) WebShellsOfTask(taskID int64) ([]*WebShell, error) {
	return s.db.ListWebShellsByTask(taskID)
}

// CreateC2ImplantForTask records an implant build a task agent produced.
func (s *ExplorationStore) CreateC2ImplantForTask(taskID int64, in ImplantInput) (*C2Implant, error) {
	in.TaskID = &taskID
	if in.Owner == "" {
		in.Owner = "agent"
	}
	return s.db.CreateC2Implant(in)
}

// C2ImplantsOfTask lists the implants of one task.
func (s *ExplorationStore) C2ImplantsOfTask(taskID int64) ([]*C2Implant, error) {
	return s.db.ListC2ImplantsByTask(taskID)
}

// UpdateC2ImplantBuildFor records a finished agent-side build.
func (s *ExplorationStore) UpdateC2ImplantBuildFor(id int64, filename, artifactPath string, artifactBytes int64, sha256, command, log, status string) error {
	return s.db.UpdateC2ImplantBuild(id, filename, artifactPath, artifactBytes, sha256, command, log, status)
}

// EnqueueC2JobFor queues a command for an implant.
func (s *ExplorationStore) EnqueueC2JobFor(implantRowID int64, command string) (*C2Job, error) {
	return s.db.EnqueueC2Job(implantRowID, command)
}

// C2JobsOf lists the jobs of one implant.
func (s *ExplorationStore) C2JobsOf(implantRowID int64, limit int) ([]*C2Job, error) {
	return s.db.ListC2Jobs(implantRowID, limit)
}

// C2ImplantByID returns one implant (nil when absent).
func (s *ExplorationStore) C2ImplantByID(id int64) (*C2Implant, error) {
	return s.db.GetC2Implant(id)
}
