package agent

// Web shell / C2 tools for task agents (the agent-facing half of the Web Shell
// Manager and C2 Manager panels). The register/build tools record what the
// agent placed on the authorized target and hand back the exact payload source
// so the agent can drop it via the upload path it found; the list tools surface
// checkins and job output so any worker can act on them. The tools never touch
// the network themselves: placing the payload and addressing the shell happen
// through the agent's own sandboxed Bash/HTTP egress, which keeps every action
// inside the task's scope guardrails.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/shellpayload"
)

func (t *ToolSet) taskIDOrErr() (int64, error) {
	if t.taskID > 0 {
		return t.taskID, nil
	}
	if t.ts == nil {
		return 0, fmt.Errorf("task store is not initialized")
	}
	id, err := t.ts.TaskID()
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("only available inside a task")
	}
	t.taskID = id
	return id, nil
}

// registerWebShell records a web shell this run placed on the target (or
// generates the payload for the agent to place) and returns its exact source.
func (t *ToolSet) registerWebShell() actool.CoreTool {
	return writeTool(
		"register_webshell",
		"Record a web shell you are about to place (or just placed) on an authorized target, and get its exact payload source.\n"+
			"kind picks the template: php, jsp, jspx, asp, aspx, cfm, py, js, pl, rb or sh. key is the shared secret the shell requires (generate a random one and keep it for later calls). url is the addressable URL once the shell answers (optional now; the operator can also set it in the Web Shell Manager panel). localization is where the file sits on the target (e.g. /var/www/html/uploads/shell.php).\n"+
			"Returns {id, kind, filename, url, shell_key, payload}: write the payload to the target through the upload path you found, verify it answers (curl \"<url>?k=<key>&a=info\"), and only then rely on it. Record the placement as a fact, and as a finding when it enables serious post-exploitation.\n"+
			"Only deploy on in-scope targets. The shell runs with the web server's privileges: use it to enumerate, read and prove, not to damage the host.",
		obj(map[string]any{
			"kind":         str("web shell kind: php, jsp, jspx, asp, aspx, cfm, py, js, pl, rb or sh"),
			"name":         str("short label for the operator (optional)"),
			"key":          str("shared secret the shell requires; generate a random one"),
			"url":          str("addressable URL of the placed shell (optional at registration)"),
			"localization": str("path of the shell on the target (optional)"),
			"filename":     str("file name to save the payload as (optional; derived from kind)"),
			"payload":      str("your own shell source instead of a template (optional; when set, kind is only a label)"),
		}, "kind"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("register_webshell is not enabled: task store is not initialized"), nil
			}
			taskID, err := t.taskIDOrErr()
			if err != nil {
				return actool.Errorf("register_webshell: " + err.Error()), nil
			}
			var a struct {
				Kind         string `json:"kind"`
				Name         string `json:"name"`
				Key          string `json:"key"`
				URL          string `json:"url"`
				Localization string `json:"localization"`
				Filename     string `json:"filename"`
				Payload      string `json:"payload"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			payload := a.Payload
			key := a.Key
			if payload == "" {
				src, err := shellpayload.RenderWebshell(kind, key)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				payload = src
				if key == "" {
					key = shellpayload.DefaultKey
				}
			} else if kind == "" {
				kind = "custom"
			}
			filename := strings.TrimSpace(a.Filename)
			if filename == "" {
				ext := shellpayload.WebshellExt(kind)
				if ext == "" {
					ext = ".txt"
				}
				filename = "shell" + ext
			}
			shell, err := t.ts.CreateWebShellForTask(taskID, db.ShellInput{
				Name:         a.Name,
				Kind:         kind,
				Filename:     filename,
				Localization: a.Localization,
				ShellKey:     key,
				URL:          a.URL,
				Payload:      payload,
				Owner:        "agent",
				Status:       db.ShellStatusDeployed,
			})
			if err != nil {
				return actool.Errorf("register_webshell failed: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": shell.ID, "kind": shell.Kind, "filename": shell.Filename,
				"url": shell.URL, "shell_key": shell.ShellKey, "payload": shell.Payload,
			})
		},
	)
}

// listWebShells shows the task's registered shells so any worker can drive an
// existing shell instead of placing a second one.
func (t *ToolSet) listWebShells() actool.CoreTool {
	return readTool(
		"list_webshells",
		"List the web shells this task has registered (id, kind, url, shell_key, localization, status). "+
			"Use an existing shell's URL and key with your own HTTP client instead of placing another one; "+
			"address it as <url>?k=<shell_key>&a=cmd&cmd=<command> (a=info for a host summary, a=read&f=<path> to read a file).",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("list_webshells is not enabled: task store is not initialized"), nil
			}
			taskID, err := t.taskIDOrErr()
			if err != nil {
				return actool.Errorf("list_webshells: " + err.Error()), nil
			}
			shells, err := t.ts.WebShellsOfTask(taskID)
			if err != nil {
				return actool.Errorf("list_webshells failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(shells))
			for _, s := range shells {
				out = append(out, map[string]any{
					"id": s.ID, "kind": s.Kind, "name": s.Name, "url": s.URL,
					"shell_key": s.ShellKey, "localization": s.Localization,
					"status": s.Status, "command_count": s.CommandCount,
				})
			}
			return jsonResult(map[string]any{"shells": out})
		},
	)
}

// buildC2Implant creates an implant record and returns the payload source (or
// the build script for native kinds) plus the beacon parameters.
func (t *ToolSet) buildC2Implant() actool.CoreTool {
	return writeTool(
		"build_implant",
		"Build a C2 implant record for this task and get its payload or build recipe.\n"+
			"kind: elf, pe, dll, macho, deb, msi, ps1, vbs, jar, js, apk, sh or raw. os: linux, windows, darwin, android or any. arch: amd64, arm64, 386 or arm. callback_url: the base URL of this platform's beacon endpoint (e.g. https://c2.example.com/api — the implant appends /c2/checkin and /c2/result). sleep_seconds: beacon interval.\n"+
			"Text kinds (ps1, vbs, js, sh, raw) return the ready payload in source. Native kinds (elf, pe, dll, macho, deb, msi, jar, apk) return the exact build script in build_script — run it where the toolchain lives.\n"+
			"Persistence: pe/dll install the HKCU Run key + a logon scheduled task; elf a user systemd unit or cron; macho a LaunchAgent; deb ships its own systemd unit; ps1/vbs register Run-key persistence themselves; sh adds a cron entry and ~/.profile line. The binary also accepts -persist and -uninstall.\n"+
			"Only deploy on in-scope, authorized targets. Record the deployment as a fact with the implant_id.",
		obj(map[string]any{
			"kind":         str("payload kind: elf, pe, dll, macho, deb, msi, ps1, vbs, jar, js, apk, sh or raw"),
			"os":           str("target platform: linux, windows, darwin, android or any"),
			"arch":         str("target architecture: amd64 (default), arm64, 386 or arm"),
			"name":         str("short label for the operator (optional)"),
			"callback_url": str("base URL of this platform's C2 beacon endpoint"),
			"key":          str("beacon shared secret (optional; one is generated)"),
			"sleep_seconds": map[string]any{
				"type":        "integer",
				"description": "beacon interval in seconds (default 60)",
			},
		}, "kind", "callback_url"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("build_implant is not enabled: task store is not initialized"), nil
			}
			taskID, err := t.taskIDOrErr()
			if err != nil {
				return actool.Errorf("build_implant: " + err.Error()), nil
			}
			var a struct {
				Kind        string `json:"kind"`
				OS          string `json:"os"`
				Arch        string `json:"arch"`
				Name        string `json:"name"`
				CallbackURL string `json:"callback_url"`
				Key         string `json:"key"`
				Sleep       int    `json:"sleep_seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			spec, err := shellpayload.NormalizeSpec(shellpayload.ImplantSpec{
				Kind: a.Kind, OS: shellpayload.ImplantOS(a.OS), Arch: a.Arch,
				Callback: strings.TrimSuffix(strings.TrimSpace(a.CallbackURL), "/api"),
				Key:      a.Key, Sleep: a.Sleep,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			impl, err := t.ts.CreateC2ImplantForTask(taskID, db.ImplantInput{
				Name: a.Name, Kind: spec.Kind, OS: string(spec.OS), Arch: spec.Arch,
				CallbackURL: spec.Callback, ImplantID: spec.ID, ImplantKey: spec.Key,
				SleepSecond: spec.Sleep, Filename: shellpayload.ImplantFilename(spec),
				Owner: "agent",
			})
			if err != nil {
				return actool.Errorf("build_implant failed: " + err.Error()), nil
			}
			build, err := shellpayload.RenderImplant(spec)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			log := build.Source
			if log == "" {
				log = build.LinuxScript
			}
			if log == "" {
				log = build.WindowsScript
			}
			_ = t.ts.UpdateC2ImplantBuildFor(impl.ID, build.Filename, "", int64(len(log)), "", build.Command, log, db.ImplantBuildOK)
			return jsonResult(map[string]any{
				"implant_id": spec.ID, "row_id": impl.ID, "kind": spec.Kind,
				"os": string(spec.OS), "arch": spec.Arch, "callback_url": spec.Callback,
				"beacon_key": spec.Key, "sleep_seconds": spec.Sleep,
				"filename": build.Filename, "source": build.Source,
				"build_script": log, "build_command": build.Command,
			})
		},
	)
}

// listC2Implants shows the task's implants with checkin data and job output.
func (t *ToolSet) listC2Implants() actool.CoreTool {
	return readTool(
		"list_implants",
		"List this task's C2 implants: beacon id, key, callback url, last checkin (host, user, os, arch, ip) and the newest job states with their decoded output. "+
			"Use the checkin data as post-exploitation facts, and finished job output as command results.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("list_implants is not enabled: task store is not initialized"), nil
			}
			taskID, err := t.taskIDOrErr()
			if err != nil {
				return actool.Errorf("list_implants: " + err.Error()), nil
			}
			implants, err := t.ts.C2ImplantsOfTask(taskID)
			if err != nil {
				return actool.Errorf("list_implants failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0, len(implants))
			for _, i := range implants {
				m := map[string]any{
					"row_id": i.ID, "implant_id": i.ImplantID, "kind": i.Kind, "os": i.OS, "arch": i.Arch,
					"callback_url": i.CallbackURL, "beacon_key": i.ImplantKey,
					"status": i.Status, "hostname": i.Hostname, "username": i.Username,
					"remote_os": i.RemoteOS, "remote_arch": i.RemoteArch, "remote_ip": i.RemoteIP,
				}
				if i.LastCheckinAt != nil {
					m["last_checkin_at"] = *i.LastCheckinAt
				}
				if jobs, err := t.ts.C2JobsOf(i.ID, 10); err == nil && len(jobs) > 0 {
					jl := make([]map[string]any, 0, len(jobs))
					for _, j := range jobs {
						jm := map[string]any{"id": j.ID, "command": j.Command, "state": j.State}
						if j.Output != "" {
							jm["output"] = j.Output
						}
						if j.Error != "" {
							jm["error"] = j.Error
						}
						jl = append(jl, jm)
					}
					m["jobs"] = jl
				}
				out = append(out, m)
			}
			return jsonResult(map[string]any{"implants": out})
		},
	)
}
