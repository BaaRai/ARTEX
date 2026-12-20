package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Autumn-27/artex/db"
)

// listToolRegistry serves GET /api/tools/registry: the enrichment metadata
// (install/version/health/license/capabilities/operator-gating/limits/telemetry)
// for every tool, alongside the existing catalog.
func (s *Server) listToolRegistry(w http.ResponseWriter, _ *http.Request) {
	metas, err := s.m.pg.ListToolRegistryMeta()
	if err != nil {
		writeErr(w, 500, "could not list tool registry")
		return
	}
	if metas == nil {
		metas = []db.ToolRegistryMeta{}
	}
	writeJSON(w, 200, map[string]any{"tools": metas})
}

// updateToolRegistry serves PUT /api/tools/registry/{key}: set the
// operator-editable registry fields (license, capabilities, operator_only,
// activity_class, resource_limits). Telemetry and health are not settable here.
// The {key} is the last segment (not /api/tools/{key}/registry) so it does not
// collide with the existing PUT /api/tools/custom/{key} route under Go 1.22's
// pattern-conflict detection.
func (s *Server) updateToolRegistry(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if key == "" {
		writeErr(w, 400, "missing tool key")
		return
	}
	var in struct {
		License        string            `json:"license"`
		Capabilities   []string          `json:"capabilities"`
		OperatorOnly   bool              `json:"operator_only"`
		ActivityClass  string            `json:"activity_class"`
		ResourceLimits db.ResourceLimits `json:"resource_limits"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
		writeErr(w, 400, "invalid registry payload")
		return
	}
	meta := &db.ToolRegistryMeta{
		Key:            key,
		License:        in.License,
		Capabilities:   in.Capabilities,
		OperatorOnly:   in.OperatorOnly,
		ActivityClass:  in.ActivityClass,
		ResourceLimits: in.ResourceLimits,
	}
	if err := s.m.pg.SetToolRegistryMeta(meta); err != nil {
		if errors.Is(err, db.ErrToolMetaNotFound) {
			writeErr(w, 404, "tool not found")
			return
		}
		writeErr(w, 400, "could not update registry: "+err.Error())
		return
	}
	got, err := s.m.pg.GetToolRegistryMeta(key)
	if err != nil {
		writeErr(w, 500, "saved but could not reload")
		return
	}
	writeJSON(w, 200, got)
}
