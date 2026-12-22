package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/knowledge"
)

var knowledgeSyncLocks sync.Map
var knowledgeSyncQueue sync.Mutex

const (
	settingKnowledgeEmbeddingEnabled = "knowledge_embedding_enabled"
	settingKnowledgeEmbeddingURL     = "knowledge_embedding_url"
	settingKnowledgeEmbeddingModel   = "knowledge_embedding_model"
	settingKnowledgeEmbeddingAPIKey  = "knowledge_embedding_api_key"
)

type knowledgeEmbeddingConfig struct {
	Enabled          bool   `json:"enabled"`
	URL              string `json:"url"`
	Model            string `json:"model"`
	APIKeyConfigured bool   `json:"api_key_configured"`
	VectorAvailable  bool   `json:"vector_available"`
	StorageBackend   string `json:"storage_backend"`
	Dimensions       int    `json:"dimensions"`
}

type knowledgeEmbeddingUpdate struct {
	Enabled     bool   `json:"enabled"`
	URL         string `json:"url"`
	Model       string `json:"model"`
	APIKey      string `json:"api_key,omitempty"`
	ClearAPIKey bool   `json:"clear_api_key,omitempty"`
}

type knowledgeSink struct {
	store       *db.KnowledgeStore
	generation  string
	source      string
	embedder    *knowledge.Embedder
	enrichments []db.KnowledgeEnrichment
}

func (s *knowledgeSink) Document(ctx context.Context, source string, doc knowledge.Document, d knowledge.DerivedDocument) error {
	chunks := make([]db.KnowledgeChunk, 0, len(d.Chunks))
	for _, c := range d.Chunks {
		chunks = append(chunks, db.KnowledgeChunk{Ordinal: c.Ordinal, Text: c.Text})
	}
	entities := make([]db.KnowledgeEntity, 0, len(d.Entities))
	for _, e := range d.Entities {
		entities = append(entities, db.KnowledgeEntity{Kind: e.Kind, Key: e.Key, Label: e.Label, Data: e.Data, HilbertIndex: e.HilbertIndex, HyperbolicCoords: e.HyperbolicCoords})
	}
	links := make([]db.KnowledgeLink, 0, len(d.Links))
	for _, e := range d.Links {
		links = append(links, db.KnowledgeLink{FromKind: e.FromKind, FromKey: e.FromKey, Relation: e.Relation, ToKind: e.ToKind, ToKey: e.ToKey})
	}
	var modified *time.Time
	if parsed, err := time.Parse(time.RFC3339, doc.ModifiedAt); err == nil {
		modified = &parsed
	}
	if err := s.store.PutDocument(ctx, s.generation, db.KnowledgeDocument{SourceName: source, ExternalID: doc.ExternalID, Title: d.Title, URL: doc.URL, ContentType: doc.ContentType, Content: d.Content, ModifiedAt: modified}, chunks, entities, links); err != nil {
		return err
	}
	if s.embedder != nil && s.embedder.Configured() && len(chunks) > 0 {
		for start := 0; start < len(chunks); start += 128 {
			end := start + 128
			if end > len(chunks) {
				end = len(chunks)
			}
			texts := make([]string, end-start)
			ordinals := make([]int, end-start)
			for i := start; i < end; i++ {
				texts[i-start] = chunks[i].Text
				ordinals[i-start] = chunks[i].Ordinal
			}
			vectors, err := s.embedder.Embed(ctx, texts)
			if err != nil {
				log.Printf("[knowledge] embeddings skipped for %s/%s: %v", source, doc.ExternalID, err)
				break
			}
			if err = s.store.PutEmbeddings(ctx, s.generation, source, doc.ExternalID, s.embedder.ModelName(), ordinals, vectors); err != nil {
				log.Printf("[knowledge] vector storage skipped for %s/%s: %v", source, doc.ExternalID, err)
				break
			}
		}
	}
	for _, e := range d.Enrichments {
		if err := s.Enrichment(ctx, source, e); err != nil {
			return err
		}
	}
	return nil
}
func (s *knowledgeSink) Enrichment(ctx context.Context, source string, e knowledge.EntityEnrichment) error {
	s.source = source
	var observed time.Time
	if parsed, err := time.Parse(time.RFC3339, e.ObservedAt); err == nil {
		observed = parsed
	}
	s.enrichments = append(s.enrichments, db.KnowledgeEnrichment{Kind: e.Kind, Key: e.Key, ValueKind: e.ValueKind, Data: e.Data, ObservedAt: observed})
	if len(s.enrichments) >= 5000 {
		return s.Flush(ctx)
	}
	return nil
}
func (s *knowledgeSink) Flush(ctx context.Context) error {
	if len(s.enrichments) == 0 {
		return nil
	}
	err := s.store.PutEnrichments(ctx, s.generation, s.source, s.enrichments)
	if err == nil {
		s.enrichments = nil
	}
	return err
}

func (s *Server) seedKnowledge(ctx context.Context) error {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	pack, err := knowledge.Default()
	if err != nil {
		return err
	}
	store := s.m.pg.Knowledge()
	for _, spec := range knowledge.DefaultDynamicSources() {
		if err = store.EnsureSource(ctx, db.KnowledgeSource{Name: spec.Name, Kind: spec.Kind, URL: spec.URL, Schedule: spec.Schedule, Enabled: spec.Enabled}); err != nil {
			return err
		}
	}
	embeddedSpecs := knowledge.EmbeddedSourceSpecs(pack)
	embeddedNames := make(map[string]bool, len(embeddedSpecs))
	for _, spec := range embeddedSpecs {
		embeddedNames[spec.Name] = true
	}
	for _, spec := range knowledge.CatalogSources() {
		if embeddedNames[spec.Name] {
			continue
		}
		if err = store.EnsureSource(ctx, db.KnowledgeSource{Name: spec.Name, Kind: spec.Kind, URL: spec.URL, LicenseNote: spec.License, Enabled: spec.Enabled}); err != nil {
			return err
		}
	}
	catalogNames := make(map[string]struct{})
	for _, spec := range knowledge.CatalogSources() {
		catalogNames[spec.Name] = struct{}{}
	}
	for _, spec := range embeddedSpecs {
		if err = store.EnsureSource(ctx, db.KnowledgeSource{Name: spec.Name, Kind: spec.Kind, URL: spec.URL, LicenseNote: spec.License, Enabled: true}); err != nil {
			return err
		}
	}
	for _, spec := range embeddedSpecs {
		items, e := store.ListSources(ctx)
		if e != nil {
			return e
		}
		var active bool
		for _, x := range items {
			if x.Name == spec.Name && x.ActiveGeneration != nil {
				active = true
				break
			}
		}
		if active {
			continue
		}
		if _, collidesWithCatalog := catalogNames[spec.Name]; collidesWithCatalog {
			if _, e = store.SetSourceEnabled(ctx, spec.Name, true); e != nil {
				return e
			}
		}
		gen, e := store.BeginSync(ctx, spec.Name)
		if e != nil {
			return e
		}
		sink := knowledgeSink{store: store, generation: gen}
		if e = knowledge.EmitEmbeddedSource(ctx, pack, spec.Name, &sink); e != nil {
			_ = store.FailSync(ctx, spec.Name, gen, e.Error(), false)
			return e
		}
		if e = store.CompleteSync(ctx, spec.Name, gen, ""); e != nil {
			_ = store.FailSync(context.Background(), spec.Name, gen, e.Error(), false)
			return e
		}
	}
	return nil
}

func (s *Server) syncKnowledge(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	value, _ := knowledgeSyncLocks.LoadOrStore(name, &sync.Mutex{})
	lock := value.(*sync.Mutex)
	if !lock.TryLock() {
		return fmt.Errorf("sync already running for %s", name)
	}
	defer lock.Unlock()
	return s.syncKnowledgeLocked(ctx, name)
}

func (s *Server) syncKnowledgeLocked(ctx context.Context, name string) error {
	if s.m == nil || s.m.pg == nil {
		return fmt.Errorf("knowledge database unavailable")
	}
	name = strings.TrimSpace(name)
	store := s.m.pg.Knowledge()
	sources, err := store.ListSources(ctx)
	if err != nil {
		return err
	}
	var spec *knowledge.SourceSpec
	for _, v := range knowledge.DefaultDynamicSources() {
		if v.Name == name {
			x := v
			spec = &x
			break
		}
	}
	if spec == nil {
		for _, v := range knowledge.CatalogSources() {
			if v.Name == name {
				x := v
				spec = &x
				break
			}
		}
	}
	if spec == nil {
		return fmt.Errorf("source %q cannot be synced", name)
	}
	enabled := false
	for _, x := range sources {
		if x.Name == name {
			enabled = x.Enabled
			break
		}
	}
	if !enabled {
		return fmt.Errorf("source %q is disabled", name)
	}
	if spec.Kind == "embedded" {
		return fmt.Errorf("embedded source %q is already stored locally", name)
	}
	gen, err := store.BeginSync(ctx, name)
	if err != nil {
		return err
	}
	if _, catalog := catalogSource(name); catalog {
		sink := knowledgeSink{store: store, generation: gen, embedder: s.knowledgeEmbedder}
		if _, err = knowledge.ImportCatalog(ctx, *spec, &sink); err != nil {
			_ = store.FailSync(context.Background(), name, gen, err.Error(), false)
			return err
		}
		if err = sink.Flush(ctx); err != nil {
			_ = store.FailSync(context.Background(), name, gen, err.Error(), false)
			return err
		}
		if err = store.CompleteSync(ctx, name, gen, ""); err != nil {
			_ = store.FailSync(context.Background(), name, gen, err.Error(), false)
			return err
		}
		return nil
	}
	fetch := knowledge.NewSourceFetcher()
	sink := knowledgeSink{store: store, generation: gen, embedder: s.knowledgeEmbedder}
	_, complete, err := fetch.Fetch(ctx, *spec, knowledge.Cursor{}, &sink)
	if err != nil {
		_ = store.FailSync(context.Background(), name, gen, err.Error(), false)
		return err
	}
	if err = sink.Flush(ctx); err != nil {
		_ = store.FailSync(context.Background(), name, gen, err.Error(), false)
		return err
	}
	if !complete {
		err = fmt.Errorf("source %q returned an incomplete snapshot", name)
		_ = store.FailSync(context.Background(), name, gen, err.Error(), true)
		return err
	}
	if err = store.CompleteSync(ctx, name, gen, ""); err != nil {
		_ = store.FailSync(context.Background(), name, gen, err.Error(), false)
		return err
	}
	return nil
}

func catalogSource(name string) (knowledge.SourceSpec, bool) {
	for _, spec := range knowledge.CatalogSources() {
		if spec.Name == name {
			return spec, true
		}
	}
	return knowledge.SourceSpec{}, false
}

// syncKnowledgeSources queues one serialized source batch. Several catalog
// archives are multi-gigabyte downloads, so overlapping queues would compete
// for disk bandwidth, database connections and memory.
func (s *Server) syncKnowledgeSources(ctx context.Context, names []string) bool {
	if !knowledgeSyncQueue.TryLock() {
		return false
	}
	go func() {
		defer knowledgeSyncQueue.Unlock()
		log.Printf("[knowledge] source sync batch started sources=%d", len(names))
		for _, name := range names {
			started := time.Now()
			log.Printf("[knowledge] source sync started source=%s", name)
			if err := s.syncKnowledge(ctx, name); err != nil {
				log.Printf("[knowledge] source sync failed source=%s elapsed=%s error=%v", name, time.Since(started).Round(time.Second), err)
			} else {
				log.Printf("[knowledge] source sync complete source=%s elapsed=%s", name, time.Since(started).Round(time.Second))
			}
		}
		log.Printf("[knowledge] source sync batch complete sources=%d", len(names))
	}()
	return true
}

func (s *Server) runKnowledgeSync(ctx context.Context) {
	if recovered, err := s.m.pg.Knowledge().RecoverInterruptedSyncs(ctx, 2*time.Minute); err != nil {
		log.Printf("[knowledge] recover interrupted syncs: %v", err)
	} else if recovered > 0 {
		log.Printf("[knowledge] recovered interrupted source syncs count=%d; they will retry", recovered)
	}
	if err := s.seedKnowledge(ctx); err != nil {
		log.Printf("[knowledge] seed: %v", err)
		return
	}
	// Populate missing sources immediately, then refresh feeds on a daily cadence.
	s.refreshKnowledgeFeeds(ctx)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refreshKnowledgeFeeds(ctx)
		}
	}
}

func (s *Server) refreshKnowledgeFeeds(ctx context.Context) {
	sources, err := s.m.pg.Knowledge().ListSources(ctx)
	if err != nil {
		log.Printf("[knowledge] list sources: %v", err)
		return
	}
	now := time.Now().UTC()
	var due []string
	for _, src := range sources {
		if !src.Enabled || src.Kind == "embedded" || src.LastSyncState == "running" {
			continue
		}
		if src.LastSyncState != "complete" || src.LastSyncAt == nil || now.Sub(*src.LastSyncAt) >= 23*time.Hour {
			due = append(due, src.Name)
		}
	}
	if len(due) > 0 {
		if !s.syncKnowledgeSources(ctx, due) {
			log.Printf("[knowledge] scheduled sync skipped because another source batch is running")
		}
	}
}

func (s *Server) knowledgeSources(w http.ResponseWriter, r *http.Request) {
	items, err := s.m.pg.Knowledge().ListSources(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sources": items})
}
func (s *Server) knowledgeSourceEnable(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || in.Enabled == nil {
		writeErr(w, 400, "enabled is required")
		return
	}
	ok, err := s.m.pg.Knowledge().SetSourceEnabled(r.Context(), r.PathValue("name"), *in.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "source not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"enabled": *in.Enabled})
}
func (s *Server) knowledgeSyncNow(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	known := false
	for _, spec := range knowledge.DefaultDynamicSources() {
		if spec.Name == name {
			known = true
			break
		}
	}
	if _, ok := catalogSource(name); ok {
		known = true
	}
	if !known {
		writeErr(w, http.StatusConflict, "unknown or embedded knowledge source")
		return
	}
	sources, err := s.m.pg.Knowledge().ListSources(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	enabled := false
	for _, source := range sources {
		if source.Name == name {
			enabled = source.Enabled
			break
		}
	}
	if !enabled {
		writeErr(w, http.StatusConflict, "knowledge source is disabled or unavailable")
		return
	}
	if !s.syncKnowledgeSources(s.ctx, []string{name}) {
		writeErr(w, http.StatusConflict, "another knowledge sync batch is already running")
		return
	}
	writeJSON(w, 202, map[string]string{"status": "queued", "source": name})
}

func (s *Server) knowledgeSyncAll(w http.ResponseWriter, r *http.Request) {
	store := s.m.pg.Knowledge()
	sources, err := store.ListSources(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	names := make([]string, 0, len(sources))
	for _, source := range sources {
		if source.Kind == "embedded" {
			continue
		}
		if _, err := store.SetSourceEnabled(r.Context(), source.Name, true); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		names = append(names, source.Name)
	}
	if len(names) == 0 {
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "complete", "sources": 0})
		return
	}
	if !s.syncKnowledgeSources(s.ctx, names) {
		writeErr(w, http.StatusConflict, "another knowledge sync batch is already running")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "queued", "sources": len(names)})
}

func (s *Server) loadKnowledgeEmbeddingConfig() {
	if s.knowledgeEmbedder == nil {
		s.knowledgeEmbedder = knowledge.NewEmbedder("", "", "")
	}
	urlValue := strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_URL"))
	model := strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_MODEL"))
	apiKey := strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_API_KEY"))
	enabled := urlValue != "" && model != ""
	if s.m != nil && s.m.pg != nil {
		if value, ok, err := s.m.pg.GetSetting(settingKnowledgeEmbeddingURL); err == nil && ok {
			urlValue = value
		}
		if value, ok, err := s.m.pg.GetSetting(settingKnowledgeEmbeddingModel); err == nil && ok {
			model = value
		}
		if value, ok, err := s.m.pg.GetSetting(settingKnowledgeEmbeddingAPIKey); err == nil && ok {
			apiKey = value
		}
		if value, ok, err := s.m.pg.GetSetting(settingKnowledgeEmbeddingEnabled); err == nil && ok {
			enabled = value == "true"
		}
	}
	if !enabled {
		urlValue, model = "", ""
	}
	s.knowledgeEmbedder.Configure(urlValue, model, apiKey)
}

func (s *Server) currentKnowledgeEmbeddingConfig(ctx context.Context) (knowledgeEmbeddingConfig, error) {
	urlValue, model, apiKey := "", "", ""
	enabled := false
	if s.knowledgeEmbedder != nil {
		urlValue, model, apiKey = s.knowledgeEmbedder.ConfigValues()
		enabled = s.knowledgeEmbedder.Configured()
	}
	config := knowledgeEmbeddingConfig{Enabled: enabled, URL: urlValue, Model: model, APIKeyConfigured: apiKey != "", Dimensions: knowledge.EmbeddingDimensions, StorageBackend: "full_text_only"}
	if s.m == nil || s.m.pg == nil {
		return config, nil
	}
	available, err := s.m.pg.Knowledge().VectorAvailable(ctx)
	if err != nil {
		return knowledgeEmbeddingConfig{}, err
	}
	config.VectorAvailable = available
	if enabled && available {
		config.StorageBackend = "pgvector_halfvec"
	} else if enabled {
		config.StorageBackend = "unavailable"
	}
	return config, nil
}

func (s *Server) knowledgeEmbeddingSettings(w http.ResponseWriter, r *http.Request) {
	config, err := s.currentKnowledgeEmbeddingConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read knowledge embedding settings")
		return
	}
	writeJSON(w, http.StatusOK, config)
}

func (s *Server) updateKnowledgeEmbeddingSettings(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "knowledge settings database is unavailable")
		return
	}
	var update knowledgeEmbeddingUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&update); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid embedding settings")
		return
	}
	update.URL = strings.TrimSpace(update.URL)
	update.Model = strings.TrimSpace(update.Model)
	if len(update.URL) > 2048 || len(update.Model) > 128 || len(update.APIKey) > 4096 {
		writeErr(w, http.StatusBadRequest, "embedding settings exceed size limits")
		return
	}
	if update.Enabled {
		if update.URL == "" || update.Model == "" {
			writeErr(w, http.StatusBadRequest, "enabled embeddings need an endpoint and model name")
			return
		}
		if err := validateKnowledgeEmbeddingURL(update.URL); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	values := map[string]string{
		settingKnowledgeEmbeddingEnabled: strconv.FormatBool(update.Enabled),
		settingKnowledgeEmbeddingURL:     update.URL,
		settingKnowledgeEmbeddingModel:   update.Model,
	}
	if update.ClearAPIKey {
		values[settingKnowledgeEmbeddingAPIKey] = ""
	} else if update.APIKey != "" {
		values[settingKnowledgeEmbeddingAPIKey] = update.APIKey
	}
	if err := s.m.pg.SetSettingsAtomic(r.Context(), values); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not save knowledge embedding settings")
		return
	}
	apiKey := strings.TrimSpace(os.Getenv("ARTEX_KNOWLEDGE_EMBEDDING_API_KEY"))
	if saved, ok, err := s.m.pg.GetSetting(settingKnowledgeEmbeddingAPIKey); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not load knowledge embedding credentials")
		return
	} else if ok {
		apiKey = saved
	}
	if update.Enabled {
		s.knowledgeEmbedder.Configure(update.URL, update.Model, apiKey)
	} else {
		s.knowledgeEmbedder.Configure("", "", apiKey)
	}
	config, err := s.currentKnowledgeEmbeddingConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "settings saved but vector storage status could not be read")
		return
	}
	writeJSON(w, http.StatusOK, config)
}

func validateKnowledgeEmbeddingURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("embedding endpoint must be a base URL without credentials, query, or fragment")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme != "http" {
		return errors.New("embedding endpoint must use HTTPS or local HTTP")
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "host.docker.internal" {
		return nil
	}
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil && ip.IsLoopback() {
		return nil
	}
	return errors.New("plain HTTP embedding endpoints are allowed only on localhost")
}

func (s *Server) testKnowledgeEmbedding(w http.ResponseWriter, r *http.Request) {
	var update knowledgeEmbeddingUpdate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&update); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid embedding test request")
		return
	}
	if update.URL == "" || update.Model == "" || len(update.URL) > 2048 || len(update.Model) > 128 || len(update.APIKey) > 4096 {
		writeErr(w, http.StatusBadRequest, "provide an endpoint and model name within the supported limits")
		return
	}
	if err := validateKnowledgeEmbeddingURL(update.URL); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	embedder := knowledge.NewEmbedder(update.URL, update.Model, update.APIKey)
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	if _, err := embedder.Embed(ctx, []string{"ARTEX knowledge embedding connectivity check"}); err != nil {
		log.Printf("[knowledge] embedding endpoint test failed model=%s error=%v", update.Model, err)
		writeErr(w, http.StatusBadGateway, "embedding endpoint test failed; see the Logs page for details")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "model": update.Model, "dimensions": knowledge.EmbeddingDimensions})
}

func (s *Server) backfillKnowledgeEmbeddings(w http.ResponseWriter, r *http.Request) {
	if s.knowledgeEmbedder == nil || !s.knowledgeEmbedder.Configured() {
		writeErr(w, http.StatusConflict, "enable and configure an embedding endpoint first")
		return
	}
	available, err := s.m.pg.Knowledge().VectorAvailable(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not check vector storage")
		return
	}
	if !available {
		writeErr(w, http.StatusConflict, "pgvector is not installed; lexical search remains available")
		return
	}
	if !s.queueKnowledgeEmbeddingBackfill() {
		writeErr(w, http.StatusConflict, "another Knowledge source sync or embedding backfill is already running")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "queued"})
}

func (s *Server) queueKnowledgeEmbeddingBackfill() bool {
	if !knowledgeSyncQueue.TryLock() {
		return false
	}
	go func() {
		defer knowledgeSyncQueue.Unlock()
		model := s.knowledgeEmbedder.ModelName()
		store := s.m.pg.Knowledge()
		log.Printf("[knowledge] embedding backfill started model=%s", model)
		var total int64
		for {
			chunks, err := store.PendingEmbeddingChunks(s.ctx, model, "", 128)
			if err != nil {
				log.Printf("[knowledge] embedding backfill failed model=%s after=%d chunks error=%v", model, total, err)
				return
			}
			if len(chunks) == 0 {
				log.Printf("[knowledge] embedding backfill complete model=%s chunks=%d", model, total)
				return
			}
			texts := make([]string, len(chunks))
			for i := range chunks {
				texts[i] = chunks[i].Text
			}
			vectors, err := s.knowledgeEmbedder.Embed(s.ctx, texts)
			if err == nil {
				err = store.PutChunkEmbeddings(s.ctx, model, chunks, vectors)
			}
			if err != nil {
				log.Printf("[knowledge] embedding backfill failed model=%s after=%d chunks error=%v", model, total, err)
				return
			}
			total += int64(len(chunks))
			if total%1024 == 0 || len(chunks) < 128 {
				log.Printf("[knowledge] embedding backfill progress model=%s chunks=%d", model, total)
			}
		}
	}()
	return true
}

func (s *Server) knowledgeSearch(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	source := r.URL.Query().Get("source")
	if utf8.RuneCountInString(query) > 1000 || len(source) > 63 {
		writeErr(w, 400, "query or source exceeds limits")
		return
	}
	search := db.KnowledgeSearchQuery{Text: query, Source: source, Limit: 8}
	if embedder := s.knowledgeEmbedder; embedder != nil && embedder.Configured() {
		embedCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		vectors, embedErr := embedder.Embed(embedCtx, []string{query})
		cancel()
		if embedErr == nil && len(vectors) == 1 {
			search.Embedding = vectors[0]
			search.Model = embedder.ModelName()
		}
	}
	rows, err := s.m.pg.Knowledge().Search(r.Context(), search)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mode := "exact_id+postgres_full_text"
	if search.Model != "" {
		mode += "+cosine_vector"
	}
	writeJSON(w, 200, map[string]any{"results": rows, "mode": mode})
}
func (s *Server) knowledgeGraph(w http.ResponseWriter, r *http.Request) {
	limit := 120
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			limit = parsed
		}
	}
	if limit < 20 {
		limit = 20
	}
	if limit > 250 {
		limit = 250
	}
	kind := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	if len(kind) > 32 {
		writeErr(w, http.StatusBadRequest, "knowledge graph kind is too long")
		return
	}
	g, err := s.m.pg.Knowledge().Graph(r.Context(), r.URL.Query().Get("center"), limit, kind)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, g)
}

func (s *Server) knowledgeAssetMatches(w http.ResponseWriter, r *http.Request) {
	assetID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || assetID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid asset id")
		return
	}
	matches, err := s.m.pg.Knowledge().AssetMatches(r.Context(), assetID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"matches": matches})
}
