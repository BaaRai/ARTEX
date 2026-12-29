package server

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

func TestPreparedProfileSharesLimitAcrossReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var started atomic.Int32
		s := &Server{
			m:             &Manager{},
			llmLimits:     llmpool.NewProfileLimits(1),
			provByProfile: make(map[int64]*provEntry),
			// Hold each admitted request at the guard. No DNS or HTTP traffic.
			modelLookupIP: func(ctx context.Context, _ string) ([]netip.Addr, error) {
				started.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		p := &db.LLMProfile{
			ID: 7, Name: "fixture", Format: "openai", Model: "first",
			BaseURL: "https://fixture.invalid/v1", APIKey: "fixture",
		}
		prepare := func() *provEntry {
			t.Helper()
			cfg, ok := configFromProfile(p)
			if !ok {
				t.Fatal("invalid fixture profile")
			}
			cfg.Retry.ConnectAttempts = -1
			entry := s.prepareProfileProvider(p, cfg)
			if entry == nil {
				t.Fatal("failed to prepare fixture provider")
			}
			return entry
		}
		old := prepare()
		s.provByProfile[p.ID] = old
		if prepare() != old {
			t.Fatal("unchanged profile did not reuse its client")
		}
		direct := s.poolForActive(p, old.prov, old.cfg, []*db.LLMProfile{p}, nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("fixture")}}
		go direct.Complete(ctx, req)
		synctest.Wait()
		if started.Load() != 1 {
			t.Fatal("single-profile request did not reach the guard")
		}

		p.Model = "replacement"
		next := prepare()
		if next == old {
			t.Fatal("edited profile did not create a replacement client")
		}
		ctx2, cancel2 := context.WithCancel(t.Context())
		defer cancel2()
		go next.prov.Complete(ctx2, req)
		synctest.Wait()
		if started.Load() != 1 {
			t.Error("replacement client exceeded the profile limit")
		}
		cancel()
		synctest.Wait()
		if started.Load() != 2 {
			t.Error("replacement client did not receive the released slot")
		}
	})
}
