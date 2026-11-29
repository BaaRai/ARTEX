package server

import (
	"context"
	"errors"
	"iter"
	"net/http/httptest"
	"strings"

	"github.com/Autumn-27/artex/db"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

type blockingLifecycleProvider struct {
	started chan struct{}
	release chan struct{}
}

func (p *blockingLifecycleProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	close(p.started)
	<-ctx.Done()
	<-p.release
	return llm.Message{}, "", llm.Usage{}, ctx.Err()
}
func (p *blockingLifecycleProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		_, _, _, err := p.Complete(ctx, req)
		yield(llm.StreamEvent{}, err)
	}
}
func TestChatGPTLifecycleProviderAndModels(t *testing.T) {
	var l chatGPTLifecycle
	for _, stream := range []bool{false, true} {
		p := &blockingLifecycleProvider{make(chan struct{}), make(chan struct{})}
		wrapped := &chatGPTLifecycleProvider{&l, 1, p}
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			if stream {
				for range wrapped.Stream(context.Background(), llm.CompletionRequest{}) {
				}
			} else {
				_, _, _, _ = wrapped.Complete(context.Background(), llm.CompletionRequest{})
			}
		}()
		<-p.started
		// A model request is admitted through the same gate, before token access.
		modelCtx, modelDone, err := l.begin(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		stopped := make(chan error, 1)
		go func() { stopped <- l.closeAndWait(context.Background(), 1) }()
		<-modelCtx.Done()
		if _, _, err := l.begin(context.Background(), 1); !errors.Is(err, errChatGPTSignedOut) {
			t.Fatalf("admission: %v", err)
		}
		select {
		case <-stopped:
			t.Fatal("signout returned while requests running")
		default:
		}
		modelDone()
		close(p.release)
		<-finished
		if err := <-stopped; err != nil {
			t.Fatal(err)
		}
		l.reopen(1)
		_, done, err := l.begin(context.Background(), 1)
		if err != nil {
			t.Fatal(err)
		}
		done()
	}
}
func TestChatGPTLifecycleWaitBoundedAndAccountScoped(t *testing.T) {
	var l chatGPTLifecycle
	_, done, err := l.begin(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := l.closeAndWait(ctx, 1); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait: %v", err)
	}
	if _, _, err := l.begin(context.Background(), 1); !errors.Is(err, errChatGPTSignedOut) {
		t.Fatalf("closed: %v", err)
	}
	_, otherDone, err := l.begin(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	otherDone()
}

func TestChatGPTLifecycleSignoutRevocationFailureClearsLocal(t *testing.T) {
	key := []byte("01234567890123456789012345678901")
	token, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeChatGPTStore{account: db.ChatGPTAccount{ID: 1}, tokens: db.ChatGPTTokens{AccessToken: "access", RefreshToken: "refresh"}}
	manager := newChatGPTOAuthManager(&fakeChatGPTOAuth{}, 8, time.Minute)
	manager.revoke = func(context.Context, string, string) bool { return false }
	s := &Server{jwtKey: key, oauthStore: store, oauth: manager}
	req := httptest.NewRequest("POST", "/api/chatgpt/signout", strings.NewReader(`{"account_id":"1"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "http://127.0.0.1:8787")
	req.Host = "127.0.0.1:8787"
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"remote_revocation_confirmed":false`) || store.tokens.AccessToken != "" || store.tokens.RefreshToken != "" {
		t.Fatalf("signout response %d %s; credentials cleared: %v", w.Code, w.Body.String(), store.tokens.AccessToken == "" && store.tokens.RefreshToken == "")
	}
	if _, _, err := s.chatGPTRequests.begin(context.Background(), 1); !errors.Is(err, errChatGPTSignedOut) {
		t.Fatalf("admission: %v", err)
	}
}
