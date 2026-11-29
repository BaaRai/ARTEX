package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/chatgptauth"
	"github.com/Autumn-27/artex/db"
)

type tokenStoreProbe struct {
	account db.ChatGPTAccount
	tokens  db.ChatGPTTokens
	err     error
}

func (s *tokenStoreProbe) WithChatGPTTokens(_ context.Context, _ int64, fn func(db.ChatGPTAccount, db.ChatGPTTokens) (*db.ChatGPTTokens, error)) error {
	if s.err != nil {
		return s.err
	}
	next, err := fn(s.account, s.tokens)
	if err == nil && next != nil {
		s.tokens = *next
	}
	return err
}

type refreshProbe struct {
	result chatgptauth.Tokens
	err    error
	calls  int
}

func (r *refreshProbe) Refresh(context.Context, string, chatgptauth.Tokens) (chatgptauth.Tokens, error) {
	r.calls++
	return r.result, r.err
}

func TestChatGPTAccessTokenRefreshAndFailures(t *testing.T) {
	now := time.Now()
	expires := now.Add(time.Hour)
	s := &tokenStoreProbe{account: db.ChatGPTAccount{ClientID: "client"}, tokens: db.ChatGPTTokens{
		AccessToken: "old", RefreshToken: "refresh", IDToken: "id", Scope: chatgptauth.DirectScope,
		TokenType: "Bearer", ExpiresAt: &expires,
	}}
	r := &refreshProbe{result: chatgptauth.Tokens{AccessToken: "new", RefreshToken: "rotated", IDToken: "id", Scope: chatgptauth.DirectScope, TokenType: "Bearer", ExpiresIn: 3600}}
	got, err := chatGPTAccessToken(context.Background(), s, r, 1, now)
	if err != nil || got != "old" || r.calls != 0 {
		t.Fatalf("unexpired token: got=%q calls=%d err=%v", got, r.calls, err)
	}
	expires = now.Add(-time.Second)
	got, err = chatGPTAccessToken(context.Background(), s, r, 1, now)
	if err != nil || got != "new" || s.tokens.RefreshToken != "rotated" || r.calls != 1 {
		t.Fatalf("refresh: got=%q calls=%d err=%v", got, r.calls, err)
	}
	s.tokens.ExpiresAt = &expires
	r.err = errors.New("sensitive provider details")
	if got, err = chatGPTAccessToken(context.Background(), s, r, 1, now); err == nil || got != "" || err.Error() == r.err.Error() {
		t.Fatal("failed refresh must not return a token or provider error")
	}
	s.tokens.Scope = "openid"
	if got, err = chatGPTAccessToken(context.Background(), s, r, 1, now); err == nil || got != "" {
		t.Fatal("ungranted plan scope must fail")
	}
}
