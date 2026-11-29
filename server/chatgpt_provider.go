package server

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Autumn-27/artex/chatgptauth"
	"github.com/Autumn-27/artex/chatgptplan"
	"github.com/Autumn-27/artex/db"
)

func chatGPTFailure(err error) (string, string) {
	var httpErr *chatgptplan.HTTPError
	var streamErr *chatgptplan.StreamError
	code := ""
	if errors.As(err, &httpErr) {
		code = httpErr.Code
	} else if errors.As(err, &streamErr) {
		code = streamErr.Code
	}
	switch code {
	case "subscription_sharing_usage_limit_exceeded", "subscription_sharing_usage_unavailable":
		return "ChatGPT plan usage is unavailable or has reached its limit; review usage in ChatGPT settings", code
	default:
		return "ChatGPT plan request did not complete", code
	}
}

type chatGPTTokenStore interface {
	WithChatGPTTokens(context.Context, int64, func(db.ChatGPTAccount, db.ChatGPTTokens) (*db.ChatGPTTokens, error)) error
}

type chatGPTRefresher interface {
	Refresh(context.Context, string, chatgptauth.Tokens) (chatgptauth.Tokens, error)
}

// chatGPTAccessToken holds the database row lock across refresh, so concurrent
// workers and server processes cannot race a rotating refresh token.
func chatGPTAccessToken(ctx context.Context, store chatGPTTokenStore, auth chatGPTRefresher, accountID int64, now time.Time) (string, error) {
	if store == nil || auth == nil || accountID <= 0 {
		return "", errors.New("ChatGPT account is unavailable")
	}
	var access string
	err := store.WithChatGPTTokens(ctx, accountID, func(account db.ChatGPTAccount, tokens db.ChatGPTTokens) (*db.ChatGPTTokens, error) {
		allowed := false
		for _, scope := range strings.Fields(tokens.Scope) {
			allowed = allowed || scope == chatgptauth.DirectScope
		}
		if !allowed || !strings.EqualFold(tokens.TokenType, "Bearer") || tokens.AccessToken == "" || tokens.ExpiresAt == nil {
			return nil, errors.New("ChatGPT account needs authorization")
		}
		if tokens.ExpiresAt.After(now.Add(time.Minute)) {
			access = tokens.AccessToken
			return nil, nil
		}
		fresh, err := auth.Refresh(ctx, account.ClientID, chatgptauth.Tokens{
			AccessToken: tokens.AccessToken, RefreshToken: tokens.RefreshToken,
			IDToken: tokens.IDToken, Scope: tokens.Scope, TokenType: tokens.TokenType,
		})
		freshAllowed := false
		for _, scope := range strings.Fields(fresh.Scope) {
			freshAllowed = freshAllowed || scope == chatgptauth.DirectScope
		}
		if err != nil || fresh.AccessToken == "" || fresh.ExpiresIn <= 0 || fresh.ExpiresIn > 365*24*60*60 || !strings.EqualFold(fresh.TokenType, "Bearer") || !freshAllowed {
			return nil, errors.New("ChatGPT account refresh failed; reconnect the account")
		}
		expires := now.Add(time.Duration(fresh.ExpiresIn) * time.Second)
		access = fresh.AccessToken
		return &db.ChatGPTTokens{AccessToken: fresh.AccessToken, RefreshToken: fresh.RefreshToken,
			IDToken: fresh.IDToken, Scope: fresh.Scope, TokenType: fresh.TokenType, ExpiresAt: &expires}, nil
	})
	if err != nil {
		return "", err
	}
	return access, nil
}
