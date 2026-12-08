package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is the panel-side HTTP client for artex-runner.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewClient constructs a runner client. Ambient HTTP_PROXY is explicitly disabled
// (Proxy: nil) so panel->runner calls on runner-net are never proxied.
func NewClient(baseURL, token string) *Client {
	tr := &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		ResponseHeaderTimeout: 0, // exec calls can run up to MaxTimeoutMS
	}
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:   strings.TrimSpace(token),
		http:    &http.Client{Transport: tr},
	}
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, out any) error {
	status, respRaw, err := c.do(ctx, method, path, reqBody)
	if err != nil {
		return err
	}
	if status >= 400 {
		return runnerStatusError(status, respRaw)
	}
	if out != nil && len(respRaw) > 0 {
		if err := json.Unmarshal(respRaw, out); err != nil {
			return fmt.Errorf("decode runner response: %w", err)
		}
	}
	return nil
}

// do performs one runner request and returns the HTTP status and body. It maps
// transport failures to ErrRunnerUnavailable but leaves error statuses to the
// caller, so Health can read the backend label from a 409.
func (c *Client) do(ctx context.Context, method, path string, reqBody any) (int, []byte, error) {
	if c == nil || c.baseURL == "" {
		return 0, nil, fmt.Errorf("%w: runner URL is empty", ErrRunnerUnavailable)
	}
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return 0, nil, err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, fmt.Errorf("runner request canceled: %w", ctx.Err())
		}
		return 0, nil, fmt.Errorf("%w: %v", ErrRunnerUnavailable, err)
	}
	defer resp.Body.Close()

	// Cap error/JSON reads to 4 MiB (ExecResponse carries <= 2 MiB of stdout+stderr + JSON overhead).
	respRaw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, fmt.Errorf("runner response canceled: %w", ctx.Err())
		}
		return 0, nil, fmt.Errorf("%w: read response: %v", ErrRunnerUnavailable, err)
	}
	return resp.StatusCode, respRaw, nil
}

func runnerStatusError(status int, respRaw []byte) error {
	msg := strings.TrimSpace(string(respRaw))
	switch status {
	case http.StatusBadRequest:
		return fmt.Errorf("%w: %s", ErrBadRequest, msg)
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", ErrUnauthorized, msg)
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", ErrNotFound, msg)
	case http.StatusConflict:
		return fmt.Errorf("%w: %s", ErrDockerUnavailable, msg)
	default:
		return fmt.Errorf("%w: HTTP %d: %s", ErrRunnerUnavailable, status, msg)
	}
}

// Health calls GET /v1/health. A failed ping is a 409 that still carries the
// health body (backend, workers, version), so decode it before mapping the
// status: the panel needs the backend name to word the failure correctly.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	status, respRaw, err := c.do(ctx, http.MethodGet, "/v1/health", nil)
	if err != nil {
		return HealthResponse{}, err
	}
	var out HealthResponse
	if len(respRaw) > 0 {
		if derr := json.Unmarshal(respRaw, &out); derr != nil {
			if status >= 400 {
				return HealthResponse{}, runnerStatusError(status, respRaw)
			}
			return HealthResponse{}, fmt.Errorf("decode runner response: %w", derr)
		}
	}
	if status >= 400 {
		return out, runnerStatusError(status, respRaw)
	}
	return out, nil
}

// Exec calls POST /v1/tasks/{id}/exec.
func (c *Client) Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return ExecResponse{}, err
	}
	var out ExecResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/exec", req, &out)
	return out, err
}

// Kill calls POST /v1/tasks/{id}/kill.
func (c *Client) Kill(ctx context.Context, taskID string) (KillResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return KillResponse{}, err
	}
	var out KillResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/tasks/"+url.PathEscape(taskID)+"/kill", nil, &out)
	return out, err
}

// Delete calls DELETE /v1/tasks/{id}.
func (c *Client) Delete(ctx context.Context, taskID string) (DeleteResponse, error) {
	if err := ValidateTaskID(taskID); err != nil {
		return DeleteResponse{}, err
	}
	var out DeleteResponse
	err := c.doJSON(ctx, http.MethodDelete, "/v1/tasks/"+url.PathEscape(taskID), nil, &out)
	return out, err
}
