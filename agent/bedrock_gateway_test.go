package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream"
)

func isolateBedrockAWSCredentials(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SESSION_TOKEN",
		"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_SDK_LOAD_CONFIG",
		"AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ENDPOINT_URL_STS",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
		"AWS_EC2_METADATA_SERVICE_ENDPOINT", "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE",
	} {
		t.Setenv(key, "")
	}
	dir := t.TempDir()
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
}

func testHTTPResponse(req *http.Request, status int, contentType, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header:     http.Header{"Content-Type": []string{contentType}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestBedrockIAMSignsWithDefaultCredentialChain(t *testing.T) {
	isolateBedrockAWSCredentials(t)
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "fixture-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture-secret")
	t.Setenv("AWS_SESSION_TOKEN", "fixture-session")

	transport := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, "AWS4-HMAC-SHA256 ") ||
			!strings.Contains(got, "Credential=fixture-key/") ||
			!strings.Contains(got, "/us-east-1/bedrock/aws4_request") {
			t.Errorf("invalid SigV4 authorization: %q", got)
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			t.Errorf("missing SigV4 headers: %v", r.Header)
		}
		if got := r.Header.Get("X-Amz-Security-Token"); got != "fixture-session" {
			t.Errorf("session token = %q", got)
		}
		if strings.Contains(r.Header.Get("Authorization"), "Bearer") || r.Header.Get("X-Api-Key") != "" {
			t.Error("IAM request retained bearer authentication")
		}
		return testHTTPResponse(r, http.StatusOK, "application/json", `{"type":"message","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn"}`), nil
	})

	cfg := ConfigFrom("bedrock", "anthropic.claude-test", "http://localhost:4598", "", "")
	cfg.Stream = false
	cfg.HTTPTransport = transport
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	msg, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}})
	if err != nil || msg.Text() != "OK" {
		t.Fatalf("complete: text=%q err=%v", msg.Text(), err)
	}
}

func TestBedrockIAMCapturedCredentialsUseFreshRegionAfterEnvironmentScrub(t *testing.T) {
	isolateBedrockAWSCredentials(t)
	t.Setenv("AWS_ACCESS_KEY_ID", "fixture-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture-secret")
	t.Setenv("AWS_SESSION_TOKEN", "fixture-session")

	credentials, err := LoadBedrockAWSCredentials(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} {
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AWS_REGION", "us-west-2")

	cfg := ConfigFrom("bedrock", "anthropic.claude-test", "https://bedrock-runtime.us-west-2.amazonaws.com", "", "").WithBedrockAWSCredentials(credentials)
	if _, err := cfg.NewProvider(); err != nil {
		t.Fatalf("provider could not combine captured credentials with fresh region: %v", err)
	}
}

func TestBedrockIAMResolvesSTSRoleAndIRSA(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action string
		setup  func(*testing.T, string)
	}{
		{
			name: "shared config assume role", action: "AssumeRole",
			setup: func(t *testing.T, endpoint string) {
				credentials := "[base]\naws_access_key_id=base-key\naws_secret_access_key=base-secret\n"
				if err := os.WriteFile(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"), []byte(credentials), 0600); err != nil {
					t.Fatal(err)
				}
				config := "[profile artex-role]\nregion=us-east-1\nrole_arn=arn:aws:iam::123456789012:role/artex\nsource_profile=base\nrole_session_name=artex-test\n"
				if err := os.WriteFile(os.Getenv("AWS_CONFIG_FILE"), []byte(config), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("AWS_PROFILE", "artex-role")
				t.Setenv("AWS_SDK_LOAD_CONFIG", "1")
				t.Setenv("AWS_ENDPOINT_URL_STS", endpoint)
			},
		},
		{
			name: "IRSA web identity", action: "AssumeRoleWithWebIdentity",
			setup: func(t *testing.T, endpoint string) {
				token := filepath.Join(t.TempDir(), "token")
				if err := os.WriteFile(token, []byte("fixture-web-identity"), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("AWS_REGION", "us-east-1")
				t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/artex-irsa")
				t.Setenv("AWS_ROLE_SESSION_NAME", "artex-irsa-test")
				t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", token)
				t.Setenv("AWS_ENDPOINT_URL_STS", endpoint)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateBedrockAWSCredentials(t)
			var calls atomic.Int32
			transport := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				if err := r.ParseForm(); err != nil || r.Form.Get("Action") != tc.action {
					t.Errorf("unexpected STS request: err=%v form=%v", err, r.Form)
				}
				expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
				if tc.action == "AssumeRole" {
					body := fmt.Sprintf(`<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>role-key</AccessKeyId><SecretAccessKey>role-secret</SecretAccessKey><SessionToken>role-session</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`, expires)
					return testHTTPResponse(r, http.StatusOK, "text/xml", body), nil
				}
				body := fmt.Sprintf(`<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>irsa-key</AccessKeyId><SecretAccessKey>irsa-secret</SecretAccessKey><SessionToken>irsa-session</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`, expires)
				return testHTTPResponse(r, http.StatusOK, "text/xml", body), nil
			})
			tc.setup(t, "http://localhost:4599")

			cfg := ConfigFrom("bedrock", "anthropic.claude-test", "http://localhost:1", "", "")
			cfg.HTTPTransport = transport
			cfg.awsHTTPClient = &http.Client{Transport: transport}
			if _, err := cfg.NewProvider(); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 1 {
				t.Fatalf("STS calls=%d, want 1", calls.Load())
			}
		})
	}
}

func TestBedrockIAMFailsClosed(t *testing.T) {
	isolateBedrockAWSCredentials(t)
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"missing region", ConfigFrom("bedrock", "model", "http://localhost:1", "", ""), "requires an AWS region"},
		{"bearer rejected", ConfigFrom("bedrock", "model", "http://localhost:1", "token", ""), "does not accept bearer tokens"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.cfg.NewProvider()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error=%v, want %q", err, tc.want)
			}
		})
	}
	t.Setenv("AWS_REGION", "invalid region")
	_, err := ConfigFrom("bedrock", "model", "http://localhost:1", "", "").NewProvider()
	if err == nil || !strings.Contains(err.Error(), "invalid AWS region") {
		t.Fatalf("invalid region error=%v", err)
	}
	t.Setenv("AWS_REGION", "us-east-1")
	_, err = ConfigFrom("bedrock", "model", "https://bedrock-runtime.us-west-2.amazonaws.com", "", "").NewProvider()
	if err == nil || !strings.Contains(err.Error(), "endpoint region does not match") {
		t.Fatalf("mismatched endpoint region error=%v", err)
	}
	_, err = ConfigFrom("bedrock", "model", "http://localhost:1", "", "").NewProvider()
	if err == nil || err.Error() != `resolve AWS credentials for Bedrock in region "us-east-1" failed. If using environment credentials, set ARTEX_LLM_PROVIDER=bedrock and restart ARTEX` {
		t.Fatalf("missing credentials error=%v", err)
	}
}

func TestConnectionTimeoutCoversBedrockCredentialResolution(t *testing.T) {
	isolateBedrockAWSCredentials(t)
	config := "[default]\nregion = us-east-1\ncredential_process = exec sleep 2\n"
	if err := os.WriteFile(os.Getenv("AWS_CONFIG_FILE"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_SDK_LOAD_CONFIG", "1")
	cfg := ConfigFrom("bedrock", "model", "http://localhost:1", "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, _, err := TestConnection(ctx, cfg)
	if err == nil {
		t.Fatal("connection test unexpectedly succeeded")
	}
	if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
		t.Fatalf("credential resolution ignored the connection-test deadline: elapsed %s", elapsed)
	}
}

func TestBedrockRuntimeEndpointUsesAWSPartitionSuffix(t *testing.T) {
	for _, tc := range []struct {
		region string
		want   string
	}{
		{"us-east-1", "https://bedrock-runtime.us-east-1.amazonaws.com"},
		{"us-gov-west-1", "https://bedrock-runtime.us-gov-west-1.amazonaws.com"},
		{"cn-north-1", "https://bedrock-runtime.cn-north-1.amazonaws.com.cn"},
		{"us-iso-east-1", "https://bedrock-runtime.us-iso-east-1.c2s.ic.gov"},
		{"us-isob-east-1", "https://bedrock-runtime.us-isob-east-1.sc2s.sgov.gov"},
		{"eu-isoe-west-1", "https://bedrock-runtime.eu-isoe-west-1.cloud.adc-e.uk"},
		{"us-isof-south-1", "https://bedrock-runtime.us-isof-south-1.csp.hci.ic.gov"},
		{"eusc-de-east-1", "https://bedrock-runtime.eusc-de-east-1.amazonaws.eu"},
	} {
		t.Run(tc.region, func(t *testing.T) {
			if got := bedrockRuntimeEndpoint(tc.region); got != tc.want {
				t.Fatalf("bedrockRuntimeEndpoint(%q)=%q, want %q", tc.region, got, tc.want)
			}
		})
	}
}

func TestBedrockCredentialRefreshErrorIsSanitized(t *testing.T) {
	const secret = "synthetic-sts-response-token"
	transport := &bedrockGatewayTransport{
		base:    roundTripperFunc(func(*http.Request) (*http.Response, error) { t.Fatal("request reached network"); return nil, nil }),
		baseURL: "https://bedrock-runtime.us-east-1.amazonaws.com",
		model:   "test.model",
		region:  "us-east-1",
		credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{}, errors.New(secret)
		}),
	}
	req := httptest.NewRequest(http.MethodPost, "https://example.com/v1/messages", strings.NewReader(`{}`))
	u, err := url.Parse(transport.baseURL + "/model/test.model/invoke")
	if err != nil {
		t.Fatal(err)
	}
	_, err = transport.invoke(req, u, []byte(`{}`), false)
	if err == nil || err.Error() != `resolve AWS credentials for Bedrock request in region "us-east-1" failed` || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe credential refresh error: %v", err)
	}
}

func TestBedrockAWSErrorDiscardsSDKDetails(t *testing.T) {
	const secret = "synthetic-ecs-authorization-token"
	for _, tc := range []struct {
		operation string
		region    string
		want      string
	}{
		{"load AWS configuration for Bedrock", "", "load AWS configuration for Bedrock failed"},
		{"resolve AWS credentials for Bedrock", "cn-north-1", `resolve AWS credentials for Bedrock in region "cn-north-1" failed`},
	} {
		err := bedrockAWSError(tc.operation, tc.region, errors.New("raw provider response: "+secret))
		if err.Error() != tc.want || strings.Contains(err.Error(), secret) {
			t.Fatalf("unsafe AWS error: %v", err)
		}
	}
}

func TestLoadBedrockAWSCredentialsErrorIsSanitized(t *testing.T) {
	const profile = "synthetic-missing-profile"
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_PROFILE", profile)
	_, err := LoadBedrockAWSCredentials(context.Background())
	if err == nil || err.Error() != "load AWS configuration for Bedrock failed" {
		t.Fatalf("unsafe AWS configuration error: %v", err)
	}
}

func TestBedrockGatewayBearerAuthenticationRemainsUnchanged(t *testing.T) {
	const token = "synthetic-bearer-token"
	base := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("authorization=%q", got)
		}
		for _, name := range []string{"X-Amz-Date", "X-Amz-Security-Token", "X-Amz-Content-Sha256"} {
			if got := r.Header.Get(name); got != "" {
				t.Errorf("legacy bearer request unexpectedly has %s=%q", name, got)
			}
		}
		return testHTTPResponse(r, http.StatusOK, "application/json", `{}`), nil
	})
	transport := &bedrockGatewayTransport{base: base, baseURL: "https://gateway.example", token: token, model: "model"}
	req, err := http.NewRequest(http.MethodPost, "https://gateway.example/v1/messages", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("https://gateway.example/model/model/invoke")
	resp, err := transport.invoke(req, u, []byte(`{}`), false)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestBedrockGatewayCompleteAndStream(t *testing.T) {
	t.Parallel()
	const token = "synthetic-test-token"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/bedrock/model/test.model/invoke") {
			t.Errorf("path = %s", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("auth = %q", got)
		}
		if got := r.Header.Get("X-Example-Route"); got != "demo" {
			t.Errorf("custom header = %q", got)
		}
		if got := r.Header.Get("X-Api-Key"); got != "" {
			t.Errorf("unexpected x-api-key")
		}
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if _, ok := body["model"]; ok {
			t.Error("model remained in body")
		}
		if _, ok := body["stream"]; ok {
			t.Error("stream remained in body")
		}
		if string(body["anthropic_version"]) != `"bedrock-2023-05-31"` {
			t.Errorf("version = %s", body["anthropic_version"])
		}
		if !strings.Contains(r.URL.Path, "response-stream") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"type":"message","content":[{"type":"text","text":"done"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
			return
		}
		w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
		enc := eventstream.NewEncoder()
		for i, payload := range []string{
			`{"type":"message_start","message":{"usage":{"input_tokens":1,"output_tokens":0}}}`,
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"streamed"}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"tool-1","name":"lookup","input":{}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"q\":\"x\"}"}}`,
			`{"type":"content_block_stop","index":1}`,
			`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":1}}`,
			`{"type":"message_stop"}`,
		} {
			if i == 0 {
				payload = `{"bytes":"` + base64.StdEncoding.EncodeToString([]byte(payload)) + `"}`
			}
			err := enc.Encode(w, eventstream.Message{Headers: eventstream.Headers{{Name: ":message-type", Value: eventstream.StringValue("event")}, {Name: ":event-type", Value: eventstream.StringValue("chunk")}}, Payload: []byte(payload)})
			if err != nil {
				t.Error(err)
			}
		}
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL+"/bedrock", token, "")
	cfg.CustomHeaders = "X-Example-Route: demo"
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}
	msg, _, _, err := p.Complete(context.Background(), req)
	if err != nil || msg.Text() != "done" {
		t.Fatalf("complete: %q, %v", msg.Text(), err)
	}
	var streamed, toolName, toolInput string
	for ev, err := range p.Stream(context.Background(), req) {
		if err != nil {
			t.Fatal(err)
		}
		switch ev.Type {
		case llm.SETextDelta:
			streamed += ev.Text
		case llm.SEToolUseStart:
			toolName = ev.ToolName
		case llm.SEToolInputJSON:
			toolInput += ev.Text
		}
	}
	if streamed != "streamed" || toolName != "lookup" || toolInput != `{"q":"x"}` || calls.Load() != 2 {
		t.Fatalf("stream = %q, tool = %q %q, calls = %d", streamed, toolName, toolInput, calls.Load())
	}
}

func TestBedrockGatewayStreamExceptionIsAnError(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
		_ = eventstream.NewEncoder().Encode(w, eventstream.Message{Headers: eventstream.Headers{{Name: ":message-type", Value: eventstream.StringValue("exception")}, {Name: ":event-type", Value: eventstream.StringValue("validationException")}}, Payload: []byte(`{"message":"synthetic-secret"}`)})
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var sawError bool
	for _, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}) {
		if err != nil {
			sawError = true
			if strings.Contains(err.Error(), "synthetic-secret") {
				t.Fatal("stream exception exposed gateway response body")
			}
		}
	}
	if !sawError {
		t.Fatal("stream exception was treated as success")
	}
}

func TestBedrockGatewayErrorBodyIsRedacted(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"echoed synthetic-token and private-route"}`))
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL+"/private-route", "synthetic-token", "")
	cfg.Stream = false
	_, _, err := TestConnection(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), "synthetic-token") || strings.Contains(err.Error(), "private-route") {
		t.Fatalf("unsafe connection error: %v", err)
	}
}

func TestBedrockGatewayQuotaClassificationAfterRedaction(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, upstreamBody string
		wantStatus         int
	}{
		{"exhausted", `{"message":"quota_exceeded synthetic-secret"}`, http.StatusPaymentRequired},
		{"transient", `{"message":"rate limit reached synthetic-secret"}`, http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(tc.upstreamBody))
			}))
			defer server.Close()
			transport := quotaAwareTransport{base: &bedrockGatewayTransport{
				base: http.DefaultTransport, baseURL: server.URL, token: "synthetic-token", model: "test.model",
			}}
			req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/messages", strings.NewReader(`{"stream":false}`))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != tc.wantStatus || strings.Contains(string(body), "synthetic-secret") {
				t.Fatalf("status=%d body=%q err=%v", resp.StatusCode, body, err)
			}
		})
	}
}

func TestBedrockGatewayDoesNotFollowRedirectWithToken(t *testing.T) {
	t.Parallel()
	var redirected atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", first.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}})
	if err == nil || redirected.Load() {
		t.Fatal("redirect followed or treated as success")
	}
}

func TestBedrockGatewayEscapesModelARN(t *testing.T) {
	t.Parallel()
	const model = "arn:aws:bedrock:region:123456789012:foundation-model/test.model"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.EscapedPath(), "foundation-model%2Ftest.model") {
			t.Errorf("model path not escaped: %s", r.URL.EscapedPath())
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"type":"message","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn"}`))
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", model, server.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}); err != nil {
		t.Fatal(err)
	}
}

func TestBedrockGatewayChatCompletionCompleteAndStream(t *testing.T) {
	t.Parallel()
	const okBody = `{"choices":[{"finish_reason":"stop","index":0,"message":{"content":"OK","reasoning":"The user asked for OK.","role":"assistant"}}],"object":"chat.completion","usage":{"completion_tokens":33,"prompt_tokens":33}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "response-stream") {
			_, _ = w.Write([]byte(okBody))
			return
		}
		_, _ = w.Write([]byte(okBody))
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	msg, stop, usage, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}})
	if err != nil || msg.Text() != "OK" || stop != "end_turn" || usage.InputTokens != 33 || usage.OutputTokens != 33 {
		t.Fatalf("complete text=%q stop=%q usage=%+v err=%v", msg.Text(), stop, usage, err)
	}
	var thought string
	for _, b := range msg.Content {
		if b.Type == llm.BlockThinking {
			thought = b.Thinking
		}
	}
	if thought != "The user asked for OK." {
		t.Fatalf("thinking = %q", thought)
	}
	var streamed, thoughtStream string
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}) {
		if err != nil {
			t.Fatal(err)
		}
		switch ev.Type {
		case llm.SETextDelta:
			streamed += ev.Text
		case llm.SEThinkingDelta:
			thoughtStream += ev.Text
		}
	}
	if streamed != "OK" || thoughtStream != "The user asked for OK." {
		t.Fatalf("json stream text=%q thinking=%q", streamed, thoughtStream)
	}
}

func TestBedrockGatewayChatCompletionChunkStream(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
		enc := eventstream.NewEncoder()
		for _, payload := range []string{
			`{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"reasoning":"think"},"finish_reason":null}]}`,
			`{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":null}]}`,
			`{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"lookup","arguments":""}}]}}]}`,
			`{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"q\":\"x\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`,
		} {
			if err := enc.Encode(w, eventstream.Message{Headers: eventstream.Headers{{Name: ":message-type", Value: eventstream.StringValue("event")}, {Name: ":event-type", Value: eventstream.StringValue("chunk")}}, Payload: []byte(payload)}); err != nil {
				t.Error(err)
			}
		}
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var streamed, thought, toolName, toolInput, stop string
	var usage llm.Usage
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}) {
		if err != nil {
			t.Fatal(err)
		}
		switch ev.Type {
		case llm.SETextDelta:
			streamed += ev.Text
		case llm.SEThinkingDelta:
			thought += ev.Text
		case llm.SEToolUseStart:
			toolName = ev.ToolName
		case llm.SEToolInputJSON:
			toolInput += ev.Text
		case llm.SEMessageDelta:
			stop = ev.StopReason
			usage = ev.Usage
		}
	}
	if streamed != "OK" || thought != "think" || toolName != "lookup" || toolInput != `{"q":"x"}` || stop != "tool_use" || usage.InputTokens != 3 || usage.OutputTokens != 2 {
		t.Fatalf("text=%q thinking=%q tool=%q %q stop=%q usage=%+v", streamed, thought, toolName, toolInput, stop, usage)
	}
}

func TestBedrockGatewayChatCompletionToolCall(t *testing.T) {
	t.Parallel()
	const body = `{"object":"chat.completion","choices":[{"finish_reason":"tool_calls","message":{"content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"q\":\"x\"}"}},{"id":"call_2","type":"function","function":{"name":"fetch","arguments":"{\"u\":\"y\"}"}}]}}]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	msg, stop, _, err := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}})
	uses := msg.ToolUses()
	if err != nil || stop != "tool_use" || len(uses) != 2 || uses[0].Name != "lookup" || string(uses[0].Input) != `{"q":"x"}` || uses[1].Name != "fetch" || string(uses[1].Input) != `{"u":"y"}` {
		t.Fatalf("stop=%q uses=%+v err=%v", stop, uses, err)
	}
	// A gateway that answers a streaming request with a plain chat.completion.
	var names, inputs []string
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}) {
		if err != nil {
			t.Fatal(err)
		}
		switch ev.Type {
		case llm.SEToolUseStart:
			names = append(names, ev.ToolName)
		case llm.SEToolInputJSON:
			inputs = append(inputs, ev.Text)
		case llm.SEMessageDelta:
			stop = ev.StopReason
		}
	}
	if strings.Join(names, ",") != "lookup,fetch" || strings.Join(inputs, ",") != `{"q":"x"},{"u":"y"}` || stop != "tool_use" {
		t.Fatalf("stream tools=%v inputs=%v stop=%q", names, inputs, stop)
	}
}

func TestBedrockGatewayConnectionErrorIsRedacted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	baseURL := server.URL + "/synthetic-secret-path"
	server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", baseURL, "synthetic-token", "")
	cfg.Stream = false
	cfg.Retry.ConnectAttempts = -1
	_, _, err := TestConnection(context.Background(), cfg)
	if err == nil || err.Error() != "Bedrock gateway connection failed" {
		t.Fatalf("error = %v", err)
	}
}

func TestBedrockGatewayReasoningOnlyConnectionError(t *testing.T) {
	t.Parallel()
	const body = `{"choices":[{"finish_reason":"length","message":{"content":null,"reasoning":"still thinking about the reply"}}],"object":"chat.completion"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	cfg.Stream = false
	_, _, err := TestConnection(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "reasoning") || !strings.Contains(err.Error(), "max_tokens") || strings.Contains(err.Error(), "still thinking") {
		t.Fatalf("error = %v", err)
	}
}

func TestBedrockGatewayUnexpectedShapeIsStructural(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"secret":"synthetic-token","object":"weird"}`))
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	cfg.Stream = false
	_, _, err := TestConnection(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "chat completion") || !strings.Contains(err.Error(), "object=weird") || strings.Contains(err.Error(), "synthetic-token") {
		t.Fatalf("error = %v", err)
	}
}

func TestBedrockGatewayRetriesChatCompletionRequest(t *testing.T) {
	t.Parallel()
	const okBody = `{"choices":[{"finish_reason":"stop","message":{"content":"OK","role":"assistant"}}],"object":"chat.completion"}`
	var mu sync.Mutex
	var bodies [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, append([]byte(nil), raw...))
		mu.Unlock()
		if bytes.Contains(raw, []byte("anthropic_version")) || bytes.Contains(raw, []byte("input_schema")) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"rejected synthetic-secret"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(okBody))
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	req := llm.CompletionRequest{
		System:    []string{"sys"},
		Messages:  []llm.Message{llm.UserText("hi")},
		Tools:     []llm.ToolSchema{{Name: "lookup", Description: "d", InputSchema: map[string]any{"type": "object"}}},
		MaxTokens: 100,
	}
	for range 2 {
		msg, _, _, err := p.Complete(context.Background(), req)
		if err != nil || msg.Text() != "OK" {
			t.Fatalf("complete text=%q err=%v", msg.Text(), err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 3 {
		t.Fatalf("calls = %d, want anthropic 400, chat retry, then a direct chat request", len(bodies))
	}
	if !bytes.Contains(bodies[0], []byte("input_schema")) {
		t.Fatalf("first request was not an Anthropic tool body: %s", bodies[0])
	}
	for i, body := range bodies[1:] {
		var doc struct {
			AnthropicVersion string `json:"anthropic_version"`
			Messages         []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			Tools []struct {
				Function struct {
					Name       string          `json:"name"`
					Parameters json.RawMessage `json:"parameters"`
				} `json:"function"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.AnthropicVersion != "" || bytes.Contains(body, []byte("input_schema")) || bytes.Contains(body, []byte("synthetic-secret")) {
			t.Fatalf("call %d was not a chat completion: %s", i+2, body)
		}
		var user string
		sawSystem := false
		for _, m := range doc.Messages {
			if m.Role == "system" && m.Content == "sys" {
				sawSystem = true
			}
			if m.Role == "user" {
				user = m.Content
			}
		}
		if !sawSystem || user != "hi" || len(doc.Tools) != 1 || doc.Tools[0].Function.Name != "lookup" || !bytes.Contains(doc.Tools[0].Function.Parameters, []byte("object")) {
			t.Fatalf("call %d messages=%+v tools=%+v", i+2, doc.Messages, doc.Tools)
		}
	}
}

func TestBedrockGatewayChatRequestRejectionStaysRedacted(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"message":"rejected synthetic-secret"}`))
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = p.Complete(context.Background(), llm.CompletionRequest{
		Messages:  []llm.Message{llm.UserText("hi")},
		Tools:     []llm.ToolSchema{{Name: "lookup", Description: "d", InputSchema: map[string]any{"type": "object"}}},
		MaxTokens: 32,
	})
	if err == nil || !strings.Contains(err.Error(), "400") || strings.Contains(err.Error(), "synthetic-secret") {
		t.Fatalf("error = %v", err)
	}
}

func TestBedrockGatewayRejectsUnsafeConfig(t *testing.T) {
	t.Parallel()
	for _, cfg := range []Config{
		ConfigFrom("bedrock-gateway", "model", "", "token", ""),
		ConfigFrom("bedrock-gateway", "model", "https://example.com", "", ""),
		ConfigFrom("bedrock-gateway", "model", "https://example.com", "token", ""),
	} {
		if cfg.BaseURL != "" && cfg.APIKey != "" {
			cfg.CustomHeaders = "Authorization: stolen"
		}
		if _, err := cfg.NewProvider(); err == nil {
			t.Errorf("accepted unsafe config: %+v", cfg)
		}
	}
	if _, err := ParseBedrockGatewayHeaders("X-Test: ok\nInjected: x\r\nBad: y\x00"); err == nil {
		t.Fatal("accepted control characters")
	}
}

// OpenAI-style streams send usage in a last chunk with no choices, after the
// finish_reason chunk. That usage must reach the converted message_delta.
func TestBedrockGatewayChatChunkStreamTrailingUsage(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
		enc := eventstream.NewEncoder()
		for _, payload := range []string{
			`{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":null}]}`,
			`{"object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			`{"object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":1234,"completion_tokens":56}}`,
		} {
			if err := enc.Encode(w, eventstream.Message{Headers: eventstream.Headers{{Name: ":message-type", Value: eventstream.StringValue("event")}, {Name: ":event-type", Value: eventstream.StringValue("chunk")}}, Payload: []byte(payload)}); err != nil {
				t.Error(err)
			}
		}
	}))
	defer server.Close()
	cfg := ConfigFrom("bedrock-gateway", "test.model", server.URL, "synthetic-token", "")
	p, err := cfg.NewProvider()
	if err != nil {
		t.Fatal(err)
	}
	var streamed, stop string
	var usage llm.Usage
	stops := 0
	for ev, err := range p.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("hello")}}) {
		if err != nil {
			t.Fatal(err)
		}
		switch ev.Type {
		case llm.SETextDelta:
			streamed += ev.Text
		case llm.SEMessageDelta:
			stop = ev.StopReason
			usage = ev.Usage
		case llm.SEMessageStop:
			stops++
		}
	}
	if streamed != "OK" || stop != "end_turn" || stops != 1 || usage.InputTokens != 1234 || usage.OutputTokens != 56 {
		t.Fatalf("text=%q stop=%q stops=%d usage=%+v", streamed, stop, stops, usage)
	}
}

func TestValidateBedrockGatewayLocalhostCaseInsensitive(t *testing.T) {
	for _, rawURL := range []string{"http://LOCALHOST:8080", "http://Localhost:8080/bedrock"} {
		if _, err := validateBedrockGateway(rawURL, "tok", "anthropic.claude-v2", ""); err != nil {
			t.Errorf("validateBedrockGateway(%q) failed: %v", rawURL, err)
		}
	}
	if _, err := validateBedrockGateway("http://EXAMPLE.COM:8080", "tok", "anthropic.claude-v2", ""); err == nil {
		t.Error("validateBedrockGateway(http://EXAMPLE.COM:8080) unexpectedly succeeded")
	}
}
