package server

import (
	"context"
	"log"
	"os"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// secretEnv lists the credentials read from the environment only at startup:
// ARTEX_PG_DSN and ARTEX_PG_PASSWORD by NewManager (the password is a separate
// variable so Docker Compose does not paste it into a URL), ARTEX_SECRET_KEY,
// and the LLM API keys and custom headers by agent.FromEnv inside New.
// agent.FromEnv also reads ARTEX_LLM_PROXY and ARTEX_LLM_BASE_URL: both are URLs that
// can carry credentials in their userinfo (http://user:pass@proxy:3128). The archive
// store also captures ARTEX_ARCHIVE_S3_* credentials during New, before the scrub,
// so the client can use them without passing them to agent child processes.
// NewManager also reads ARTEX_JEPA_TOKEN, the bearer token of the world model
// service (jepa.FromEnv). telemetry.Init reads OTEL_EXPORTER_OTLP_HEADERS and
// OTEL_EXPORTER_OTLP_TRACES_HEADERS, which usually carry the collector's
// Authorization header, before New.
//
// When direct Bedrock is configured at startup and an AWS credential variable
// has a value, the server captures the AWS SDK credential cache before the scrub.
// Region, profile, and shared-file settings remain outside the scrub list and
// are reloaded for every provider build.
var awsCredentialEnv = []string{
	"AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SESSION_TOKEN",
	"AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
}

var secretEnv = append([]string{
	"ARTEX_PG_DSN", "ARTEX_PG_PASSWORD", "ARTEX_SECRET_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
	"ARTEX_LLM_API_KEY", "ARTEX_LLM_CUSTOM_HEADERS",
	"ARTEX_LLM_PROXY", "ARTEX_LLM_BASE_URL",
	"ARTEX_ARCHIVE_S3_ACCESS_KEY_ID", "ARTEX_ARCHIVE_S3_SECRET_ACCESS_KEY", "ARTEX_ARCHIVE_S3_SESSION_TOKEN",
	"ARTEX_JEPA_TOKEN",
	"OTEL_EXPORTER_OTLP_HEADERS", "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
}, awsCredentialEnv...)

func hasAWSCredentialEnv() bool {
	for _, name := range awsCredentialEnv {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return true
		}
	}
	return false
}

func captureAndScrubBedrockAWSEnv(ctx context.Context, listProfiles func(context.Context) ([]*db.LLMProfile, error)) *agent.BedrockAWSCredentials {
	defer func() {
		for _, name := range awsCredentialEnv {
			_ = os.Unsetenv(name)
		}
	}()
	if !hasAWSCredentialEnv() {
		return nil
	}
	profiles, err := listProfiles(ctx)
	if err != nil {
		log.Print("[engine] skipping startup AWS credential capture for Bedrock because saved LLM profiles could not be checked")
		return nil
	}
	if !directBedrockConfigured(os.Getenv("ARTEX_LLM_PROVIDER"), profiles) {
		return nil
	}
	// The SDK ignores empty values but uses whitespace as given. The role session
	// name isn't secret, but STS rejects a blank one.
	for _, name := range append([]string{"AWS_ROLE_SESSION_NAME"}, awsCredentialEnv...) {
		if strings.TrimSpace(os.Getenv(name)) == "" {
			_ = os.Unsetenv(name)
		}
	}
	credentials, err := agent.LoadBedrockAWSCredentials(ctx)
	if err != nil {
		log.Printf("[engine] capture AWS credentials for Bedrock failed: %v", err)
	}
	return credentials
}

func directBedrockConfigured(envProvider string, profiles []*db.LLMProfile) bool {
	if strings.EqualFold(strings.TrimSpace(envProvider), string(agent.FormatBedrock)) {
		return true
	}
	// Any saved profile can be used by a task or chat, including profiles
	// excluded from the global failover pool.
	for _, profile := range profiles {
		if profile.Format == string(agent.FormatBedrock) {
			return true
		}
	}
	return false
}

// ScrubSecretEnv removes secretEnv from the process environment once startup has
// read it. Child processes (agent shells, custom tools, MCP stdio servers) copy
// os.Environ() when they are spawned, so they no longer inherit these values.
//
// It runs inside New, after both readers and before the MCP discovery goroutine
// and the task resume loop: both can spawn children, and resuming a task starts
// workers that run shells. Scrubbing in main after New returned left that window
// open.
func ScrubSecretEnv() {
	for _, k := range secretEnv {
		_ = os.Unsetenv(k)
	}
}

// Option configures New. Options keep the test call sites unchanged: only the
// binary opts into scrubbing, because tests create several servers in one
// process and still need ARTEX_PG_DSN on later calls.
type Option func(*Server)

// WithSecretScrub makes New drop the startup secrets after reading them, before
// the MCP discovery goroutine and the task resume loop can spawn children.
func WithSecretScrub() Option { return func(s *Server) { s.scrubSecrets = true } }
