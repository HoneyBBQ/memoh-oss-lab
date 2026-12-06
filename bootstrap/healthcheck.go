package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultHealthcheckTimeout bounds a single local readiness probe HTTP request.
	DefaultHealthcheckTimeout = 2 * time.Second

	healthcheckPath        = "/readyz"
	healthcheckLoopbackIP4 = "127.0.0.1"
	healthcheckMaxDrain    = 64 * 1024
)

// ReadyzURLFromListenAddr normalizes a TCP listen address such as ":18080",
// "0.0.0.0:18080", "[::]:18080", "127.0.0.1:18090", "localhost:18080", or
// "[::1]:18080" into a local HTTP "/readyz" probe URL.
// It returns an empty string when listenAddr is not a valid host:port address with a non-empty port.
func ReadyzURLFromListenAddr(listenAddr string) string {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	port = strings.TrimSpace(port)
	if port == "" {
		return ""
	}
	return (&url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(normalizeHealthcheckHost(host), port),
		Path:   healthcheckPath,
	}).String()
}

// ResolveHealthcheckURL resolves the readiness probe target URL for a service CLI
// without opening infrastructure connections or running full configuration validation.
// Resolution precedence is:
//  1. explicitURL (from -healthcheck-url), if non-empty.
//  2. envKey environment variable (for example MEMOH_PUBLIC_HTTP__ADDR), if set.
//  3. <yamlSection>.addr inside configPath, if configPath exists and defines it.
//  4. defaultAddr (for example ":18080" or ":18090").
func ResolveHealthcheckURL(explicitURL, configPath, yamlSection, envKey, defaultAddr string) string {
	if trimmed := strings.TrimSpace(explicitURL); trimmed != "" {
		return trimmed
	}
	if key := strings.TrimSpace(envKey); key != "" {
		if envAddr := strings.TrimSpace(os.Getenv(key)); envAddr != "" {
			return ReadyzURLFromListenAddr(envAddr)
		}
	}
	if yamlAddr := readYAMLSectionAddr(configPath, yamlSection); yamlAddr != "" {
		return ReadyzURLFromListenAddr(yamlAddr)
	}
	return ReadyzURLFromListenAddr(defaultAddr)
}

// RunHealthcheck executes an HTTP GET readiness probe against rawURL with a
// DefaultHealthcheckTimeout bound and returns nil only when the server responds
// with HTTP 200 OK. Redirects are not followed.
func RunHealthcheck(ctx context.Context, rawURL string) error {
	if ctx == nil {
		return errors.New("healthcheck context is required")
	}
	target, err := parseHealthcheckURL(rawURL)
	if err != nil {
		return err
	}

	probeCtx, cancel := context.WithTimeout(ctx, DefaultHealthcheckTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return fmt.Errorf("build healthcheck request: %w", err)
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{Timeout: DefaultHealthcheckTimeout}).DialContext,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   DefaultHealthcheckTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck request failed: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, healthcheckMaxDrain))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck returned status %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return nil
}

func parseHealthcheckURL(rawURL string) (string, error) {
	target := strings.TrimSpace(rawURL)
	if target == "" {
		return "", errors.New("healthcheck URL is empty")
	}
	parsed, err := url.Parse(target)
	if err != nil {
		return "", fmt.Errorf("invalid healthcheck URL %q: %w", target, err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("invalid healthcheck URL %q: scheme must be http or https with non-empty host", target)
	}
	return parsed.String(), nil
}

func normalizeHealthcheckHost(host string) string {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" || trimmed == "*" || strings.EqualFold(trimmed, "localhost") {
		return healthcheckLoopbackIP4
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		if ip.IsUnspecified() {
			return healthcheckLoopbackIP4
		}
		return ip.String()
	}
	return trimmed
}

func readYAMLSectionAddr(configPath, section string) string {
	trimmedPath := strings.TrimSpace(configPath)
	trimmedSection := strings.TrimSpace(section)
	if trimmedPath == "" || trimmedSection == "" {
		return ""
	}
	data, err := readConfigFileSafe(trimmedPath)
	if err != nil {
		return ""
	}
	return extractYAMLSectionAddr(string(data), trimmedSection)
}

func readConfigFileSafe(fullPath string) ([]byte, error) {
	cleaned := filepath.Clean(fullPath)
	root, err := os.OpenRoot(filepath.Dir(cleaned))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return root.ReadFile(filepath.Base(cleaned))
}

func extractYAMLSectionAddr(content, section string) string {
	sectionPrefix := section + ":"
	inSection := false
	childIndent := -1

	for rawLine := range strings.SplitSeq(content, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if !inSection {
			if indent != 0 || !strings.HasPrefix(line, sectionPrefix) {
				continue
			}
			rest := strings.TrimSpace(strings.TrimPrefix(line, sectionPrefix))
			if strings.HasPrefix(rest, "{") {
				return parseFlowMappingAddr(rest)
			}
			if rest == "" || strings.HasPrefix(rest, "#") {
				inSection = true
			}
			continue
		}
		if indent == 0 {
			break
		}
		if childIndent < 0 {
			childIndent = indent
		}
		if indent != childIndent {
			continue
		}
		if rest, ok := strings.CutPrefix(trimmed, "addr:"); ok {
			return parseYAMLScalar(rest)
		}
	}
	return ""
}

func parseFlowMappingAddr(flow string) string {
	inner := strings.TrimPrefix(strings.TrimSpace(flow), "{")
	if end := strings.IndexByte(inner, '}'); end >= 0 {
		inner = inner[:end]
	}
	for part := range strings.SplitSeq(inner, ",") {
		trimmed := strings.TrimSpace(part)
		if rest, ok := strings.CutPrefix(trimmed, "addr:"); ok {
			return parseYAMLScalar(rest)
		}
	}
	return ""
}

func parseYAMLScalar(raw string) string {
	val := strings.TrimSpace(raw)
	if val == "" || strings.HasPrefix(val, "#") {
		return ""
	}
	if val[0] == '"' || val[0] == '\'' {
		quote := val[0]
		if end := strings.IndexByte(val[1:], quote); end >= 0 {
			return strings.TrimSpace(val[1 : 1+end])
		}
		return ""
	}
	if idx := strings.Index(val, " #"); idx >= 0 {
		val = val[:idx]
	}
	return strings.TrimSpace(val)
}
