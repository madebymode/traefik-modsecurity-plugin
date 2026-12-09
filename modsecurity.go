// Package traefik_modsecurity_plugin a modsecurity plugin.
package traefik_modsecurity_plugin

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	maxJailEntries    = 65536
	jailCleanupPeriod = time.Minute
)

// Config the plugin configuration.
type Config struct {
	TimeoutMillis                  int64  `json:"timeoutMillis,omitempty"`
	ModSecurityUrl                 string `json:"modSecurityUrl,omitempty"`
	MaxBodySize                    int64  `json:"maxBodySize,omitempty"`
	StrictWAF                      bool   `json:"strictWAF,omitempty"`
	JailEnabled                    bool   `json:"jailEnabled,omitempty"`
	BadRequestsThresholdCount      int    `json:"badRequestsThresholdCount,omitempty"`
	BadRequestsThresholdPeriodSecs int    `json:"badRequestsThresholdPeriodSecs,omitempty"` // Period in seconds to track attempts
	JailTimeDurationSecs           int    `json:"jailTimeDurationSecs,omitempty"`           // How long a client spends in Jail in seconds
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		TimeoutMillis:                  2000,
		JailEnabled:                    false,
		BadRequestsThresholdCount:      25,
		BadRequestsThresholdPeriodSecs: 600,
		JailTimeDurationSecs:           600,
	}
}

// Modsecurity a Modsecurity plugin.
type Modsecurity struct {
	next                           http.Handler
	modSecurityURL                 string
	strictWAFURL                   *url.URL
	maxBodySize                    int64
	httpClient                     *http.Client
	noRedirectClient               *http.Client
	logger                         *log.Logger
	jailEnabled                    bool
	badRequestsThresholdCount      int
	badRequestsThresholdPeriodSecs int
	jailTimeDurationSecs           int
	jail                           map[string][]time.Time
	jailRelease                    map[string]time.Time
	jailMutex                      sync.Mutex
	nextJailCleanup                time.Time
}

// New creates a new Modsecurity plugin with the given configuration.
// It returns an HTTP handler that can be integrated into the Traefik middleware chain.
func New(_ context.Context, next http.Handler, config *Config, _ string) (http.Handler, error) {
	if config.ModSecurityUrl == "" {
		return nil, fmt.Errorf("modSecurityUrl cannot be empty")
	}
	if config.MaxBodySize < 0 {
		return nil, fmt.Errorf("maxBodySize cannot be negative")
	}

	// Use a custom client with predefined timeout of 2 seconds
	var timeout time.Duration
	if config.TimeoutMillis == 0 {
		timeout = 2 * time.Second
	} else {
		timeout = time.Duration(config.TimeoutMillis) * time.Millisecond
	}

	// dialer is a custom net.Dialer with a specified timeout and keep-alive duration.
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	// transport is a custom http.Transport with various timeouts and configurations for optimal performance.
	transport := &http.Transport{
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
	}
	client := &http.Client{Timeout: timeout, Transport: transport}
	noRedirectClient := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var wafURL *url.URL
	if config.StrictWAF {
		var err error
		wafURL, err = url.Parse(config.ModSecurityUrl)
		if err != nil || wafURL.Hostname() == "" || (wafURL.Scheme != "http" && wafURL.Scheme != "https") ||
			wafURL.User != nil || wafURL.ForceQuery || wafURL.RawQuery != "" || strings.Contains(config.ModSecurityUrl, "#") {
			return nil, fmt.Errorf("modSecurityUrl must be an absolute HTTP or HTTPS URL without credentials, query, or fragment")
		}
		if config.TimeoutMillis < 0 || config.TimeoutMillis > int64(time.Duration(1<<63-1)/time.Millisecond) {
			return nil, fmt.Errorf("timeoutMillis is out of range")
		}
		if config.JailEnabled {
			maxSeconds := int64(time.Duration(1<<63-1) / time.Second)
			if config.BadRequestsThresholdCount <= 0 ||
				config.BadRequestsThresholdPeriodSecs <= 0 || int64(config.BadRequestsThresholdPeriodSecs) > maxSeconds ||
				config.JailTimeDurationSecs <= 0 || int64(config.JailTimeDurationSecs) > maxSeconds {
				return nil, fmt.Errorf("jail threshold, threshold period, and jail duration must be positive and within range")
			}
		}
	}

	return &Modsecurity{
		modSecurityURL:                 config.ModSecurityUrl,
		strictWAFURL:                   wafURL,
		maxBodySize:                    config.MaxBodySize,
		next:                           next,
		httpClient:                     client,
		noRedirectClient:               noRedirectClient,
		logger:                         log.New(os.Stdout, "", log.LstdFlags),
		jailEnabled:                    config.JailEnabled,
		badRequestsThresholdCount:      config.BadRequestsThresholdCount,
		badRequestsThresholdPeriodSecs: config.BadRequestsThresholdPeriodSecs,
		jailTimeDurationSecs:           config.JailTimeDurationSecs,
		jail:                           make(map[string][]time.Time),
		jailRelease:                    make(map[string]time.Time),
	}, nil
}

func (a *Modsecurity) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	strict := a.strictWAFURL != nil
	if strict && (req.URL.Opaque != "" || !strings.HasPrefix(req.URL.Path, "/") || req.Method == http.MethodConnect) {
		http.Error(rw, "Unsupported request target", http.StatusBadRequest)
		return
	}

	// Key the jail on the IP alone: RemoteAddr includes the ephemeral source port,
	// which changes with every new connection.
	clientIP := req.RemoteAddr
	if host, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
		clientIP = host
	}

	// Check if the client is in jail, if jail is enabled
	if a.jailEnabled && a.isClientInJail(clientIP) {
		a.logger.Printf("client %s is jailed", req.RemoteAddr)
		http.Error(rw, "Too Many Requests", http.StatusTooManyRequests)
		return
	}

	if a.maxBodySize > 0 && req.ContentLength > a.maxBodySize {
		http.Error(rw, "Request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		reader := req.Body
		if a.maxBodySize > 0 {
			reader = http.MaxBytesReader(rw, reader, a.maxBodySize)
		}
		defer reader.Close()
		var err error
		body, err = io.ReadAll(reader)
		if err != nil {
			var sizeErr *http.MaxBytesError
			if errors.As(err, &sizeErr) {
				http.Error(rw, "Request body too large", http.StatusRequestEntityTooLarge)
			} else if strict {
				http.Error(rw, "Could not read request body", http.StatusBadRequest)
			} else {
				http.Error(rw, "", http.StatusBadGateway)
			}
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	if strict && len(req.Trailer) != 0 {
		http.Error(rw, "Request trailers are unsupported", http.StatusBadRequest)
		return
	}

	proxyReq, err := http.NewRequestWithContext(req.Context(), req.Method, a.wafRequestURL(req), bytes.NewReader(body))
	if err != nil {
		http.Error(rw, "", http.StatusBadGateway)
		return
	}

	proxyReq.Header = req.Header.Clone()
	stripHopByHopHeaders(proxyReq.Header)
	// The client-facing server has already read the body and handled 100-continue.
	proxyReq.Header.Del("Expect")
	if strict {
		proxyReq.Host = req.Host
	}

	// An upgrade requires approval for the original handshake, before any redirect.
	requireApproval := strict || len(req.Header.Values("Upgrade")) != 0
	client := a.httpClient
	if requireApproval {
		client = a.noRedirectClient
	}
	resp, err := client.Do(proxyReq)
	if err != nil {
		a.logger.Print("failed to send HTTP request to ModSecurity")
		http.Error(rw, "", http.StatusBadGateway)
		return
	}
	if resp.StatusCode >= 400 {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden && a.jailEnabled {
			a.recordOffense(clientIP)
		}
		if strict {
			stripHopByHopHeaders(resp.Header)
		}
		forwardResponse(resp, rw)
		return
	}
	if requireApproval && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		resp.Body.Close()
		a.logger.Printf("unexpected ModSecurity response status: %d", resp.StatusCode)
		http.Error(rw, "", http.StatusBadGateway)
		return
	}

	// Drain small responses to let the transport reuse its connection to the WAF.
	if resp.ContentLength > 0 && resp.ContentLength <= 32<<10 {
		io.Copy(io.Discard, resp.Body)
	}
	resp.Body.Close()
	a.next.ServeHTTP(rw, requestForNext(req))
}

// Downstream middleware must see the same application headers the WAF inspected.
// Preserve Connection and Upgrade so Traefik can complete a protocol switch.
func requestForNext(req *http.Request) *http.Request {
	next := req
	for _, value := range req.Header.Values("Connection") {
		for _, option := range strings.Split(value, ",") {
			field := strings.TrimSpace(option)
			if strings.EqualFold(field, "Connection") || strings.EqualFold(field, "Upgrade") || len(req.Header.Values(field)) == 0 {
				continue
			}
			if next == req {
				next = req.WithContext(req.Context())
				next.Header = req.Header.Clone()
			}
			next.Header.Del(field)
		}
	}
	return next
}

func (a *Modsecurity) wafRequestURL(req *http.Request) string {
	if a.strictWAFURL == nil {
		requestURI := req.RequestURI
		if requestURI == "" {
			requestURI = req.URL.RequestURI()
		}
		return a.modSecurityURL + requestURI
	}

	// Preserve encoded paths and raw queries while keeping the configured WAF authority.
	target := *a.strictWAFURL
	target.RawPath = target.EscapedPath()
	if strings.HasSuffix(target.RawPath, "/") {
		target.RawPath = strings.TrimSuffix(target.RawPath, "/")
		target.Path = strings.TrimSuffix(target.Path, "/")
	}
	target.RawPath += req.URL.EscapedPath()
	target.Path += req.URL.Path
	target.RawQuery = req.URL.RawQuery
	target.ForceQuery = req.URL.ForceQuery
	return target.String()
}

func stripHopByHopHeaders(header http.Header) {
	for _, value := range header.Values("Connection") {
		for _, field := range strings.Split(value, ",") {
			header.Del(strings.TrimSpace(field))
		}
	}
	for _, field := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		header.Del(field)
	}
}

func forwardResponse(resp *http.Response, rw http.ResponseWriter) {
	for k, vv := range resp.Header {
		for _, v := range vv {
			rw.Header().Add(k, v)
		}
	}
	// Copy status
	rw.WriteHeader(resp.StatusCode)
	// Copy body
	io.Copy(rw, resp.Body)
}

func (a *Modsecurity) recordOffense(clientIP string) {
	a.jailMutex.Lock()
	defer a.jailMutex.Unlock()

	now := time.Now()
	a.cleanupJail(now)
	if release, exists := a.jailRelease[clientIP]; exists {
		if now.Before(release) {
			return
		}
		delete(a.jailRelease, clientIP)
	}
	if a.strictWAFURL != nil {
		if _, exists := a.jail[clientIP]; !exists && len(a.jail)+len(a.jailRelease) >= maxJailEntries {
			return
		}
	}
	// Remove offenses that are older than the threshold period
	if offenses, exists := a.jail[clientIP]; exists {
		newOffenses := offenses[:0]
		for _, offense := range offenses {
			if now.Sub(offense) <= time.Duration(a.badRequestsThresholdPeriodSecs)*time.Second {
				newOffenses = append(newOffenses, offense)
			}
		}
		a.jail[clientIP] = newOffenses
	}

	// Record the new offense
	a.jail[clientIP] = append(a.jail[clientIP], now)

	// Check if the client should be jailed
	if len(a.jail[clientIP]) >= a.badRequestsThresholdCount {
		a.logger.Printf("client %s reached threshold, putting in jail", clientIP)
		a.jailRelease[clientIP] = now.Add(time.Duration(a.jailTimeDurationSecs) * time.Second)
		delete(a.jail, clientIP)
	}
}

func (a *Modsecurity) isClientInJail(clientIP string) bool {
	a.jailMutex.Lock()
	defer a.jailMutex.Unlock()

	releaseTime, exists := a.jailRelease[clientIP]
	now := time.Now()
	if exists && !now.Before(releaseTime) {
		delete(a.jailRelease, clientIP)
		a.logger.Printf("client %s released from jail", clientIP)
	}
	a.cleanupJail(now)
	return exists && now.Before(releaseTime)
}

// cleanupJail is called with jailMutex held.
func (a *Modsecurity) cleanupJail(now time.Time) {
	if now.Before(a.nextJailCleanup) {
		return
	}
	a.nextJailCleanup = now.Add(jailCleanupPeriod)
	cutoff := now.Add(-time.Duration(a.badRequestsThresholdPeriodSecs) * time.Second)
	for clientIP, offenses := range a.jail {
		if offenses[len(offenses)-1].Before(cutoff) {
			delete(a.jail, clientIP)
		}
	}
	for clientIP, release := range a.jailRelease {
		if !now.Before(release) {
			delete(a.jailRelease, clientIP)
		}
	}
}
