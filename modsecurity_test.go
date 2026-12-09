package traefik_modsecurity_plugin

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestModsecurity_ServeHTTP(t *testing.T) {

	req, err := http.NewRequest(http.MethodGet, "http://proxy.com/test", bytes.NewBuffer([]byte("Request")))

	if err != nil {
		log.Fatal(err)
	}

	type response struct {
		Body       string
		StatusCode int
	}

	serviceResponse := response{
		StatusCode: 200,
		Body:       "Response from service",
	}

	tests := []struct {
		name            string
		request         *http.Request
		wafResponse     response
		serviceResponse response
		expectBody      string
		expectStatus    int
		jailEnabled     bool
		jailConfig      *Config
	}{
		{
			name:    "Forward request when WAF found no threats",
			request: req.Clone(req.Context()),
			wafResponse: response{
				StatusCode: 200,
				Body:       "Response from waf",
			},
			serviceResponse: serviceResponse,
			expectBody:      "Response from service",
			expectStatus:    200,
			jailEnabled:     false,
		},
		{
			name:    "Intercepts request when WAF found threats",
			request: req.Clone(req.Context()),
			wafResponse: response{
				StatusCode: 403,
				Body:       "Response from waf",
			},
			serviceResponse: serviceResponse,
			expectBody:      "Response from waf",
			expectStatus:    403,
			jailEnabled:     false,
		},
		{
			name: "Inspects WebSocket handshakes",
			request: &http.Request{
				Body: http.NoBody,
				Header: http.Header{
					"Upgrade": []string{"websocket"},
				},
				Method: http.MethodGet,
				URL:    req.URL,
			},
			wafResponse: response{
				StatusCode: 403,
				Body:       "Request blocked",
			},
			serviceResponse: serviceResponse,
			expectBody:      "Request blocked",
			expectStatus:    403,
			jailEnabled:     false,
		},
		{
			name:    "Jail client after multiple bad requests",
			request: req.Clone(req.Context()),
			wafResponse: response{
				StatusCode: 403,
				Body:       "Response from waf",
			},
			serviceResponse: serviceResponse,
			expectBody:      "Too Many Requests\n",
			expectStatus:    http.StatusTooManyRequests,
			jailEnabled:     true,
			jailConfig: &Config{
				JailEnabled:                    true,
				BadRequestsThresholdCount:      3,
				BadRequestsThresholdPeriodSecs: 10,
				JailTimeDurationSecs:           10,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			modsecurityMockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				resp := http.Response{
					Body:       io.NopCloser(bytes.NewReader([]byte(tt.wafResponse.Body))),
					StatusCode: tt.wafResponse.StatusCode,
					Header:     http.Header{},
				}
				log.Printf("WAF Mock: status code: %d, body: %s", resp.StatusCode, tt.wafResponse.Body)
				forwardResponse(&resp, w)
			}))
			defer modsecurityMockServer.Close()

			httpServiceHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				resp := http.Response{
					Body:       io.NopCloser(bytes.NewReader([]byte(tt.serviceResponse.Body))),
					StatusCode: tt.serviceResponse.StatusCode,
					Header:     http.Header{},
				}
				log.Printf("Service Handler: status code: %d, body: %s", resp.StatusCode, tt.serviceResponse.Body)
				forwardResponse(&resp, w)
			})

			config := &Config{
				TimeoutMillis:                  2000,
				StrictWAF:                      true,
				ModSecurityUrl:                 modsecurityMockServer.URL,
				JailEnabled:                    tt.jailEnabled,
				BadRequestsThresholdCount:      25,
				BadRequestsThresholdPeriodSecs: 600,
				JailTimeDurationSecs:           600,
			}

			if tt.jailEnabled && tt.jailConfig != nil {
				config = tt.jailConfig
				config.ModSecurityUrl = modsecurityMockServer.URL
			}

			middleware, err := New(context.Background(), httpServiceHandler, config, "modsecurity-middleware")
			if err != nil {
				t.Fatalf("Failed to create middleware: %v", err)
			}

			newRequest := func() *http.Request {
				req := tt.request.Clone(tt.request.Context())
				if req.GetBody != nil {
					var err error
					req.Body, err = req.GetBody()
					if err != nil {
						t.Fatal(err)
					}
				}
				return req
			}

			rw := httptest.NewRecorder()

			for i := 0; i < config.BadRequestsThresholdCount; i++ {
				middleware.ServeHTTP(rw, newRequest())
				if tt.jailEnabled && i < config.BadRequestsThresholdCount-1 {
					assert.Equal(t, tt.wafResponse.StatusCode, rw.Result().StatusCode)
				}
			}

			rw = httptest.NewRecorder()
			middleware.ServeHTTP(rw, newRequest())
			resp := rw.Result()
			body, _ := io.ReadAll(resp.Body)
			assert.Equal(t, tt.expectBody, string(body))
			assert.Equal(t, tt.expectStatus, resp.StatusCode)
		})
	}
}

func TestModsecurity_JailExpiryDoesNotHang(t *testing.T) {
	var wafCalls atomic.Int32
	wafServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wafCalls.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer wafServer.Close()

	service := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	config := &Config{
		TimeoutMillis:                  2000,
		ModSecurityUrl:                 wafServer.URL,
		JailEnabled:                    true,
		BadRequestsThresholdCount:      1,
		BadRequestsThresholdPeriodSecs: 600,
		JailTimeDurationSecs:           1,
	}
	mw, err := New(context.Background(), service, config, "modsecurity-middleware")
	if err != nil {
		t.Fatalf("Failed to create middleware: %v", err)
	}

	newReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.RemoteAddr = "192.0.2.1:4242"
		return req
	}

	rw := httptest.NewRecorder()
	mw.ServeHTTP(rw, newReq())
	assert.Equal(t, http.StatusForbidden, rw.Code)

	rw = httptest.NewRecorder()
	mw.ServeHTTP(rw, newReq())
	assert.Equal(t, http.StatusTooManyRequests, rw.Code)

	time.Sleep(1100 * time.Millisecond)

	done := make(chan int, 1)
	go func() {
		rw := httptest.NewRecorder()
		mw.ServeHTTP(rw, newReq())
		done <- rw.Code
	}()

	select {
	case code := <-done:
		assert.Equal(t, http.StatusOK, code)
	case <-time.After(5 * time.Second):
		t.Fatal("request after jail expiry did not return: jail lock deadlock")
	}
}

func TestModsecurity_JailKeyIgnoresSourcePort(t *testing.T) {
	wafServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("attack") != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer wafServer.Close()

	service := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for _, tt := range []struct {
		name      string
		addrs     [3]string
		otherAddr string
	}{
		{"ipv4", [3]string{"192.0.2.1:40001", "192.0.2.1:40002", "192.0.2.1:40003"}, "192.0.2.2:40003"},
		{"ipv6", [3]string{"[2001:db8::1]:40001", "[2001:db8::1]:40002", "[2001:db8::1]:40003"}, "[2001:db8::2]:40003"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config := &Config{
				TimeoutMillis:                  2000,
				ModSecurityUrl:                 wafServer.URL,
				JailEnabled:                    true,
				BadRequestsThresholdCount:      2,
				BadRequestsThresholdPeriodSecs: 600,
				JailTimeDurationSecs:           600,
			}
			mw, err := New(context.Background(), service, config, "modsecurity-middleware")
			if err != nil {
				t.Fatalf("Failed to create middleware: %v", err)
			}

			send := func(target, remoteAddr string) int {
				req := httptest.NewRequest(http.MethodGet, target, nil)
				req.RemoteAddr = remoteAddr
				rw := httptest.NewRecorder()
				mw.ServeHTTP(rw, req)
				return rw.Code
			}

			// Each request comes from a new connection, so a new source port.
			assert.Equal(t, http.StatusForbidden, send("/?attack=1", tt.addrs[0]))
			assert.Equal(t, http.StatusForbidden, send("/?attack=1", tt.addrs[1]))
			assert.Equal(t, http.StatusTooManyRequests, send("/", tt.addrs[2]))
			assert.Equal(t, http.StatusOK, send("/", tt.otherAddr))
		})
	}
}

func TestModsecurity_RequiresWAFApproval(t *testing.T) {
	waf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/inspect/redirect" {
			http.Redirect(w, r, "/inspect/valid", http.StatusTemporaryRedirect)
			return
		}
		assert.Equal(t, "/inspect/valid%20path?count=1&count=2", r.RequestURI)
		assert.Equal(t, "app.example.com", r.Host)
		assert.Equal(t, "", r.Header.Get("Connection"))
		assert.Equal(t, "", r.Header.Get("Upgrade"))
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		assert.Equal(t, "data", string(body))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer waf.Close()

	config := CreateConfig()
	config.ModSecurityUrl = waf.URL + "/inspect/"
	config.StrictWAF = true
	config.MaxBodySize = 4
	service := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "websocket", r.Header.Get("Upgrade"))
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		assert.Equal(t, "data", string(body))
		w.WriteHeader(http.StatusCreated)
	})
	middleware, err := New(context.Background(), service, config, "waf")
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name   string
		path   string
		body   string
		length int64
		status int
	}{
		{"allowed", "/valid%20path?count=1&count=2", "data", 4, http.StatusCreated},
		{"redirect", "/redirect", "data", 4, http.StatusBadGateway},
		{"oversized", "/valid", "12345", 5, http.StatusRequestEntityTooLarge},
		{"oversized streaming", "/valid", "12345", -1, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://app.example.com"+tt.path, strings.NewReader(tt.body))
			req.ContentLength = tt.length
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
			rw := httptest.NewRecorder()
			middleware.ServeHTTP(rw, req)
			assert.Equal(t, tt.status, rw.Code)
		})
	}
}

func TestModsecurity_PreviousReleaseDefaults(t *testing.T) {
	var wafCalls atomic.Int32
	waf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wafCalls.Add(1)
		assert.NotEqual(t, "app.example.com", r.Host)
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/allowed", http.StatusTemporaryRedirect)
		case "/large":
			copied, err := io.Copy(io.Discard, r.Body)
			if assert.NoError(t, err) {
				assert.Equal(t, int64(10<<20)+1, copied)
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer waf.Close()

	config := CreateConfig()
	config.ModSecurityUrl = waf.URL
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	middleware, err := New(context.Background(), backend, config, "waf")
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/redirect", "/allowed", "/allowed", "/large", "/socket"} {
		t.Run(path, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			if path == "/large" {
				req = httptest.NewRequest(http.MethodPost, path, strings.NewReader(strings.Repeat("a", (10<<20)+1)))
			}
			req.Host = "app.example.com"
			if path == "/socket" {
				req.Header.Set("Upgrade", "websocket")
			}
			rw := httptest.NewRecorder()
			middleware.ServeHTTP(rw, req)
			assert.Equal(t, http.StatusCreated, rw.Code)
		})
	}
	assert.Equal(t, int32(6), wafCalls.Load())
}

func TestModsecurity_InspectsUpgradeRequestsInBothModes(t *testing.T) {
	for _, mode := range []struct {
		name   string
		strict bool
	}{
		{"default", false},
		{"strict", true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			for _, tt := range []struct {
				name       string
				method     string
				body       string
				wafStatus  int
				wantStatus int
			}{
				{"approved handshake", http.MethodGet, "", http.StatusNoContent, http.StatusOK},
				{"denied handshake", http.MethodGet, "", http.StatusForbidden, http.StatusForbidden},
				{"denied upload", http.MethodPost, "sample body", http.StatusForbidden, http.StatusForbidden},
				{"redirected handshake", http.MethodGet, "", http.StatusTemporaryRedirect, http.StatusBadGateway},
			} {
				t.Run(tt.name, func(t *testing.T) {
					var wafCalls atomic.Int32
					waf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						wafCalls.Add(1)
						assert.Equal(t, tt.method, r.Method)
						assert.Equal(t, "/socket?room=demo", r.RequestURI)
						for _, name := range []string{"Connection", "Upgrade", "Expect", "X-Connection-Only"} {
							assert.Empty(t, r.Header.Get(name), name)
						}
						assert.Equal(t, "13", r.Header.Get("Sec-WebSocket-Version"))
						body, err := io.ReadAll(r.Body)
						assert.NoError(t, err)
						assert.Equal(t, tt.body, string(body))
						if tt.wafStatus == http.StatusTemporaryRedirect {
							w.Header().Set("Location", "/other")
						}
						w.WriteHeader(tt.wafStatus)
					}))
					defer waf.Close()

					backendCalls := 0
					backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						backendCalls++
						assert.Equal(t, "websocket", r.Header.Get("Upgrade"))
						assert.Equal(t, "Upgrade, X-Connection-Only", r.Header.Get("Connection"))
						assert.Empty(t, r.Header.Values("X-Connection-Only"))
						assert.Equal(t, "13", r.Header.Get("Sec-WebSocket-Version"))
						w.WriteHeader(http.StatusOK)
					})
					config := CreateConfig()
					config.ModSecurityUrl = waf.URL
					config.StrictWAF = mode.strict
					middleware, err := New(context.Background(), backend, config, "waf")
					if err != nil {
						t.Fatal(err)
					}
					req := httptest.NewRequest(tt.method, "/socket?room=demo", strings.NewReader(tt.body))
					req.Header.Set("Connection", "Upgrade, X-Connection-Only")
					req.Header.Set("X-Connection-Only", "local")
					req.Header.Set("Upgrade", "websocket")
					req.Header.Set("Sec-WebSocket-Version", "13")
					if tt.body != "" {
						req.Header.Set("Expect", "100-continue")
					}
					rw := httptest.NewRecorder()
					middleware.ServeHTTP(rw, req)
					assert.Equal(t, "local", req.Header.Get("X-Connection-Only"))
					assert.Equal(t, tt.wantStatus, rw.Code)
					assert.Equal(t, int32(1), wafCalls.Load())
					if tt.wantStatus == http.StatusOK {
						assert.Equal(t, 1, backendCalls)
					} else {
						assert.Zero(t, backendCalls)
					}
				})
			}
		})
	}
}

func TestModsecurity_ConnectionHeadersOnRegularRequests(t *testing.T) {
	check := func(r *http.Request) {
		t.Helper()
		assert.Empty(t, r.Header.Values("X-Local-One"))
		assert.Empty(t, r.Header.Values("X-Local-Two"))
		assert.Equal(t, "visible", r.Header.Get("X-App"))
	}
	waf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		check(r)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer waf.Close()
	cfg := CreateConfig()
	cfg.ModSecurityUrl = waf.URL
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		check(r)
		w.WriteHeader(http.StatusCreated)
	})
	middleware, err := New(context.Background(), next, cfg, "waf")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Add("Connection", "keep-alive, x-local-one")
	req.Header.Add("Connection", "X-LOCAL-TWO")
	req.Header.Set("X-Local-One", "first")
	req.Header.Set("X-Local-Two", "second")
	req.Header.Set("X-App", "visible")
	rw := httptest.NewRecorder()
	middleware.ServeHTTP(rw, req)
	assert.Equal(t, http.StatusCreated, rw.Code)
	assert.Equal(t, "first", req.Header.Get("X-Local-One"))
}

func TestModsecurity_ForwardsAfterApprovalHeaders(t *testing.T) {
	release := make(chan struct{})
	waf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
			io.WriteString(w, "done")
		case <-r.Context().Done():
		}
	}))
	defer waf.Close()

	cfg := CreateConfig()
	cfg.ModSecurityUrl = waf.URL
	cfg.TimeoutMillis = 10000
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	})
	middleware, err := New(context.Background(), next, cfg, "waf")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		rw := httptest.NewRecorder()
		middleware.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/", nil))
		done <- rw.Code
	}()
	defer close(release)
	select {
	case code := <-done:
		assert.Equal(t, http.StatusCreated, code)
	case <-time.After(2 * time.Second):
		t.Fatal("approved request waited for the WAF response body")
	}
}

func TestModsecurity_ReusesWAFConnectionsAfterBurst(t *testing.T) {
	const burst = 4
	var connections atomic.Int32
	arrivals := make(chan struct{}, burst)
	release := make(chan struct{}, burst)
	waf := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrivals <- struct{}{}
		select {
		case <-release:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	}))
	waf.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	waf.Start()
	defer waf.Close()

	config := CreateConfig()
	config.ModSecurityUrl = waf.URL
	config.TimeoutMillis = 5000
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	middleware, err := New(context.Background(), next, config, "waf")
	if err != nil {
		t.Fatal(err)
	}

	for round := 0; round < 2; round++ {
		status := make(chan int, burst)
		for i := 0; i < burst; i++ {
			go func() {
				rw := httptest.NewRecorder()
				middleware.ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/", nil))
				status <- rw.Code
			}()
		}
		for i := 0; i < burst; i++ {
			select {
			case <-arrivals:
			case <-time.After(5 * time.Second):
				t.Fatal("not all requests reached the WAF")
			}
		}
		for i := 0; i < burst; i++ {
			release <- struct{}{}
		}
		for i := 0; i < burst; i++ {
			assert.Equal(t, http.StatusOK, <-status)
		}
	}
	assert.Equal(t, int32(burst), connections.Load(), "the second burst should reuse the first burst's connections")
}
