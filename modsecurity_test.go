package traefik_modsecurity_plugin

import (
	"bytes"
	"context"
	"github.com/stretchr/testify/assert"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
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
			name: "Does not forward Websockets",
			request: &http.Request{
				Body: http.NoBody,
				Header: http.Header{
					"Upgrade": []string{"websocket"},
				},
				Method: http.MethodGet,
				URL:    req.URL,
			},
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
				JailEnabled:                true,
				BadRequestsThresholdCount:  3,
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
				TimeoutMillis:              2000,
				ModSecurityUrl:             modsecurityMockServer.URL,
				JailEnabled:                tt.jailEnabled,
				BadRequestsThresholdCount:  25,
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

			rw := httptest.NewRecorder()

			for i := 0; i < config.BadRequestsThresholdCount; i++ {
				middleware.ServeHTTP(rw, tt.request.Clone(tt.request.Context()))
				if tt.jailEnabled && i < config.BadRequestsThresholdCount-1 {
					assert.Equal(t, tt.wafResponse.StatusCode, rw.Result().StatusCode)
				}
			}

			rw = httptest.NewRecorder()
			middleware.ServeHTTP(rw, tt.request.Clone(tt.request.Context()))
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
		name  string
		addrs [3]string
	}{
		{"ipv4", [3]string{"192.0.2.1:40001", "192.0.2.1:40002", "192.0.2.1:40003"}},
		{"ipv6", [3]string{"[2001:db8::1]:40001", "[2001:db8::1]:40002", "[2001:db8::1]:40003"}},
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
		})
	}
}
