package rpcpolicy

import (
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type resolverFunc func(context.Context, string) ([]net.IPAddr, error)

func (f resolverFunc) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return f(ctx, host)
}

func ipAddrs(values ...string) []net.IPAddr {
	out := make([]net.IPAddr, 0, len(values))
	for _, value := range values {
		out = append(out, net.IPAddr{IP: net.ParseIP(value)})
	}
	return out
}

func TestValidateURLBasics(t *testing.T) {
	resolver := resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
		return ipAddrs("8.8.8.8"), nil
	})
	policy := NewPolicy(Config{Resolver: resolver})

	tests := []struct {
		name    string
		rawURL  string
		wantErr error
	}{
		{name: "valid HTTPS", rawURL: "https://example.com:443", wantErr: nil},
		{name: "valid HTTPS default port", rawURL: "https://example.com", wantErr: nil},
		{name: "malformed", rawURL: "https://[::1", wantErr: ErrInvalidRPCURL},
		{name: "empty hostname", rawURL: "https:///path", wantErr: ErrInvalidRPCURL},
		{name: "credentials", rawURL: "https://user:pass@example.com", wantErr: ErrInvalidRPCURL},
		{name: "unsupported scheme", rawURL: "ftp://example.com", wantErr: ErrUnsupportedRPCDestination},
		{name: "public HTTP", rawURL: "http://example.com", wantErr: ErrUnsupportedRPCDestination},
		{name: "query", rawURL: "https://example.com?x=1", wantErr: ErrInvalidRPCURL},
		{name: "fragment", rawURL: "https://example.com#x", wantErr: ErrInvalidRPCURL},
		{name: "unsafe path", rawURL: "https://example.com/../x", wantErr: ErrInvalidRPCURL},
		{name: "unsupported public port", rawURL: "https://example.com:8443", wantErr: ErrUnsupportedRPCDestination},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := policy.ValidateURL(context.Background(), tt.rawURL)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ValidateURL(%q) error=%v, want=%v", tt.rawURL, err, tt.wantErr)
			}
		})
	}
}

func TestValidateURLUnusualFormats(t *testing.T) {
	policy := NewPolicy(Config{
		Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return ipAddrs("8.8.8.8"), nil
		}),
	})

	for _, rawURL := range []string{
		"https://example.com?",
		"https://example.com:",
		"https://example.com/%2e%2e",
		"https://example.com/%2E%2E",
		"https://example.com/%2f%2fevil",
		"https://example.com/%5c",
		"https://example.com/%00",
		"https://example.com/%252e%252e",
	} {
		t.Run(rawURL, func(t *testing.T) {
			if _, err := policy.ValidateURL(context.Background(), rawURL); !errors.Is(err, ErrInvalidRPCURL) {
				t.Fatalf("ValidateURL(%q) error=%v, want invalid URL", rawURL, err)
			}
		})
	}
}

func TestValidateURLRejectsProhibitedIPRanges(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{name: "IPv4 loopback", url: "https://127.0.0.1"},
		{name: "IPv4 private 10", url: "https://10.0.0.1"},
		{name: "IPv4 private 172", url: "https://172.16.0.1"},
		{name: "IPv4 private 192", url: "https://192.168.0.1"},
		{name: "IPv4 link local", url: "https://169.254.1.1"},
		{name: "IPv4 unspecified", url: "https://0.0.0.0"},
		{name: "IPv4 multicast", url: "https://224.0.0.1"},
		{name: "IPv4 carrier grade NAT", url: "https://100.64.0.1"},
		{name: "IPv4 documentation", url: "https://192.0.2.1"},
		{name: "IPv4 benchmark", url: "https://198.18.0.1"},
		{name: "IPv6 loopback", url: "https://[::1]"},
		{name: "IPv6 unique local", url: "https://[fc00::1]"},
		{name: "IPv6 link local", url: "https://[fe80::1]"},
		{name: "IPv6 unspecified", url: "https://[::]"},
		{name: "IPv6 multicast", url: "https://[ff02::1]"},
		{name: "IPv4-mapped loopback", url: "https://[::ffff:127.0.0.1]"},
		{name: "cloud metadata IPv4", url: "https://169.254.169.254"},
		{name: "cloud metadata IPv6", url: "https://[fd00:ec2::254]"},
		{name: "IPv4 deprecated 6to4 relay", url: "https://192.88.99.1"},
		{name: "IPv4 AS112", url: "https://192.31.196.1"},
		{name: "IPv4 AMT", url: "https://192.52.193.1"},
		{name: "IPv4 direct delegation AS112", url: "https://192.175.48.1"},
		{name: "IPv6 IPv4-compatible", url: "https://[::8.8.8.8]"},
		{name: "IPv6 deprecated site-local", url: "https://[fec0::1]"},
	}

	policy := DefaultPolicy()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := policy.ValidateURL(context.Background(), tt.url)
			if !errors.Is(err, ErrRPCDestinationNotPermitted) {
				t.Fatalf("ValidateURL(%q) error=%v, want destination not permitted", tt.url, err)
			}
		})
	}
}

func TestValidateURLLocalDevelopment(t *testing.T) {
	if _, err := DefaultPolicy().ValidateURL(context.Background(), "http://127.0.0.1:12345"); !errors.Is(err, ErrUnsupportedRPCDestination) {
		t.Fatalf("local HTTP without opt-in error=%v, want unsupported destination", err)
	}

	policy := LocalDevelopmentPolicy()
	policy.resolver = resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
		return ipAddrs("127.0.0.1", "::1"), nil
	})
	for _, rawURL := range []string{
		"http://127.0.0.1:12345",
		"https://127.0.0.1:12345",
		"http://localhost:12345",
		"https://localhost:12345",
		"http://foo.localhost:12345",
	} {
		if _, err := policy.ValidateURL(context.Background(), rawURL); err != nil {
			t.Fatalf("ValidateURL(%q) error=%v", rawURL, err)
		}
	}

	if _, err := policy.ValidateURL(context.Background(), "http://10.0.0.1:12345"); !errors.Is(err, ErrRPCDestinationNotPermitted) {
		t.Fatalf("private IP error=%v, want destination not permitted", err)
	}
	if _, err := policy.ValidateURL(context.Background(), "http://metadata.google.internal:12345"); !errors.Is(err, ErrRPCDestinationNotPermitted) {
		t.Fatalf("metadata hostname error=%v, want destination not permitted", err)
	}
}

func TestValidateURLDNSBehavior(t *testing.T) {
	t.Run("public hostname", func(t *testing.T) {
		policy := NewPolicy(Config{Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return ipAddrs("8.8.8.8"), nil
		})})
		if _, err := policy.ValidateURL(context.Background(), "https://example.com"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("public-looking hostname resolving private", func(t *testing.T) {
		policy := NewPolicy(Config{Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return ipAddrs("10.0.0.1"), nil
		})})
		if _, err := policy.ValidateURL(context.Background(), "https://example.com"); !errors.Is(err, ErrRPCDestinationNotPermitted) {
			t.Fatalf("error=%v, want destination not permitted", err)
		}
	})

	t.Run("mixed public and private", func(t *testing.T) {
		policy := NewPolicy(Config{Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return ipAddrs("8.8.8.8", "10.0.0.1"), nil
		})})
		if _, err := policy.ValidateURL(context.Background(), "https://example.com"); !errors.Is(err, ErrRPCDestinationNotPermitted) {
			t.Fatalf("error=%v, want destination not permitted", err)
		}
	})

	t.Run("mixed public and loopback", func(t *testing.T) {
		policy := LocalDevelopmentPolicy()
		policy.resolver = resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return ipAddrs("8.8.8.8", "127.0.0.1"), nil
		})

		t.Run("hostname resolving IPv6 loopback", func(t *testing.T) {
			policy := NewPolicy(Config{Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
				return ipAddrs("::1"), nil
			})})
			if _, err := policy.ValidateURL(context.Background(), "https://example.com"); !errors.Is(err, ErrRPCDestinationNotPermitted) {
				t.Fatalf("error=%v, want destination not permitted", err)
			}
		})
		if _, err := policy.ValidateURL(context.Background(), "https://example.com"); !errors.Is(err, ErrRPCDestinationNotPermitted) {
			t.Fatalf("error=%v, want destination not permitted", err)
		}
	})

	t.Run("multiple public", func(t *testing.T) {
		policy := NewPolicy(Config{Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return ipAddrs("8.8.8.8", "1.1.1.1"), nil
		})})
		validated, err := policy.ValidateURL(context.Background(), "https://example.com")
		if err != nil {
			t.Fatal(err)
		}
		if len(validated.ResolvedIPs()) != 2 {
			t.Fatalf("resolved IP count=%d, want 2", len(validated.ResolvedIPs()))
		}
	})

	t.Run("resolution failure", func(t *testing.T) {
		policy := NewPolicy(Config{Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return nil, errors.New("dns failed")
		})})
		if _, err := policy.ValidateURL(context.Background(), "https://example.com"); !errors.Is(err, ErrRPCResolutionFailed) {
			t.Fatalf("error=%v, want resolution failed", err)
		}
	})

	t.Run("resolution timeout", func(t *testing.T) {
		policy := NewPolicy(Config{
			DNSTimeout: 10 * time.Millisecond,
			Resolver: resolverFunc(func(ctx context.Context, _ string) ([]net.IPAddr, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}),
		})
		if _, err := policy.ValidateURL(context.Background(), "https://example.com"); !errors.Is(err, ErrRPCResolutionFailed) {
			t.Fatalf("error=%v, want resolution failed", err)
		}
	})
}

func TestValidateURLHostSuffixAndLocalHostnames(t *testing.T) {
	policy := NewPolicy(Config{
		AllowedHostSuffixes: []string{"gno.land"},
		Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			return ipAddrs("8.8.8.8"), nil
		}),
	})

	if _, err := policy.ValidateURL(context.Background(), "https://rpc.onyx.testnets.gno.land"); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.ValidateURL(context.Background(), "https://example.com"); !errors.Is(err, ErrUnsupportedRPCDestination) {
		t.Fatalf("error=%v, want unsupported destination", err)
	}

	for _, host := range []string{
		"localhost",
		"foo.localhost",
		"localhost.localdomain",
		"metadata.google.internal",
		"metadata.azure.internal",
		"instance-data",
	} {
		if _, err := policy.ValidateURL(context.Background(), "https://"+host); !errors.Is(err, ErrRPCDestinationNotPermitted) {
			t.Fatalf("host=%q error=%v, want destination not permitted", host, err)
		}
	}
}

func TestNewClientPinsValidatedDNSAddress(t *testing.T) {
	var lookups atomic.Int32
	resolver := resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
		if lookups.Add(1) == 1 {
			return ipAddrs("8.8.8.8"), nil
		}
		return ipAddrs("127.0.0.1"), nil
	})
	policy := NewPolicy(Config{Resolver: resolver})
	client, err := policy.NewClient(context.Background(), "https://example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	if lookups.Load() != 1 {
		t.Fatalf("lookup count=%d, want 1", lookups.Load())
	}
	if got := client.ValidatedURL().ResolvedIPs(); len(got) != 1 || got[0].String() != "8.8.8.8" {
		t.Fatalf("validated IPs=%v", got)
	}
}

func TestNewClientUsesValidatedAddressAndPreservesHostname(t *testing.T) {
	var server *httptest.Server
	var expectedHost string
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != expectedHost {
			t.Errorf("Host=%q", r.Host)
		}

		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	port := serverURLPort(t, server.URL)
	expectedHost = "rpc.test:" + port
	var lookups atomic.Int32
	policy := NewPolicy(Config{
		AllowLoopback: true,
		AllowHTTP:     true,
		Resolver: resolverFunc(func(context.Context, string) ([]net.IPAddr, error) {
			lookups.Add(1)
			return ipAddrs("127.0.0.1"), nil
		}),
	})
	client, err := policy.NewClient(context.Background(), "http://rpc.test:"+port)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://rpc.test:"+port, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := client.ReadResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "ok" {
		t.Fatalf("response=%q", raw)
	}
	if lookups.Load() != 1 {
		t.Fatalf("lookup count=%d, want 1", lookups.Load())
	}
}

func TestNewClientUsesTLSHostnameAfterIPPinning(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	policy := LocalDevelopmentPolicy()
	client, err := policy.NewClient(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.httpClient.Transport.(*http.Transport)
	if transport.TLSClientConfig.ServerName != "127.0.0.1" {
		t.Fatalf("TLS ServerName=%q, want 127.0.0.1", transport.TLSClientConfig.ServerName)
	}
	certPool := x509.NewCertPool()
	certPool.AddCert(server.Certificate())
	transport.TLSClientConfig.RootCAs = certPool

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := client.ReadResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "ok" {
		t.Fatalf("response=%q", raw)
	}
}

func TestClientRejectsSchemeDowngrade(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plaintext")
	}))
	defer server.Close()

	httpsURL := "https://" + strings.TrimPrefix(server.URL, "http://")
	client, err := LocalDevelopmentPolicy().NewClient(context.Background(), httpsURL)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	if _, err := client.Do(req); !errors.Is(err, ErrUnsupportedRPCDestination) {
		t.Fatalf("error=%v, want unsupported destination", err)
	}
}

func TestClientRejectsHostAndPortMismatch(t *testing.T) {
	policy := LocalDevelopmentPolicy()
	client, err := policy.NewClient(context.Background(), "http://127.0.0.1:12345")
	if err != nil {
		t.Fatal(err)
	}

	for _, rawURL := range []string{
		"http://127.0.0.2:12345",
		"http://127.0.0.1:12346",
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
		if _, err := client.Do(req); !errors.Is(err, ErrUnsupportedRPCDestination) {
			t.Fatalf("request=%q error=%v, want unsupported destination", rawURL, err)
		}
	}
}

func TestClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct")
	}))
	defer server.Close()

	client, err := LocalDevelopmentPolicy().NewClient(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := client.ReadResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "direct" {
		t.Fatalf("response=%q", raw)
	}
}

func serverURLPort(t *testing.T, rawURL string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(rawURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func TestClientRedirectIsRejected(t *testing.T) {
	var targetCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, server.URL+"/target", http.StatusFound)
		case "/target":
			targetCalls.Add(1)
			_, _ = io.WriteString(w, "target")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	policy := LocalDevelopmentPolicy()
	client, err := policy.NewClient(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/redirect", nil)
	if _, err := client.Do(req); !errors.Is(err, ErrRPCRedirectNotAllowed) {
		t.Fatalf("error=%v, want redirect not allowed", err)
	}
	if targetCalls.Load() != 0 {
		t.Fatalf("redirect target calls=%d, want 0", targetCalls.Load())
	}
}

func TestClientRedirectSchemesAndChainsAreRejected(t *testing.T) {
	tests := []struct {
		name     string
		location string
	}{
		{name: "IPv4 loopback", location: "http://127.0.0.1:1"},
		{name: "IPv4 private", location: "http://10.0.0.1:1"},
		{name: "cloud metadata", location: "http://169.254.169.254"},
		{name: "IPv6 loopback", location: "http://[::1]:1"},
		{name: "unsupported scheme", location: "ftp://example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, tt.location, http.StatusFound)
			}))
			defer server.Close()

			client, err := LocalDevelopmentPolicy().NewClient(context.Background(), server.URL)
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
			if _, err := client.Do(req); !errors.Is(err, ErrRPCRedirectNotAllowed) {
				t.Fatalf("error=%v, want redirect not allowed", err)
			}
		})
	}

	t.Run("redirect chain", func(t *testing.T) {
		var targetCalls atomic.Int32
		var server *httptest.Server
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/redirect1":
				http.Redirect(w, r, server.URL+"/redirect2", http.StatusFound)
			case "/redirect2":
				http.Redirect(w, r, server.URL+"/target", http.StatusFound)
			case "/target":
				targetCalls.Add(1)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		client, err := LocalDevelopmentPolicy().NewClient(context.Background(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+"/redirect1", nil)
		if _, err := client.Do(req); !errors.Is(err, ErrRPCRedirectNotAllowed) {
			t.Fatalf("error=%v, want redirect not allowed", err)
		}
		if targetCalls.Load() != 0 {
			t.Fatalf("redirect target calls=%d, want 0", targetCalls.Load())
		}
	})
}

func TestClientTimeoutAndOversizedResponse(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(100 * time.Millisecond)
			_, _ = io.WriteString(w, "late")
		}))
		defer server.Close()

		policy := NewPolicy(Config{
			AllowLoopback:  true,
			AllowHTTP:      true,
			RequestTimeout: 20 * time.Millisecond,
		})
		client, err := policy.NewClient(context.Background(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
		if _, err := client.Do(req); !errors.Is(err, ErrRPCRequestTimeout) {
			t.Fatalf("error=%v, want request timeout", err)
		}
	})

	t.Run("oversized response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "12345")
		}))
		defer server.Close()

		policy := NewPolicy(Config{
			AllowLoopback:    true,
			AllowHTTP:        true,
			MaxResponseBytes: 4,
		})
		client, err := policy.NewClient(context.Background(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ReadResponse(resp); !errors.Is(err, ErrRPCResponseTooLarge) {
			t.Fatalf("error=%v, want response too large", err)
		}
	})

	t.Run("invalid response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()

		client, err := LocalDevelopmentPolicy().NewClient(context.Background(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ReadResponse(resp); !errors.Is(err, ErrRPCResponseInvalid) {
			t.Fatalf("error=%v, want invalid response", err)
		}
	})

	t.Run("connection failure", func(t *testing.T) {
		client, err := LocalDevelopmentPolicy().NewClient(context.Background(), "http://127.0.0.1:1")
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:1", nil)
		if _, err := client.Do(req); !errors.Is(err, ErrRPCConnectionFailed) {
			t.Fatalf("error=%v, want connection failed", err)
		}
	})

	t.Run("slow body", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			time.Sleep(100 * time.Millisecond)
			_, _ = io.WriteString(w, "late")
		}))
		defer server.Close()

		policy := NewPolicy(Config{
			AllowLoopback:  true,
			AllowHTTP:      true,
			RequestTimeout: 20 * time.Millisecond,
		})
		client, err := policy.NewClient(context.Background(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ReadResponse(resp); !errors.Is(err, ErrRPCRequestTimeout) {
			t.Fatalf("error=%v, want request timeout", err)
		}
	})

	t.Run("compressed oversized response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			gzipWriter := gzip.NewWriter(w)
			defer gzipWriter.Close()
			_, _ = gzipWriter.Write([]byte(strings.Repeat("x", 5)))
		}))
		defer server.Close()

		policy := NewPolicy(Config{
			AllowLoopback:    true,
			AllowHTTP:        true,
			MaxResponseBytes: 4,
		})
		client, err := policy.NewClient(context.Background(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.ReadResponse(resp); !errors.Is(err, ErrRPCResponseTooLarge) {
			t.Fatalf("error=%v, want response too large", err)
		}
	})
}

func TestClientLimitsResponseHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Large", strings.Repeat("x", 70<<10))
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()

	client, err := LocalDevelopmentPolicy().NewClient(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.httpClient.Transport.(*http.Transport)
	if transport.MaxResponseHeaderBytes != 64<<10 {
		t.Fatalf("MaxResponseHeaderBytes=%d, want %d", transport.MaxResponseHeaderBytes, 64<<10)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL, nil)
	if _, err := client.Do(req); !errors.Is(err, ErrRPCConnectionFailed) {
		t.Fatalf("error=%v, want connection failed for oversized headers", err)
	}
}

type trackingReadCloser struct {
	closed bool
}

func (r *trackingReadCloser) Read([]byte) (int, error) {
	return 0, io.EOF
}

func (r *trackingReadCloser) Close() error {
	r.closed = true
	return nil
}

func TestReadResponseClosesBody(t *testing.T) {
	body := &trackingReadCloser{}
	client := &Client{maxResponseBytes: 10}
	if _, err := client.ReadResponse(&http.Response{
		StatusCode: http.StatusOK,
		Body:       body,
	}); err != nil {
		t.Fatal(err)
	}
	if !body.closed {
		t.Fatal("response body was not closed")
	}
}

func TestErrorCategoryDoesNotExposeInternalDetails(t *testing.T) {
	got := ErrorCategory(ErrRPCDestinationNotPermitted)
	if got != "RPC destination is not permitted" {
		t.Fatalf("category=%q", got)
	}
}
