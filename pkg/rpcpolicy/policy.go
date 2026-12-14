package rpcpolicy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

var (
	ErrInvalidRPCURL              = errors.New("invalid RPC URL")
	ErrUnsupportedRPCDestination  = errors.New("unsupported RPC destination")
	ErrRPCResolutionFailed        = errors.New("RPC destination resolution failed")
	ErrRPCDestinationNotPermitted = errors.New("RPC destination is not permitted")
	ErrRPCRedirectNotAllowed      = errors.New("RPC redirect not allowed")
	ErrRPCRequestTimeout          = errors.New("RPC request timed out")
	ErrRPCResponseTooLarge        = errors.New("RPC response exceeded permitted size")
	ErrRPCResponseInvalid         = errors.New("RPC response is invalid")
	ErrRPCConnectionFailed        = errors.New("RPC destination unavailable")
)

type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type Config struct {
	AllowLoopback         bool
	AllowHTTP             bool
	AllowedHostSuffixes   []string
	Resolver              Resolver
	RequestTimeout        time.Duration
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	DNSTimeout            time.Duration
	MaxResponseBytes      int64
}

type Policy struct {
	allowLoopback         bool
	allowHTTP             bool
	allowedHostSuffixes   []string
	resolver              Resolver
	requestTimeout        time.Duration
	dialTimeout           time.Duration
	tlsHandshakeTimeout   time.Duration
	responseHeaderTimeout time.Duration
	dnsTimeout            time.Duration
	maxResponseBytes      int64
}

type ValidatedURL struct {
	rawURL      string
	scheme      string
	hostname    string
	port        string
	resolvedIPs []netip.Addr
}

type Client struct {
	httpClient       *http.Client
	validatedURL     ValidatedURL
	maxResponseBytes int64
}

func NewPolicy(config Config) *Policy {
	resolver := config.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	requestTimeout := config.RequestTimeout
	if requestTimeout <= 0 {
		requestTimeout = 20 * time.Second
	}
	dialTimeout := config.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	tlsHandshakeTimeout := config.TLSHandshakeTimeout
	if tlsHandshakeTimeout <= 0 {
		tlsHandshakeTimeout = 5 * time.Second
	}
	responseHeaderTimeout := config.ResponseHeaderTimeout
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = 10 * time.Second
	}
	dnsTimeout := config.DNSTimeout
	if dnsTimeout <= 0 {
		dnsTimeout = 5 * time.Second
	}
	maxResponseBytes := config.MaxResponseBytes
	if maxResponseBytes <= 0 {
		maxResponseBytes = 8 << 20
	}

	suffixes := make([]string, 0, len(config.AllowedHostSuffixes))
	for _, suffix := range config.AllowedHostSuffixes {
		suffix = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(suffix)), ".")
		suffix = strings.TrimSuffix(suffix, ".")
		if suffix != "" {
			suffixes = append(suffixes, suffix)
		}
	}

	return &Policy{
		allowLoopback:         config.AllowLoopback,
		allowHTTP:             config.AllowHTTP,
		allowedHostSuffixes:   suffixes,
		resolver:              resolver,
		requestTimeout:        requestTimeout,
		dialTimeout:           dialTimeout,
		tlsHandshakeTimeout:   tlsHandshakeTimeout,
		responseHeaderTimeout: responseHeaderTimeout,
		dnsTimeout:            dnsTimeout,
		maxResponseBytes:      maxResponseBytes,
	}
}

func DefaultPolicy() *Policy {
	return NewPolicy(Config{})
}

func LocalDevelopmentPolicy() *Policy {
	return NewPolicy(Config{
		AllowLoopback: true,
		AllowHTTP:     true,
	})
}

func (p *Policy) ValidateURL(ctx context.Context, rawURL string) (ValidatedURL, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ValidatedURL{}, ErrInvalidRPCURL
	}

	u, err := url.ParseRequestURI(rawURL)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Host == "" {
		return ValidatedURL{}, ErrInvalidRPCURL
	}
	if u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
		return ValidatedURL{}, ErrInvalidRPCURL
	}
	if strings.HasSuffix(u.Host, ":") {
		return ValidatedURL{}, ErrInvalidRPCURL
	}
	if !isSafeURLPath(u.EscapedPath()) {
		return ValidatedURL{}, ErrInvalidRPCURL
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return ValidatedURL{}, ErrUnsupportedRPCDestination
	}
	if scheme == "http" && !p.allowHTTP {
		return ValidatedURL{}, ErrUnsupportedRPCDestination
	}

	hostname := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if hostname == "" {
		return ValidatedURL{}, ErrInvalidRPCURL
	}

	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if !isValidPort(port) {
		return ValidatedURL{}, ErrInvalidRPCURL
	}

	ip, parseErr := netip.ParseAddr(hostname)
	if parseErr == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" {
			return ValidatedURL{}, ErrInvalidRPCURL
		}
		if !p.allowLoopback && ip.IsLoopback() {
			return ValidatedURL{}, ErrRPCDestinationNotPermitted
		}
		if err := classifyAddress(ip, p.allowLoopback); err != nil {
			return ValidatedURL{}, err
		}
		if !p.portAllowed(scheme, port, p.allowLoopback && ip.IsLoopback()) {
			return ValidatedURL{}, ErrUnsupportedRPCDestination
		}
		return ValidatedURL{
			rawURL:      rawURL,
			scheme:      scheme,
			hostname:    hostname,
			port:        port,
			resolvedIPs: []netip.Addr{ip},
		}, nil
	}

	if isMetadataHostname(hostname) {
		return ValidatedURL{}, ErrRPCDestinationNotPermitted
	}
	if isLoopbackHostname(hostname) {
		if !p.allowLoopback {
			return ValidatedURL{}, ErrRPCDestinationNotPermitted
		}
	} else if !isValidHostname(hostname) {
		return ValidatedURL{}, ErrRPCDestinationNotPermitted
	}
	if !p.hostAllowed(hostname) {
		return ValidatedURL{}, ErrUnsupportedRPCDestination
	}

	ips, err := p.resolve(ctx, hostname)
	if err != nil {
		return ValidatedURL{}, err
	}
	allowLoopbackDestination := false
	allLoopback := true
	hasLoopback := false
	for _, resolved := range ips {
		if err := classifyAddress(resolved, p.allowLoopback); err != nil {
			return ValidatedURL{}, err
		}
		if resolved.IsLoopback() {
			hasLoopback = true
		} else {
			allLoopback = false
		}
	}
	if hasLoopback && !allLoopback {
		return ValidatedURL{}, ErrRPCDestinationNotPermitted
	}
	allowLoopbackDestination = p.allowLoopback && hasLoopback && allLoopback
	if !p.portAllowed(scheme, port, allowLoopbackDestination) {
		return ValidatedURL{}, ErrUnsupportedRPCDestination
	}

	return ValidatedURL{
		rawURL:      rawURL,
		scheme:      scheme,
		hostname:    hostname,
		port:        port,
		resolvedIPs: ips,
	}, nil
}

// NewClient validates and resolves the destination before creating a transport.
// DialContext uses only the pinned validated addresses and never performs DNS.
func (p *Policy) NewClient(ctx context.Context, rawURL string) (*Client, error) {
	validated, err := p.ValidateURL(ctx, rawURL)
	if err != nil {
		return nil, err
	}

	var next atomic.Uint64
	dialContext := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrRPCConnectionFailed
		}
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if host != validated.hostname || port != validated.port {
			return nil, ErrRPCConnectionFailed
		}

		start := int(next.Add(1)-1) % len(validated.resolvedIPs)
		var lastErr error
		for i := 0; i < len(validated.resolvedIPs); i++ {
			ip := validated.resolvedIPs[(start+i)%len(validated.resolvedIPs)]
			dialer := &net.Dialer{
				Timeout:   p.dialTimeout,
				KeepAlive: 30 * time.Second,
			}
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr != nil {
			return nil, ErrRPCConnectionFailed
		}
		return nil, ErrRPCConnectionFailed
	}

	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            dialContext,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           100,
		MaxIdleConnsPerHost:    10,
		MaxConnsPerHost:        10,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    p.tlsHandshakeTimeout,
		ResponseHeaderTimeout:  p.responseHeaderTimeout,
		ExpectContinueTimeout:  1 * time.Second,
	}
	if validated.scheme == "https" {
		transport.TLSClientConfig = &tls.Config{
			ServerName: validated.hostname,
			MinVersion: tls.VersionTLS12,
		}
	}

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   p.requestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Client{
		httpClient:       httpClient,
		validatedURL:     validated,
		maxResponseBytes: p.maxResponseBytes,
	}, nil
}

func (c *Client) BaseURL() string {
	return c.validatedURL.rawURL
}

func (c *Client) ValidatedURL() ValidatedURL {
	return c.validatedURL
}

func (c *Client) Do(req *http.Request) (*http.Response, error) {
	if err := c.validateRequestURL(req); err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return nil, ErrRPCRequestTimeout
		}
		if errors.Is(err, ErrRPCRedirectNotAllowed) {
			return nil, ErrRPCRedirectNotAllowed
		}
		return nil, ErrRPCConnectionFailed
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, ErrRPCRedirectNotAllowed
	}
	return resp, nil
}

func (c *Client) validateRequestURL(req *http.Request) error {
	if req == nil || req.URL == nil {
		return ErrInvalidRPCURL
	}
	if req.URL.User != nil || req.URL.Fragment != "" || req.URL.Opaque != "" {
		return ErrInvalidRPCURL
	}
	if req.URL.Host == "" || strings.HasSuffix(req.URL.Host, ":") {
		return ErrInvalidRPCURL
	}

	scheme := strings.ToLower(req.URL.Scheme)
	hostname := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
	port := req.URL.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		default:
			return ErrUnsupportedRPCDestination
		}
	}
	if hostname == "" || !isValidPort(port) {
		return ErrInvalidRPCURL
	}
	if scheme != c.validatedURL.scheme ||
		hostname != c.validatedURL.hostname ||
		port != c.validatedURL.port {
		return ErrUnsupportedRPCDestination
	}
	return nil
}

func (c *Client) ReadResponse(resp *http.Response) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, ErrRPCResponseInvalid
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, ErrRPCResponseInvalid
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return nil, ErrRPCRequestTimeout
		}
		return nil, ErrRPCResponseInvalid
	}
	if int64(len(raw)) > c.maxResponseBytes {
		return nil, ErrRPCResponseTooLarge
	}
	return raw, nil
}

func (p *Policy) resolve(ctx context.Context, hostname string) ([]netip.Addr, error) {
	resolveCtx, cancel := context.WithTimeout(ctx, p.dnsTimeout)
	defer cancel()

	ipAddrs, err := p.resolver.LookupIPAddr(resolveCtx, hostname)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return nil, ErrRPCResolutionFailed
		}
		return nil, ErrRPCResolutionFailed
	}
	if len(ipAddrs) == 0 {
		return nil, ErrRPCResolutionFailed
	}

	unique := make(map[netip.Addr]struct{}, len(ipAddrs))
	for _, ipAddr := range ipAddrs {
		if ipAddr.Zone != "" {
			return nil, ErrRPCResolutionFailed
		}
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, ErrRPCResolutionFailed
		}
		addr = addr.Unmap()
		unique[addr] = struct{}{}
	}

	ips := make([]netip.Addr, 0, len(unique))
	for addr := range unique {
		ips = append(ips, addr)
	}
	sort.Slice(ips, func(i, j int) bool {
		return ips[i].Compare(ips[j]) < 0
	})
	return ips, nil
}

func (p *Policy) hostAllowed(hostname string) bool {
	if len(p.allowedHostSuffixes) == 0 {
		return true
	}
	for _, suffix := range p.allowedHostSuffixes {
		if hostname == suffix || strings.HasSuffix(hostname, "."+suffix) {
			return true
		}
	}
	return false
}

func (p *Policy) portAllowed(scheme, port string, allowLoopbackDestination bool) bool {
	if allowLoopbackDestination {
		return true
	}
	if scheme == "http" {
		return false
	}
	return port == "443"
}

func isSafeURLPath(path string) bool {
	if path == "" || path == "/" {
		return true
	}
	current := path
	for i := 0; i < 4; i++ {
		decoded, err := url.PathUnescape(current)
		if err != nil {
			break
		}
		if decoded == current {
			break
		}
		current = decoded
	}
	if strings.Contains(current, "\\") || strings.Contains(current, "//") {
		return false
	}
	for _, r := range current {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	for _, segment := range strings.Split(strings.Trim(current, "/"), "/") {
		if segment == ".." || segment == "." {
			return false
		}
	}
	return true
}

func isValidPort(port string) bool {
	if port == "" {
		return false
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
	}
	n := 0
	for _, r := range port {
		n = n*10 + int(r-'0')
		if n > 65535 {
			return false
		}
	}
	return n > 0
}

func isValidHostname(host string) bool {
	if len(host) > 253 || strings.Contains(host, "..") {
		return false
	}
	if strings.Contains(host, ":") {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

func isMetadataHostname(host string) bool {
	return host == "metadata.google.internal" ||
		host == "metadata.azure.internal" ||
		host == "instance-data" ||
		host == "instance-data.ec2.internal"
}

func isLoopbackHostname(host string) bool {
	return host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		host == "localhost.localdomain" ||
		strings.HasSuffix(host, ".localhost.localdomain") ||
		host == "ip6-localhost" ||
		host == "ip6-loopback"
}

func classifyAddress(addr netip.Addr, allowLoopback bool) error {
	if addr.Zone() != "" {
		return ErrRPCDestinationNotPermitted
	}
	addr = addr.Unmap()
	if allowLoopback && addr.IsLoopback() {
		return nil
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsUnspecified() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsLinkLocalMulticast() ||
		!addr.IsGlobalUnicast() ||
		isSpecialPurpose(addr) ||
		isCloudMetadata(addr) {
		return ErrRPCDestinationNotPermitted
	}
	return nil
}

func isSpecialPurpose(addr netip.Addr) bool {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.31.196.0/24"),
		netip.MustParsePrefix("192.52.193.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("192.175.48.0/24"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("100::/64"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
		netip.MustParsePrefix("5f00::/16"),
		netip.MustParsePrefix("fec0::/10"),
	}
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isCloudMetadata(addr netip.Addr) bool {
	metadata := []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("169.254.170.2"),
		netip.MustParseAddr("168.63.129.16"),
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("fd00:ec2::254"),
	}
	for _, candidate := range metadata {
		if addr == candidate {
			return true
		}
	}
	return false
}

func isTimeout(err error) bool {
	var timeout interface {
		Timeout() bool
	}
	return errors.As(err, &timeout) && timeout.Timeout()
}

func (v ValidatedURL) String() string {
	return v.rawURL
}

func (v ValidatedURL) Hostname() string {
	return v.hostname
}

func (v ValidatedURL) ResolvedIPs() []netip.Addr {
	return append([]netip.Addr(nil), v.resolvedIPs...)
}

func (v ValidatedURL) Scheme() string {
	return v.scheme
}

func (v ValidatedURL) Port() string {
	return v.port
}

func ErrorCategory(err error) string {
	switch {
	case errors.Is(err, ErrInvalidRPCURL):
		return "invalid RPC URL"
	case errors.Is(err, ErrUnsupportedRPCDestination):
		return "unsupported RPC destination"
	case errors.Is(err, ErrRPCResolutionFailed):
		return "RPC destination resolution failed"
	case errors.Is(err, ErrRPCDestinationNotPermitted):
		return "RPC destination is not permitted"
	case errors.Is(err, ErrRPCRedirectNotAllowed):
		return "RPC redirect not allowed"
	case errors.Is(err, ErrRPCRequestTimeout):
		return "RPC request timed out"
	case errors.Is(err, ErrRPCResponseTooLarge):
		return "RPC response exceeded permitted size"
	case errors.Is(err, ErrRPCResponseInvalid):
		return "RPC response is invalid"
	case errors.Is(err, ErrRPCConnectionFailed):
		return "RPC destination unavailable"
	default:
		return "RPC request failed"
	}
}
