package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/webdecoy/botrange/internal/model"
	"github.com/webdecoy/botrange/internal/scope"
	"github.com/webdecoy/botrange/internal/tlsboundary"
	"golang.org/x/net/http2"
)

const AuthScheme = "BotRange"

type Gateway struct {
	policy           *scope.Policy
	detectorPolicy   *scope.Policy
	detectorEndpoint *url.URL
	upstreamProxyURL *url.URL
	upstreamPolicy   *scope.Policy
	tracker          *Tracker
	health           model.HealthGuard
	log              *slog.Logger
	client           *http.Client
	detectorClient   *http.Client
	r1Client         *r1TransportClient
	tlsBoundary      *tlsboundary.Authority
	labelModes       map[string]string
	runtimes         map[string]string
	targetScheme     string
	mu               sync.Mutex
	errors           int
	limits           int
}

type gatewayOptions struct {
	tlsBoundary           *tlsboundary.Authority
	targetTLSRoots        *x509.CertPool
	targetPinnedAddresses []string
	detectorURL           string
}

// WithDetectorEndpoint adds one exact detector polling endpoint to the scoped
// gateway. It does not widen target scope: only this origin and path may be
// reached, and requests still consume the calling cell and aggregate budgets.
func WithDetectorEndpoint(endpoint string) Option {
	return func(options *gatewayOptions) error {
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Hostname() == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("detector endpoint must be an absolute HTTP or HTTPS URL without user info, query, or fragment")
		}
		options.detectorURL = parsed.String()
		return nil
	}
}

type Option func(*gatewayOptions) error

func WithPinnedTargetAddresses(addresses []string) Option {
	return func(options *gatewayOptions) error {
		if len(addresses) == 0 {
			return errors.New("pinned target addresses cannot be empty")
		}
		options.targetPinnedAddresses = append([]string(nil), addresses...)
		return nil
	}
}

func WithTLSBoundaryFiles(caCertificateFile, caPrivateKeyFile, serverPrivateKeyFile string) Option {
	return func(options *gatewayOptions) error {
		if caCertificateFile == "" || caPrivateKeyFile == "" || serverPrivateKeyFile == "" {
			return errors.New("TLS boundary CA certificate, CA private key, and server private key files are required")
		}
		authority, err := tlsboundary.LoadAuthority(caCertificateFile, caPrivateKeyFile, serverPrivateKeyFile)
		if err != nil {
			return err
		}
		options.tlsBoundary = authority
		return nil
	}
}

// WithTargetTLSRoots is intended for purpose-built local HTTPS fixtures. Real
// targets use the process trust store.
func WithTargetTLSRoots(roots *x509.CertPool) Option {
	return func(options *gatewayOptions) error {
		if roots == nil {
			return errors.New("target TLS roots cannot be nil")
		}
		options.targetTLSRoots = roots
		return nil
	}
}

func New(target model.TargetConfig, aggregate model.Budget, cells []model.Cell, health model.HealthGuard, upstream *model.UpstreamProxyConfig, log *slog.Logger, suppliedOptions ...Option) (*Gateway, error) {
	options := gatewayOptions{}
	for _, apply := range suppliedOptions {
		if apply == nil {
			return nil, errors.New("nil gateway option")
		}
		if err := apply(&options); err != nil {
			return nil, err
		}
	}
	var policy *scope.Policy
	var err error
	if len(options.targetPinnedAddresses) > 0 {
		policy, err = scope.NewWithPinnedAddresses(target, options.targetPinnedAddresses)
	} else {
		policy, err = scope.New(target)
	}
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{Proxy: nil, DialContext: policy.DialContext, DisableCompression: true, ForceAttemptHTTP2: true}
	if options.targetTLSRoots != nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: options.targetTLSRoots, MinVersion: tls.VersionTLS12}
	}
	labelModes := make(map[string]string, len(cells))
	runtimes := make(map[string]string, len(cells))
	hasR1 := false
	for _, cell := range cells {
		labelModes[cell.ID] = cell.LabelMode
		runtimes[cell.ID] = cell.Runtime
		hasR1 = hasR1 || cell.Runtime == "R1"
	}
	targetURL, err := url.Parse(target.BaseURL)
	if err != nil {
		return nil, err
	}
	gateway := &Gateway{policy: policy, tracker: NewTracker(aggregate, cells), health: health, log: log, tlsBoundary: options.tlsBoundary, labelModes: labelModes, runtimes: runtimes, targetScheme: targetURL.Scheme}
	if options.detectorURL != "" {
		detectorURL, parseErr := url.Parse(options.detectorURL)
		if parseErr != nil {
			return nil, parseErr
		}
		detectorMode := detectorEndpointMode(targetURL, detectorURL, target.Mode)
		detectorTarget := model.TargetConfig{Mode: detectorMode, BaseURL: detectorURL.String()}
		var detectorPolicy *scope.Policy
		var policyErr error
		if detectorMode == model.TargetLocal && len(options.targetPinnedAddresses) > 0 {
			detectorPolicy, policyErr = scope.NewWithPinnedAddresses(detectorTarget, options.targetPinnedAddresses)
		} else {
			detectorPolicy, policyErr = scope.New(detectorTarget)
		}
		if policyErr != nil {
			return nil, fmt.Errorf("detector endpoint scope: %w", policyErr)
		}
		detectorTransport := &http.Transport{Proxy: nil, DialContext: detectorPolicy.DialContext, DisableCompression: true, ForceAttemptHTTP2: true}
		if options.targetTLSRoots != nil {
			detectorTransport.TLSClientConfig = &tls.Config{RootCAs: options.targetTLSRoots, MinVersion: tls.VersionTLS12}
		}
		gateway.detectorPolicy = detectorPolicy
		gateway.detectorEndpoint = detectorURL
		gateway.detectorClient = &http.Client{Transport: detectorTransport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	}
	var roundTripper http.RoundTripper = transport
	if upstream != nil {
		proxyURL, parseErr := url.Parse(upstream.URL)
		if parseErr != nil || proxyURL.Scheme != "http" || proxyURL.Hostname() == "" || proxyURL.User != nil || (proxyURL.Path != "" && proxyURL.Path != "/") || proxyURL.RawQuery != "" || proxyURL.Fragment != "" || !upstream.Approved {
			return nil, errors.New("approved upstream proxy must be an absolute unauthenticated HTTP URL")
		}
		proxyPolicy, policyErr := scope.New(model.TargetConfig{Mode: model.TargetLocal, BaseURL: proxyURL.String()})
		if policyErr != nil {
			return nil, policyErr
		}
		gateway.upstreamProxyURL = proxyURL
		gateway.upstreamPolicy = proxyPolicy
		targetTLSConfig := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
		if options.targetTLSRoots != nil {
			targetTLSConfig.RootCAs = options.targetTLSRoots
		}
		roundTripper = &upstreamHTTPRoundTripper{proxyURL: proxyURL, policy: proxyPolicy, targetTLSConfig: targetTLSConfig}
	}
	gateway.client = &http.Client{Transport: roundTripper, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	if hasR1 {
		dial := policy.DialContext
		if gateway.upstreamProxyURL != nil {
			dial = gateway.dialR1ThroughApprovedProxy
		}
		gateway.r1Client, err = newR1TransportClient(dial, options.targetTLSRoots)
		if err != nil {
			return nil, fmt.Errorf("initialize R1 transport profile: %w", err)
		}
	}
	return gateway, nil
}

func detectorEndpointMode(target, detector *url.URL, targetMode model.TargetMode) model.TargetMode {
	if target != nil && detector != nil && strings.EqualFold(strings.TrimSuffix(target.Hostname(), "."), strings.TrimSuffix(detector.Hostname(), ".")) {
		return targetMode
	}
	return model.TargetExternal
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/__botrange_gateway_health" && !r.URL.IsAbs() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
		return
	}
	if r.Method == http.MethodConnect {
		cellID, _ := authenticateRequest(r)
		g.connect(w, r, cellID)
		return
	}
	cellID, ok := authenticateRequest(r)
	if !ok {
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	g.forward(w, r, cellID, false)
}

func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, cellID string, tlsTerminated bool) {
	reservation, err := g.tracker.Reserve(cellID, r.Method, time.Now())
	if err != nil {
		g.deny(w, err)
		return
	}
	defer reservation.Finish()
	if !r.URL.IsAbs() {
		http.Error(w, "absolute proxy URL required", http.StatusBadRequest)
		return
	}
	if len(r.TransferEncoding) > 0 || (r.Body != nil && r.Body != http.NoBody && r.ContentLength < 0) {
		g.deny(w, fmt.Errorf("%w: chunked or indeterminate request bodies are not accepted", ErrUnsupportedFraming))
		return
	}
	isDetector := g.matchesDetectorEndpoint(r.URL)
	selectedPolicy := g.policy
	if isDetector {
		selectedPolicy = g.detectorPolicy
	}
	if selectedPolicy == nil {
		g.deny(w, errors.New("request is outside configured target and detector scope"))
		return
	}
	if _, err := selectedPolicy.ValidateURL(r.Context(), r.URL); err != nil {
		g.deny(w, err)
		return
	}
	if r.ContentLength > 0 {
		if err := reservation.SpendBytes(r.ContentLength); err != nil {
			g.deny(w, err)
			return
		}
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("X-BotRange-Cell")
	if g.labelModes[cellID] != "declared" {
		for key := range out.Header {
			if strings.HasPrefix(http.CanonicalHeaderKey(key), "X-Botrange-") {
				out.Header.Del(key)
			}
		}
	}
	removeHopByHop(out.Header)
	if g.upstreamProxyURL != nil && !isDetector {
		pinned, err := g.pinnedTargetURL(r.Context(), r.URL)
		if err != nil {
			g.deny(w, err)
			return
		}
		out.URL = pinned
		out.Host = r.URL.Host
	}
	started := time.Now()
	var response *http.Response
	if g.runtimes[cellID] == "R1" && !isDetector {
		if g.r1Client == nil {
			g.deny(w, errors.New("R1 transport profile unavailable"))
			return
		}
		response, err = g.r1Client.Do(out)
	} else if isDetector {
		response, err = g.detectorClient.Do(out)
	} else {
		response, err = g.client.Do(out)
	}
	latency := time.Since(started)
	if err != nil {
		if !isDetector {
			g.recordHealth(0, latency)
		}
		http.Error(w, "scoped upstream request failed", http.StatusBadGateway)
		g.log.Warn("upstream request failed", "cell_id", cellID, "error", err)
		return
	}
	defer response.Body.Close()
	if !isDetector {
		g.recordHealth(response.StatusCode, latency)
	}
	responseBytesPrecharged := false
	if response.ContentLength > 0 {
		if err := reservation.SpendBytes(response.ContentLength); err != nil {
			g.deny(w, err)
			return
		}
		responseBytesPrecharged = true
	}
	removeHopByHop(response.Header)
	for key, values := range response.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	provenance := "observer=egress;connection_altered=true"
	if isDetector {
		provenance += ";detector_request=true;target_transport_attribution=none"
	}
	if tlsTerminated {
		provenance += ";worker_tls_terminated_by=egress-boundary;target_connection_origin=egress-boundary;worker_transport_fingerprint=unavailable"
	}
	if g.upstreamProxyURL != nil && !isDetector {
		provenance += ";upstream_proxy=true"
	}
	if g.runtimes[cellID] == "R1" && !isDetector {
		provenance += ";target_connection_subject=egress-r1-transport-driver;target_connection_profile=" + r1TransportProfile + ";target_connection_implementation=" + r1TransportImplementation + "@" + r1TransportVersion + ";worker_transport_fingerprint=unavailable"
		w.Header().Set("X-BotRange-Egress-Transport-Subject", "egress-r1-transport-driver")
		w.Header().Set("X-BotRange-Egress-Transport-Profile", r1TransportProfile)
		w.Header().Set("X-BotRange-Egress-Transport-Implementation", r1TransportImplementation+"@"+r1TransportVersion)
	}
	w.Header().Set("X-BotRange-Egress-Provenance", provenance)
	w.WriteHeader(response.StatusCode)
	buffer := make([]byte, 32<<10)
	for {
		n, readErr := response.Body.Read(buffer)
		if n > 0 {
			if !responseBytesPrecharged {
				spend := reservation.SpendBytes
				if isDetector {
					spend = reservation.SpendDetectorBytes
				}
				if err := spend(int64(n)); err != nil {
					g.log.Warn("response byte budget exhausted", "cell_id", cellID, "detector_request", isDetector)
					return
				}
			}
			if _, err := w.Write(buffer[:n]); err != nil {
				return
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				g.log.Warn("upstream response read failed", "cell_id", cellID, "error", readErr)
			}
			return
		}
	}
}

func (g *Gateway) connect(w http.ResponseWriter, r *http.Request, initialCellID string) {
	if g.tlsBoundary == nil {
		g.deny(w, ErrTLSBoundaryUnavailable)
		return
	}
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	u := &url.URL{Scheme: "https", Host: host}
	if !g.authorityAllowed(r.Context(), u) {
		err := errors.New("CONNECT authority is outside configured target and detector scope")
		g.deny(w, err)
		return
	}
	serverConfig, err := g.tlsBoundary.TLSConfig(authorityHost(host))
	if err != nil {
		g.deny(w, fmt.Errorf("prepare HTTPS inspection certificate: %w", err))
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT unavailable", http.StatusInternalServerError)
		return
	}
	client, buffer, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	_, _ = buffer.WriteString("HTTP/1.1 200 Connection Established\r\nProxy-Agent: BotRange\r\n\r\n")
	if err := buffer.Flush(); err != nil {
		return
	}
	buffered := &bufferedConn{Conn: client, reader: buffer.Reader}
	tlsConnection := tls.Server(buffered, serverConfig)
	if err := tlsConnection.HandshakeContext(r.Context()); err != nil {
		g.log.Warn("HTTPS boundary handshake failed", "target", host, "error", err)
		return
	}
	if !matchingServerName(host, tlsConnection.ConnectionState().ServerName) {
		g.log.Warn("HTTPS boundary SNI did not match CONNECT authority", "target", host, "sni", tlsConnection.ConnectionState().ServerName)
		return
	}
	binding := &connectionIdentity{cellID: initialCellID}
	handler := http.HandlerFunc(func(innerWriter http.ResponseWriter, inner *http.Request) {
		if !sameHTTPSAuthority(host, inner.Host) {
			g.deny(innerWriter, errors.New("decrypted request authority differs from CONNECT authority"))
			return
		}
		cellID, ok := binding.authorize(inner, g.tracker)
		if !ok {
			http.Error(innerWriter, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		targetURL := *inner.URL
		targetURL.Scheme = "https"
		targetURL.Host = host
		decrypted := inner.Clone(inner.Context())
		decrypted.URL = &targetURL
		g.forward(innerWriter, decrypted, cellID, true)
	})
	if tlsConnection.ConnectionState().NegotiatedProtocol == "h2" {
		server := &http2.Server{MaxConcurrentStreams: uint32(g.tracker.aggregate.Concurrency)}
		server.ServeConn(tlsConnection, &http2.ServeConnOpts{Context: r.Context(), Handler: handler})
	} else {
		listener := newSingleConnListener(tlsConnection)
		server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
		if err := server.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) {
			g.log.Debug("HTTPS boundary connection closed", "error", err)
		}
	}
	g.log.Info("HTTPS inspection connection closed", "cell_id", binding.value(), "target", host, "protocol", tlsConnection.ConnectionState().NegotiatedProtocol)
}

func (g *Gateway) matchesDetectorEndpoint(candidate *url.URL) bool {
	if g.detectorEndpoint == nil || candidate == nil {
		return false
	}
	return sameOrigin(candidate, g.detectorEndpoint) && candidate.EscapedPath() == g.detectorEndpoint.EscapedPath()
}

// sameOrigin compares scheme, host name and effective port. A CONNECT
// authority always carries its port ("api.example:443") while a configured
// URL usually omits the default, so the raw Host strings differ for the same
// origin.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil || !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	port := func(u *url.URL) string {
		if value := u.Port(); value != "" {
			return value
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	return strings.EqualFold(strings.TrimSuffix(a.Hostname(), "."), strings.TrimSuffix(b.Hostname(), ".")) && port(a) == port(b)
}

func (g *Gateway) authorityAllowed(ctx context.Context, candidate *url.URL) bool {
	if _, err := g.policy.ValidateURL(ctx, candidate); err == nil {
		return true
	}
	if g.detectorPolicy == nil || g.detectorEndpoint == nil || !sameOrigin(candidate, g.detectorEndpoint) {
		return false
	}
	_, err := g.detectorPolicy.ValidateURL(ctx, candidate)
	return err == nil
}

type connectionIdentity struct {
	mu     sync.Mutex
	cellID string
}

func (b *connectionIdentity) authorize(request *http.Request, tracker *Tracker) (string, bool) {
	presented, presentedOK := authenticateRequest(request)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cellID == "" {
		if !presentedOK {
			return "", false
		}
		if _, _, _, _, ok := tracker.Snapshot(presented); !ok {
			return "", false
		}
		b.cellID = presented
		return b.cellID, true
	}
	if presentedOK && presented != b.cellID {
		return "", false
	}
	return b.cellID, true
}

func (b *connectionIdentity) value() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cellID
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(buffer []byte) (int, error) { return c.reader.Read(buffer) }

type signalConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *signalConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

type singleConnListener struct {
	conn     *signalConn
	accepted bool
	mu       sync.Mutex
}

func newSingleConnListener(connection net.Conn) *singleConnListener {
	return &singleConnListener{conn: &signalConn{Conn: connection, done: make(chan struct{})}}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.accepted {
		l.accepted = true
		connection := l.conn
		l.mu.Unlock()
		return connection, nil
	}
	done := l.conn.done
	l.mu.Unlock()
	<-done
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error   { return l.conn.Close() }
func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }

func matchingServerName(authority, serverName string) bool {
	host := authorityHost(authority)
	if net.ParseIP(host) != nil {
		return serverName == "" || strings.EqualFold(serverName, host)
	}
	return strings.EqualFold(serverName, host)
}

func sameHTTPSAuthority(connectAuthority, requestAuthority string) bool {
	connectHost, connectPort := authorityParts(connectAuthority)
	requestHost, requestPort := authorityParts(requestAuthority)
	return strings.EqualFold(connectHost, requestHost) && connectPort == requestPort
}

func authorityHost(authority string) string {
	host, _ := authorityParts(authority)
	return host
}

func authorityParts(authority string) (string, string) {
	parsed, err := url.Parse("https://" + authority)
	if err != nil || parsed.Hostname() == "" {
		return "", ""
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	return parsed.Hostname(), port
}

func (g *Gateway) pinnedTargetURL(ctx context.Context, original *url.URL) (*url.URL, error) {
	addresses, err := g.policy.ValidateURL(ctx, original)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, errors.New("target resolution returned no addresses")
	}
	address := addresses[0]
	for _, candidate := range addresses {
		if candidate.Is4() {
			address = candidate
			break
		}
	}
	port := original.Port()
	if port == "" {
		if original.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	pinned := *original
	pinned.Host = net.JoinHostPort(address.String(), port)
	return &pinned, nil
}

func (g *Gateway) dialUpstreamTunnel(ctx context.Context, target *url.URL) (net.Conn, io.Reader, error) {
	if g.upstreamProxyURL == nil || g.upstreamPolicy == nil {
		return nil, nil, errors.New("upstream proxy is unavailable")
	}
	pinned, err := g.pinnedTargetURL(ctx, target)
	if err != nil {
		return nil, nil, err
	}
	return dialApprovedProxyTunnel(ctx, g.upstreamProxyURL, g.upstreamPolicy, pinned.Host)
}

func (g *Gateway) dialR1ThroughApprovedProxy(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("R1 approved-proxy transport permits TCP only")
	}
	target := &url.URL{Scheme: g.targetScheme, Host: address}
	connection, reader, err := g.dialUpstreamTunnel(ctx, target)
	if err != nil {
		return nil, err
	}
	return &readConn{Conn: connection, reader: reader}, nil
}

func dialApprovedProxyTunnel(ctx context.Context, proxyURL *url.URL, proxyPolicy *scope.Policy, pinnedTarget string) (net.Conn, io.Reader, error) {
	proxyAddress := proxyURL.Host
	if proxyURL.Port() == "" {
		proxyAddress = net.JoinHostPort(proxyURL.Hostname(), "80")
	}
	connection, err := proxyPolicy.DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, nil, fmt.Errorf("dial approved upstream proxy: %w", err)
	}
	fail := func(value error) (net.Conn, io.Reader, error) {
		_ = connection.Close()
		return nil, nil, value
	}
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: pinnedTarget}, Host: pinnedTarget, Header: make(http.Header)}
	if err := request.WriteProxy(connection); err != nil {
		return fail(fmt.Errorf("write upstream CONNECT: %w", err))
	}
	limited := &io.LimitedReader{R: connection, N: 64 << 10}
	reader := bufio.NewReader(limited)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		return fail(fmt.Errorf("read upstream CONNECT: %w", err))
	}
	if response.Body != nil {
		_ = response.Body.Close()
	}
	if response.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("approved upstream proxy rejected CONNECT with status %d", response.StatusCode))
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		return fail(err)
	}
	return connection, io.MultiReader(reader, connection), nil
}

type upstreamHTTPRoundTripper struct {
	proxyURL        *url.URL
	policy          *scope.Policy
	targetTLSConfig *tls.Config
}

func (t *upstreamHTTPRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil || request.URL == nil || (request.URL.Scheme != "http" && request.URL.Scheme != "https") || request.URL.Host == "" {
		return nil, errors.New("approved upstream proxy accepts only pinned HTTP or HTTPS requests")
	}
	connection, tunnelReader, err := dialApprovedProxyTunnel(request.Context(), t.proxyURL, t.policy, request.URL.Host)
	if err != nil {
		return nil, err
	}
	failed := true
	defer func() {
		if failed {
			_ = connection.Close()
		}
	}()
	if request.URL.Scheme == "https" {
		serverName := authorityHost(request.Host)
		if serverName == "" {
			return nil, errors.New("HTTPS target Host is invalid")
		}
		config := t.targetTLSConfig.Clone()
		config.ServerName = serverName
		secured := tls.Client(&readConn{Conn: connection, reader: tunnelReader}, config)
		if err := secured.HandshakeContext(request.Context()); err != nil {
			return nil, fmt.Errorf("TLS handshake through approved upstream proxy: %w", err)
		}
		connection = secured
		tunnelReader = secured
	}
	stop := context.AfterFunc(request.Context(), func() { _ = connection.Close() })
	out := request.Clone(request.Context())
	out.URL = &url.URL{Path: request.URL.Path, RawPath: request.URL.RawPath, RawQuery: request.URL.RawQuery, ForceQuery: request.URL.ForceQuery}
	out.RequestURI = ""
	out.Header = request.Header.Clone()
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("X-BotRange-Cell")
	removeHopByHop(out.Header)
	out.Header.Set("Connection", "close")
	out.Close = true
	if err := out.Write(connection); err != nil {
		stop()
		return nil, err
	}
	header, err := readHeaderBlock(tunnelReader, 64<<10)
	if err != nil {
		stop()
		return nil, fmt.Errorf("read approved upstream proxy response: %w", err)
	}
	reader := bufio.NewReader(io.MultiReader(strings.NewReader(header), tunnelReader))
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		stop()
		return nil, err
	}
	response.Body = &proxyResponseBody{ReadCloser: response.Body, connection: connection, stop: stop}
	failed = false
	return response, nil
}

type readConn struct {
	net.Conn
	reader io.Reader
}

func (c *readConn) Read(buffer []byte) (int, error) { return c.reader.Read(buffer) }

func readHeaderBlock(reader io.Reader, max int) (string, error) {
	if max <= 0 {
		return "", errors.New("invalid header limit")
	}
	buffer := make([]byte, 0, 1024)
	one := []byte{0}
	for len(buffer) < max {
		n, err := reader.Read(one)
		if n > 0 {
			buffer = append(buffer, one[0])
			if len(buffer) >= 4 && string(buffer[len(buffer)-4:]) == "\r\n\r\n" {
				return string(buffer), nil
			}
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("approved upstream proxy response headers exceed 65536 bytes")
}

type proxyResponseBody struct {
	io.ReadCloser
	connection net.Conn
	stop       func() bool
}

func (b *proxyResponseBody) Close() error {
	b.stop()
	bodyErr := b.ReadCloser.Close()
	connectionErr := b.connection.Close()
	return errors.Join(bodyErr, connectionErr)
}

func (g *Gateway) deny(w http.ResponseWriter, err error) {
	g.log.Warn("egress denied", "error", err)
	reason := "scope"
	if errors.Is(err, ErrBudgetExceeded) {
		reason = "budget"
	} else if errors.Is(err, ErrKilled) {
		reason = "health-kill"
	} else if errors.Is(err, ErrTLSBoundaryUnavailable) {
		reason = "https-inspection-unavailable"
	}
	w.Header().Set("X-BotRange-Egress-Denial", reason)
	http.Error(w, "BotRange egress denied: "+err.Error(), http.StatusForbidden)
}

func (g *Gateway) recordHealth(status int, latency time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if status == http.StatusTooManyRequests {
		g.limits++
	}
	if status >= 500 {
		g.errors++
	}
	if (g.health.MaxRateLimits > 0 && g.limits >= g.health.MaxRateLimits) || (g.health.MaxServerErrors > 0 && g.errors >= g.health.MaxServerErrors) || (g.health.MaxLatencyMs > 0 && latency.Milliseconds() > int64(g.health.MaxLatencyMs)) {
		g.tracker.Kill()
	}
}

func authenticate(value string) (string, bool) {
	parts := strings.Fields(value)
	return func() (string, bool) {
		if len(parts) != 2 || parts[0] != AuthScheme || parts[1] == "" {
			return "", false
		}
		return parts[1], true
	}()
}

func authenticateRequest(r *http.Request) (string, bool) {
	if cellID, ok := authenticate(r.Header.Get("Proxy-Authorization")); ok {
		return cellID, true
	}
	cellID := strings.TrimSpace(r.Header.Get("X-BotRange-Cell"))
	if cellID == "" || strings.ContainsAny(cellID, " \t\r\n") {
		return "", false
	}
	return cellID, true
}
func removeHopByHop(header http.Header) {
	for _, key := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(key)
	}
}

func Serve(ctx context.Context, listen string, gateway *Gateway) error {
	defer gateway.Close()
	server := &http.Server{Addr: listen, Handler: gateway, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func (g *Gateway) Close() {
	if g == nil {
		return
	}
	if g.client != nil {
		if closer, ok := g.client.Transport.(interface{ CloseIdleConnections() }); ok {
			closer.CloseIdleConnections()
		}
	}
	if g.r1Client != nil {
		g.r1Client.Close()
	}
}

var _ = bufio.ErrInvalidUnreadByte
var _ = fmt.Sprintf

// LogUsage emits only counters, never URLs, request bodies, or credentials.
func (g *Gateway) LogUsage(cells []model.Cell) {
	for _, cell := range cells {
		requests, bytes, mutations, active, ok := g.tracker.Snapshot(cell.ID)
		if ok {
			g.log.Info("botrange-final-usage", "cell_id", cell.ID, "requests", requests, "bytes", bytes, "mutations", mutations, "active", active)
		}
	}
}
