package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	imdsTokenHeader    = "X-aws-ec2-metadata-token"
	imdsTokenTTLHeader = "X-aws-ec2-metadata-token-ttl-seconds"
	imdsCredsPath      = "/latest/meta-data/iam/security-credentials"
	imdsMaxTokenTTL    = 21600
)

type imdsCredentialsResponse struct {
	Code            string
	LastUpdated     string
	Type            string
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string
	Token           string
	Expiration      string
}

// ensureIMDSServers starts one loopback listener per role ARN. Each role keeps
// its address for the lifetime of the sidecar: adding or reordering roles must
// not make an existing address start serving a different role. A failure to
// start the default listener is fatal; a failed secondary listener is skipped
// and retried on the next renewal.
func (apc *AWSProviderConfig) ensureIMDSServers(roleArns []string) error {
	if apc.IMDSAddress == "" {
		return nil
	}

	baseIP, basePort, err := parseIMDSAddress(apc.IMDSAddress)
	if err != nil {
		return err
	}

	names := awsProfileNames(roleArns)

	apc.imdsMu.Lock()
	defer apc.imdsMu.Unlock()

	if apc.imdsServers == nil {
		apc.imdsServers = make(map[string]*http.Server, len(roleArns))
	}

	for roleArn, server := range apc.imdsServers {
		if slices.Contains(roleArns, roleArn) {
			continue
		}

		_ = server.Close()
		delete(apc.imdsServers, roleArn)
	}

	for i, roleArn := range roleArns {
		if _, ok := apc.imdsServers[roleArn]; ok {
			continue
		}

		if err := apc.startIMDSServer(baseIP, basePort, roleArn, names[roleArn]); err != nil {
			if i == 0 {
				return err
			}

			log.Error(err, "error starting aws imds listener for role", "role_arn", roleArn)
			promErrors.Inc()
			apc.imdsNextOffset++
		}
	}

	return nil
}

// startIMDSServer starts one listener for roleArn. The caller holds imdsMu.
func (apc *AWSProviderConfig) startIMDSServer(baseIP net.IP, basePort int, roleArn, roleName string) error {
	addr, err := imdsAddress(baseIP, basePort, apc.imdsNextOffset)
	if err != nil {
		return err
	}

	token, err := newIMDSToken()
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen for aws imds on %s: %w", addr, err)
	}

	server := &http.Server{
		Addr:              addr,
		Handler:           apc.imdsHandler(roleArn, roleName, token),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       5 * time.Second,
	}
	apc.imdsServers[roleArn] = server
	apc.imdsNextOffset++

	go func() {
		log.Info("aws imds server is listening", "address", server.Addr)
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Error(err, "aws imds server error", "address", server.Addr)
		}
	}()

	return nil
}

// shutdown stops the IMDS listeners. It is called by the sidecar when the run
// context is cancelled.
func (apc *AWSProviderConfig) shutdown(ctx context.Context) error {
	apc.imdsMu.Lock()
	servers := apc.imdsServers
	apc.imdsServers = nil
	apc.imdsNextOffset = 0
	apc.imdsMu.Unlock()

	var errs []error
	for _, server := range servers {
		if err := server.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// imdsHandler returns the IMDSv2 token, role-list, and credential endpoints
// for one role. It deliberately serves no other metadata paths.
func (apc *AWSProviderConfig) imdsHandler(roleArn, roleName, token string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("PUT /latest/api/token", func(w http.ResponseWriter, r *http.Request) {
		ttl, err := strconv.Atoi(r.Header.Get(imdsTokenTTLHeader))
		if err != nil || ttl < 1 || ttl > imdsMaxTokenTTL {
			http.Error(w, "invalid token TTL", http.StatusBadRequest)
			return
		}

		w.Header().Set(imdsTokenTTLHeader, strconv.Itoa(ttl))
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, token)
	})

	roleList := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, roleName)
	}

	requireToken := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get(imdsTokenHeader)), []byte(token)) == 0 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}

	mux.HandleFunc("GET "+imdsCredsPath, requireToken(roleList))
	mux.HandleFunc("GET "+imdsCredsPath+"/{$}", requireToken(roleList))
	mux.HandleFunc("GET "+imdsCredsPath+"/"+roleName, requireToken(apc.serveIMDSCredentials(roleArn)))

	return instrumentHandler(rejectForwarded(mux))
}

// serveIMDSCredentials returns the current credentials for one role, or 503
// when they are missing or expired.
func (apc *AWSProviderConfig) serveIMDSCredentials(roleArn string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		apc.mu.RLock()
		state := apc.roleStates[roleArn]
		apc.mu.RUnlock()

		now := time.Now()
		if state.creds == nil || !state.creds.Expiration.After(now) {
			http.Error(w, "credentials unavailable", http.StatusServiceUnavailable)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(imdsCredentialsResponse{
			Code:            "Success",
			LastUpdated:     now.UTC().Format(time.RFC3339),
			Type:            "AWS-HMAC",
			AccessKeyID:     state.creds.AccessKeyID,
			SecretAccessKey: state.creds.SecretAccessKey,
			Token:           state.creds.Token,
			Expiration:      state.creds.Expiration.UTC().Format(time.RFC3339),
		})
	}
}

// rejectForwarded blocks proxy-forwarded requests so they cannot masquerade
// as local loopback traffic.
func rejectForwarded(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-For") != "" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// newIMDSToken returns an opaque 256-bit token for IMDSv2 requests.
func newIMDSToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// ValidateAWSIMDSAddress reports whether address is a usable IMDS base address.
func ValidateAWSIMDSAddress(address string) error {
	_, _, err := parseIMDSAddress(address)
	return err
}

// parseIMDSAddress validates the IMDS base address and returns its IPv4
// loopback IP and port.
func parseIMDSAddress(address string) (baseIP net.IP, basePort int, err error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid aws imds address %q: %w", address, err)
	}

	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, 0, fmt.Errorf("aws imds address %q must use a loopback IP", address)
	}

	baseIP = ip.To4()
	if baseIP == nil {
		return nil, 0, fmt.Errorf("aws imds address %q must use an IPv4 loopback IP", address)
	}

	basePort, err = strconv.Atoi(portText)
	if err != nil || basePort < 1 || basePort > 65535 {
		return nil, 0, fmt.Errorf("aws imds address %q has invalid port", address)
	}

	return baseIP, basePort, nil
}

// imdsAddress returns the loopback address for one role by incrementing the
// last octet of the base IP.
func imdsAddress(baseIP net.IP, basePort, offset int) (string, error) {
	ip := slices.Clone(baseIP.To4())
	if ip == nil {
		return "", fmt.Errorf("aws imds address %q is not an IPv4 address", baseIP)
	}
	if offset < 0 || int(ip[3])+offset > 255 {
		return "", fmt.Errorf("aws imds address %q has no loopback IP for role %d", baseIP, offset)
	}

	ip[3] += byte(offset)
	return net.JoinHostPort(ip.String(), strconv.Itoa(basePort)), nil
}

// writeIMDSConfig writes the shared config that points each profile at its
// role's IMDS listener.
func (apc *AWSProviderConfig) writeIMDSConfig(roleArns []string) error {
	if apc.CredentialsDir == "" || apc.IMDSAddress == "" || len(roleArns) == 0 {
		return nil
	}

	names := awsProfileNames(roleArns)
	defaultRole := roleArns[0]
	endpoints := make(map[string]string, len(roleArns))

	apc.imdsMu.Lock()
	defer apc.imdsMu.Unlock()

	for _, roleArn := range roleArns {
		server := apc.imdsServers[roleArn]
		if server == nil || server.Addr == "" {
			if roleArn == defaultRole {
				return fmt.Errorf("no aws imds listener for default role %q", roleArn)
			}

			// A failed secondary is best effort: leave it out of the config
			// until a later renewal starts its listener.
			continue
		}
		endpoints[names[roleArn]] = "http://" + server.Addr
	}

	config := awsIMDSConfig(endpoints, names[defaultRole])
	return writeFileAtomically(filepath.Join(apc.CredentialsDir, "config"), config, payloadFileMode)
}

// awsIMDSConfig renders one config section per profile, adding a default
// alias for the first role when needed.
func awsIMDSConfig(endpoints map[string]string, defaultProfile string) []byte {
	sections := make([]string, 0, len(endpoints)+1)
	if defaultProfile != "" && defaultProfile != "default" {
		sections = append(sections, imdsProfileSection("default", endpoints[defaultProfile]))
	}

	for _, name := range slices.Sorted(maps.Keys(endpoints)) {
		sections = append(sections, imdsProfileSection(name, endpoints[name]))
	}

	return []byte(strings.Join(sections, "\n"))
}

// imdsProfileSection renders a profile that talks to one local IMDS listener.
func imdsProfileSection(name, endpoint string) string {
	return fmt.Sprintf("[profile %s]\nec2_metadata_service_endpoint = %s\nec2_metadata_service_endpoint_mode = IPv4\nec2_metadata_v1_disabled = true\n", name, endpoint)
}
