package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	awsconfigv2 "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go/aws/ec2metadata"
	"github.com/aws/aws-sdk-go/aws/session"
)

func TestAWSIMDSConfig(t *testing.T) {
	got := string(awsIMDSConfig(map[string]string{
		"loki":    "http://127.0.0.1:8101",
		"primary": "http://127.0.0.1:8100",
	}, "primary"))

	want := "[profile default]\n" +
		"ec2_metadata_service_endpoint = http://127.0.0.1:8100\n" +
		"ec2_metadata_service_endpoint_mode = IPv4\n" +
		"ec2_metadata_v1_disabled = true\n" +
		"\n[profile loki]\n" +
		"ec2_metadata_service_endpoint = http://127.0.0.1:8101\n" +
		"ec2_metadata_service_endpoint_mode = IPv4\n" +
		"ec2_metadata_v1_disabled = true\n" +
		"\n[profile primary]\n" +
		"ec2_metadata_service_endpoint = http://127.0.0.1:8100\n" +
		"ec2_metadata_service_endpoint_mode = IPv4\n" +
		"ec2_metadata_v1_disabled = true\n"

	if got != want {
		t.Errorf("awsIMDSConfig() =\n%s\nwant:\n%s", got, want)
	}
}

func TestAWSIMDSConfigSingleDefault(t *testing.T) {
	got := string(awsIMDSConfig(map[string]string{"default": "http://127.0.0.1:8100"}, "default"))
	if strings.Count(got, "[profile default]") != 1 {
		t.Errorf("awsIMDSConfig() = %q, want one default profile", got)
	}
}

func TestAWSIMDSHandler(t *testing.T) {
	const (
		roleArn  = "arn:aws:iam::123456789012:role/primary"
		roleName = "primary"
		token    = "local-token"
	)

	apc := &AWSProviderConfig{
		roleStates: map[string]awsRoleState{
			roleArn: {creds: &AWSCredentials{
				AccessKeyID:     "AKIATEST",
				SecretAccessKey: "secret",
				Token:           "session",
				Expiration:      time.Now().Add(time.Hour),
			}},
		},
	}
	handler := apc.imdsHandler(roleArn, roleName, token)

	tokenReq := httptest.NewRequest(http.MethodPut, "/latest/api/token", nil)
	tokenReq.Header.Set(imdsTokenTTLHeader, "21600")
	tokenRec := httptest.NewRecorder()
	handler.ServeHTTP(tokenRec, tokenReq)
	if tokenRec.Code != http.StatusOK || tokenRec.Body.String() != token {
		t.Fatalf("token response = %d %q, want 200 %q", tokenRec.Code, tokenRec.Body.String(), token)
	}
	if got := tokenRec.Header().Get(imdsTokenTTLHeader); got != "21600" {
		t.Errorf("token TTL header = %q, want 21600", got)
	}

	missingTTL := httptest.NewRecorder()
	handler.ServeHTTP(missingTTL, httptest.NewRequest(http.MethodPut, "/latest/api/token", nil))
	if missingTTL.Code != http.StatusBadRequest {
		t.Errorf("token without TTL status = %d, want %d", missingTTL.Code, http.StatusBadRequest)
	}

	forwarded := httptest.NewRequest(http.MethodPut, "/latest/api/token", nil)
	forwarded.Header.Set(imdsTokenTTLHeader, "21600")
	forwarded.Header.Set("X-Forwarded-For", "203.0.113.1")
	forwardedRec := httptest.NewRecorder()
	handler.ServeHTTP(forwardedRec, forwarded)
	if forwardedRec.Code != http.StatusForbidden {
		t.Errorf("token with X-Forwarded-For status = %d, want %d", forwardedRec.Code, http.StatusForbidden)
	}

	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, imdsCredsPath+"/", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	forwardedCreds := httptest.NewRequest(http.MethodGet, imdsCredsPath+"/", nil)
	forwardedCreds.Header.Set(imdsTokenHeader, token)
	forwardedCreds.Header.Set("X-Forwarded-For", "203.0.113.1")
	forwardedCredsRec := httptest.NewRecorder()
	handler.ServeHTTP(forwardedCredsRec, forwardedCreds)
	if forwardedCredsRec.Code != http.StatusForbidden {
		t.Errorf("credentials with X-Forwarded-For status = %d, want %d", forwardedCredsRec.Code, http.StatusForbidden)
	}

	list := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, imdsCredsPath+"/", nil)
	req.Header.Set(imdsTokenHeader, token)
	handler.ServeHTTP(list, req)
	if list.Code != http.StatusOK || list.Body.String() != roleName {
		t.Errorf("role list = %d %q, want 200 %q", list.Code, list.Body.String(), roleName)
	}

	credentials := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, imdsCredsPath+"/"+roleName, nil)
	req.Header.Set(imdsTokenHeader, token)
	handler.ServeHTTP(credentials, req)
	if credentials.Code != http.StatusOK {
		t.Fatalf("credentials status = %d, want %d", credentials.Code, http.StatusOK)
	}

	var response imdsCredentialsResponse
	if err := json.NewDecoder(credentials.Body).Decode(&response); err != nil {
		t.Fatalf("decoding credentials: %v", err)
	}
	if response.Code != "Success" || response.AccessKeyID != "AKIATEST" || response.SecretAccessKey != "secret" || response.Token != "session" {
		t.Errorf("credentials response = %+v", response)
	}

	wrongRole := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, imdsCredsPath+"/other", nil)
	req.Header.Set(imdsTokenHeader, token)
	handler.ServeHTTP(wrongRole, req)
	if wrongRole.Code != http.StatusNotFound {
		t.Errorf("wrong role status = %d, want %d", wrongRole.Code, http.StatusNotFound)
	}

	apc.roleStates[roleArn] = awsRoleState{creds: &AWSCredentials{Expiration: time.Now().Add(-time.Minute)}}
	expired := httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, imdsCredsPath+"/"+roleName, nil)
	req.Header.Set(imdsTokenHeader, token)
	handler.ServeHTTP(expired, req)
	if expired.Code != http.StatusServiceUnavailable {
		t.Errorf("expired status = %d, want %d", expired.Code, http.StatusServiceUnavailable)
	}
}

func TestAWSIMDSHandlerMethodNotAllowed(t *testing.T) {
	const (
		roleArn  = "arn:aws:iam::123456789012:role/primary"
		roleName = "primary"
		token    = "local-token"
	)

	apc := &AWSProviderConfig{roleStates: map[string]awsRoleState{
		roleArn: {creds: &AWSCredentials{Expiration: time.Now().Add(time.Hour)}},
	}}
	handler := apc.imdsHandler(roleArn, roleName, token)

	tokenRec := httptest.NewRecorder()
	handler.ServeHTTP(tokenRec, httptest.NewRequest(http.MethodGet, "/latest/api/token", nil))
	if tokenRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET token status = %d, want %d", tokenRec.Code, http.StatusMethodNotAllowed)
	}
	if got := tokenRec.Header().Get("Allow"); got != http.MethodPut {
		t.Errorf("GET token Allow = %q, want %q", got, http.MethodPut)
	}

	credsReq := httptest.NewRequest(http.MethodPost, imdsCredsPath+"/"+roleName, nil)
	credsReq.Header.Set(imdsTokenHeader, token)
	credsRec := httptest.NewRecorder()
	handler.ServeHTTP(credsRec, credsReq)
	if credsRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST credentials status = %d, want %d", credsRec.Code, http.StatusMethodNotAllowed)
	}
	if got := credsRec.Header().Get("Allow"); !strings.Contains(got, http.MethodGet) {
		t.Errorf("POST credentials Allow = %q, want it to include %q", got, http.MethodGet)
	}
}

func TestParseIMDSAddress(t *testing.T) {
	if _, _, err := parseIMDSAddress("0.0.0.0:8100"); err == nil {
		t.Error("parseIMDSAddress accepted a non-loopback address")
	}
	if _, _, err := parseIMDSAddress("localhost:8100"); err == nil {
		t.Error("parseIMDSAddress accepted a hostname")
	}

	host, port, err := parseIMDSAddress("127.0.0.1:8100")
	if err != nil {
		t.Fatalf("parseIMDSAddress: %v", err)
	}
	if host.String() != "127.0.0.1" || port != 8100 {
		t.Errorf("parseIMDSAddress = %q, %d; want 127.0.0.1, 8100", host, port)
	}
}

func TestIMDSShutdownPreventsRestart(t *testing.T) {
	const roleArn = "arn:aws:iam::123456789012:role/primary"

	basePort := freeTCPPort(t)
	apc := &AWSProviderConfig{
		CredentialsDir: t.TempDir(),
		IMDSAddress:    fmt.Sprintf("127.0.0.1:%d", basePort),
	}
	roleArns := []string{roleArn}
	names := awsProfileNames(roleArns)

	if err := apc.ensureIMDSServers(roleArns, names); err != nil {
		t.Fatalf("ensureIMDSServers: %v", err)
	}
	if err := apc.shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	if err := apc.ensureIMDSServers(roleArns, names); err != errIMDSClosed {
		t.Errorf("ensureIMDSServers after shutdown = %v, want %v", err, errIMDSClosed)
	}
	if err := apc.writeIMDSConfig(roleArns, names, true); err != errIMDSClosed {
		t.Errorf("writeIMDSConfig after shutdown = %v, want %v", err, errIMDSClosed)
	}
	if len(apc.imdsServers) != 0 {
		t.Errorf("restarted %d listeners after shutdown", len(apc.imdsServers))
	}
}

func TestEnsureIMDSServersOnePerRole(t *testing.T) {
	basePort := freeTCPPort(t)
	roleArns := []string{
		"arn:aws:iam::123456789012:role/primary",
		"arn:aws:iam::123456789012:role/secondary",
	}

	apc := &AWSProviderConfig{
		CredentialsDir: t.TempDir(),
		IMDSAddress:    fmt.Sprintf("127.0.0.1:%d", basePort),
	}
	if err := apc.ensureIMDSServers(roleArns, awsProfileNames(roleArns)); err != nil {
		t.Fatalf("ensureIMDSServers: %v", err)
	}
	t.Cleanup(func() {
		if err := apc.shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})

	for i := range roleArns {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.%d:%d", i+1, basePort), time.Second)
		if err != nil {
			t.Fatalf("dialing imds listener %d: %v", i, err)
		}
		_ = conn.Close()
	}

	if err := apc.writeIMDSConfig(roleArns, awsProfileNames(roleArns), true); err != nil {
		t.Fatalf("writeIMDSConfig: %v", err)
	}
	config, err := os.ReadFile(filepath.Join(apc.CredentialsDir, "config"))
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}
	for i := range roleArns {
		endpoint := fmt.Sprintf("http://127.0.0.%d:%d", i+1, basePort)
		if !strings.Contains(string(config), endpoint) {
			t.Errorf("config = %q, want endpoint %q", config, endpoint)
		}
	}

	configPath := filepath.Join(apc.CredentialsDir, "config")
	if err := os.Remove(configPath); err != nil {
		t.Fatalf("removing config: %v", err)
	}
	if err := apc.writeIMDSConfig(roleArns, awsProfileNames(roleArns), true); err != nil {
		t.Fatalf("rewriting config: %v", err)
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("config was not restored: %v", err)
	}
}

func TestEnsureIMDSServersSkipsFailedSecondary(t *testing.T) {
	const (
		primaryArn   = "arn:aws:iam::123456789012:role/primary"
		secondaryArn = "arn:aws:iam::123456789012:role/secondary"
	)

	basePort := freeTCPPort(t)
	blocked, err := net.Listen("tcp", fmt.Sprintf("127.0.0.2:%d", basePort))
	if err != nil {
		t.Fatalf("blocking secondary address: %v", err)
	}
	t.Cleanup(func() { _ = blocked.Close() })

	apc := &AWSProviderConfig{
		CredentialsDir: t.TempDir(),
		IMDSAddress:    fmt.Sprintf("127.0.0.1:%d", basePort),
	}
	if err := apc.ensureIMDSServers([]string{primaryArn, secondaryArn}, awsProfileNames([]string{primaryArn, secondaryArn})); err != nil {
		t.Fatalf("ensureIMDSServers: %v", err)
	}
	t.Cleanup(func() {
		if err := apc.shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})

	if _, ok := apc.imdsServers[primaryArn]; !ok {
		t.Error("primary listener was not started")
	}
	if _, ok := apc.imdsServers[secondaryArn]; ok {
		t.Error("secondary listener unexpectedly started")
	}
	if apc.imdsNextOffset != 1 {
		t.Errorf("imdsNextOffset = %d, want 1 (failed listener must not consume an address)", apc.imdsNextOffset)
	}

	if err := apc.writeIMDSConfig([]string{primaryArn, secondaryArn}, awsProfileNames([]string{primaryArn, secondaryArn}), true); err != nil {
		t.Fatalf("writeIMDSConfig: %v", err)
	}
	config, err := os.ReadFile(filepath.Join(apc.CredentialsDir, "config"))
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}
	if !strings.Contains(string(config), "[profile default]") {
		t.Errorf("config = %q, want default profile", config)
	}
	if strings.Contains(string(config), fmt.Sprintf("127.0.0.2:%d", basePort)) {
		t.Errorf("config = %q, want failed secondary omitted", config)
	}
	if strings.Contains(string(config), "[profile secondary]") {
		t.Errorf("config = %q, want failed secondary profile omitted", config)
	}
}

func TestEnsureIMDSServersFailsWhenDefaultListenerFails(t *testing.T) {
	const (
		primaryArn   = "arn:aws:iam::123456789012:role/primary"
		secondaryArn = "arn:aws:iam::123456789012:role/secondary"
	)

	basePort := freeTCPPort(t)
	blocked, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", basePort))
	if err != nil {
		t.Fatalf("blocking default address: %v", err)
	}
	t.Cleanup(func() { _ = blocked.Close() })

	apc := &AWSProviderConfig{
		CredentialsDir: t.TempDir(),
		IMDSAddress:    fmt.Sprintf("127.0.0.1:%d", basePort),
	}
	credentialsReady.Store(true)
	if err := apc.ensureIMDSServers([]string{primaryArn, secondaryArn}, awsProfileNames([]string{primaryArn, secondaryArn})); err == nil {
		t.Fatal("ensureIMDSServers succeeded with a failed default listener")
	}
	if credentialsReady.Load() {
		t.Error("credentialsReady stayed true after the default listener failed")
	}
	if len(apc.imdsServers) != 0 {
		t.Errorf("started %d listeners, want 0", len(apc.imdsServers))
	}
}

func TestWriteIMDSConfigNotReadyWithoutDefaultCredentials(t *testing.T) {
	const primaryArn = "arn:aws:iam::123456789012:role/primary"

	basePort := freeTCPPort(t)
	apc := &AWSProviderConfig{
		CredentialsDir: t.TempDir(),
		IMDSAddress:    fmt.Sprintf("127.0.0.1:%d", basePort),
	}
	if err := apc.ensureIMDSServers([]string{primaryArn}, awsProfileNames([]string{primaryArn})); err != nil {
		t.Fatalf("ensureIMDSServers: %v", err)
	}
	t.Cleanup(func() {
		if err := apc.shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
		credentialsReady.Store(false)
	})

	credentialsReady.Store(true)
	if err := apc.writeIMDSConfig([]string{primaryArn}, awsProfileNames([]string{primaryArn}), false); err != nil {
		t.Fatalf("writeIMDSConfig: %v", err)
	}
	if credentialsReady.Load() {
		t.Error("credentialsReady stayed true without default-role credentials")
	}
}

func TestEnsureIMDSServerEmptyRole(t *testing.T) {
	basePort := freeTCPPort(t)
	apc := &AWSProviderConfig{
		CredentialsDir: t.TempDir(),
		IMDSAddress:    fmt.Sprintf("127.0.0.1:%d", basePort),
	}
	if err := apc.ensureIMDSServers([]string{""}, awsProfileNames([]string{""})); err != nil {
		t.Fatalf("ensureIMDSServers: %v", err)
	}
	t.Cleanup(func() {
		if err := apc.shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", basePort), time.Second)
	if err != nil {
		t.Fatalf("dialing empty-role imds listener: %v", err)
	}
	_ = conn.Close()

	if err := apc.writeIMDSConfig([]string{""}, awsProfileNames([]string{""}), true); err != nil {
		t.Fatalf("writeIMDSConfig: %v", err)
	}
	config, err := os.ReadFile(filepath.Join(apc.CredentialsDir, "config"))
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}
	if !strings.Contains(string(config), "[profile default]") {
		t.Errorf("config = %q, want default profile", config)
	}
}

func TestEnsureIMDSServersStableAcrossReorder(t *testing.T) {
	const (
		primaryArn   = "arn:aws:iam::123456789012:role/primary"
		secondaryArn = "arn:aws:iam::123456789012:role/secondary"
	)

	basePort := freeTCPPort(t)
	apc := &AWSProviderConfig{
		CredentialsDir: t.TempDir(),
		IMDSAddress:    fmt.Sprintf("127.0.0.1:%d", basePort),
		roleStates: map[string]awsRoleState{
			primaryArn: {creds: &AWSCredentials{AccessKeyID: "PRIMARY", Expiration: time.Now().Add(time.Hour)}},
			secondaryArn: {
				creds: &AWSCredentials{AccessKeyID: "SECONDARY", Expiration: time.Now().Add(time.Hour)},
			},
		},
	}

	if err := apc.ensureIMDSServers([]string{primaryArn, secondaryArn}, awsProfileNames([]string{primaryArn, secondaryArn})); err != nil {
		t.Fatalf("ensureIMDSServers: %v", err)
	}
	t.Cleanup(func() {
		if err := apc.shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})

	primaryAddr := apc.imdsServers[primaryArn].Addr
	secondaryAddr := apc.imdsServers[secondaryArn].Addr
	primaryToken := getIMDSToken(t, primaryAddr)
	secondaryToken := getIMDSToken(t, secondaryAddr)

	if err := apc.ensureIMDSServers([]string{secondaryArn, primaryArn}, awsProfileNames([]string{secondaryArn, primaryArn})); err != nil {
		t.Fatalf("ensureIMDSServers after reorder: %v", err)
	}
	if apc.imdsDefaultRole != secondaryArn {
		t.Errorf("imdsDefaultRole = %q, want %q", apc.imdsDefaultRole, secondaryArn)
	}

	if got := apc.imdsServers[primaryArn].Addr; got != primaryAddr {
		t.Errorf("primary address = %q, want %q", got, primaryAddr)
	}
	if got := apc.imdsServers[secondaryArn].Addr; got != secondaryAddr {
		t.Errorf("secondary address = %q, want %q", got, secondaryAddr)
	}
	if got := getIMDSToken(t, primaryAddr); got != primaryToken {
		t.Errorf("primary token changed after reorder")
	}
	if got := getIMDSToken(t, secondaryAddr); got != secondaryToken {
		t.Errorf("secondary token changed after reorder")
	}
	if got := getIMDSRole(t, primaryAddr, primaryToken); got != "primary" {
		t.Errorf("role at primary address = %q, want primary", got)
	}
	if got := getIMDSRole(t, secondaryAddr, secondaryToken); got != "secondary" {
		t.Errorf("role at secondary address = %q, want secondary", got)
	}
}

func TestEnsureIMDSServersUsesRecordedOffset(t *testing.T) {
	const roleArn = "arn:aws:iam::123456789012:role/primary"

	basePort := freeTCPPort(t)
	apc := &AWSProviderConfig{
		CredentialsDir: t.TempDir(),
		IMDSAddress:    fmt.Sprintf("127.0.0.1:%d", basePort),
		imdsOffsets:    map[string]int{roleArn: 3},
		imdsNextOffset: 4,
	}
	roleArns := []string{roleArn}
	if err := apc.ensureIMDSServers(roleArns, awsProfileNames(roleArns)); err != nil {
		t.Fatalf("ensureIMDSServers: %v", err)
	}
	t.Cleanup(func() {
		if err := apc.shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})

	want := fmt.Sprintf("127.0.0.4:%d", basePort)
	if got := apc.imdsServers[roleArn].Addr; got != want {
		t.Errorf("listener address = %q, want recorded offset address %q", got, want)
	}
}

func TestAWSIMDSProviderGoSDKV1SharedConfig(t *testing.T) {
	const (
		primaryArn   = "arn:aws:iam::123456789012:role/primary"
		secondaryArn = "arn:aws:iam::123456789012:role/secondary"
	)

	apc := &AWSProviderConfig{
		roleStates: map[string]awsRoleState{
			primaryArn: {creds: &AWSCredentials{
				AccessKeyID:     "AKIAPRIMARY",
				SecretAccessKey: "primary-secret",
				Token:           "primary-session",
				Expiration:      time.Now().Add(time.Hour),
			}},
			secondaryArn: {creds: &AWSCredentials{
				AccessKeyID:     "AKIASECONDARY",
				SecretAccessKey: "secondary-secret",
				Token:           "secondary-session",
				Expiration:      time.Now().Add(time.Hour),
			}},
		},
	}
	primary := httptest.NewServer(apc.imdsHandler(primaryArn, "primary", "primary-token"))
	defer primary.Close()
	secondary := httptest.NewServer(apc.imdsHandler(secondaryArn, "secondary", "secondary-token"))
	defer secondary.Close()

	names := awsProfileNames([]string{primaryArn, secondaryArn})
	config := awsIMDSConfig(map[string]string{
		names[primaryArn]:   primary.URL,
		names[secondaryArn]: secondary.URL,
	}, names[primaryArn])

	configPath := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		t.Fatalf("writing shared config: %v", err)
	}
	setAWSSharedConfigTestEnv(t, configPath, names[secondaryArn])

	sess, err := session.NewSession()
	if err != nil {
		t.Fatalf("session.NewSession: %v", err)
	}

	provider := ec2rolecreds.NewCredentials(sess)
	creds, err := provider.Get()
	if err != nil {
		t.Fatalf("provider.Get: %v", err)
	}
	if creds.AccessKeyID != "AKIASECONDARY" || creds.SecretAccessKey != "secondary-secret" || creds.SessionToken != "secondary-session" {
		t.Errorf("credentials = %+v", creds)
	}
}

func TestAWSIMDSProviderGoSDKV2SharedConfig(t *testing.T) {
	const (
		primaryArn   = "arn:aws:iam::123456789012:role/primary"
		secondaryArn = "arn:aws:iam::123456789012:role/secondary"
	)

	apc := &AWSProviderConfig{
		roleStates: map[string]awsRoleState{
			primaryArn: {creds: &AWSCredentials{
				AccessKeyID:     "AKIAPRIMARY",
				SecretAccessKey: "primary-secret",
				Token:           "primary-session",
				Expiration:      time.Now().Add(time.Hour),
			}},
			secondaryArn: {creds: &AWSCredentials{
				AccessKeyID:     "AKIASECONDARY",
				SecretAccessKey: "secondary-secret",
				Token:           "secondary-session",
				Expiration:      time.Now().Add(time.Hour),
			}},
		},
	}
	primary := httptest.NewServer(apc.imdsHandler(primaryArn, "primary", "primary-token"))
	defer primary.Close()
	secondary := httptest.NewServer(apc.imdsHandler(secondaryArn, "secondary", "secondary-token"))
	defer secondary.Close()

	names := awsProfileNames([]string{primaryArn, secondaryArn})
	config := awsIMDSConfig(map[string]string{
		names[primaryArn]:   primary.URL,
		names[secondaryArn]: secondary.URL,
	}, names[primaryArn])

	configPath := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		t.Fatalf("writing shared config: %v", err)
	}
	setAWSSharedConfigTestEnv(t, configPath, names[secondaryArn])

	cfg, err := awsconfigv2.LoadDefaultConfig(context.Background())
	if err != nil {
		t.Fatalf("LoadDefaultConfig: %v", err)
	}

	creds, err := cfg.Credentials.Retrieve(context.Background())
	if err != nil {
		t.Fatalf("Credentials.Retrieve: %v", err)
	}
	if creds.AccessKeyID != "AKIASECONDARY" || creds.SecretAccessKey != "secondary-secret" || creds.SessionToken != "secondary-session" {
		t.Errorf("credentials = %+v", creds)
	}
}

func setAWSSharedConfigTestEnv(t *testing.T, configPath, profile string) {
	t.Helper()

	for _, name := range []string{
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"AWS_SECURITY_TOKEN",
		"AWS_SHARED_CREDENTIALS_FILE",
		"AWS_DEFAULT_PROFILE",
		"AWS_WEB_IDENTITY_TOKEN_FILE",
		"AWS_ROLE_ARN",
		"AWS_ROLE_SESSION_NAME",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	} {
		t.Setenv(name, "")
	}

	t.Setenv("AWS_CONFIG_FILE", configPath)
	t.Setenv("AWS_PROFILE", profile)
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_DEFAULT_REGION", "us-east-1")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "false")
	t.Setenv("AWS_EC2_METADATA_SERVICE_ENDPOINT", "")
	t.Setenv("AWS_SDK_LOAD_CONFIG", "1")
}

func TestAWSIMDSProviderGoSDKV1(t *testing.T) {
	const roleArn = "arn:aws:iam::123456789012:role/primary"

	apc := &AWSProviderConfig{
		roleStates: map[string]awsRoleState{
			roleArn: {creds: &AWSCredentials{
				AccessKeyID:     "AKIATEST",
				SecretAccessKey: "secret",
				Token:           "session",
				Expiration:      time.Now().Add(time.Hour),
			}},
		},
	}
	server := httptest.NewServer(apc.imdsHandler(roleArn, "primary", "test-token"))
	defer server.Close()

	sess := session.Must(session.NewSession(&aws.Config{
		Endpoint:    aws.String(server.URL),
		Region:      aws.String("us-east-1"),
		Credentials: credentials.AnonymousCredentials,
	}))
	provider := ec2rolecreds.NewCredentialsWithClient(ec2metadata.New(sess))

	creds, err := provider.Get()
	if err != nil {
		t.Fatalf("provider.Get: %v", err)
	}
	if creds.AccessKeyID != "AKIATEST" || creds.SecretAccessKey != "secret" || creds.SessionToken != "session" {
		t.Errorf("credentials = %+v", creds)
	}
}

func getIMDSToken(t *testing.T, addr string) string {
	t.Helper()

	req, err := http.NewRequest(http.MethodPut, "http://"+addr+"/latest/api/token", nil)
	if err != nil {
		t.Fatalf("creating token request: %v", err)
	}
	req.Header.Set(imdsTokenTTLHeader, "21600")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("requesting token from %s: %v", addr, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading token from %s: %v", addr, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token status from %s = %d, body %q", addr, resp.StatusCode, body)
	}

	return string(body)
}

func getIMDSRole(t *testing.T, addr, token string) string {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, "http://"+addr+imdsCredsPath+"/", nil)
	if err != nil {
		t.Fatalf("creating role request: %v", err)
	}
	req.Header.Set(imdsTokenHeader, token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("requesting role from %s: %v", addr, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading role from %s: %v", addr, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("role status from %s = %d, body %q", addr, resp.StatusCode, body)
	}

	return string(body)
}

func TestIMDSAddress(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		port    int
		offset  int
		want    string
		wantErr bool
	}{
		{name: "first role", host: "127.0.0.1", port: 8100, want: "127.0.0.1:8100"},
		{name: "second role", host: "127.0.0.1", port: 8100, offset: 1, want: "127.0.0.2:8100"},
		{name: "non-default loopback", host: "127.0.0.10", port: 8100, offset: 2, want: "127.0.0.12:8100"},
		{name: "last loopback", host: "127.0.0.254", port: 8100, offset: 1, want: "127.0.0.255:8100"},
		{name: "carry into third octet", host: "127.0.0.255", port: 8100, offset: 1, want: "127.0.1.0:8100"},
		{name: "carry across octets", host: "127.0.0.1", port: 8100, offset: 256, want: "127.0.1.1:8100"},
		{name: "past last loopback", host: "127.255.255.255", port: 8100, offset: 1, wantErr: true},
		{name: "negative offset", host: "127.0.0.1", port: 8100, offset: -1, wantErr: true},
		{name: "non-loopback base", host: "10.0.0.1", port: 8100, wantErr: true},
		{name: "not IPv4", host: "::1", port: 8100, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := imdsAddress(net.ParseIP(tt.host), tt.port, tt.offset)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("imdsAddress(%q, %d, %d) = %q, want error", tt.host, tt.port, tt.offset, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("imdsAddress(%q, %d, %d): %v", tt.host, tt.port, tt.offset, err)
			}
			if got != tt.want {
				t.Errorf("imdsAddress(%q, %d, %d) = %q, want %q", tt.host, tt.port, tt.offset, got, tt.want)
			}
		})
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("finding free port: %v", err)
	}
	defer listener.Close()

	_, portText, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("parsing free port: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parsing free port number: %v", err)
	}

	return port
}
