package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	vault "github.com/hashicorp/vault/api"
)

// AWSCredentials are the credentials served by the API
type AWSCredentials struct {
	AccessKeyID     string    `json:"AccessKeyId"`
	SecretAccessKey string    `json:"SecretAccessKey"`
	Token           string    `json:"Token"`
	Expiration      time.Time `json:"Expiration"`
}

// awsError is the expected format for errors returned by the credentials
// endpoint
type awsError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// write populates the error fields and writes itself to the http response. The
// code is converted from the form returned by http.StatusText ("Not Found")
// into the form expected in the response ("NotFound")
func (e *awsError) write(w http.ResponseWriter, msg string, code int) error {
	e.Code = strings.ReplaceAll(http.StatusText(code), " ", "")
	e.Message = msg

	w.Header().Set("Content-Type", "application/json")

	return json.NewEncoder(w).Encode(e)
}

const (
	failedRoleRetryInterval = 3 * time.Minute
	minRoleRenewInterval    = time.Second
)

var awsProfileNameInvalidChars = regexp.MustCompile(`[^a-zA-Z0-9_+=.@-]`)

// AWSProviderConfig renews AWS credentials from Vault and serves them over the
// container-credentials HTTP endpoint or per-role IMDS listeners.
type AWSProviderConfig struct {
	Path    string
	RoleArn string
	Role    string

	CredentialsDir string
	IMDSAddress    string

	mu         sync.RWMutex
	creds      *AWSCredentials
	roleStates map[string]awsRoleState
	knownArns  []string

	imdsMu          sync.Mutex
	imdsServers     map[string]*http.Server
	imdsOffsets     map[string]int
	imdsDefaultRole string
	imdsNextOffset  int
	imdsClosed      bool
}

type awsRoleState struct {
	creds        *AWSCredentials
	renewAt      time.Time
	retryPending bool // a secondary role is waiting for its retry; renewAt is the retry time
}

// renew refreshes the roles that are due and returns the shortest remaining
// credential lifetime so the sidecar schedules its next pass before any role
// expires.
func (apc *AWSProviderConfig) renew(ctx context.Context, client *vault.Client) (time.Duration, error) {
	roleArns, err := apc.roleArns(ctx, client)
	if err != nil {
		return -1, err
	}

	if len(roleArns) == 0 {
		// Without permission to read role_arns, Vault can still return its
		// default credentials when the request omits role_arn.
		roleArns = []string{""}
	}

	now := time.Now()

	apc.mu.RLock()
	previous := apc.roleStates
	apc.mu.RUnlock()

	// Build the next state map before swapping it in so concurrent readers only
	// see complete snapshots.
	next := make(map[string]awsRoleState, len(roleArns))

	var firstErr error

	for i, roleArn := range roleArns {
		state, err := apc.renewRole(ctx, client, roleArn, previous[roleArn], i == 0, now)
		next[roleArn] = state
		if i == 0 {
			firstErr = err
		}
	}

	if firstErr == nil && next[roleArns[0]].creds == nil {
		firstErr = fmt.Errorf("no credentials for default role arn %s", roleArns[0])
	}

	apc.mu.Lock()
	apc.creds = next[roleArns[0]].creds
	apc.roleStates = next
	apc.mu.Unlock()

	names := awsProfileNames(roleArns)
	defaultReady := next[roleArns[0]].creds != nil
	if err := apc.ensureIMDSServers(roleArns, names); err != nil {
		firstErr = errors.Join(firstErr, err)
	}

	if err := apc.writeIMDSConfig(roleArns, names, defaultReady); err != nil {
		firstErr = errors.Join(firstErr, err)
	}

	return earliestExpiry(next, now), firstErr
}

// renewRole returns the state for one role. It reuses a still-valid credential
// until its scheduled refresh; a default failure returns an error so Run can
// back off, while a secondary failure keeps retryPending for nextRetry.
func (apc *AWSProviderConfig) renewRole(ctx context.Context, client *vault.Client, roleArn string, prevState awsRoleState, isDefault bool, now time.Time) (awsRoleState, error) {
	if isDefault && prevState.retryPending {
		// A failed secondary can become the default after a role reorder.
		// Run paces default retries, so clear the secondary retry timer.
		prevState.retryPending = false
		prevState.renewAt = time.Time{}
	}

	kept := prevState.creds
	if kept != nil && !kept.Expiration.After(now) {
		kept = nil
	}

	// Reuse a credential that is still within its schedule. A failed secondary
	// keeps retryPending so nextRetry can wake Run; a healthy role clears it.
	if now.Before(prevState.renewAt) && (kept != nil || prevState.retryPending) {
		return awsRoleState{creds: kept, renewAt: prevState.renewAt, retryPending: prevState.retryPending}, nil
	}

	c, d, err := apc.readCredentials(ctx, client, roleArn)
	if err == nil {
		return awsRoleState{creds: c, renewAt: now.Add(d / 4)}, nil
	}

	if isDefault {
		// Let Run's retry loop decide when to try the default again.
		return awsRoleState{creds: kept}, err
	}

	log.Error(err, "error renewing aws credentials for role arn", "role_arn", roleArn)
	promErrors.Inc()

	retry := now.Add(failedRoleRetryInterval)
	if kept != nil && kept.Expiration.Before(retry) {
		retry = kept.Expiration
	}

	return awsRoleState{creds: kept, renewAt: retry, retryPending: true}, nil
}

// earliestExpiry returns the shortest remaining lifetime so Run wakes before
// any role's credentials expire.
func earliestExpiry(roleStates map[string]awsRoleState, now time.Time) time.Duration {
	var leaseDuration time.Duration
	haveCreds := false

	for _, state := range roleStates {
		if state.creds == nil {
			continue
		}
		if d := state.creds.Expiration.Sub(now); !haveCreds || d < leaseDuration {
			leaseDuration, haveCreds = d, true
		}
	}

	if leaseDuration < minRoleRenewInterval {
		return minRoleRenewInterval
	}

	return leaseDuration
}

// invalidate resets the renewal schedule after Vault issues a new login token,
// because the old token's leases are revoked.
func (apc *AWSProviderConfig) invalidate() {
	apc.mu.Lock()
	// Replace rather than mutate: renew may still be holding the previous map
	// while it builds the next snapshot.
	next := make(map[string]awsRoleState, len(apc.roleStates))
	for roleArn, state := range apc.roleStates {
		state.renewAt = time.Time{}
		state.retryPending = false
		next[roleArn] = state
	}
	apc.roleStates = next
	apc.mu.Unlock()
}

// nextRetry returns the time until the earliest failed role should be tried
// again, and whether a retry is pending. When a retry is overdue the duration
// is zero and the bool is true.
func (apc *AWSProviderConfig) nextRetry() (time.Duration, bool) {
	apc.mu.RLock()
	defer apc.mu.RUnlock()

	var next time.Time
	for _, state := range apc.roleStates {
		if !state.retryPending {
			continue
		}
		if next.IsZero() || state.renewAt.Before(next) {
			next = state.renewAt
		}
	}

	if next.IsZero() {
		return 0, false
	}

	return max(time.Until(next), 0), true
}

// awsProfileNames assigns a unique shared-config profile name to each role.
// When names collide, the account ID or list position keeps them distinct.
func awsProfileNames(roleArns []string) map[string]string {
	if len(roleArns) == 1 && roleArns[0] == "" {
		return map[string]string{"": "default"}
	}

	counts := make(map[string]int, len(roleArns))
	for _, roleArn := range roleArns {
		name, _ := awsRoleProfile(roleArn)
		counts[name]++
	}

	names := make(map[string]string, len(roleArns))
	used := make(map[string]struct{}, len(roleArns))

	for i, roleArn := range roleArns {
		base, account := awsRoleProfile(roleArn)

		name := base
		if counts[base] > 1 || base == "default" {
			name = fmt.Sprintf("%d-%s", i, base)
			if account != "" {
				name = account + "-" + base
			}
		}

		for n := i; ; n++ {
			if _, ok := used[name]; !ok {
				break
			}
			name = fmt.Sprintf("%d-%s", n, base)
		}

		used[name] = struct{}{}
		names[roleArn] = name
	}

	return names
}

func awsRoleProfile(roleArn string) (name, account string) {
	parts := strings.Split(roleArn, ":")
	if len(parts) == 6 && parts[0] == "arn" && parts[2] == "iam" && strings.HasPrefix(parts[5], "role/") {
		name = strings.TrimPrefix(parts[5], "role/")
		if i := strings.LastIndex(name, "/"); i >= 0 {
			name = name[i+1:]
		}
		if name = sanitiseProfileName(name); name != "" {
			return name, parts[4]
		}
	}

	return sanitiseProfileName(roleArn), ""
}

func sanitiseProfileName(name string) string {
	return awsProfileNameInvalidChars.ReplaceAllString(name, "-")
}

// roleArns returns the ARNs the Vault role allows. If the policy cannot read
// the list, it returns no ARNs so renew can ask Vault for its default
// credentials.
func (apc *AWSProviderConfig) roleArns(ctx context.Context, client *vault.Client) ([]string, error) {
	if apc.RoleArn != "" {
		return []string{apc.RoleArn}, nil
	}

	roleArns, err := apc.readRoleArns(ctx, client)
	if err == nil && len(roleArns) > 0 {
		apc.mu.Lock()
		apc.knownArns = roleArns
		apc.mu.Unlock()

		return roleArns, nil
	}

	apc.mu.RLock()
	knownArns := apc.knownArns
	apc.mu.RUnlock()

	switch {
	case len(knownArns) > 0 && err != nil:
		log.Info("error reading role arns from vault, using the last role arns read successfully", "role", apc.Role, "error", err.Error())
	case len(knownArns) > 0:
		log.Info("no role arns found in vault, using the last role arns read successfully", "role", apc.Role)
	case err != nil && !vaultPermissionDenied(err):
		return nil, err
	case err != nil:
		log.Info("error reading role arns from vault, falling back to a single set of credentials", "role", apc.Role, "error", err.Error())
	default:
		log.Info("no role arns found in vault, falling back to a single set of credentials", "role", apc.Role)
	}

	return knownArns, nil
}

func vaultPermissionDenied(err error) bool {
	var responseErr *vault.ResponseError

	return errors.As(err, &responseErr) && responseErr.StatusCode == http.StatusForbidden
}

// readRoleArns reads the role_arns list from Vault. A missing list means the
// Vault role expects requests without role_arn.
func (apc *AWSProviderConfig) readRoleArns(ctx context.Context, client *vault.Client) ([]string, error) {
	secret, err := client.Logical().ReadWithContext(ctx, apc.Path+"/roles/"+apc.Role)
	if err != nil || secret == nil {
		return nil, err
	}

	raw, ok := secret.Data["role_arns"].([]interface{})
	if !ok {
		if secret.Data["role_arns"] == nil {
			return nil, nil
		}

		return nil, fmt.Errorf("role_arns returned for %s/roles/%s is %T, not a list", apc.Path, apc.Role, secret.Data["role_arns"])
	}

	roleArns := make([]string, len(raw))
	for i, v := range raw {
		s, ok := v.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("role_arns entry %d returned for %s/roles/%s is not a non-empty string: %v", i, apc.Path, apc.Role, v)
		}

		roleArns[i] = s
	}

	return roleArns, nil
}

func (apc *AWSProviderConfig) readCredentials(ctx context.Context, client *vault.Client, roleArn string) (*AWSCredentials, time.Duration, error) {
	// An empty roleArn asks Vault for its default credentials.
	var secretData map[string][]string
	if roleArn != "" {
		secretData = map[string][]string{
			"role_arn": []string{roleArn},
		}
	}
	secret, err := client.Logical().ReadWithDataWithContext(ctx, apc.Path+"/sts/"+apc.Role, secretData)
	if err != nil {
		return nil, -1, err
	}
	if secret == nil {
		return nil, -1, errors.New("secret returned by vault client is nil")
	}

	leaseDuration := time.Duration(secret.LeaseDuration) * time.Second

	// Read the lease expiry through the parsed-secret call. Reading a raw
	// response body after its helper returns races with the helper cancelling
	// the request context.
	lookup, err := client.Logical().WriteWithContext(ctx, "sys/leases/lookup", map[string]interface{}{
		"lease_id": secret.LeaseID,
	})
	if err != nil {
		return nil, -1, err
	}
	if lookup == nil {
		return nil, -1, errors.New("lease lookup returned nil secret")
	}
	rawExpireTime, ok := lookup.Data["expire_time"].(string)
	if !ok {
		return nil, -1, errors.New("lease lookup response has no expire_time")
	}
	expireTime, err := time.Parse(time.RFC3339Nano, rawExpireTime)
	if err != nil {
		return nil, -1, err
	}

	log.Info("new aws credentials", "access_key", secret.Data["access_key"].(string), "expiration", expireTime.Format("2006-01-02 15:04:05"), "role_arn", roleArn)

	return &AWSCredentials{
		AccessKeyID:     secret.Data["access_key"].(string),
		SecretAccessKey: secret.Data["secret_key"].(string),
		Token:           secret.Data["security_token"].(string),
		Expiration:      expireTime,
	}, leaseDuration, nil
}

// setupEndpoints serves the default role over HTTP; IMDS profiles expose the
// other roles.
func (apc *AWSProviderConfig) setupEndpoints(r *mux.Router) {
	r.HandleFunc("/credentials", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)

		apc.mu.RLock()
		creds := apc.creds
		apc.mu.RUnlock()

		if creds == nil {
			httpError(w, "Credentials not initialized", http.StatusNotFound, &awsError{})
			return
		}
		if err := enc.Encode(creds); err != nil {
			httpError(w, "Error encoding credentials response as json", http.StatusInternalServerError, &awsError{})
			return
		}
	})
}
