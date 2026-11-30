package operator

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/aws/aws-sdk-go/aws/arn"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/event"
)

const (
	awsRoleAnnotation       = "vault.uw.systems/aws-role"
	defaultSTSTTLAnnotation = "vault.uw.systems/default-sts-ttl"
	maxSTSTTLDuration       = 12 * time.Hour
)

var awsRoleARNPattern = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[a-zA-Z0-9_+=,.@/-]+$`)

var awsPolicyTemplate = `
path "{{ .Path }}/creds/{{ .Name }}" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "{{ .Path }}/sts/{{ .Name }}" {
  capabilities = ["create", "read", "update", "delete", "list"]
}
path "{{ .Path }}/roles/{{ .Name }}" {
  capabilities = ["read"]
}
`

// AWSRules is the allowlist of AWS roles each namespace may assume.
type AWSRules []AWSRule

// AWSRule allows a service account in a matching namespace to assume role ARNs
// that match the configured role name and account ID patterns.
type AWSRule struct {
	NamespacePatterns []string `yaml:"namespacePatterns"`
	RoleNamePatterns  []string `yaml:"roleNamePatterns"`
	AccountIDs        []string `yaml:"accountIDs"`
}

// AWS is the operator configuration for the AWS secrets engine.
type AWS struct {
	DefaultTTL time.Duration
	MinTTL     time.Duration
	Path       string
	Rules      AWSRules
	tmpl       *template.Template
}

// NewAWSProvider returns a configured AWS provider config
func NewAWSProvider(config awsFileConfig) (*AWS, error) {
	tmpl, err := template.New("policy").Parse(awsPolicyTemplate)
	if err != nil {
		return nil, err
	}

	return &AWS{
		DefaultTTL: config.DefaultTTL,
		MinTTL:     config.MinTTL,
		tmpl:       tmpl,
		Path:       config.Path,
		Rules:      config.Rules,
	}, nil
}

// name returns the name of the AWS provider
func (a *AWS) name() string {
	return "aws"
}

// secretIdentityAnnotation returns the annotation that names the AWS role.
func (a *AWS) secretIdentityAnnotation() string {
	return awsRoleAnnotation
}

func (a *AWS) secretPath() string {
	return a.Path + "/roles/"
}

// secretPaths returns all vault secret paths managed by the operator
func (a *AWS) secretPaths() []string {
	return []string{a.secretPath()}
}

// secretWritePath returns the vault path to write a secret payload to
func (a *AWS) secretWritePath(data map[string]interface{}) string {
	return a.secretPath()
}

func (a *AWS) processUpdateEvent(e event.UpdateEvent) bool {
	return e.ObjectOld.GetAnnotations()[awsRoleAnnotation] != e.ObjectNew.GetAnnotations()[awsRoleAnnotation] ||
		e.ObjectOld.GetAnnotations()[defaultSTSTTLAnnotation] != e.ObjectNew.GetAnnotations()[defaultSTSTTLAnnotation]
}

func (a *AWS) secretTTL(serviceAccount *corev1.ServiceAccount) (time.Duration, error) {
	var err error
	// check if default-sts-ttl is set if not use config default
	secretTTL := a.DefaultTTL
	if v, ok := serviceAccount.Annotations[defaultSTSTTLAnnotation]; ok {
		secretTTL, err = time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("error parsing default_sts_ttl %w", err)
		}
	}

	if secretTTL < a.MinTTL {
		return 0, fmt.Errorf("minimum default-sts-ttl value allowed is %s, its set to %s", a.MinTTL, secretTTL)
	}
	if secretTTL > maxSTSTTLDuration {
		return 0, fmt.Errorf("maximum default-sts-ttl value allowed is %s, its set to %s", maxSTSTTLDuration, secretTTL)
	}

	return secretTTL, nil
}

// secretPayload writes the role list and TTL into the Vault AWS role.
func (a *AWS) secretPayload(serviceAccount *corev1.ServiceAccount) (map[string]interface{}, error) {

	secretTTL, err := a.secretTTL(serviceAccount)
	if err != nil {
		return nil, fmt.Errorf("unable to set secret ttl err: %w", err)
	}

	roleArns, err := parseRoleARNs(serviceAccount.Annotations[awsRoleAnnotation])
	if err != nil {
		return nil, fmt.Errorf("unable to parse role arns err: %w", err)
	}

	return map[string]interface{}{
		"default_sts_ttl": int(secretTTL.Seconds()),
		"role_arns":       roleArns,
		"credential_type": "assumed_role",

		// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
		// Valid Range: Minimum value of 900. Maximum value of 43200.
		// if this value it not set then default max will be either maxLease of vault or 1h
		"max_sts_ttl": int(maxSTSTTLDuration.Seconds()),
	}, nil
}

// renderAWSPolicyTemplate injects the provided name into a policy allowing access
// to the corresponding AWS secret role
func (a *AWS) renderPolicyTemplate(name string) (string, error) {
	var policy bytes.Buffer
	if err := a.tmpl.Execute(&policy, struct {
		Path string
		Name string
	}{
		Path: a.Path,
		Name: name,
	}); err != nil {
		return "", err
	}

	return policy.String(), nil
}

// allow reports whether the namespace may assume every ARN in roleArns.
func (a *AWS) allow(namespace, roleArns string) (bool, error) {
	arns, err := parseRoleARNs(roleArns)
	if err != nil {
		return false, err
	}

	for _, roleArn := range arns {
		if allowed, err := a.Rules.allow(namespace, roleArn); err != nil || !allowed {
			return false, err
		}
	}

	return true, nil
}

// parseRoleARNs splits the annotation into ARNs. A comma starts a new ARN
// only when the next part begins with arn:, so commas inside role names stay
// part of the name.
func parseRoleARNs(roleArns string) ([]string, error) {
	parts := strings.Split(roleArns, ",")

	parsed := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("empty role arn in %q", roleArns)
		}

		if len(parsed) == 0 || strings.HasPrefix(strings.TrimSpace(p), "arn:") {
			parsed = append(parsed, p)
			continue
		}

		parsed[len(parsed)-1] += "," + p
	}

	seen := make(map[string]struct{}, len(parsed))
	for i, p := range parsed {
		p = strings.TrimSpace(p)
		if !awsRoleARNPattern.MatchString(p) {
			return nil, fmt.Errorf("invalid role arn %q", p)
		}
		if _, ok := seen[p]; ok {
			return nil, fmt.Errorf("duplicate role arn %q", p)
		}

		seen[p] = struct{}{}
		parsed[i] = p
	}

	return parsed, nil
}

// allow reports whether a rule permits the namespace to assume roleArn.
// Rules are evaluated in order; the first matching rule decides.
func (ar AWSRules) allow(namespace, roleArn string) (bool, error) {
	a, err := arn.Parse(roleArn)
	if err != nil {
		return false, err
	}

	for _, r := range ar {
		allowed, err := r.allows(namespace, a)
		if err != nil {
			return false, err
		}
		if allowed {
			return true, nil
		}
	}

	return len(ar) == 0, nil
}

// allows checks whether this rule allows a namespace to assume the given role_arn
func (ar *AWSRule) allows(namespace string, roleArn arn.ARN) (bool, error) {
	accountIDAllowed := ar.matchesAccountID(roleArn.AccountID)

	namespaceAllowed, err := matchesNamespace(namespace, ar.NamespacePatterns)
	if err != nil {
		return false, err
	}

	roleAllowed := false
	if strings.HasPrefix(roleArn.Resource, "role/") {
		roleAllowed, err = ar.matchesRoleName(strings.TrimPrefix(roleArn.Resource, "role/"))
		if err != nil {
			return false, err
		}
	}

	return accountIDAllowed && namespaceAllowed && roleAllowed, nil
}

// matchesAccountID returns true if the rule allows an accountID, or if it
// doesn't contain an accountID at all
func (ar *AWSRule) matchesAccountID(accountID string) bool {
	for _, id := range ar.AccountIDs {
		if id == accountID {
			return true
		}
	}

	return len(ar.AccountIDs) == 0
}

// matchesRoleName returns true if the rule allows the given role name
func (ar *AWSRule) matchesRoleName(roleName string) (bool, error) {
	for _, rp := range ar.RoleNamePatterns {
		match, err := filepath.Match(rp, roleName)
		if err != nil {
			return false, err
		}
		if match {
			return true, nil
		}
	}

	return false, nil
}
