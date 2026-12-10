package integration

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/rest"
	ctrlClient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

// Test identities. The VAP templates gate on request.userInfo.username, so
// the suite impersonates specific usernames. Every impersonated client keeps
// the system:masters group: requests must pass RBAC authorization before
// admission runs, and the point under test is the policy's decision, not the
// requesting user's permissions.
const (
	vapAdminUser  = "system:serviceaccount:vap-system:vap-admin"
	vapScoperUser = "system:serviceaccount:vap-system:rbac-scoper"
	vapOtherUser  = "system:serviceaccount:vap-system:attacker"

	vapProtectedClusterRole = "vap-protected-role"
	vapConfigMapName        = "rbac-scoper-config"
)

var (
	managedLabelKey   = "operator-rbac-toolkit.io/managed"
	managedAnnotation = "operator-rbac-toolkit.io/scoped-access-owners"
	rbacAllowedLabel  = "operator-rbac-toolkit.io/rbac-allowed"
	vapLabelKey       = "vap.example.com/protected"
)

// vapFixture holds the clients and state for one VAP test. Each VAP test runs
// against its own throwaway control plane: VAP enforcement lingers well past
// policy deletion (the admission plugin's sync is slow), so a shared
// apiserver would leak policy state between tests. A fresh environment per
// test makes each test independent and parallel-safe.
type vapFixture struct {
	ctx       context.Context
	t         *testing.T
	admin     ctrlClient.Client // the envtest default user
	asAdminSA ctrlClient.Client // impersonated admin SA (allowed by protect-* templates)
	asScoper  ctrlClient.Client // impersonated scoper SA (allowed by restrict-* templates)
	asOther   ctrlClient.Client // impersonated attacker (denied everywhere)
}

func newVAPFixture(ctx context.Context, t *testing.T) *vapFixture {
	t.Helper()

	env := &envtest.Environment{
		BinaryAssetsDirectory: os.Getenv("KUBEBUILDER_ASSETS"),
	}
	// ValidatingAdmissionPolicy is not in the envtest apiserver's default
	// admission plugin set; enable it explicitly.
	env.ControlPlane.APIServer = &envtest.APIServer{}
	env.ControlPlane.APIServer.Configure().Append(
		"enable-admission-plugins", "ValidatingAdmissionPolicy")

	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting VAP envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })

	f := &vapFixture{ctx: ctx, t: t}
	scheme := runtime.NewScheme()
	utilruntime.Must(admissionv1.AddToScheme(scheme))
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(rbacv1.AddToScheme(scheme))
	utilruntime.Must(appsv1.AddToScheme(scheme))

	f.admin, err = ctrlClient.New(cfg, ctrlClient.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("creating client: %v", err)
	}
	f.asAdminSA = f.impersonated(cfg, scheme, vapAdminUser)
	f.asScoper = f.impersonated(cfg, scheme, vapScoperUser)
	f.asOther = f.impersonated(cfg, scheme, vapOtherUser)

	f.ensureNamespace("vap-system", nil)
	f.ensureNamespace("vap-plain", nil)
	return f
}

func (f *vapFixture) impersonated(cfg *rest.Config, scheme *runtime.Scheme, username string) ctrlClient.Client {
	f.t.Helper()
	impCfg := rest.CopyConfig(cfg)
	impCfg.Impersonate = rest.ImpersonationConfig{
		UserName: username,
		Groups:   []string{"system:masters"},
	}
	c, err := ctrlClient.New(impCfg, ctrlClient.Options{Scheme: scheme})
	if err != nil {
		f.t.Fatalf("creating impersonated client for %s: %v", username, err)
	}
	return c
}

func (f *vapFixture) ensureNamespace(name string, labels map[string]string) {
	f.t.Helper()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
	if err := f.admin.Create(f.ctx, ns); err != nil {
		f.t.Fatalf("creating namespace %s: %v", name, err)
	}
}

// applyVAPTemplate reads a template from config/vap, substitutes the
// REPLACE_ME placeholders exactly as a deployer would, and applies the policy
// and its binding. The control plane is discarded with the test, so no
// cleanup of the policy is needed.
func (f *vapFixture) applyVAPTemplate(name string, subs map[string]string) {
	f.t.Helper()
	//nolint:gosec // G304: reads the repo's own committed template, in a test
	data, err := os.ReadFile("../../config/vap/" + name + ".yaml")
	if err != nil {
		f.t.Fatalf("reading VAP template: %v", err)
	}
	content := string(data)
	for k, v := range subs {
		content = strings.ReplaceAll(content, k, v)
	}
	// The REPLACE_ME guard must not trip on prose comments ("No REPLACE_ME
	// placeholders..."), only on live configuration.
	codeOnly := make([]string, 0, 64)
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		codeOnly = append(codeOnly, line)
	}
	if strings.Contains(strings.Join(codeOnly, "\n"), "REPLACE_ME") {
		f.t.Fatalf("template %s still contains REPLACE_ME after substitution; update the test's substitutions", name)
	}

	documents := strings.Split(content, "\n---")
	if len(documents) != 2 {
		f.t.Fatalf("expected 2 YAML documents (policy + binding) in %s, got %d", name, len(documents))
	}

	policy := &admissionv1.ValidatingAdmissionPolicy{}
	if err := yaml.UnmarshalStrict([]byte(documents[0]), policy); err != nil {
		f.t.Fatalf("parsing ValidatingAdmissionPolicy %s: %v", name, err)
	}
	binding := &admissionv1.ValidatingAdmissionPolicyBinding{}
	if err := yaml.UnmarshalStrict([]byte(documents[1]), binding); err != nil {
		f.t.Fatalf("parsing ValidatingAdmissionPolicyBinding %s: %v", name, err)
	}

	if err := f.admin.Create(f.ctx, policy); err != nil {
		f.t.Fatalf("creating policy %s (is the ValidatingAdmissionPolicy admission plugin enabled?): %v", name, err)
	}
	if err := f.admin.Create(f.ctx, binding); err != nil {
		f.t.Fatalf("creating binding %s: %v", name, err)
	}
}

// waitDenied polls probe until the operation is denied by the named policy.
// The admission plugin picks up new policies asynchronously, so this doubles
// as the activation wait; probe must be repeatable until it is denied.
func (f *vapFixture) waitDenied(what, policyName string, probe func() error) {
	f.t.Helper()
	waitFor(f.ctx, f.t, what+" denied by "+policyName, func() error {
		return f.expectDenied(policyName, probe)
	})
}

// expectDenied runs a probe admission and converts "not yet denied" into a
// retryable error, so waitFor can poll until the policy is active.
func (f *vapFixture) expectDenied(policyName string, probe func() error) error {
	err := probe()
	if err == nil {
		return fmt.Errorf("operation was admitted; policy %s not active (or does not deny as expected)", policyName)
	}
	// VAP denials name the policy that rejected the request.
	if !strings.Contains(err.Error(), policyName) {
		return fmt.Errorf("expected denial naming policy %s, got: %w", policyName, err)
	}
	return nil
}

// mustDeny asserts an immediate denial once the policy is already known to be
// active (call waitDenied first).
func (f *vapFixture) mustDeny(what, policyName string, probe func() error) {
	f.t.Helper()
	if err := f.expectDenied(policyName, probe); err != nil {
		f.t.Fatalf("%s: %v", what, err)
	}
}

// managedRoleBinding builds a RoleBinding shaped like the scoper's output.
func managedRoleBinding(namespace string, withLabel bool) *rbacv1.RoleBinding {
	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "vap-probe-",
			Namespace:    namespace,
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "some-clusterrole"},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "target-operator", Namespace: "vap-system"}},
	}
	if withLabel {
		rb.Labels = map[string]string{managedLabelKey: "true"}
	} else {
		rb.Annotations = map[string]string{managedAnnotation: "some-ns/some-cr"}
	}
	return rb
}

func subjectSA(namespace, name string) []rbacv1.Subject {
	return []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: name, Namespace: namespace}}
}

func subjectUser() []rbacv1.Subject {
	return []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "some-user"}}
}

func plainClusterRole(name string) *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Rules:      []rbacv1.PolicyRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, APIGroups: []string{""}}},
	}
}

// clientKey builds the object key for the named object.
func clientKey(obj ctrlClient.Object) types.NamespacedName {
	return types.NamespacedName{Namespace: obj.GetNamespace(), Name: obj.GetName()}
}
