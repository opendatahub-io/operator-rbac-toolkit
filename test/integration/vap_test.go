package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"
)

// TestDenyImpersonateGrantsVAP applies the real
// config/vap/deny-impersonate-grants.yaml policy to the envtest API server
// and verifies its CEL expression evaluates as documented: a Role granting
// the impersonate verb is denied, a clean Role is admitted. This is the only
// place the VAP templates are validated against a real admission chain
// instead of trusting the YAML.
func TestDenyImpersonateGrantsVAP(t *testing.T) {
	ctx := context.Background()

	data, err := os.ReadFile("../../config/vap/deny-impersonate-grants.yaml")
	if err != nil {
		t.Fatalf("reading VAP template: %v", err)
	}

	// The file contains both the ValidatingAdmissionPolicy and its Binding,
	// separated by a document marker.
	documents := strings.Split(string(data), "\n---")
	if len(documents) != 2 {
		t.Fatalf("expected 2 YAML documents (policy + binding), got %d", len(documents))
	}

	vapObj := &admissionv1.ValidatingAdmissionPolicy{}
	if err := yaml.UnmarshalStrict([]byte(documents[0]), vapObj); err != nil {
		t.Fatalf("parsing ValidatingAdmissionPolicy: %v", err)
	}
	bindingObj := &admissionv1.ValidatingAdmissionPolicyBinding{}
	if err := yaml.UnmarshalStrict([]byte(documents[1]), bindingObj); err != nil {
		t.Fatalf("parsing ValidatingAdmissionPolicyBinding: %v", err)
	}

	scheme := runtime.NewScheme()
	utilruntime.Must(admissionv1.AddToScheme(scheme))
	utilruntime.Must(rbacv1.AddToScheme(scheme))
	vapClient, err := client.New(testConfig, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("creating client: %v", err)
	}

	if err := vapClient.Create(ctx, vapObj); err != nil {
		t.Fatalf("creating ValidatingAdmissionPolicy (is the ValidatingAdmissionPolicy admission plugin enabled in envtest?): %v", err)
	}
	if err := vapClient.Create(ctx, bindingObj); err != nil {
		t.Fatalf("creating ValidatingAdmissionPolicyBinding: %v", err)
	}

	// Negative: a Role granting impersonate must be denied by the policy.
	// The admission plugin picks up new policies asynchronously, so poll with
	// unique names until the policy takes effect.
	var deniedErr error
	waitFor(ctx, t, "deny-impersonate-grants policy activation", func() error {
		probe := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "vap-test-impersonator-", Namespace: "default"},
			Rules: []rbacv1.PolicyRule{
				{Verbs: []string{"impersonate"}, Resources: []string{"users"}, APIGroups: []string{""}},
			},
		}
		deniedErr = vapClient.Create(ctx, probe)
		if deniedErr == nil {
			return errors.New("Role granting impersonate was admitted; deny-impersonate-grants VAP did not fire")
		}
		// VAP denials do not surface as apierrors.IsForbidden; the admission
		// response names the policy that denied the request.
		if !strings.Contains(deniedErr.Error(), "deny-impersonate-grants") {
			return fmt.Errorf("expected denial naming the policy, got: %w", deniedErr)
		}
		return nil
	})

	// Positive: a clean Role must still be admitted.
	allowed := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "vap-test-clean", Namespace: "default"},
		Rules: []rbacv1.PolicyRule{
			{Verbs: []string{"get", "list"}, Resources: []string{"pods"}, APIGroups: []string{""}},
		},
	}
	if err := vapClient.Create(ctx, allowed); err != nil {
		t.Fatalf("clean Role should be admitted, got: %v", err)
	}
}
