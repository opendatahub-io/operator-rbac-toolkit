package integration

import (
	"context"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/crossns"
)

// TestCrossnsGarbageCollection verifies that shrinking the desired RuleSet
// set removes the stale managed Role/RoleBinding pair in the foreign
// namespace while leaving the still-desired pair and unmanaged neighbors
// untouched. This exercises the cluster-wide label sweep against a real API
// server, which is the whole reason crossns exists: owner references cannot
// cascade across namespaces.
func TestCrossnsGarbageCollection(t *testing.T) {
	ctx := context.Background()

	ensureNamespace(ctx, t, "gc-ns-a", nil)
	ensureNamespace(ctx, t, "gc-ns-b", nil)

	// An unmanaged Role in gc-ns-b that must survive the sweep.
	unmanaged := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "unmanaged-role",
			Namespace: "gc-ns-b",
		},
		Rules: []rbacv1.PolicyRule{{Verbs: []string{"get"}, Resources: []string{"pods"}, APIGroups: []string{""}}},
	}
	if err := testClient.Create(ctx, unmanaged); err != nil {
		t.Fatalf("creating unmanaged role: %v", err)
	}

	r := crossns.New(testClient, crossns.OwnerLabel{Key: "integration.test/component", Value: "gc"})
	subject := crossns.SubjectRef{Name: "gc-operator", Namespace: "gc-system"}
	rules := []rbacv1.PolicyRule{{Verbs: []string{"get"}, Resources: []string{"secrets"}, APIGroups: []string{""}}}

	// Desired set spans both namespaces.
	err := r.Apply(ctx, subject, []crossns.RuleSet{
		{Namespace: "gc-ns-a", RoleName: "gc-reader", Rules: rules},
		{Namespace: "gc-ns-b", RoleName: "gc-reader", Rules: rules},
	})
	if err != nil {
		t.Fatalf("Apply with two namespaces: %v", err)
	}

	for _, ns := range []string{"gc-ns-a", "gc-ns-b"} {
		waitFor(ctx, t, "managed Role in "+ns, func() error {
			return testClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "gc-reader"}, &rbacv1.Role{})
		})
		waitFor(ctx, t, "managed RoleBinding in "+ns, func() error {
			return testClient.Get(ctx, types.NamespacedName{Namespace: ns, Name: "gc-reader-binding"}, &rbacv1.RoleBinding{})
		})
	}

	// Shrink the desired set to gc-ns-a only.
	err = r.Apply(ctx, subject, []crossns.RuleSet{
		{Namespace: "gc-ns-a", RoleName: "gc-reader", Rules: rules},
	})
	if err != nil {
		t.Fatalf("Apply with one namespace: %v", err)
	}

	// gc-ns-b pair must be gone...
	waitFor(ctx, t, "stale Role removal from gc-ns-b", func() error {
		err := testClient.Get(ctx, types.NamespacedName{Namespace: "gc-ns-b", Name: "gc-reader"}, &rbacv1.Role{})
		if err == nil {
			return errStillExists
		}
		return nil
	})
	waitFor(ctx, t, "stale RoleBinding removal from gc-ns-b", func() error {
		err := testClient.Get(ctx, types.NamespacedName{Namespace: "gc-ns-b", Name: "gc-reader-binding"}, &rbacv1.RoleBinding{})
		if err == nil {
			return errStillExists
		}
		return nil
	})

	// ...while gc-ns-a survives...
	if err := testClient.Get(ctx, types.NamespacedName{Namespace: "gc-ns-a", Name: "gc-reader"}, &rbacv1.Role{}); err != nil {
		t.Errorf("desired Role in gc-ns-a should survive: %v", err)
	}
	if err := testClient.Get(ctx, types.NamespacedName{Namespace: "gc-ns-a", Name: "gc-reader-binding"}, &rbacv1.RoleBinding{}); err != nil {
		t.Errorf("desired RoleBinding in gc-ns-a should survive: %v", err)
	}

	// ...and the unmanaged neighbor is untouched.
	if err := testClient.Get(ctx, types.NamespacedName{Namespace: "gc-ns-b", Name: "unmanaged-role"}, &rbacv1.Role{}); err != nil {
		t.Errorf("unmanaged Role must not be swept: %v", err)
	}
}
