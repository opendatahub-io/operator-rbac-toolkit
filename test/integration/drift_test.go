package integration

import (
	"context"
	"fmt"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/scoper"
)

// TestRoleBindingDriftCorrection verifies against a real API server that
// tampering with a managed RoleBinding's Subjects is corrected in place, and
// that a RoleBinding recreated with a wrong RoleRef (immutable in Kubernetes)
// is deleted and recreated with the correct one.
func TestRoleBindingDriftCorrection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	installDashboardCRD(ctx, t)
	createClusterRole(ctx, t, "drift-dashboard-viewer")
	ensureNamespace(ctx, t, "drift-test-ns", nil)

	mgr := newScoperManager(t)
	cfg := scoper.Config{
		ControllerNamespace: "scoper-test-ns",
		Targets: []scoper.ScopingTarget{{
			WatchGVK:               dashboardGVK,
			ClusterRoleName:        "drift-dashboard-viewer",
			ManagedRoleBindingName: "drift-dashboard-binding",
			TargetSA:               types.NamespacedName{Namespace: "operator-ns", Name: "drift-operator"},
		}},
	}
	if err := scoper.Setup(mgr, cfg); err != nil {
		t.Fatalf("Setup: %v", err)
	}

	go func() { _ = mgr.Start(ctx) }()
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache never synced")
	}

	createDashboardCR(ctx, t, "drift-test-ns", "drift-cr")

	rbKey := types.NamespacedName{Namespace: "drift-test-ns", Name: "drift-dashboard-binding"}

	waitFor(ctx, t, "initial RoleBinding", func() error {
		rb := &rbacv1.RoleBinding{}
		return testClient.Get(ctx, rbKey, rb)
	})

	// Subjects drift: update in place with a foreign SA.
	tampered := &rbacv1.RoleBinding{}
	if err := testClient.Get(ctx, rbKey, tampered); err != nil {
		t.Fatalf("fetching RoleBinding for tampering: %v", err)
	}
	tampered.Subjects = []rbacv1.Subject{{Kind: "ServiceAccount", Name: "attacker", Namespace: "evil-ns"}}
	if err := testClient.Update(ctx, tampered); err != nil {
		t.Fatalf("tampering subjects: %v", err)
	}

	waitFor(ctx, t, "subjects drift correction", func() error {
		rb := &rbacv1.RoleBinding{}
		if err := testClient.Get(ctx, rbKey, rb); err != nil {
			return err
		}
		if len(rb.Subjects) != 1 || rb.Subjects[0].Name != "drift-operator" {
			return fmt.Errorf("subjects = %+v, want drift-operator", rb.Subjects)
		}
		return nil
	})

	// RoleRef drift: RoleRef is immutable, so simulate a RoleBinding recreated
	// from stale manifests: same name, managed label, owner reference kept,
	// but wrong RoleRef and Subjects.
	correct := &rbacv1.RoleBinding{}
	if err := testClient.Get(ctx, rbKey, correct); err != nil {
		t.Fatalf("fetching RoleBinding before recreation: %v", err)
	}
	ownerRefs := correct.OwnerReferences

	if err := testClient.Delete(ctx, correct); err != nil {
		t.Fatalf("deleting RoleBinding for recreation: %v", err)
	}
	recreated := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:            rbKey.Name,
			Namespace:       rbKey.Namespace,
			Labels:          map[string]string{scoper.ManagedLabelKey: scoper.ManagedLabelValue},
			OwnerReferences: ownerRefs,
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "some-other-clusterrole"},
		Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "attacker", Namespace: "evil-ns"}},
	}
	if err := testClient.Create(ctx, recreated); err != nil {
		t.Fatalf("recreating tampered RoleBinding: %v", err)
	}

	waitFor(ctx, t, "RoleRef drift correction via delete/recreate", func() error {
		rb := &rbacv1.RoleBinding{}
		if err := testClient.Get(ctx, rbKey, rb); err != nil {
			return err
		}
		if rb.RoleRef.Name != "drift-dashboard-viewer" {
			return fmt.Errorf("roleRef = %s, want drift-dashboard-viewer", rb.RoleRef.Name)
		}
		if len(rb.Subjects) != 1 || rb.Subjects[0].Name != "drift-operator" {
			return fmt.Errorf("subjects = %+v, want drift-operator", rb.Subjects)
		}
		if rb.UID == recreated.UID {
			return fmt.Errorf("RoleBinding was patched in place; RoleRef drift requires delete/recreate")
		}
		return nil
	})

	// Note: CR-deletion cascading of the RoleBinding is intentionally not
	// asserted here. envtest runs etcd and kube-apiserver only, no garbage
	// collector, so ownerReference cascades never execute. The cascade itself
	// is standard Kubernetes behavior, not toolkit behavior.
}
