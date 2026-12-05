package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/scoper"
)

// newScoperManager builds a manager with the scheme the scoper needs for the
// test GVK, with metrics and health listeners disabled so multiple test
// managers can coexist in one binary.
func newScoperManager(t *testing.T) ctrl.Manager {
	t.Helper()
	scheme := runtime.NewScheme()
	utilruntime.Must(rbacv1.AddToScheme(scheme))
	scheme.AddKnownTypeWithName(dashboardGVK, &unstructured.Unstructured{})
	scheme.AddKnownTypeWithName(dashboardGVK.GroupVersion().WithKind(dashboardGVK.Kind+"List"), &unstructured.UnstructuredList{})

	mgr, err := ctrl.NewManager(testConfig, ctrl.Options{
		Scheme:  scheme,
		Metrics: server.Options{BindAddress: "0"},
	})
	if err != nil {
		t.Fatalf("creating manager: %v", err)
	}
	return mgr
}

func createClusterRole(ctx context.Context, t *testing.T, name string) {
	t.Helper()
	cr := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Rules: []rbacv1.PolicyRule{
			{Verbs: []string{"get", "list"}, Resources: []string{"secrets"}, APIGroups: []string{""}},
		},
	}
	if err := testClient.Create(ctx, cr); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("creating ClusterRole %s: %v", name, err)
	}
}

// deleteDashboardCRD removes the CRD and waits for the deletion to complete,
// so defer-policy tests start from a genuinely absent API.
func deleteDashboardCRD(ctx context.Context, t *testing.T) {
	t.Helper()
	crd := minimalDashboardCRD()
	if err := testClient.Delete(ctx, crd); err != nil && !apierrors.IsNotFound(err) {
		t.Fatalf("deleting CRD: %v", err)
	}
	waitFor(ctx, t, "CRD deletion", func() error {
		err := testClient.Get(ctx, client.ObjectKeyFromObject(crd), crd)
		if err == nil {
			return errStillExists
		}
		if !apierrors.IsNotFound(err) {
			return err
		}
		return nil
	})
}

// TestDeferredRegistration is the regression test for post-start controller
// registration: the scoper starts before the CRD exists, the CRD is installed
// while the manager is running, and the controller must register and reconcile
// without a restart. This is the behavior external review verified with a
// reproducer; here it is pinned permanently.
func TestDeferredRegistration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deleteDashboardCRD(ctx, t)
	createClusterRole(ctx, t, "deferred-dashboard-viewer")

	mgr := newScoperManager(t)
	cfg := scoper.Config{
		ControllerNamespace: "scoper-test-ns",
		MissingCRDPolicy:    scoper.MissingCRDDefer,
		Targets: []scoper.ScopingTarget{{
			WatchGVK:               dashboardGVK,
			ClusterRoleName:        "deferred-dashboard-viewer",
			ManagedRoleBindingName: "deferred-dashboard-binding",
			TargetSA:               types.NamespacedName{Namespace: "operator-ns", Name: "dashboard-operator"},
		}},
	}

	// Setup must succeed despite the missing CRD: that is the defer contract.
	if err := scoper.Setup(mgr, cfg); err != nil {
		t.Fatalf("Setup with defer policy and missing CRD should succeed, got: %v", err)
	}

	go func() { _ = mgr.Start(ctx) }()
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache never synced")
	}

	// The target is pending and visible as such before the CRD exists.
	waitFor(ctx, t, "deferred target pending gauge", func() error {
		return checkDeferredPending(dashboardGVK, 1)
	})

	// The operator arrives late: CRD installed into the running cluster.
	installDashboardCRD(ctx, t)
	ensureNamespace(ctx, t, "defer-test-ns", nil)
	createDashboardCR(ctx, t, "defer-test-ns", "defer-cr")

	// The deferred controller registers, syncs, and reconciles.
	waitFor(ctx, t, "deferred RoleBinding", func() error {
		rb := &rbacv1.RoleBinding{}
		if err := testClient.Get(ctx, types.NamespacedName{Namespace: "defer-test-ns", Name: "deferred-dashboard-binding"}, rb); err != nil {
			return err
		}
		if rb.RoleRef.Kind != "ClusterRole" || rb.RoleRef.Name != "deferred-dashboard-viewer" {
			return fmt.Errorf("roleRef = %+v, want ClusterRole/deferred-dashboard-viewer", rb.RoleRef)
		}
		if len(rb.Subjects) != 1 || rb.Subjects[0].Name != "dashboard-operator" || rb.Subjects[0].Namespace != "operator-ns" {
			return fmt.Errorf("subjects = %+v, want operator-ns/dashboard-operator", rb.Subjects)
		}
		return nil
	})
	assertDeferredPending(t, dashboardGVK, 0)
}

// assertDeferredPending asserts the current gauge value without polling.
func assertDeferredPending(t *testing.T, gvk schema.GroupVersionKind, want float64) {
	t.Helper()
	if err := checkDeferredPending(gvk, want); err != nil {
		t.Error(err)
	}
}

func checkDeferredPending(gvk schema.GroupVersionKind, want float64) error {
	mfs, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		return err
	}
	for _, mf := range mfs {
		if mf.GetName() != "rbac_scoper_deferred_targets_pending" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "gvk" && l.GetValue() == gvk.String() {
					if got := m.GetGauge().GetValue(); got != want {
						return fmt.Errorf("rbac_scoper_deferred_targets_pending(%s) = %v, want %v", gvk.String(), got, want)
					}
					return nil
				}
			}
		}
	}
	return fmt.Errorf("rbac_scoper_deferred_targets_pending metric for GVK %s not found", gvk.String())
}

// TestSetup_FailPolicyWithMissingCRD verifies the fail policy errors loudly
// instead of silently skipping, naming the missing GVK and the escape hatch.
func TestSetup_FailPolicyWithMissingCRD(t *testing.T) {
	ctx := context.Background()
	deleteDashboardCRD(ctx, t)

	mgr := newScoperManager(t)
	cfg := scoper.Config{
		ControllerNamespace: "scoper-test-ns",
		Targets: []scoper.ScopingTarget{{
			WatchGVK:               dashboardGVK,
			ClusterRoleName:        "deferred-dashboard-viewer",
			ManagedRoleBindingName: "deferred-dashboard-binding",
			TargetSA:               types.NamespacedName{Namespace: "operator-ns", Name: "dashboard-operator"},
		}},
	}

	err := scoper.Setup(mgr, cfg)
	if err == nil {
		t.Fatal("Setup with default (fail) policy and missing CRD should return an error")
	}
	if !strings.Contains(err.Error(), dashboardGVK.String()) {
		t.Errorf("error should name the missing GVK %q, got: %v", dashboardGVK.String(), err)
	}
	if !strings.Contains(err.Error(), string(scoper.MissingCRDDefer)) {
		t.Errorf("error should mention the defer escape hatch, got: %v", err)
	}
}
