package integration

import (
	"context"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlClient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/graceful"
	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/scoper"
)

// typedCacheCR mimics the example operator's Dashboard: a typed CR registered
// in the scheme via AddKnownTypeWithName, implementing graceful.StatusProvider.
type typedCacheCR struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Status            typedCacheCRStatus `json:"status,omitempty"`
}

type typedCacheCRStatus struct {
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

func (t *typedCacheCR) GetConditions() []metav1.Condition  { return t.Status.Conditions }
func (t *typedCacheCR) SetConditions(c []metav1.Condition) { t.Status.Conditions = c }
func (t *typedCacheCR) DeepCopyObject() runtime.Object {
	out := &typedCacheCR{}
	out.TypeMeta = t.TypeMeta
	om := t.ObjectMeta
	out.ObjectMeta = *om.DeepCopy()
	if t.Status.Conditions != nil {
		out.Status.Conditions = make([]metav1.Condition, len(t.Status.Conditions))
		copy(out.Status.Conditions, t.Status.Conditions)
	}
	return out
}
func (t *typedCacheCR) GetObjectKind() schema.ObjectKind { return &t.TypeMeta }

// probeCRD returns a preserve-unknown-fields CRD for the probe GVK with a
// status subresource.
func probeCRD() *unstructured.Unstructured {
	crd := &unstructured.Unstructured{}
	crd.SetAPIVersion("apiextensions.k8s.io/v1")
	crd.SetKind("CustomResourceDefinition")
	crd.SetName("probes.cachetest.example.com")
	_ = unstructured.SetNestedField(crd.Object, "cachetest.example.com", "spec", "group")
	_ = unstructured.SetNestedField(crd.Object, "Probe", "spec", "names", "kind")
	_ = unstructured.SetNestedField(crd.Object, "probes", "spec", "names", "plural")
	_ = unstructured.SetNestedField(crd.Object, "ProbeList", "spec", "names", "listKind")
	_ = unstructured.SetNestedField(crd.Object, "Namespaced", "spec", "scope")
	_ = unstructured.SetNestedSlice(crd.Object, []interface{}{
		map[string]interface{}{
			"name":    "v1",
			"served":  true,
			"storage": true,
			"subresources": map[string]interface{}{
				"status": map[string]interface{}{},
			},
			"schema": map[string]interface{}{
				"openAPIV3Schema": map[string]interface{}{
					"type":                                 "object",
					"x-kubernetes-preserve-unknown-fields": true,
				},
			},
		},
	}, "spec", "versions")
	return crd
}

func waitForCRDEstablished(ctx context.Context, t *testing.T, crd *unstructured.Unstructured) {
	t.Helper()
	waitFor(ctx, t, "probe CRD establishment", func() error {
		current := &unstructured.Unstructured{}
		current.SetGroupVersionKind(crd.GroupVersionKind())
		current.SetName(crd.GetName())
		if err := testClient.Get(ctx, types.NamespacedName{Name: crd.GetName()}, current); err != nil {
			return err
		}
		conds, _, _ := unstructured.NestedSlice(current.Object, "status", "conditions")
		for _, c := range conds {
			cm, _ := c.(map[string]interface{})
			if cm["type"] == "Established" && cm["status"] == "True" {
				return nil
			}
		}
		return errStillExists
	})
}

// TestTypedCRCacheSeesStatusWrites reproduces the example operator's restore
// flow: conditions written to the status subresource must be visible to a
// subsequent Get through the manager's cached client, or graceful.Do's
// permission-restored transition never fires. The manager runs the scoper's
// unstructured watch on the same GVK as the typed controller, matching the
// embedded example operator's topology exactly.
func TestTypedCRCacheSeesStatusWrites(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	gvk := schema.GroupVersionKind{Group: "cachetest.example.com", Version: "v1", Kind: "Probe"}

	crd := probeCRD()
	if err := testClient.Create(ctx, crd); err != nil {
		t.Fatalf("creating CRD: %v", err)
	}
	waitForCRDEstablished(ctx, t, crd)

	scheme := runtime.NewScheme()
	scheme.AddKnownTypeWithName(gvk, &typedCacheCR{})
	scheme.AddKnownTypeWithName(gvk.GroupVersion().WithKind("ProbeList"), &unstructured.UnstructuredList{})
	metav1.AddToGroupVersion(scheme, gvk.GroupVersion())

	mgr, err := ctrl.NewManager(testConfig, ctrl.Options{
		Scheme:  scheme,
		Metrics: server.Options{BindAddress: "0"},
	})
	if err != nil {
		t.Fatalf("creating manager: %v", err)
	}

	// Register the scoper for the same GVK as an unstructured watch, exactly
	// like the embedded example operator: one manager, one GVK, a typed
	// controller and an unstructured watch.
	if err := scoper.Setup(mgr, scoper.Config{
		ControllerNamespace: "default",
		Targets: []scoper.ScopingTarget{{
			WatchGVK:               gvk,
			ClusterRoleName:        "cache-test-viewer",
			ManagedRoleBindingName: "cache-test-binding",
			TargetSA:               types.NamespacedName{Namespace: "default", Name: "cache-test-sa"},
		}},
	}); err != nil {
		t.Fatalf("scoper setup: %v", err)
	}

	// A typed controller for the same GVK, like the example's
	// DashboardReconciler. Registered after the scoper, as in the example.
	if err := ctrl.NewControllerManagedBy(mgr).
		Named("cache-probe-typed").
		For(&typedCacheCR{}).
		Complete(&probeReconciler{}); err != nil {
		t.Fatalf("typed controller setup: %v", err)
	}

	go func() { _ = mgr.Start(ctx) }()
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		t.Fatal("cache never synced")
	}

	typedClient, err := ctrlClient.New(testConfig, ctrlClient.Options{Scheme: scheme})
	if err != nil {
		t.Fatalf("creating typed client: %v", err)
	}

	// Create the CR and write a False condition via the status subresource,
	// exactly like graceful.Do's denial path does.
	probe := &unstructured.Unstructured{}
	probe.SetGroupVersionKind(gvk)
	probe.SetNamespace("default")
	probe.SetName("cache-probe")
	if err := testClient.Create(ctx, probe); err != nil {
		t.Fatalf("creating CR: %v", err)
	}

	written := &typedCacheCR{}
	written.SetGroupVersionKind(gvk)
	written.SetNamespace("default")
	written.SetName("cache-probe")
	if err := typedClient.Get(ctx, types.NamespacedName{Namespace: "default", Name: "cache-probe"}, written); err != nil {
		t.Fatalf("fetching CR for status write: %v", err)
	}
	graceful.SetPermissionGranted(written, false, "test denial")
	if err := typedClient.Status().Update(ctx, written); err != nil {
		t.Fatalf("writing status: %v", err)
	}

	// Now read through the manager's cached client, like a reconciler does,
	// and check the condition is visible.
	waitFor(ctx, t, "cached client to see the status write", func() error {
		cached := &typedCacheCR{}
		if err := mgr.GetClient().Get(ctx, types.NamespacedName{Namespace: "default", Name: "cache-probe"}, cached); err != nil {
			return err
		}
		cond := findCond(cached, "PermissionGranted")
		if cond == nil {
			return errNoCondition
		}
		if cond.Status != metav1.ConditionFalse {
			return errWrongConditionStatus
		}
		return nil
	})
}

var (
	errNoCondition          = &simpleErr{"PermissionGranted condition not found in cached object"}
	errWrongConditionStatus = &simpleErr{"cached condition has wrong status"}
)

type simpleErr struct{ msg string }

func (e *simpleErr) Error() string { return e.msg }

func findCond(obj graceful.StatusProvider, condType string) *metav1.Condition {
	for i, c := range obj.GetConditions() {
		if c.Type == condType {
			return &obj.GetConditions()[i]
		}
	}
	return nil
}

// probeReconciler exists only to register a typed controller for the GVK,
// matching the example operator's topology (typed For plus the scoper's
// unstructured watch on one GVK in one manager).
type probeReconciler struct{}

func (r *probeReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	return ctrl.Result{}, nil
}
