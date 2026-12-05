// Package integration runs the toolkit's controllers against a real
// kube-apiserver and etcd via envtest. These tests guard behavior that fake
// clients cannot: post-start deferred controller registration, RoleRef drift
// correction through the real RBAC API, cross-namespace garbage collection,
// and ValidatingAdmissionPolicy evaluation.
//
// Run with: make test-integration
package integration

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

var (
	testEnv    *envtest.Environment
	testConfig *rest.Config
	testClient client.Client
)

func TestMain(m *testing.M) {
	logf.SetLogger(zap.New(zap.UseDevMode(false), zap.WriteTo(testLogWriter{})))

	// A plain `go test ./...` must not fail because envtest binaries are
	// absent; skip visibly instead. The dedicated tier (make test-integration
	// and the CI Integration job) always sets KUBEBUILDER_ASSETS and fails
	// loud when the binaries are missing.
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		fmt.Fprintln(os.Stderr, "skipping integration tests: KUBEBUILDER_ASSETS not set (run: make test-integration)")
		os.Exit(0)
	}

	testEnv = &envtest.Environment{
		BinaryAssetsDirectory: os.Getenv("KUBEBUILDER_ASSETS"),
	}
	// ValidatingAdmissionPolicy is not in the envtest apiserver's default
	// admission plugin set; the VAP suite needs it enabled explicitly.
	testEnv.ControlPlane.APIServer = &envtest.APIServer{}
	testEnv.ControlPlane.APIServer.Configure().Append(
		"enable-admission-plugins", "ValidatingAdmissionPolicy")

	var err error
	testConfig, err = testEnv.Start()
	if err != nil {
		fmt.Fprintf(os.Stderr, "starting envtest (is KUBEBUILDER_ASSETS set? run: make setup-envtest): %v\n", err)
		os.Exit(1)
	}

	testClient, err = client.New(testConfig, client.Options{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "creating client: %v\n", err)
		os.Exit(1)
	}

	code := m.Run()

	if err := testEnv.Stop(); err != nil {
		fmt.Fprintf(os.Stderr, "stopping envtest: %v\n", err)
		os.Exit(1)
	}
	os.Exit(code)
}

// testLogWriter discards controller-runtime logs by default; set
// INTEGRATION_TEST_LOGS=1 to see them.
type testLogWriter struct{}

func (testLogWriter) Write(p []byte) (int, error) {
	if os.Getenv("INTEGRATION_TEST_LOGS") != "" {
		return os.Stderr.Write(p)
	}
	return len(p), nil
}

// dashboardGVK is the GVK of the minimal test CRD installed by these suites.
var dashboardGVK = schema.GroupVersionKind{
	Group:   "integration.test.example.com",
	Version: "v1",
	Kind:    "Dashboard",
}

// minimalDashboardCRD returns a CRD with x-kubernetes-preserve-unknown-fields.
// The scoper only reads CR metadata (namespace, name, UID), so a schema-less
// CRD preserves the relevant API surface without generated types.
func minimalDashboardCRD() *apiextensionsv1.CustomResourceDefinition {
	return &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "dashboards." + dashboardGVK.Group},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: dashboardGVK.Group,
			Names: apiextensionsv1.CustomResourceDefinitionNames{
				Plural:   "dashboards",
				Singular: "dashboard",
				Kind:     dashboardGVK.Kind,
				ListKind: dashboardGVK.Kind + "List",
			},
			Scope: apiextensionsv1.NamespaceScoped,
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{
				Name:    dashboardGVK.Version,
				Served:  true,
				Storage: true,
				Schema: &apiextensionsv1.CustomResourceValidation{
					OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
						Type:                   "object",
						XPreserveUnknownFields: boolPtr(true),
					},
				},
			}},
		},
	}
}

func boolPtr(b bool) *bool { return &b }

// installDashboardCRD creates the CRD and waits until it is established.
func installDashboardCRD(ctx context.Context, t *testing.T) {
	t.Helper()
	crd := minimalDashboardCRD()
	if err := testClient.Create(ctx, crd); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("creating CRD: %v", err)
	}
	err := wait.PollUntilContextTimeout(ctx, 250*time.Millisecond, 30*time.Second, true,
		func(ctx context.Context) (bool, error) {
			current := &apiextensionsv1.CustomResourceDefinition{}
			if err := testClient.Get(ctx, client.ObjectKeyFromObject(crd), current); err != nil {
				return false, err
			}
			for _, c := range current.Status.Conditions {
				if c.Type == apiextensionsv1.Established && c.Status == apiextensionsv1.ConditionTrue {
					return true, nil
				}
			}
			return false, nil
		})
	if err != nil {
		t.Fatalf("waiting for CRD establishment: %v", err)
	}
}

// createDashboardCR creates a namespaced CR of the minimal test GVK.
func createDashboardCR(ctx context.Context, t *testing.T, namespace, name string) *unstructured.Unstructured {
	t.Helper()
	cr := &unstructured.Unstructured{}
	cr.SetGroupVersionKind(dashboardGVK)
	cr.SetNamespace(namespace)
	cr.SetName(name)
	if err := testClient.Create(ctx, cr); err != nil {
		t.Fatalf("creating CR %s/%s: %v", namespace, name, err)
	}
	return cr
}

// ensureNamespace creates a namespace with the given labels.
func ensureNamespace(ctx context.Context, t *testing.T, name string, labels map[string]string) {
	t.Helper()
	ns := &unstructured.Unstructured{}
	ns.SetAPIVersion("v1")
	ns.SetKind("Namespace")
	ns.SetName(name)
	ns.SetLabels(labels)
	if err := testClient.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("creating namespace %s: %v", name, err)
	}
}

// waitFor polls fn at 250ms for up to 30s. fn returning nil means success.
func waitFor(ctx context.Context, t *testing.T, what string, fn func() error) {
	t.Helper()
	var last error
	err := wait.PollUntilContextTimeout(ctx, 250*time.Millisecond, 30*time.Second, true,
		func(ctx context.Context) (bool, error) {
			last = fn()
			return last == nil, nil
		})
	if err != nil {
		if last != nil {
			t.Fatalf("timed out waiting for %s, last error: %v", what, last)
		}
		t.Fatalf("timed out waiting for %s", what)
	}
}

// errStillExists is returned by deletion pollers while the object remains.
var errStillExists = errors.New("resource still exists")

// assertDeferredPending asserts the rbac_scoper_deferred_targets_pending
// gauge value for a GVK, guarding the observability contract of the defer
// policy: pending targets must be visible in metrics, not only in logs.
// (Kept here; checkDeferredPending lives in defer_test.go next to its users.)
