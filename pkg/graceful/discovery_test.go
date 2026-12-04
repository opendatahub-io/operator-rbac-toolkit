package graceful

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// newDiscoveryScheme returns a scheme with the types the discovery tests need
// registered: authorization/v1 for SelfSubjectAccessReview plus the test CR.
func newDiscoveryScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	_ = corev1.AddToScheme(scheme)
	_ = authorizationv1.AddToScheme(scheme)
	scheme.AddKnownTypeWithName(
		schema.GroupVersionKind{Group: "test.example.com", Version: "v1", Kind: "TestCR"},
		&testCR{},
	)
	scheme.AddKnownTypeWithName(
		schema.GroupVersionKind{Group: "test.example.com", Version: "v1", Kind: "TestCRList"},
		&testCRList{},
	)
	return scheme
}

// ssarDecision describes the response the fake SSAR interceptor gives for a
// (verb, resource, namespace) combination.
type ssarDecision struct {
	verb      string
	resource  string
	namespace string
	allowed   bool
}

// newSSARClient builds a fake client whose Create calls for
// SelfSubjectAccessReview are intercepted and answered from decisions.
// Combinations not listed in decisions are denied. When failOn is non-empty,
// every SSAR create fails with that error instead.
func newSSARClient(scheme *runtime.Scheme, decisions []ssarDecision, failOn error) client.WithWatch {
	return fake.NewClientBuilder().
		WithScheme(scheme).
		WithInterceptorFuncs(interceptor.Funcs{
			Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				ssar, ok := obj.(*authorizationv1.SelfSubjectAccessReview)
				if !ok {
					return fmt.Errorf("unexpected create of %T", obj)
				}
				if failOn != nil {
					return failOn
				}
				attrs := ssar.Spec.ResourceAttributes
				for _, d := range decisions {
					if d.verb == attrs.Verb && d.resource == attrs.Resource && d.namespace == attrs.Namespace {
						ssar.Status.Allowed = d.allowed
						return nil
					}
				}
				ssar.Status.Allowed = false
				return nil
			},
		}).
		Build()
}

func TestDiscoverPermissions(t *testing.T) {
	scheme := newDiscoveryScheme()
	c := newSSARClient(scheme, []ssarDecision{
		{verb: "list", resource: "secrets", namespace: "ns-a", allowed: true},
		{verb: "get", resource: "configmaps", namespace: "ns-a", allowed: true},
		{verb: "get", resource: "configmaps", namespace: "ns-b", allowed: true},
	}, nil)

	report, err := DiscoverPermissions(context.Background(), c, PermissionSpec{
		Resources: []ResourceSpec{
			{Group: "", Resource: "secrets", Verbs: []string{"list"}},
			{Group: "", Resource: "configmaps", Verbs: []string{"get", "create"}},
		},
		Namespaces: []string{"ns-a", "ns-b"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 4 checks total: secrets/list x 2 namespaces, configmaps x 2 verbs x 2 namespaces.
	if g, w := len(report.Granted)+len(report.Denied), 6; g != w {
		t.Fatalf("total results = %d, want %d", g, w)
	}
	if g, w := len(report.Granted), 3; g != w {
		t.Errorf("granted = %d, want %d (secrets in ns-a, get configmaps x2 namespaces)", g, w)
	}

	grantedSet := map[string]bool{}
	for _, r := range report.Granted {
		grantedSet[fmt.Sprintf("%s/%s/%s", r.Verb, r.Resource, r.Namespace)] = true
	}
	if !grantedSet["list/secrets/ns-a"] {
		t.Errorf("list secrets in ns-a should be granted, got %+v", report.Granted)
	}
	if !grantedSet["get/configmaps/ns-a"] || !grantedSet["get/configmaps/ns-b"] {
		t.Errorf("get configmaps should be granted in both namespaces, got %+v", report.Granted)
	}

	deniedSet := map[string]bool{}
	for _, r := range report.Denied {
		deniedSet[fmt.Sprintf("%s/%s/%s", r.Verb, r.Resource, r.Namespace)] = true
	}
	if !deniedSet["list/secrets/ns-b"] {
		t.Errorf("list secrets in ns-b should be denied, got %+v", report.Denied)
	}
	if !deniedSet["create/configmaps/ns-a"] || !deniedSet["create/configmaps/ns-b"] {
		t.Errorf("create configmaps should be denied in both namespaces, got %+v", report.Denied)
	}

	if !strings.Contains(report.Summary, "3/6 permissions granted across 2 namespace(s)") {
		t.Errorf("Summary = %q, want it to contain \"3/6 permissions granted across 2 namespace(s)\"", report.Summary)
	}
}

func TestDiscoverPermissions_DefaultNamespace(t *testing.T) {
	scheme := newDiscoveryScheme()
	c := newSSARClient(scheme, []ssarDecision{
		{verb: "get", resource: "secrets", namespace: "", allowed: true},
	}, nil)

	report, err := DiscoverPermissions(context.Background(), c, PermissionSpec{
		Resources: []ResourceSpec{
			{Group: "", Resource: "secrets", Verbs: []string{"get"}},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(report.Granted) != 1 {
		t.Fatalf("granted = %d, want 1", len(report.Granted))
	}
	if report.Granted[0].Namespace != "" {
		t.Errorf("Namespace = %q, want empty (cluster-wide check)", report.Granted[0].Namespace)
	}
	if !strings.Contains(report.Summary, "across 1 namespace(s)") {
		t.Errorf("Summary = %q, want it to count 1 namespace", report.Summary)
	}
}

func TestDiscoverPermissions_SSARError(t *testing.T) {
	scheme := newDiscoveryScheme()
	c := newSSARClient(scheme, nil, errors.New("apiserver unavailable"))

	_, err := DiscoverPermissions(context.Background(), c, PermissionSpec{
		Resources: []ResourceSpec{
			{Group: "", Resource: "secrets", Verbs: []string{"get"}},
		},
	})
	if err == nil {
		t.Fatal("expected error when SSAR create fails, got nil")
	}
	if !strings.Contains(err.Error(), "SSAR check failed") {
		t.Errorf("error = %q, want it to wrap \"SSAR check failed\"", err)
	}
	if !strings.Contains(err.Error(), "apiserver unavailable") {
		t.Errorf("error = %q, want it to include the underlying cause", err)
	}
}

func TestCheckPermission(t *testing.T) {
	scheme := newDiscoveryScheme()
	c := newSSARClient(scheme, []ssarDecision{
		{verb: "get", resource: "secrets", namespace: "ns-a", allowed: true},
	}, nil)

	allowed, err := CheckPermission(context.Background(), c, "", "secrets", "get", "ns-a")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !allowed {
		t.Error("allowed = false, want true")
	}

	allowed, err = CheckPermission(context.Background(), c, "", "secrets", "delete", "ns-a")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if allowed {
		t.Error("allowed = true, want false for unlisted decision")
	}
}

func TestApplyReport_Denied(t *testing.T) {
	cr := newTestCR()
	scheme := newDiscoveryScheme()
	stored := cr.deepCopy()
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(stored).
		WithStatusSubresource(stored).
		Build()

	fetched := &testCR{}
	fetched.SetGroupVersionKind(schema.GroupVersionKind{Group: "test.example.com", Version: "v1", Kind: "TestCR"})
	if err := fakeClient.Get(context.Background(), client.ObjectKeyFromObject(cr), fetched); err != nil {
		t.Fatalf("failed to fetch CR: %v", err)
	}

	report := &PermissionReport{
		Denied: []PermissionResult{
			{Verb: "list", Resource: "secrets", Namespace: "ns-a"},
			{Verb: "create", Resource: "configmaps", Namespace: "ns-b"},
		},
		Granted: []PermissionResult{
			{Verb: "get", Resource: "secrets", Namespace: "ns-a"},
		},
	}

	if err := ApplyReport(context.Background(), fakeClient, fetched, report); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	pg := findCondition(fetched, ConditionTypePermissionGranted)
	if pg == nil {
		t.Fatal("PermissionGranted condition not set")
	}
	if pg.Status != metav1.ConditionFalse {
		t.Errorf("PermissionGranted = %s, want False", pg.Status)
	}
	if !strings.Contains(pg.Message, "2 permission(s) denied") {
		t.Errorf("message = %q, want it to count 2 denied permissions", pg.Message)
	}
	if !strings.Contains(pg.Message, "list secrets") {
		t.Errorf("message = %q, want it to name the denied verb/resource", pg.Message)
	}

	deg := findCondition(fetched, ConditionTypeDegraded)
	if deg == nil {
		t.Fatal("Degraded condition not set")
	}
	if deg.Status != metav1.ConditionTrue {
		t.Errorf("Degraded = %s, want True", deg.Status)
	}

	// Status must be persisted, not just set in memory.
	persisted := &testCR{}
	persisted.SetGroupVersionKind(fetched.GroupVersionKind())
	if err := fakeClient.Get(context.Background(), client.ObjectKeyFromObject(cr), persisted); err != nil {
		t.Fatalf("failed to re-fetch CR: %v", err)
	}
	if findCondition(persisted, ConditionTypePermissionGranted) == nil {
		t.Error("PermissionGranted condition not persisted to status")
	}
}

func TestApplyReport_AllGranted(t *testing.T) {
	cr := newTestCR()
	scheme := newDiscoveryScheme()
	stored := cr.deepCopy()
	fakeClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(stored).
		WithStatusSubresource(stored).
		Build()

	fetched := &testCR{}
	fetched.SetGroupVersionKind(schema.GroupVersionKind{Group: "test.example.com", Version: "v1", Kind: "TestCR"})
	if err := fakeClient.Get(context.Background(), client.ObjectKeyFromObject(cr), fetched); err != nil {
		t.Fatalf("failed to fetch CR: %v", err)
	}

	report := &PermissionReport{
		Granted: []PermissionResult{
			{Verb: "get", Resource: "secrets", Namespace: "ns-a"},
		},
		Summary: "1/1 permissions granted across 1 namespace(s)",
	}

	if err := ApplyReport(context.Background(), fakeClient, fetched, report); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	pg := findCondition(fetched, ConditionTypePermissionGranted)
	if pg == nil {
		t.Fatal("PermissionGranted condition not set")
	}
	if pg.Status != metav1.ConditionTrue {
		t.Errorf("PermissionGranted = %s, want True", pg.Status)
	}
	if pg.Message != report.Summary {
		t.Errorf("message = %q, want %q", pg.Message, report.Summary)
	}
}

func TestApplyReport_NonStatusProvider(t *testing.T) {
	// A plain object that does not implement StatusProvider must be a no-op.
	obj := &corev1.ConfigMap{}
	if err := ApplyReport(context.Background(), nil, obj, &PermissionReport{}); err != nil {
		t.Fatalf("unexpected error for non-StatusProvider object: %v", err)
	}
}

func TestDiscoverNamespacedPermissions(t *testing.T) {
	scheme := newDiscoveryScheme()
	c := newSSARClient(scheme, []ssarDecision{
		{verb: "list", resource: "secrets", namespace: "ns-a", allowed: true},
		{verb: "list", resource: "secrets", namespace: "ns-b", allowed: false},
	}, nil)

	result, err := DiscoverNamespacedPermissions(context.Background(), c, "", "secrets", "list", []string{"ns-a", "ns-b"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 2 {
		t.Fatalf("result has %d entries, want 2", len(result))
	}
	if !result["ns-a"] {
		t.Error("ns-a should be allowed")
	}
	if result["ns-b"] {
		t.Error("ns-b should be denied (fail-closed)")
	}
}

func TestResetBackoff(t *testing.T) {
	handler := NewHandler(record.NewFakeRecorder(10))
	key := "secrets/test-instance"

	// Two denials in a row grow the backoff.
	handler.backoff.increment(key)
	handler.backoff.increment(key)
	if got := handler.backoff.counts[key]; got != 2 {
		t.Fatalf("count = %d, want 2", got)
	}

	handler.ResetBackoff(key)
	if _, exists := handler.backoff.counts[key]; exists {
		t.Error("ResetBackoff did not remove the backoff entry")
	}

	// After reset the count starts over at 1.
	if got := handler.backoff.increment(key); got != 1 {
		t.Errorf("count after reset = %d, want 1", got)
	}
}

func TestBackoffKeyFromError(t *testing.T) {
	statusErr := apierrors.NewForbidden(
		schema.GroupResource{Group: "apps", Resource: "deployments"},
		"my-deploy",
		errors.New("cannot get deployments"),
	)
	if got, want := backoffKeyFromError(statusErr), "apps/deployments/my-deploy"; got != want {
		t.Errorf("backoffKeyFromError(statusErr) = %q, want %q", got, want)
	}

	// StatusError without details falls back to the error string.
	noDetails := &apierrors.StatusError{ErrStatus: metav1.Status{Message: "no details"}}
	if got := backoffKeyFromError(noDetails); got != "no details" {
		t.Errorf("backoffKeyFromError(noDetails) = %q, want %q", got, "no details")
	}

	// Non-status errors are truncated at 100 chars.
	long := errors.New(strings.Repeat("x", 250))
	if got := backoffKeyFromError(long); len(got) != 100 {
		t.Errorf("backoffKeyFromError(long) length = %d, want 100", len(got))
	}
}

func TestExtractForbiddenDetails(t *testing.T) {
	// StatusError with details: group-qualified resource, verb from message.
	statusErr := apierrors.NewForbidden(
		schema.GroupResource{Group: "apps", Resource: "deployments"},
		"my-deploy",
		errors.New("cannot get deployments"),
	)
	// NewForbidden builds the message from the cause; set it explicitly so the
	// verb extraction has its usual input shape.
	statusErr.ErrStatus.Message = "deployments.apps \"my-deploy\" is forbidden: User cannot get resource"

	resource, verb, reason := extractForbiddenDetails(statusErr)
	if resource != "apps/deployments" {
		t.Errorf("resource = %q, want %q", resource, "apps/deployments")
	}
	if verb != "get" {
		t.Errorf("verb = %q, want %q", verb, "get")
	}
	if reason != "Forbidden" {
		t.Errorf("reason = %q, want %q", reason, "Forbidden")
	}

	// Core group resource has no group prefix.
	coreErr := apierrors.NewForbidden(
		schema.GroupResource{Group: "", Resource: "secrets"},
		"my-secret",
		errors.New("cannot list secrets"),
	)
	coreErr.ErrStatus.Message = "secrets is forbidden: User cannot list resource"
	resource, verb, _ = extractForbiddenDetails(coreErr)
	if resource != "secrets" {
		t.Errorf("resource = %q, want %q", resource, "secrets")
	}
	if verb != "list" {
		t.Errorf("verb = %q, want %q", verb, "list")
	}

	// StatusError without details and non-status errors fall back to unknown.
	_, _, reason = extractForbiddenDetails(&apierrors.StatusError{ErrStatus: metav1.Status{Message: "no details"}})
	if reason != "unknown" {
		t.Errorf("reason = %q, want %q", reason, "unknown")
	}
	_, verb, _ = extractForbiddenDetails(errors.New("plain"))
	if verb != "unknown" {
		t.Errorf("verb = %q, want %q", verb, "unknown")
	}
}
