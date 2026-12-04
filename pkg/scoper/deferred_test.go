package scoper

import (
	"context"
	"errors"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

// fakeRESTMapper answers RESTMapping with a canned error.
type fakeRESTMapper struct {
	err error
}

func (f *fakeRESTMapper) RESTMapping(gk schema.GroupKind, versions ...string) (*meta.RESTMapping, error) {
	if f.err == nil {
		return &meta.RESTMapping{}, nil
	}
	return nil, f.err
}

func (f *fakeRESTMapper) RESTMappings(gk schema.GroupKind, versions ...string) ([]*meta.RESTMapping, error) {
	return nil, f.err
}

func (f *fakeRESTMapper) ResourceFor(input schema.GroupVersionResource) (schema.GroupVersionResource, error) {
	return schema.GroupVersionResource{}, f.err
}

func (f *fakeRESTMapper) ResourcesFor(input schema.GroupVersionResource) ([]schema.GroupVersionResource, error) {
	return nil, f.err
}

func (f *fakeRESTMapper) KindFor(input schema.GroupVersionResource) (schema.GroupVersionKind, error) {
	return schema.GroupVersionKind{}, f.err
}

func (f *fakeRESTMapper) KindsFor(input schema.GroupVersionResource) ([]schema.GroupVersionKind, error) {
	return nil, f.err
}

func (f *fakeRESTMapper) ResourceSingularizer(resource string) (string, error) {
	return resource, f.err
}

func TestCheckCRDAvailable(t *testing.T) {
	gvk := schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "Dashboard"}

	cases := []struct {
		name        string
		err         error
		wantAvail   bool
		wantErr     bool
		description string
	}{
		{
			name:      "mapping found",
			err:       nil,
			wantAvail: true,
		},
		{
			name:        "kind not installed",
			err:         &meta.NoKindMatchError{GroupKind: gvk.GroupKind(), SearchedVersions: []string{gvk.Version}},
			wantAvail:   false,
			description: "no-match must report absent, not error",
		},
		{
			name:        "discovery failure with not-found sub-error",
			err:         apiutilErrResourceDiscoveryFailed(),
			wantAvail:   false,
			description: "404 discovery sub-errors unwrap to NoResourceMatchError",
		},
		{
			name:        "discovery outage",
			err:         apiutilErrResourceDiscoveryFailedWithCause(),
			wantAvail:   false,
			wantErr:     true,
			description: "network errors must surface, not read as missing CRD",
		},
		{
			name:      "other error",
			err:       errors.New("connection refused"),
			wantAvail: false,
			wantErr:   true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			avail, err := checkCRDAvailable(&fakeRESTMapper{err: tc.err}, gvk)
			if avail != tc.wantAvail {
				t.Errorf("available = %v, want %v", avail, tc.wantAvail)
			}
			if (err != nil) != tc.wantErr {
				t.Errorf("err = %v, want error: %v", err, tc.wantErr)
			}
		})
	}
}

func apiutilErrResourceDiscoveryFailed() error {
	// Mirrors controller-runtime's apiutil.ErrResourceDiscoveryFailed, whose
	// Unwrap replaces NotFound sub-errors with NoResourceMatchError.
	return &discoveryFailedStub{
		inner: apierrors.NewNotFound(schema.GroupResource{Group: "example.com", Resource: ""}, "v1"),
	}
}

func apiutilErrResourceDiscoveryFailedWithCause() error {
	return &discoveryFailedStub{inner: errors.New("dial tcp: connection refused")}
}

type discoveryFailedStub struct {
	inner error
}

func (d *discoveryFailedStub) Error() string {
	return "unable to retrieve the complete list of server APIs"
}

func (d *discoveryFailedStub) Unwrap() []error {
	if apierrors.IsNotFound(d.inner) {
		return []error{&meta.NoResourceMatchError{}}
	}
	return []error{d.inner}
}

func TestDeferredRegistration_RegistersWhenAvailable(t *testing.T) {
	registered := false
	d := &deferredRegistration{
		gvk:      schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "Dashboard"},
		register: func() error { registered = true; return nil },
		available: func() (bool, error) {
			return true, nil
		},
		initialBackoff: time.Millisecond,
		maxBackoff:     2 * time.Millisecond,
	}

	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !registered {
		t.Error("register was not called when CRD was immediately available")
	}
}

func TestDeferredRegistration_RetriesUntilAvailable(t *testing.T) {
	calls := 0
	registered := false
	d := &deferredRegistration{
		gvk:      schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "Dashboard"},
		register: func() error { registered = true; return nil },
		available: func() (bool, error) {
			calls++
			return calls >= 3, nil
		},
		initialBackoff: time.Millisecond,
		maxBackoff:     2 * time.Millisecond,
	}

	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls != 3 {
		t.Errorf("availability checked %d times, want 3", calls)
	}
	if !registered {
		t.Error("register was not called after CRD became available")
	}
}

func TestDeferredRegistration_DiscoveryErrorKeepsRetrying(t *testing.T) {
	calls := 0
	registered := false
	d := &deferredRegistration{
		gvk:      schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "Dashboard"},
		register: func() error { registered = true; return nil },
		available: func() (bool, error) {
			calls++
			if calls < 2 {
				return false, errors.New("apiserver unavailable")
			}
			return true, nil
		},
		initialBackoff: time.Millisecond,
		maxBackoff:     2 * time.Millisecond,
	}

	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls != 2 {
		t.Errorf("availability checked %d times, want 2", calls)
	}
	if !registered {
		t.Error("register was not called after discovery recovered")
	}
}

func TestDeferredRegistration_ContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	d := &deferredRegistration{
		gvk:      schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "Dashboard"},
		register: func() error { t.Error("register must not be called after cancellation"); return nil },
		available: func() (bool, error) {
			cancel()
			return false, nil
		},
		initialBackoff: time.Hour, // long enough that only ctx.Done can fire
		maxBackoff:     time.Hour,
	}

	// The first availability check cancels the context; the backoff wait
	// then exits via ctx.Done and Start must return nil, not hang.
	done := make(chan error, 1)
	go func() { done <- d.Start(ctx) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after context cancellation")
	}
}

func TestDeferredRegistration_RegisterErrorPropagates(t *testing.T) {
	d := &deferredRegistration{
		gvk: schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "Dashboard"},
		register: func() error {
			return errors.New("builder failed")
		},
		available:      func() (bool, error) { return true, nil },
		initialBackoff: time.Millisecond,
		maxBackoff:     2 * time.Millisecond,
	}

	if err := d.Start(context.Background()); err == nil {
		t.Fatal("expected register error to propagate, got nil")
	}
}

func TestResolveMissingCRDPolicy(t *testing.T) {
	cases := []struct {
		name         string
		cfgPolicy    MissingCRDPolicy
		targetPolicy MissingCRDPolicy
		want         MissingCRDPolicy
	}{
		{name: "library default", want: MissingCRDFail},
		{name: "config policy", cfgPolicy: MissingCRDDefer, want: MissingCRDDefer},
		{name: "target overrides config", cfgPolicy: MissingCRDDefer, targetPolicy: MissingCRDFail, want: MissingCRDFail},
		{name: "target sets defer with no config", targetPolicy: MissingCRDDefer, want: MissingCRDDefer},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveMissingCRDPolicy(tc.cfgPolicy, tc.targetPolicy); got != tc.want {
				t.Errorf("resolveMissingCRDPolicy = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateTarget_MissingCRDPolicy(t *testing.T) {
	valid := ScopingTarget{
		WatchGVK:               schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "Dashboard"},
		ClusterRoleName:        "dashboard-viewer",
		ManagedRoleBindingName: "dashboard-viewer",
		TargetSA:               types.NamespacedName{Namespace: "operators", Name: "dashboard-operator"},
	}

	for _, policy := range []MissingCRDPolicy{"", MissingCRDFail, MissingCRDDefer} {
		target := valid
		target.MissingCRDPolicy = policy
		if err := validateTarget(target); err != nil {
			t.Errorf("policy %q rejected: %v", policy, err)
		}
	}

	target := valid
	target.MissingCRDPolicy = "skip"
	if err := validateTarget(target); err == nil {
		t.Error("invalid policy value accepted")
	}
}

func TestResolveMissingCRDPolicy_InvalidConfigValue(t *testing.T) {
	// An invalid config-level value must not silently fall through to the
	// old skip behavior; resolveMissingCRDPolicy returns it verbatim so
	// Setup's validation and switch default reject it.
	got := resolveMissingCRDPolicy("skip", "")
	if got != MissingCRDPolicy("skip") {
		t.Errorf("resolveMissingCRDPolicy = %q, want verbatim passthrough", got)
	}
	if got == MissingCRDFail || got == MissingCRDDefer {
		t.Errorf("invalid value normalized to %q; Setup validation must see the raw value", got)
	}
}
