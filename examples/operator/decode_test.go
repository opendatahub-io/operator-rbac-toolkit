package main

import (
	"encoding/json"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"testing"
)

// TestDashboardDecodeIsolatesStatus reproduces the kind-cluster observation:
// the informer decoded object carried the right resourceVersion but zero
// conditions. This test unmarshals the exact server JSON into Dashboard to
// determine whether the type's own decode drops status.
func TestDashboardDecodeIsolatesStatus(t *testing.T) {
	serverJSON := `{
  "apiVersion": "examples.rbac-toolkit.io/v1",
  "kind": "Dashboard",
  "metadata": {"name": "sample-dashboard", "namespace": "dashboard-demo", "resourceVersion": "3113"},
  "spec": {},
  "status": {
   "conditions": [
    {
     "lastTransitionTime": "2026-12-09T13:26:59Z",
     "message": "denied",
     "reason": "ProvisioningPending",
     "status": "False",
     "type": "PermissionGranted"
    }
   ],
   "observedSecrets": 1
  }
 }`

	d := &Dashboard{}
	if err := json.Unmarshal([]byte(serverJSON), d); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(d.Status.Conditions) != 1 {
		t.Fatalf("conditions after plain json.Unmarshal = %d, want 1", len(d.Status.Conditions))
	}
	if d.Status.ObservedSecrets != 1 {
		t.Errorf("observedSecrets = %d, want 1", d.Status.ObservedSecrets)
	}
	if d.ResourceVersion != "3113" {
		t.Errorf("resourceVersion = %q, want 3113", d.ResourceVersion)
	}
}

// TestDashboardDeepCopyPreservesStatus is the regression test for the bug
// found running the walkthrough on kind: DeepCopyInto was called backwards
// (out.Status.DeepCopyInto(&d.Status)), which wiped the source object's
// status in place. The informer serves deep copies, so every cached fetch
// came back with empty status and graceful degradation's permission-restored
// transition never fired.
func TestDashboardDeepCopyPreservesStatus(t *testing.T) {
	d := &Dashboard{}
	d.SetGroupVersionKind(dashboardGVK)
	d.Name = "sample"
	d.Namespace = "demo"
	d.ResourceVersion = "42"
	d.Status.ObservedSecrets = 3
	d.Status.Conditions = []metav1.Condition{
		{Type: "PermissionGranted", Status: metav1.ConditionFalse, Reason: "ProvisioningPending", Message: "denied", LastTransitionTime: metav1.Now()},
	}

	copied := d.DeepCopy()
	if copied.Status.ObservedSecrets != 3 {
		t.Errorf("copy observedSecrets = %d, want 3", copied.Status.ObservedSecrets)
	}
	if len(copied.Status.Conditions) != 1 {
		t.Fatalf("copy conditionCount = %d, want 1", len(copied.Status.Conditions))
	}
	// The source must be untouched: the bug wiped it in place.
	if d.Status.ObservedSecrets != 3 || len(d.Status.Conditions) != 1 {
		t.Errorf("source status mutated by DeepCopy: %+v", d.Status)
	}

	viaObject := d.DeepCopyObject().(*Dashboard)
	if viaObject.Status.ObservedSecrets != 3 || len(viaObject.Status.Conditions) != 1 {
		t.Errorf("DeepCopyObject dropped status: %+v", viaObject.Status)
	}
}
