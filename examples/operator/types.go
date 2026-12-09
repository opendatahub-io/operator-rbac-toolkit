package main

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	// GroupName and GroupVersion identify the example CRD.
	groupName    = "examples.rbac-toolkit.io"
	groupVersion = "v1"
	kind         = "Dashboard"
	listKind     = "DashboardList"
	plural       = "dashboards"
)

var dashboardGVK = schema.GroupVersionKind{Group: groupName, Version: groupVersion, Kind: kind}

// Dashboard is the example operator's custom resource. It has no meaningful
// spec: the point of the example is the RBAC lifecycle around it, not the
// workload. Status carries conditions so the graceful degradation library
// can report PermissionGranted and Degraded, plus the observed secret count
// the reconciler writes.
type Dashboard struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   DashboardSpec   `json:"spec,omitempty"`
	Status DashboardStatus `json:"status,omitempty"`
}

type DashboardSpec struct {
	// ConfigMapName overrides the name of the ConfigMap the reconciler
	// writes. Defaults to "dashboard-" plus the CR name.
	ConfigMapName string `json:"configMapName,omitempty"`
}

type DashboardStatus struct {
	// ObservedSecrets is the number of secrets visible in the CR namespace
	// during the last successful reconcile. It is the observable proof that
	// the scoped permission was granted and used.
	ObservedSecrets int `json:"observedSecrets,omitempty"`

	// Conditions is managed by the graceful degradation library
	// (PermissionGranted, Degraded) and the reconciler (Ready).
	Conditions []metav1.Condition `json:"conditions,omitempty" patchStrategy:"merge" patchMergeKey:"type"`
}

// GetConditions and SetConditions implement graceful.StatusProvider.
func (d *Dashboard) GetConditions() []metav1.Condition  { return d.Status.Conditions }
func (d *Dashboard) SetConditions(c []metav1.Condition) { d.Status.Conditions = c }

type DashboardList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Dashboard `json:"items"`
}

func (d *Dashboard) DeepCopyObject() runtime.Object {
	return d.DeepCopy()
}

func (d *DashboardList) DeepCopyObject() runtime.Object {
	return d.DeepCopy()
}

func (d *Dashboard) DeepCopy() *Dashboard {
	out := &Dashboard{}
	out.TypeMeta = d.TypeMeta
	out.ObjectMeta = *d.ObjectMeta.DeepCopy()
	out.Spec = d.Spec
	d.Status.DeepCopyInto(&out.Status)
	return out
}

func (d *DashboardList) DeepCopy() *DashboardList {
	out := &DashboardList{}
	out.TypeMeta = d.TypeMeta
	out.ListMeta = d.ListMeta
	if d.Items != nil {
		out.Items = make([]Dashboard, len(d.Items))
		for i := range d.Items {
			out.Items[i] = *d.Items[i].DeepCopy()
		}
	}
	return out
}

func (d *DashboardStatus) DeepCopyInto(out *DashboardStatus) {
	*out = *d
	if d.Conditions != nil {
		out.Conditions = make([]metav1.Condition, len(d.Conditions))
		copy(out.Conditions, d.Conditions)
	}
}

// addToScheme registers the example types.
func addToScheme(s *runtime.Scheme) error {
	s.AddKnownTypeWithName(dashboardGVK, &Dashboard{})
	s.AddKnownTypeWithName(schema.GroupVersionKind{Group: groupName, Version: groupVersion, Kind: listKind}, &DashboardList{})
	metav1.AddToGroupVersion(s, schema.GroupVersion{Group: groupName, Version: groupVersion})
	return nil
}
