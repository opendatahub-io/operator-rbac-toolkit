package integration

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// One test per VAP template. Each applies its template (with deployer-style
// placeholder substitution), waits for a negative admission to prove the
// policy is active, then asserts positive and skip cases. The negative probe
// is also handed to the fixture as the deactivation check for cleanup, since
// policy deletion is asynchronous and lingering policies would pollute later
// tests.

func TestVAPDenyImpersonateGrants(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	// Negative: a Role granting impersonate must be denied.
	probe := func() error {
		role := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "vap-impersonator-", Namespace: "default"},
			Rules: []rbacv1.PolicyRule{
				{Verbs: []string{"impersonate"}, Resources: []string{"users"}, APIGroups: []string{""}},
			},
		}
		return f.admin.Create(f.ctx, role)
	}
	f.applyVAPTemplate("deny-impersonate-grants", nil)
	f.waitDenied("impersonate grant", "deny-impersonate-grants", probe)

	// A wildcard verb over impersonation resources must also be denied.
	f.mustDeny("wildcard impersonation grant", "deny-impersonate-grants", func() error {
		role := &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "vap-wildcard-", Namespace: "default"},
			Rules: []rbacv1.PolicyRule{
				{Verbs: []string{"*"}, Resources: []string{"serviceaccounts"}, APIGroups: []string{""}},
			},
		}
		return f.admin.Create(f.ctx, role)
	})

	// Positive: a clean Role is still admitted.
	clean := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "vap-clean", Namespace: "default"},
		Rules: []rbacv1.PolicyRule{
			{Verbs: []string{"get", "list"}, Resources: []string{"pods"}, APIGroups: []string{""}},
		},
	}
	if err := f.admin.Create(f.ctx, clean); err != nil {
		t.Fatalf("clean Role should be admitted: %v", err)
	}
}

func TestVAPAllowRoleBindingInLabeledNamespaces(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)
	f.ensureNamespace("vap-labeled", map[string]string{rbacAllowedLabel: "true"})

	// Negative: managed RoleBinding in an unlabeled namespace.
	probe := func() error {
		return f.admin.Create(f.ctx, managedRoleBinding("vap-plain", false))
	}
	f.applyVAPTemplate("allow-rolebinding-in-labeled-namespaces", nil)
	f.waitDenied("managed RoleBinding in unlabeled namespace", "allow-rolebinding-in-labeled-namespaces", probe)

	// Positive: the same RoleBinding in a labeled namespace is admitted.
	if err := f.admin.Create(f.ctx, managedRoleBinding("vap-labeled", false)); err != nil {
		t.Fatalf("managed RoleBinding in labeled namespace should be admitted: %v", err)
	}

	// Skip: non-managed RoleBindings are not affected.
	plain := managedRoleBinding("vap-plain", false)
	plain.Annotations = nil
	plain.GenerateName = "vap-unmanaged-"
	if err := f.admin.Create(f.ctx, plain); err != nil {
		t.Fatalf("unmanaged RoleBinding in unlabeled namespace should be admitted: %v", err)
	}
}

func TestVAPDenyRoleBindingInProtectedNamespaces(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)
	f.ensureNamespace("openshift-vap-test", nil)

	// Negative: managed RoleBinding in kube-system.
	probe := func() error {
		return f.admin.Create(f.ctx, managedRoleBinding("kube-system", false))
	}
	f.applyVAPTemplate("deny-rolebinding-in-protected-namespaces", map[string]string{
		"REPLACE_ME_CONTROLLER_NAMESPACE": "vap-system",
	})
	f.waitDenied("managed RoleBinding in kube-system", "deny-rolebinding-in-protected-namespaces", probe)

	// Negative: openshift- prefixed namespace.
	f.mustDeny("managed RoleBinding in openshift- namespace", "deny-rolebinding-in-protected-namespaces", func() error {
		return f.admin.Create(f.ctx, managedRoleBinding("openshift-vap-test", false))
	})

	// Positive: an ordinary namespace is fine.
	if err := f.admin.Create(f.ctx, managedRoleBinding("vap-plain", false)); err != nil {
		t.Fatalf("managed RoleBinding in ordinary namespace should be admitted: %v", err)
	}
}

func TestVAPRestrictScopedRoleBindingCreation(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	// Negative: anyone other than the scoper SA creating a managed RoleBinding.
	probe := func() error {
		return f.admin.Create(f.ctx, managedRoleBinding("default", true))
	}
	f.applyVAPTemplate("restrict-scoped-rolebinding-creation", map[string]string{
		"REPLACE_ME_NAMESPACE": "vap-system",
		"REPLACE_ME_SA_NAME":   "rbac-scoper",
	})
	f.waitDenied("managed RoleBinding creation by non-scoper", "restrict-scoped-rolebinding-creation", probe)

	// Positive: the scoper SA may create it.
	if err := f.asScoper.Create(f.ctx, managedRoleBinding("default", true)); err != nil {
		t.Fatalf("managed RoleBinding creation by scoper SA should be admitted: %v", err)
	}

	// Skip: unmanaged RoleBindings are not affected.
	plain := managedRoleBinding("default", false)
	plain.Labels = nil
	plain.GenerateName = "vap-unmanaged-"
	if err := f.admin.Create(f.ctx, plain); err != nil {
		t.Fatalf("unmanaged RoleBinding creation should be admitted: %v", err)
	}
}

func TestVAPRestrictScopedRoleBindingMutation(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	// Seed a managed RoleBinding (creation is not gated by this template).
	seed := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "vap-mutation-target",
			Namespace: "default",
			Labels:    map[string]string{managedLabelKey: "true"},
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "some-clusterrole"},
		Subjects: subjectSA("vap-system", "target-operator"),
	}
	if err := f.admin.Create(f.ctx, seed); err != nil {
		t.Fatalf("seeding managed RoleBinding: %v", err)
	}

	// Negative: update by a non-scoper principal.
	probe := func() error {
		fresh := &rbacv1.RoleBinding{}
		if err := f.admin.Get(f.ctx, clientKey(seed), fresh); err != nil {
			return err
		}
		if fresh.Annotations == nil {
			fresh.Annotations = map[string]string{}
		}
		fresh.Annotations["probe"] = "update-attempt"
		return f.admin.Update(f.ctx, fresh)
	}
	f.applyVAPTemplate("restrict-scoped-rolebinding-mutation", map[string]string{
		"REPLACE_ME_NAMESPACE": "vap-system",
		"REPLACE_ME_SA_NAME":   "rbac-scoper",
	})
	f.waitDenied("managed RoleBinding update by non-scoper", "restrict-scoped-rolebinding-mutation", probe)

	// Negative: delete by a non-scoper principal.
	f.mustDeny("managed RoleBinding deletion by non-scoper", "restrict-scoped-rolebinding-mutation", func() error {
		return f.admin.Delete(f.ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: seed.Name, Namespace: seed.Namespace}})
	})

	// Positive: the scoper SA may update and delete.
	fresh := &rbacv1.RoleBinding{}
	if err := f.asScoper.Get(f.ctx, clientKey(seed), fresh); err != nil {
		t.Fatalf("scoper fetching managed RoleBinding: %v", err)
	}
	fresh.Annotations = map[string]string{"mutated": "by-scoper"}
	if err := f.asScoper.Update(f.ctx, fresh); err != nil {
		t.Fatalf("managed RoleBinding update by scoper SA should be admitted: %v", err)
	}
	if err := f.asScoper.Delete(f.ctx, seed); err != nil {
		t.Fatalf("managed RoleBinding deletion by scoper SA should be admitted: %v", err)
	}

	// Skip: unmanaged RoleBindings are not affected.
	plain := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vap-unmanaged-mutation", Namespace: "default"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "some-clusterrole"},
		Subjects:   subjectSA("vap-system", "target-operator"),
	}
	if err := f.admin.Create(f.ctx, plain); err != nil {
		t.Fatalf("seeding unmanaged RoleBinding: %v", err)
	}
	if err := f.admin.Get(f.ctx, clientKey(plain), plain); err != nil {
		t.Fatalf("fetching unmanaged RoleBinding: %v", err)
	}
	plain.Annotations = map[string]string{"mutated": "by-admin"}
	if err := f.admin.Update(f.ctx, plain); err != nil {
		t.Fatalf("unmanaged RoleBinding update should be admitted: %v", err)
	}
	if err := f.admin.Delete(f.ctx, plain); err != nil {
		t.Fatalf("unmanaged RoleBinding deletion should be admitted: %v", err)
	}
}

func TestVAPRestrictScopedRoleBindingSubjects(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	// Negative: managed RoleBinding referencing a foreign ServiceAccount.
	probe := func() error {
		rb := managedRoleBinding("default", true)
		rb.Subjects = subjectSA("other-ns", "other-operator")
		return f.admin.Create(f.ctx, rb)
	}
	f.applyVAPTemplate("restrict-scoped-rolebinding-subjects", map[string]string{
		"REPLACE_ME_SUBJECT_NAMESPACE": "vap-system",
		"REPLACE_ME_SUBJECT_SA_NAME":   "target-operator",
	})
	f.waitDenied("foreign SA subject", "restrict-scoped-rolebinding-subjects", probe)

	// Negative: a User subject.
	f.mustDeny("User subject", "restrict-scoped-rolebinding-subjects", func() error {
		rb := managedRoleBinding("default", true)
		rb.Subjects = subjectUser()
		return f.admin.Create(f.ctx, rb)
	})

	// Positive: the expected target SA is admitted.
	rb := managedRoleBinding("default", true)
	rb.Subjects = subjectSA("vap-system", "target-operator")
	if err := f.admin.Create(f.ctx, rb); err != nil {
		t.Fatalf("managed RoleBinding with correct subject should be admitted: %v", err)
	}
}

func TestVAPProtectStaticClusterRole(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	if err := f.admin.Create(f.ctx, plainClusterRole(vapProtectedClusterRole)); err != nil {
		t.Fatalf("seeding protected ClusterRole (creation is not gated): %v", err)
	}

	// Negative: update by anyone but the admin SA.
	probe := func() error {
		fresh := &rbacv1.ClusterRole{}
		if err := f.asOther.Get(f.ctx, clientKey(plainClusterRole(vapProtectedClusterRole)), fresh); err != nil {
			return err
		}
		fresh.Rules = append(fresh.Rules, rbacv1.PolicyRule{Verbs: []string{"list"}, Resources: []string{"secrets"}, APIGroups: []string{""}})
		return f.asOther.Update(f.ctx, fresh)
	}
	f.applyVAPTemplate("protect-static-clusterrole", map[string]string{
		"REPLACE_ME_CLUSTERROLE_NAME": vapProtectedClusterRole,
		"REPLACE_ME_ADMIN_SA":         vapAdminUser,
	})
	f.waitDenied("protected ClusterRole update by non-admin", "protect-static-clusterrole", probe)

	// Negative: delete by anyone but the admin SA.
	f.mustDeny("protected ClusterRole deletion by non-admin", "protect-static-clusterrole", func() error {
		return f.asOther.Delete(f.ctx, plainClusterRole(vapProtectedClusterRole))
	})

	// Positive: the admin SA may update and delete.
	fresh := &rbacv1.ClusterRole{}
	if err := f.asAdminSA.Get(f.ctx, clientKey(plainClusterRole(vapProtectedClusterRole)), fresh); err != nil {
		t.Fatalf("admin SA fetching protected ClusterRole: %v", err)
	}
	fresh.Annotations = map[string]string{"updated": "by-admin"}
	if err := f.asAdminSA.Update(f.ctx, fresh); err != nil {
		t.Fatalf("protected ClusterRole update by admin SA should be admitted: %v", err)
	}
	if err := f.asAdminSA.Delete(f.ctx, fresh); err != nil {
		t.Fatalf("protected ClusterRole deletion by admin SA should be admitted: %v", err)
	}

	// Skip: other ClusterRoles are not affected.
	other := plainClusterRole("vap-unprotected-role")
	if err := f.admin.Create(f.ctx, other); err != nil {
		t.Fatalf("seeding unprotected ClusterRole: %v", err)
	}
	if err := f.asOther.Get(f.ctx, clientKey(other), other); err != nil {
		t.Fatalf("fetching unprotected ClusterRole: %v", err)
	}
	other.Annotations = map[string]string{"updated": "by-attacker"}
	if err := f.asOther.Update(f.ctx, other); err != nil {
		t.Fatalf("unprotected ClusterRole update should be admitted: %v", err)
	}
}

func TestVAPDenyAggregatedStaticClusterRole(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	if err := f.admin.Create(f.ctx, plainClusterRole(vapProtectedClusterRole)); err != nil {
		t.Fatalf("seeding protected ClusterRole: %v", err)
	}

	// Negative: adding an aggregationRule to the protected role.
	probe := func() error {
		fresh := &rbacv1.ClusterRole{}
		if err := f.admin.Get(f.ctx, clientKey(plainClusterRole(vapProtectedClusterRole)), fresh); err != nil {
			return err
		}
		fresh.AggregationRule = &rbacv1.AggregationRule{
			ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"rbac.example.com/aggregate": "inject"}}},
		}
		return f.admin.Update(f.ctx, fresh)
	}
	f.applyVAPTemplate("deny-aggregated-static-clusterrole", map[string]string{
		"REPLACE_ME_CLUSTERROLE_NAME": vapProtectedClusterRole,
	})
	f.waitDenied("aggregationRule injection", "deny-aggregated-static-clusterrole", probe)

	// Positive: a plain update is admitted. The first attempt before policy
	// activation may have injected an aggregationRule into the stored role
	// (admission is asynchronous), so strip it as part of the update; an
	// update without an aggregationRule must be allowed either way.
	fresh := &rbacv1.ClusterRole{}
	if err := f.admin.Get(f.ctx, clientKey(plainClusterRole(vapProtectedClusterRole)), fresh); err != nil {
		t.Fatalf("fetching protected ClusterRole: %v", err)
	}
	fresh.AggregationRule = nil
	fresh.Rules = append(fresh.Rules, rbacv1.PolicyRule{Verbs: []string{"watch"}, Resources: []string{"pods"}, APIGroups: []string{""}})
	if err := f.admin.Update(f.ctx, fresh); err != nil {
		t.Fatalf("plain update to protected ClusterRole should be admitted: %v", err)
	}

	// Skip: aggregation on an unprotected role is out of scope.
	other := plainClusterRole("vap-aggregation-allowed")
	if err := f.admin.Create(f.ctx, other); err != nil {
		t.Fatalf("seeding unprotected ClusterRole: %v", err)
	}
	if err := f.admin.Get(f.ctx, clientKey(other), other); err != nil {
		t.Fatalf("fetching unprotected ClusterRole: %v", err)
	}
	other.AggregationRule = &rbacv1.AggregationRule{
		ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: map[string]string{"rbac.example.com/aggregate": "ok"}}},
	}
	if err := f.admin.Update(f.ctx, other); err != nil {
		t.Fatalf("aggregation on unprotected ClusterRole is out of policy scope: %v", err)
	}
}

func TestVAPProtectScoperConfig(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: vapConfigMapName, Namespace: "vap-system"}}
	if err := f.admin.Create(f.ctx, cm); err != nil {
		t.Fatalf("seeding protected ConfigMap (creation is not gated): %v", err)
	}

	// Negative: update by anyone but the admin SA.
	probe := func() error {
		fresh := &corev1.ConfigMap{}
		if err := f.asOther.Get(f.ctx, clientKey(cm), fresh); err != nil {
			return err
		}
		if fresh.Data == nil {
			fresh.Data = map[string]string{}
		}
		fresh.Data["probe"] = "tamper"
		return f.asOther.Update(f.ctx, fresh)
	}
	f.applyVAPTemplate("protect-scoper-config", map[string]string{
		"REPLACE_ME_CONFIGMAP_NAME": vapConfigMapName,
		"REPLACE_ME_NAMESPACE":      "vap-system",
		"REPLACE_ME_ADMIN_SA":       vapAdminUser,
	})
	f.waitDenied("protected ConfigMap update by non-admin", "protect-scoper-config", probe)

	// Negative: delete by anyone but the admin SA.
	f.mustDeny("protected ConfigMap deletion by non-admin", "protect-scoper-config", func() error {
		return f.asOther.Delete(f.ctx, cm)
	})

	// Positive: the admin SA may update and delete.
	fresh := &corev1.ConfigMap{}
	if err := f.asAdminSA.Get(f.ctx, clientKey(cm), fresh); err != nil {
		t.Fatalf("admin SA fetching protected ConfigMap: %v", err)
	}
	fresh.Data = map[string]string{"config.yaml": "updated-by-admin"}
	if err := f.asAdminSA.Update(f.ctx, fresh); err != nil {
		t.Fatalf("protected ConfigMap update by admin SA should be admitted: %v", err)
	}
	if err := f.asAdminSA.Delete(f.ctx, fresh); err != nil {
		t.Fatalf("protected ConfigMap deletion by admin SA should be admitted: %v", err)
	}

	// Skip: other ConfigMaps are not affected.
	other := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "vap-other-config", Namespace: "vap-system"}}
	if err := f.admin.Create(f.ctx, other); err != nil {
		t.Fatalf("seeding unprotected ConfigMap: %v", err)
	}
	if err := f.asOther.Get(f.ctx, clientKey(other), other); err != nil {
		t.Fatalf("fetching unprotected ConfigMap: %v", err)
	}
	other.Data = map[string]string{"probe": "tamper"}
	if err := f.asOther.Update(f.ctx, other); err != nil {
		t.Fatalf("unprotected ConfigMap update should be admitted: %v", err)
	}
}

func TestVAPProtectRbacAllowedLabel(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	// Negative: non-admin creating a namespace with the label.
	probe := func() error {
		return f.asOther.Create(f.ctx, namespaceProbe(map[string]string{rbacAllowedLabel: "true"}))
	}
	f.applyVAPTemplate("protect-rbac-allowed-label", map[string]string{
		"REPLACE_ME_ADMIN_SA": vapAdminUser,
	})
	f.waitDenied("label on namespace creation", "protect-rbac-allowed-label", probe)

	// Positive: the admin SA may create labeled namespaces; anyone may
	// create unlabeled ones.
	if err := f.asAdminSA.Create(f.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: vapLabeledNSKey.Name, Labels: map[string]string{rbacAllowedLabel: "true"},
	}}); err != nil {
		t.Fatalf("admin creating labeled namespace: %v", err)
	}
	if err := f.asOther.Create(f.ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: vapPlainNSKey.Name}}); err != nil {
		t.Fatalf("attacker creating unlabeled namespace: %v", err)
	}

	f.mustDeny("label addition by non-admin", "protect-rbac-allowed-label", func() error {
		ns := &corev1.Namespace{}
		if err := f.asOther.Get(f.ctx, vapPlainNSKey, ns); err != nil {
			return err
		}
		ns.Labels = map[string]string{rbacAllowedLabel: "true"}
		return f.asOther.Update(f.ctx, ns)
	})
	f.mustDeny("label value change by non-admin", "protect-rbac-allowed-label", func() error {
		ns := &corev1.Namespace{}
		if err := f.asOther.Get(f.ctx, vapLabeledNSKey, ns); err != nil {
			return err
		}
		ns.Labels[rbacAllowedLabel] = "false"
		return f.asOther.Update(f.ctx, ns)
	})
	f.mustDeny("label removal by non-admin", "protect-rbac-allowed-label", func() error {
		ns := &corev1.Namespace{}
		if err := f.asOther.Get(f.ctx, vapLabeledNSKey, ns); err != nil {
			return err
		}
		delete(ns.Labels, rbacAllowedLabel)
		return f.asOther.Update(f.ctx, ns)
	})

	// Positive: the admin SA may set the label.
	ns := &corev1.Namespace{}
	if err := f.asAdminSA.Get(f.ctx, vapPlainNSKey, ns); err != nil {
		t.Fatalf("admin fetching namespace: %v", err)
	}
	ns.Labels = map[string]string{rbacAllowedLabel: "true"}
	if err := f.asAdminSA.Update(f.ctx, ns); err != nil {
		t.Fatalf("label addition by admin SA should be admitted: %v", err)
	}

	// Skip: non-admin updates that leave the label alone are not affected.
	ns2 := &corev1.Namespace{}
	if err := f.asOther.Get(f.ctx, vapPlainNSKey, ns2); err != nil {
		t.Fatalf("attacker fetching namespace: %v", err)
	}
	if ns2.Labels == nil {
		ns2.Labels = map[string]string{}
	}
	ns2.Labels["unrelated"] = "change"
	if err := f.asOther.Update(f.ctx, ns2); err != nil {
		t.Fatalf("unrelated label change by non-admin should be admitted: %v", err)
	}
}

func TestVAPProtectVapEnforcementLabels(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	// Negative: non-admin creating a namespace with the protected label.
	probe := func() error {
		return f.asOther.Create(f.ctx, namespaceProbe(map[string]string{vapLabelKey: "protected"}))
	}
	f.applyVAPTemplate("protect-vap-enforcement-labels", map[string]string{
		"REPLACE_ME_LABEL_KEY": vapLabelKey,
		"REPLACE_ME_ADMIN_SA":  vapAdminUser,
	})
	f.waitDenied("enforcement label on creation", "protect-vap-enforcement-labels", probe)

	// Positive: the admin SA may create namespaces with the label.
	if err := f.asAdminSA.Create(f.ctx, namespaceProbe(map[string]string{vapLabelKey: "protected"})); err != nil {
		t.Fatalf("admin creating namespace with enforcement label: %v", err)
	}

	// Skip: namespaces without the protected label are not affected.
	if err := f.asOther.Create(f.ctx, namespaceProbe(nil)); err != nil {
		t.Fatalf("namespace without the protected label should be admitted: %v", err)
	}
}

func TestVAPRestrictEphemeralContainers(t *testing.T) {
	t.Parallel()
	f := newVAPFixture(t.Context(), t)

	// Seed two pods: one running the protected SA, one not.
	protectedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "vap-protected-pod", Namespace: "default"},
		Spec: corev1.PodSpec{
			ServiceAccountName: "target-operator",
			Containers:         []corev1.Container{{Name: "app", Image: "registry.k8s.io/busybox:1.36"}},
		},
	}
	if err := f.admin.Create(f.ctx, protectedPod); err != nil {
		t.Fatalf("seeding protected pod: %v", err)
	}
	otherPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "vap-unprotected-pod", Namespace: "default"},
		Spec: corev1.PodSpec{
			ServiceAccountName: "other-sa",
			Containers:         []corev1.Container{{Name: "app", Image: "registry.k8s.io/busybox:1.36"}},
		},
	}
	if err := f.admin.Create(f.ctx, otherPod); err != nil {
		t.Fatalf("seeding unprotected pod: %v", err)
	}

	withDebugger := func(pod *corev1.Pod) *corev1.Pod {
		pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name:  "debugger",
				Image: "registry.k8s.io/busybox:1.36",
			},
		}}
		return pod
	}

	// Negative: debugger attached to the protected pod by anyone but the
	// admin SA.
	podKey := clientKey(protectedPod)
	probe := func() error {
		pod := &corev1.Pod{}
		if err := f.asOther.Get(f.ctx, podKey, pod); err != nil {
			return err
		}
		return f.asOther.SubResource("ephemeralcontainers").Update(f.ctx, withDebugger(pod))
	}
	f.applyVAPTemplate("restrict-ephemeral-containers-on-protected-pods", map[string]string{
		"REPLACE_ME_PROTECTED_SA": "target-operator",
		"REPLACE_ME_ADMIN_SA":     vapAdminUser,
	})
	f.waitDenied("ephemeral container on protected pod", "restrict-ephemeral-containers-on-protected-pods", probe)

	// Positive: the admin SA may attach a debugger.
	fresh := &corev1.Pod{}
	if err := f.asAdminSA.Get(f.ctx, podKey, fresh); err != nil {
		t.Fatalf("admin SA fetching protected pod: %v", err)
	}
	if err := f.asAdminSA.SubResource("ephemeralcontainers").Update(f.ctx, withDebugger(fresh)); err != nil {
		t.Fatalf("ephemeral container by admin SA should be admitted: %v", err)
	}

	// Skip: pods without the protected SA are not affected.
	other := &corev1.Pod{}
	if err := f.asOther.Get(f.ctx, clientKey(otherPod), other); err != nil {
		t.Fatalf("attacker fetching unprotected pod: %v", err)
	}
	if err := f.asOther.SubResource("ephemeralcontainers").Update(f.ctx, withDebugger(other)); err != nil {
		t.Fatalf("ephemeral container on unprotected pod should be admitted: %v", err)
	}
}

// namespaceProbe builds a GenerateName'd namespace for repeatable admission
// probes: every attempt is a fresh object, so an admission success (policy
// inactive) and an AlreadyExists error (probe residue) cannot be confused.
func namespaceProbe(labels map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "vap-ns-probe-", Labels: labels}}
}

var (
	vapLabeledNSKey = clientKey(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "vap-label-admin"}})
	vapPlainNSKey   = clientKey(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "vap-label-attacker-plain"}})
)
