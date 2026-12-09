package scoper

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/recorder"
)

func Setup(mgr ctrl.Manager, cfg Config) error {
	logger := log.Log.WithName("scoper-setup")

	if len(cfg.Targets) == 0 {
		return fmt.Errorf("no scoping targets configured")
	}

	denyList := cfg.DenyList
	if len(denyList.Namespaces) == 0 && len(denyList.Prefixes) == 0 {
		denyList = DefaultDenyList(cfg.ControllerNamespace)
	}

	recorder := mgr.GetEventRecorder("rbac-scoper")

	if cfg.MissingCRDPolicy != "" &&
		cfg.MissingCRDPolicy != MissingCRDFail && cfg.MissingCRDPolicy != MissingCRDDefer {
		return fmt.Errorf("invalid Config.MissingCRDPolicy %q (must be %q or %q)",
			cfg.MissingCRDPolicy, MissingCRDFail, MissingCRDDefer)
	}

	// Prevalidate every target before registering anything, so an invalid
	// target cannot leave earlier controllers already registered with the
	// manager (Setup is otherwise not transactional).
	for i, target := range cfg.Targets {
		if err := validateTarget(target); err != nil {
			return fmt.Errorf("invalid target %d: %w", i, err)
		}
		if target.NamespaceSelector != nil {
			if _, err := metav1.LabelSelectorAsSelector(target.NamespaceSelector); err != nil {
				return fmt.Errorf("invalid namespace selector for target %d: %w", i, err)
			}
		}
	}

	for i, target := range cfg.Targets {
		if err := ValidateClusterRole(context.Background(), mgr.GetAPIReader(), target.ClusterRoleName); err != nil {
			logger.Error(err, "ClusterRole validation failed at startup, will retry at reconcile time",
				"clusterRole", target.ClusterRoleName)
		}

		policy := resolveMissingCRDPolicy(cfg.MissingCRDPolicy, target.MissingCRDPolicy)

		available, err := checkCRDAvailable(mgr.GetRESTMapper(), target.WatchGVK)
		if err != nil {
			// Discovery itself failed. Under the fail policy this is a
			// startup error; under defer the runnable will keep retrying and
			// logging the underlying cause.
			if policy == MissingCRDFail {
				return fmt.Errorf("target %d: discovery check for %s failed: %w", i, target.WatchGVK.String(), err)
			}
			available = false
		}

		if !available {
			switch policy {
			case MissingCRDFail:
				return fmt.Errorf("target %d: CRD %s is not installed on the API server "+
					"(install the CRD or set MissingCRDPolicy to %q)", i, target.WatchGVK.String(), MissingCRDDefer)
			case MissingCRDDefer:
				gvk := target.WatchGVK
				idx := i
				def := &deferredRegistration{
					gvk: gvk,
					register: func() error {
						if err := buildTargetController(mgr, cfg, denyList, recorder, idx); err != nil {
							return fmt.Errorf("registering deferred controller for target %d: %w", idx, err)
						}
						return nil
					},
					available: func() (bool, error) {
						return checkCRDAvailable(mgr.GetRESTMapper(), gvk)
					},
					initialBackoff: time.Second,
					maxBackoff:     time.Minute,
				}
				if err := mgr.Add(def); err != nil {
					return fmt.Errorf("adding deferred registration for target %d: %w", i, err)
				}
				continue
			default:
				// Unreachable: config- and target-level policies are validated
				// above, but fail closed rather than silently skipping.
				return fmt.Errorf("target %d: invalid CRD policy %q", i, policy)
			}
		}

		if err := buildTargetController(mgr, cfg, denyList, recorder, i); err != nil {
			return fmt.Errorf("building controller for target %d: %w", i, err)
		}

		logger.Info("registered scoping controller",
			"gvk", target.WatchGVK.String(),
			"targetSA", targetSALogValue(target),
			"clusterRole", target.ClusterRoleName)
	}

	cleanupInterval := 5 * time.Minute
	if cfg.CleanupInterval.Duration > 0 {
		cleanupInterval = cfg.CleanupInterval.Duration
	}
	cleanupTargets := filterCleanupTargets(cfg.Targets)
	if len(cleanupTargets) > 0 {
		cleanup := &CleanupReconciler{
			Client:   mgr.GetClient(),
			Targets:  cleanupTargets,
			DenyList: denyList,
			Interval: cleanupInterval,
		}
		if err := mgr.Add(cleanup); err != nil {
			return fmt.Errorf("adding cleanup reconciler: %w", err)
		}
	}

	return nil
}

// buildTargetController creates the scoping controller for one target (and
// its label trigger controller, if configured). It is called from Setup for
// targets whose CRD is available and from the deferred registration runnable
// once a missing CRD appears; controller-runtime supports both, adding
// controllers to an already-started manager is allowed.
func buildTargetController(mgr ctrl.Manager, cfg Config, denyList DenyListConfig, recorder recorder.EventRecorder, i int) error {
	target := cfg.Targets[i]

	rec, err := NewScopingReconciler(mgr.GetClient(), target, denyList, recorder)
	if err != nil {
		return fmt.Errorf("creating reconciler for target %d: %w", i, err)
	}
	// ClusterRole validation must use a direct read: the cached client would
	// start a ClusterRole informer, which requires cluster-scope list/watch
	// the scoper's minimal RBAC (get+bind on named roles) deliberately
	// does not include.
	rec.APIReader = mgr.GetAPIReader()

	watchObj := &unstructured.Unstructured{}
	watchObj.SetGroupVersionKind(target.WatchGVK)

	builder := ctrl.NewControllerManagedBy(mgr).
		Named(fmt.Sprintf("scoper-%d-%s", i, target.ManagedRoleBindingName)).
		For(watchObj).
		// MatchEveryOwner: the scoper sets plain owner references (not
		// controller-owner references) on managed RoleBindings, because
		// SetControllerReference would set blockOwnerDeletion, which
		// OpenShift's OwnerReferencesPermissionEnforcement rejects without
		// extra RBAC. The default Owns filter (OnlyControllerOwner) would
		// silently drop RoleBinding events and leave drift uncorrected.
		Owns(&rbacv1.RoleBinding{}, builder.MatchEveryOwner)

	if target.NamespaceSelector != nil {
		builder = builder.Watches(
			&corev1.Namespace{},
			handler.EnqueueRequestsFromMapFunc(namespaceToRequests(mgr.GetClient(), target)),
		)
	}

	if err := builder.Complete(rec); err != nil {
		return fmt.Errorf("building controller for target %d: %w", i, err)
	}

	logger := log.Log.WithName("scoper-setup")
	logger.Info("registered scoping controller",
		"gvk", target.WatchGVK.String(),
		"targetSA", targetSALogValue(target),
		"clusterRole", target.ClusterRoleName)

	// Register label trigger controller if NamespaceLabelTrigger is configured
	if target.NamespaceLabelTrigger != nil {
		labelTriggerRec, err := NewLabelTriggerReconciler(mgr.GetClient(), target, denyList)
		if err != nil {
			return fmt.Errorf("creating label trigger reconciler for target %d: %w", i, err)
		}
		labelTriggerRec.APIReader = mgr.GetAPIReader()

		labelTriggerBuilder := ctrl.NewControllerManagedBy(mgr).
			Named(fmt.Sprintf("label-trigger-%d-%s", i, target.ManagedRoleBindingName)).
			For(&corev1.Namespace{})

		if err := labelTriggerBuilder.Complete(labelTriggerRec); err != nil {
			return fmt.Errorf("building label trigger controller for target %d: %w", i, err)
		}

		logger.Info("registered label trigger controller",
			"targetSA", targetSALogValue(target),
			"clusterRole", target.ClusterRoleName)
	}
	return nil
}

// resolveMissingCRDPolicy returns the effective policy for a target: the
// target's own policy if set, otherwise the config-level policy, otherwise
// the library default (fail). The result is never empty.
func resolveMissingCRDPolicy(cfgPolicy, targetPolicy MissingCRDPolicy) MissingCRDPolicy {
	if targetPolicy != "" {
		return targetPolicy
	}
	if cfgPolicy != "" {
		return cfgPolicy
	}
	return MissingCRDFail
}

func validateTarget(t ScopingTarget) error {
	if t.WatchGVK.Kind == "" {
		return fmt.Errorf("WatchGVK.Kind is required")
	}
	if t.MissingCRDPolicy != "" &&
		t.MissingCRDPolicy != MissingCRDFail && t.MissingCRDPolicy != MissingCRDDefer {
		return fmt.Errorf("MissingCRDPolicy must be %q or %q, got %q",
			MissingCRDFail, MissingCRDDefer, t.MissingCRDPolicy)
	}
	if t.ClusterRoleName == "" {
		return fmt.Errorf("ClusterRoleName is required")
	}
	if t.ManagedRoleBindingName == "" && t.ManagedRoleBindingNameFunc == nil {
		return fmt.Errorf("ManagedRoleBindingName or ManagedRoleBindingNameFunc is required")
	}

	// Exactly one SA resolution strategy must be set.
	saOptions := 0
	if t.TargetSA.Name != "" {
		saOptions++
	}
	if t.TargetSASource != nil {
		saOptions++
	}
	if t.TargetSAFunc != nil {
		saOptions++
	}
	if saOptions == 0 {
		return fmt.Errorf("one of TargetSA, TargetSASource, or TargetSAFunc is required")
	}
	if saOptions > 1 {
		return fmt.Errorf("only one of TargetSA, TargetSASource, or TargetSAFunc may be set")
	}

	if t.TargetSA.Name != "" && t.TargetSA.Namespace == "" {
		return fmt.Errorf("TargetSA.Namespace is required when TargetSA is set")
	}

	if t.TargetSASource != nil {
		if t.TargetSASource.NameFieldPath == "" {
			return fmt.Errorf("TargetSASource.NameFieldPath is required")
		}
		for _, fp := range []string{t.TargetSASource.NameFieldPath, t.TargetSASource.NamespaceFieldPath} {
			if fp == "" {
				continue
			}
			normalized := strings.TrimPrefix(fp, ".")
			if !strings.HasPrefix(normalized, "spec.") {
				return fmt.Errorf("TargetSASource field paths must start with \".spec.\" to prevent reading user-controlled fields, got %q", fp)
			}
		}
	}

	if t.TargetNamespaceSource != nil {
		fp := t.TargetNamespaceSource.FieldPath
		normalized := strings.TrimPrefix(fp, ".")
		if !strings.HasPrefix(normalized, "spec.") {
			return fmt.Errorf("TargetNamespaceSource.FieldPath must start with \".spec.\" to prevent reading user-controlled fields, got %q", fp)
		}
	}
	if t.WebhookProvisioning && t.TargetNamespaceSource != nil {
		return fmt.Errorf("WebhookProvisioning cannot be used with TargetNamespaceSource (webhook is same-namespace only)")
	}
	if t.NamespaceLabelTrigger != nil && t.TargetNamespaceSource != nil {
		return fmt.Errorf("NamespaceLabelTrigger cannot be used with TargetNamespaceSource (label trigger is same-namespace only)")
	}
	if t.NamespaceLabelTrigger != nil && (t.TargetSASource != nil || t.TargetSAFunc != nil) {
		return fmt.Errorf("NamespaceLabelTrigger cannot be used with TargetSASource or TargetSAFunc (label trigger fires from Namespace events, not CR events — SA cannot be resolved without a CR)")
	}
	if t.WebhookProvisioning && (t.TargetSASource != nil || t.TargetSAFunc != nil) {
		return fmt.Errorf("WebhookProvisioning cannot be used with TargetSASource or TargetSAFunc (webhook fires before CR exists — SA cannot be resolved without a CR)")
	}
	return nil
}

func filterCleanupTargets(targets []ScopingTarget) []ScopingTarget {
	var result []ScopingTarget
	for _, t := range targets {
		if t.TargetNamespaceSource != nil || t.WebhookProvisioning {
			result = append(result, t)
		}
	}
	return result
}

func namespaceToRequests(c client.Client, target ScopingTarget) handler.MapFunc {
	return func(ctx context.Context, obj client.Object) []ctrl.Request {
		crList := &unstructured.UnstructuredList{}
		listGVK := target.WatchGVK.GroupVersion().WithKind(target.WatchGVK.Kind + "List")
		crList.SetGroupVersionKind(listGVK)
		if err := c.List(ctx, crList); err != nil {
			return nil
		}

		var requests []ctrl.Request
		for _, cr := range crList.Items {
			requests = append(requests, ctrl.Request{
				NamespacedName: client.ObjectKeyFromObject(&cr),
			})
		}
		return requests
	}
}

// checkCRDAvailable reports whether the API server knows the given GVK.
// It distinguishes a genuinely absent CRD (false, nil) from a discovery
// failure such as an auth, TLS, or API server outage (false, err): the
// dynamic RESTMapper reloads discovery on a mapping miss, so a no-match
// result means the kind is really not installed.
func checkCRDAvailable(mapper meta.RESTMapper, gvk schema.GroupVersionKind) (bool, error) {
	_, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
	if err == nil {
		return true, nil
	}
	if meta.IsNoMatchError(err) {
		// NoKindMatchError (kind absent), or a discovery failure whose
		// sub-errors are all NotFound, which apiutil unwraps to
		// NoResourceMatchError for exactly this check.
		return false, nil
	}
	return false, fmt.Errorf("querying RESTMapper for %s: %w", gvk.String(), err)
}

// targetSALogValue returns a human-readable SA descriptor for logging. For
// static TargetSA targets it returns "namespace/name"; for dynamic options it
// returns a descriptive placeholder.
func targetSALogValue(t ScopingTarget) string {
	if t.TargetSA.Name != "" {
		return fmt.Sprintf("%s/%s", t.TargetSA.Namespace, t.TargetSA.Name)
	}
	if t.TargetSASource != nil {
		return fmt.Sprintf("<field:%s>", t.TargetSASource.NameFieldPath)
	}
	return "<func>"
}
