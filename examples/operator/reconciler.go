package main

import (
	"context"
	"fmt"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/util/retry"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/graceful"
)

// DashboardReconciler is deliberately boring: it lists secrets in the CR
// namespace (a permission the operator does NOT hold by default) and writes
// the observed count into an owned ConfigMap. Everything interesting happens
// in the RBAC lifecycle around that list call.
type DashboardReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// APIReader is an uncached reader for the permission-gated secret list.
	// The cached client would start a cluster-scope Secret informer, which
	// requires list/watch on secrets cluster-wide: exactly the permission
	// this operator deliberately does not have. The scoped grant is
	// namespaced, so the direct read succeeds once the scoper creates the
	// RoleBinding.
	APIReader client.Reader
	Handler   *graceful.Handler
}

func (r *DashboardReconciler) Reconcile(ctx context.Context, req reconcile.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	dash := &Dashboard{}
	if err := r.Get(ctx, req.NamespacedName, dash); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	// The permission-sensitive operation, wrapped for graceful degradation.
	// Before the scoper creates the RoleBinding in this namespace, this
	// returns a Forbidden error; Do sets PermissionGranted=False and Degraded
	// on the CR status, emits an event, and requeues with backoff instead of
	// hot-looping on the denial.
	secrets := &corev1.SecretList{}
	result, err := r.Handler.Do(ctx, r.Client, dash, func() error {
		return r.APIReader.List(ctx, secrets, client.InNamespace(dash.Namespace))
	})
	if err != nil {
		return result, err
	}
	if result.RequeueAfter > 0 {
		// Permission denied; status is set, retry with backoff.
		return result, nil
	}

	// Permission granted. Write the observable output.
	cmName := dash.Spec.ConfigMapName
	if cmName == "" {
		cmName = "dashboard-" + dash.Name
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      cmName,
			Namespace: dash.Namespace,
		},
	}
	op, err := controllerutil.CreateOrUpdate(ctx, r.Client, cm, func() error {
		if err := controllerutil.SetControllerReference(dash, cm, r.Scheme); err != nil {
			return err
		}
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data["secrets"] = strconv.Itoa(len(secrets.Items))
		return nil
	})
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("reconciling output ConfigMap: %w", err)
	}
	if op == controllerutil.OperationResultCreated {
		logger.Info("created output ConfigMap", "name", cm.Name, "namespace", cm.Namespace)
	}

	// Status write. Refetch through the uncached reader: the cached copy
	// may not have caught up with the status graceful just persisted, and
	// writing from it would clobber those conditions. RetryOnConflict covers
	// concurrent writers between the read and the update.
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh := &Dashboard{}
		if err := r.APIReader.Get(ctx, req.NamespacedName, fresh); err != nil {
			return err
		}
		// Evaluate before SetStatusCondition adds it, otherwise the
		// existence check always passes.
		readyAbsent := meta.FindStatusCondition(fresh.Status.Conditions, "Ready") == nil
		changed := fresh.Status.ObservedSecrets != len(secrets.Items)
		fresh.Status.ObservedSecrets = len(secrets.Items)
		meta.SetStatusCondition(&fresh.Status.Conditions, metav1.Condition{
			Type:               "Ready",
			Status:             metav1.ConditionTrue,
			Reason:             "ReconcileSucceeded",
			Message:            fmt.Sprintf("observed %d secrets", len(secrets.Items)),
			ObservedGeneration: fresh.Generation,
		})
		if !changed && !readyAbsent {
			return nil
		}
		return r.Status().Update(ctx, fresh)
	})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

func (r *DashboardReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("dashboard").
		For(&Dashboard{}).
		Owns(&corev1.ConfigMap{}).
		Complete(r)
}

var _ reconcile.Reconciler = (*DashboardReconciler)(nil)
