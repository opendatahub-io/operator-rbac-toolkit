// Command example-dashboard-operator is the reference consumer of the
// Operator RBAC Toolkit. It embeds both the graceful degradation library
// (pkg/graceful) and the scoping controller (pkg/scoper) in one process,
// which is the "Option A: embedded" integration from the docs.
//
// The operator's ServiceAccount holds NO secret permissions. When a Dashboard
// CR is created in a labeled namespace, the embedded scoper creates a
// RoleBinding that grants the static example-dashboard-viewer ClusterRole in
// that namespace only, and the reconciler starts succeeding.
package main

import (
	"os"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/graceful"
	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/scoper"
)

const (
	operatorNamespace = "dashboard-operator-system"
	operatorSAName    = "dashboard-operator"

	// The static ClusterRole the scoper binds. It carries the only secret
	// access in the whole example, and the operator's SA has no permissions
	// on secrets of its own.
	scopedClusterRole   = "example-dashboard-viewer"
	scopedRoleBinding   = "dashboard-operator-scoped"
	namespaceLabelKey   = "examples.rbac-toolkit.io/scoped"
	namespaceLabelValue = "true"
)

func main() {
	ctrl.SetLogger(zap.New(zap.UseDevMode(false)))
	setupLog := ctrl.Log.WithName("setup")

	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(rbacv1.AddToScheme(scheme))
	utilruntime.Must(addToScheme(scheme))

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: ":8080"},
		HealthProbeBindAddress: ":8081",
	})
	if err != nil {
		setupLog.Error(err, "unable to create manager")
		os.Exit(1)
	}

	// A client-go recorder constructed directly, since the manager's
	// GetEventRecorderFor is deprecated and the graceful library's public
	// API takes the classic recorder. Structured logging keeps the example
	// dependency-free; wire a sink here to post real events.
	broadcaster := record.NewBroadcaster()
	broadcaster.StartStructuredLogging(0)
	recorder := broadcaster.NewRecorder(scheme, corev1.EventSource{Component: "dashboard-operator"})

	handler := graceful.NewHandler(recorder,
		graceful.WithManagedRoleBindingName(scopedRoleBinding),
		graceful.WithDirectReader(mgr.GetAPIReader()),
	)

	if err := (&DashboardReconciler{
		Client:    mgr.GetClient(),
		Scheme:    mgr.GetScheme(),
		APIReader: mgr.GetAPIReader(),
		Handler:   handler,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller")
		os.Exit(1)
	}

	// The embedded scoping controller. Same process, same ServiceAccount:
	// that is the documented embedded-mode tradeoff, acceptable here because
	// the example operator is not otherwise privileged. The SA needs bind on
	// the static ClusterRole and full RoleBinding verbs; it never needs
	// escalate, and it never holds secret permissions directly.
	scoperCfg := scoper.Config{
		ControllerNamespace: operatorNamespace,
		Targets: []scoper.ScopingTarget{
			{
				WatchGVK:               dashboardGVK,
				ClusterRoleName:        scopedClusterRole,
				ManagedRoleBindingName: scopedRoleBinding,
				TargetSA:               types.NamespacedName{Namespace: operatorNamespace, Name: operatorSAName},
				NamespaceSelector:      namespaceSelector(),
			},
		},
	}
	if err := scoper.Setup(mgr, scoperCfg); err != nil {
		setupLog.Error(err, "unable to set up scoping controller")
		os.Exit(1)
	}

	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to register healthz check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to register readyz check")
		os.Exit(1)
	}

	setupLog.Info("starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "manager exited")
		os.Exit(1)
	}
}

// namespaceSelector restricts RoleBinding creation to namespaces an
// administrator has explicitly labeled.
func namespaceSelector() *metav1.LabelSelector {
	return &metav1.LabelSelector{
		MatchLabels: map[string]string{namespaceLabelKey: namespaceLabelValue},
	}
}
