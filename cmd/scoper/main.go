package main

import (
	"fmt"
	"os"
	"time"

	pflag "github.com/spf13/pflag"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/scoper"
)

// version is set at release build time via
// -ldflags "-X main.version=<tag>"; it stays "dev" in local builds.
var version = "dev"

// fileConfig is the YAML-friendly representation of scoper.Config.
// sigs.k8s.io/yaml converts YAML to JSON and decodes with json tags, so the
// tags below are json tags; yaml tags would be silently ignored.
type fileConfig struct {
	ControllerNamespace string              `json:"controllerNamespace"`
	CleanupInterval     string              `json:"cleanupInterval"`
	MissingCRDPolicy    string              `json:"missingCRDPolicy"`
	HealthProbeBindAddr string              `json:"healthProbeBindAddress"`
	MetricsBindAddr     string              `json:"metricsBindAddress"`
	DenyList            fileDenyListConfig  `json:"denyList"`
	Targets             []fileScopingTarget `json:"targets"`
}

type fileDenyListConfig struct {
	Namespaces []string `json:"namespaces"`
	Prefixes   []string `json:"prefixes"`
}

type fileScopingTarget struct {
	WatchGVK               fileGVK               `json:"watchGVK"`
	TargetSA               fileNamespacedName    `json:"targetSA"`
	ClusterRoleName        string                `json:"clusterRoleName"`
	ManagedRoleBindingName string                `json:"managedRoleBindingName"`
	NamespaceSelector      *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
	TargetNamespaceSource  *fileNamespaceSource  `json:"targetNamespaceSource,omitempty"`
	MissingCRDPolicy       string                `json:"missingCRDPolicy,omitempty"`
}

type fileGVK struct {
	Group   string `json:"group"`
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

type fileNamespacedName struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

type fileNamespaceSource struct {
	FieldPath string `json:"fieldPath"`
}

func main() {
	configPath := pflag.String("config", "/etc/rbac-scoper/config.yaml", "path to the scoper configuration file")
	pflag.Parse()

	ctrl.SetLogger(zap.New(zap.UseDevMode(false)))
	setupLog := ctrl.Log.WithName("setup")

	cfg, serving, err := loadConfig(*configPath)
	if err != nil {
		setupLog.Error(err, "failed to load configuration", "path", *configPath)
		os.Exit(1)
	}

	restCfg := ctrl.GetConfigOrDie()

	// Intentionally minimal scheme: only core/v1 and rbac/v1 are registered
	// because the scoper only watches Namespaces, ServiceAccounts, RoleBindings,
	// and ClusterRoles. Adding more types here is unnecessary unless new GVKs
	// are introduced as watch targets.
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(rbacv1.AddToScheme(scheme))

	mgr, err := ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:           scheme,
		LeaderElection:   true,
		LeaderElectionID: "rbac-scoper-leader",
		// The lease lives in the scoper's own namespace. Without this,
		// leader election only resolves its namespace from the in-cluster
		// serviceaccount file, so the binary cannot start against a plain
		// kubeconfig (local development, integration tests).
		LeaderElectionNamespace: cfg.ControllerNamespace,
		Metrics:                 metricsserver.Options{BindAddress: serving.MetricsBindAddr},
		HealthProbeBindAddress:  serving.HealthProbeBindAddr,
	})
	if err != nil {
		setupLog.Error(err, "unable to create manager")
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

	if err := scoper.Setup(mgr, cfg); err != nil {
		setupLog.Error(err, "unable to set up scoper controllers")
		os.Exit(1)
	}

	setupLog.Info("starting manager", "version", version)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "manager exited with error")
		os.Exit(1)
	}
}

// loadConfig reads a YAML config file and converts it to a scoper.Config plus
// the manager serving options.
func loadConfig(path string) (scoper.Config, servingOptions, error) {
	//nolint:gosec // G304: path is the user-provided --config flag; reading it is the point of the flag
	data, err := os.ReadFile(path)
	if err != nil {
		return scoper.Config{}, servingOptions{}, fmt.Errorf("reading config file: %w", err)
	}

	var fc fileConfig
	if err := sigsyaml.UnmarshalStrict(data, &fc); err != nil {
		return scoper.Config{}, servingOptions{}, fmt.Errorf("parsing config file: %w", err)
	}

	cfg, err := convertConfig(fc)
	if err != nil {
		return scoper.Config{}, servingOptions{}, err
	}
	return cfg, newServingOptions(fc), nil
}

// servingOptions carries the manager's serving configuration. Both addresses
// are configurable because fixed ports are a deployment conflict waiting to
// happen (podman's gvproxy, for one, listens on :8081 by default on macOS).
type servingOptions struct {
	HealthProbeBindAddr string
	MetricsBindAddr     string
}

func newServingOptions(fc fileConfig) servingOptions {
	serving := servingOptions{
		HealthProbeBindAddr: fc.HealthProbeBindAddr,
		MetricsBindAddr:     fc.MetricsBindAddr,
	}
	if serving.HealthProbeBindAddr == "" {
		serving.HealthProbeBindAddr = ":8081"
	}
	if serving.MetricsBindAddr == "" {
		serving.MetricsBindAddr = ":8080"
	}
	return serving
}

// convertConfig transforms the YAML-friendly fileConfig into the typed scoper.Config.
func convertConfig(fc fileConfig) (scoper.Config, error) {
	if fc.ControllerNamespace == "" {
		return scoper.Config{}, fmt.Errorf("controllerNamespace is required (empty value silently weakens the deny list)")
	}

	// The standalone scoper is deployed independently of the operators whose
	// CRDs it watches, so a CRD that has not been installed yet is a normal
	// state, not an install bug: default to deferring registration instead of
	// failing startup.
	policy := scoper.MissingCRDPolicy(fc.MissingCRDPolicy)
	if policy == "" {
		policy = scoper.MissingCRDDefer
	}
	if err := validateMissingCRDPolicy(policy, "missingCRDPolicy"); err != nil {
		return scoper.Config{}, err
	}

	cfg := scoper.Config{
		ControllerNamespace: fc.ControllerNamespace,
		MissingCRDPolicy:    policy,
		DenyList: scoper.DenyListConfig{
			Namespaces: fc.DenyList.Namespaces,
			Prefixes:   fc.DenyList.Prefixes,
		},
	}

	if fc.CleanupInterval != "" {
		d, err := time.ParseDuration(fc.CleanupInterval)
		if err != nil {
			return scoper.Config{}, fmt.Errorf("invalid cleanupInterval %q: %w", fc.CleanupInterval, err)
		}
		cfg.CleanupInterval = metav1.Duration{Duration: d}
	}

	for i, ft := range fc.Targets {
		target := scoper.ScopingTarget{
			WatchGVK: schema.GroupVersionKind{
				Group:   ft.WatchGVK.Group,
				Version: ft.WatchGVK.Version,
				Kind:    ft.WatchGVK.Kind,
			},
			TargetSA: types.NamespacedName{
				Namespace: ft.TargetSA.Namespace,
				Name:      ft.TargetSA.Name,
			},
			ClusterRoleName:        ft.ClusterRoleName,
			ManagedRoleBindingName: ft.ManagedRoleBindingName,
			NamespaceSelector:      ft.NamespaceSelector,
		}

		if ft.TargetNamespaceSource != nil {
			target.TargetNamespaceSource = &scoper.NamespaceSource{
				FieldPath: ft.TargetNamespaceSource.FieldPath,
			}
		}

		if ft.MissingCRDPolicy != "" {
			target.MissingCRDPolicy = scoper.MissingCRDPolicy(ft.MissingCRDPolicy)
			if err := validateMissingCRDPolicy(target.MissingCRDPolicy,
				fmt.Sprintf("target %d missingCRDPolicy", i)); err != nil {
				return scoper.Config{}, err
			}
		}

		if target.WatchGVK.Kind == "" {
			return scoper.Config{}, fmt.Errorf("target %d: watchGVK.kind is required", i)
		}
		if target.TargetSA.Name == "" || target.TargetSA.Namespace == "" {
			return scoper.Config{}, fmt.Errorf("target %d: targetSA name and namespace are required", i)
		}
		if target.ClusterRoleName == "" {
			return scoper.Config{}, fmt.Errorf("target %d: clusterRoleName is required", i)
		}
		if target.ManagedRoleBindingName == "" {
			return scoper.Config{}, fmt.Errorf("target %d: managedRoleBindingName is required", i)
		}

		cfg.Targets = append(cfg.Targets, target)
	}

	return cfg, nil
}

// validateMissingCRDPolicy rejects invalid policy values at config load time,
// before the manager is created, so typos fail fast with a clear message.
func validateMissingCRDPolicy(policy scoper.MissingCRDPolicy, field string) error {
	if policy != scoper.MissingCRDFail && policy != scoper.MissingCRDDefer {
		return fmt.Errorf("%s: invalid value %q (must be %q or %q)",
			field, policy, scoper.MissingCRDFail, scoper.MissingCRDDefer)
	}
	return nil
}
