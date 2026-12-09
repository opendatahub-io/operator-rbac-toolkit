package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opendatahub-io/operator-rbac-toolkit/pkg/scoper"
)

const minimalConfig = `
controllerNamespace: rbac-system
targets:
  - watchGVK:
      group: example.com
      version: v1
      kind: Dashboard
    targetSA:
      namespace: operators
      name: dashboard-operator
    clusterRoleName: dashboard-viewer
    managedRoleBindingName: dashboard-viewer
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	return path
}

func TestLoadConfig_MissingCRDPolicyDefaultsToDefer(t *testing.T) {
	cfg, _, err := loadConfig(writeConfig(t, minimalConfig))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MissingCRDPolicy != scoper.MissingCRDDefer {
		t.Errorf("MissingCRDPolicy = %q, want %q (standalone default)", cfg.MissingCRDPolicy, scoper.MissingCRDDefer)
	}
}

func TestLoadConfig_MissingCRDPolicyExplicit(t *testing.T) {
	cfg, _, err := loadConfig(writeConfig(t, "missingCRDPolicy: fail\n"+minimalConfig))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MissingCRDPolicy != scoper.MissingCRDFail {
		t.Errorf("MissingCRDPolicy = %q, want %q", cfg.MissingCRDPolicy, scoper.MissingCRDFail)
	}
}

func TestLoadConfig_PerTargetPolicyOverride(t *testing.T) {
	cfg, _, err := loadConfig(writeConfig(t, `
controllerNamespace: rbac-system
missingCRDPolicy: fail
targets:
  - watchGVK:
      group: example.com
      version: v1
      kind: Dashboard
    targetSA:
      namespace: operators
      name: dashboard-operator
    clusterRoleName: dashboard-viewer
    managedRoleBindingName: dashboard-viewer
    missingCRDPolicy: defer
`))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.MissingCRDPolicy != scoper.MissingCRDFail {
		t.Errorf("config policy = %q, want %q", cfg.MissingCRDPolicy, scoper.MissingCRDFail)
	}
	if len(cfg.Targets) != 1 {
		t.Fatalf("targets = %d, want 1", len(cfg.Targets))
	}
	if cfg.Targets[0].MissingCRDPolicy != scoper.MissingCRDDefer {
		t.Errorf("target policy = %q, want %q", cfg.Targets[0].MissingCRDPolicy, scoper.MissingCRDDefer)
	}
}

func TestLoadConfig_InvalidPolicyRejected(t *testing.T) {
	_, _, err := loadConfig(writeConfig(t, "missingCRDPolicy: skip\n"+minimalConfig))
	if err == nil {
		t.Fatal("invalid config-level policy value accepted at load time")
	}
	if !strings.Contains(err.Error(), "missingCRDPolicy") {
		t.Errorf("error = %v, want it to name the offending field", err)
	}

	_, _, err = loadConfig(writeConfig(t, `
controllerNamespace: rbac-system
targets:
  - watchGVK:
      group: example.com
      version: v1
      kind: Dashboard
    targetSA:
      namespace: operators
      name: dashboard-operator
    clusterRoleName: dashboard-viewer
    managedRoleBindingName: dashboard-viewer
    missingCRDPolicy: skip
`))
	if err == nil {
		t.Fatal("invalid target-level policy value accepted at load time")
	}
	if !strings.Contains(err.Error(), "target 0") {
		t.Errorf("error = %v, want it to name the offending target", err)
	}
}

func TestLoadConfig_StrictUnmarshal(t *testing.T) {
	_, _, err := loadConfig(writeConfig(t, strings.Replace(minimalConfig, "clusterRoleName:", "clusterRole:", 1)))
	if err == nil {
		t.Fatal("unknown field accepted; UnmarshalStrict should reject typos")
	}
}

func TestServingOptions(t *testing.T) {
	// Defaults when unset.
	_, serving, err := loadConfig(writeConfig(t, minimalConfig))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if serving.HealthProbeBindAddr != ":8081" {
		t.Errorf("HealthProbeBindAddr default = %q, want :8081", serving.HealthProbeBindAddr)
	}
	if serving.MetricsBindAddr != ":8080" {
		t.Errorf("MetricsBindAddr default = %q, want :8080", serving.MetricsBindAddr)
	}

	// Explicit override.
	_, serving, err = loadConfig(writeConfig(t,
		"healthProbeBindAddress: :19081\nmetricsBindAddress: :19080\n"+minimalConfig))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if serving.HealthProbeBindAddr != ":19081" {
		t.Errorf("HealthProbeBindAddr = %q, want :19081", serving.HealthProbeBindAddr)
	}
	if serving.MetricsBindAddr != ":19080" {
		t.Errorf("MetricsBindAddr = %q, want :19080", serving.MetricsBindAddr)
	}
}
