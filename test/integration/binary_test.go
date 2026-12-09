package integration

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestScoperBinaryHealthEndpoints runs the actual cmd/scoper binary against
// the envtest control plane and verifies its HTTP contract: liveness on
// :8081/healthz and readiness on :8081/readyz. The config uses a target whose
// CRD does not exist with the standalone default defer policy, proving the
// binary serves both endpoints while a target is pending.
func TestScoperBinaryHealthEndpoints(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// The lease namespace must exist before the binary can elect itself.
	ensureNamespace(ctx, t, "rbac-scoper-test", nil)

	// Build the binary from the repo root.
	binDir := t.TempDir()
	binary := filepath.Join(binDir, "scoper")
	//nolint:gosec // G204: builds the repo's own binary from pinned source, in a test
	build := exec.CommandContext(ctx, "go", "build", "-o", binary, "./cmd/scoper")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building scoper binary: %v\n%s", err, out)
	}

	// Write the config file: one target, CRD absent, defer is the standalone
	// default so the manager must come up fully healthy with a pending target.
	// Bind addresses are pinned to ports reserved below so the test never
	// depends on well-known ports being free on the host.
	healthPort := reservePort(t)
	metricsPort := reservePort(t)
	configPath := filepath.Join(binDir, "config.yaml")
	config := fmt.Sprintf(`controllerNamespace: rbac-scoper-test
healthProbeBindAddress: :%d
metricsBindAddress: :%d
targets:
  - watchGVK:
      group: integration.test.example.com
      version: v1
      kind: Absent
    targetSA:
      namespace: operator-ns
      name: absent-operator
    clusterRoleName: absent-viewer
    managedRoleBindingName: absent-binding
`, healthPort, metricsPort)
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	// Point the binary at the envtest control plane via a kubeconfig file.
	kubeconfigPath := filepath.Join(binDir, "kubeconfig")
	if err := os.WriteFile(kubeconfigPath, testEnv.KubeConfig, 0o600); err != nil {
		t.Fatalf("writing kubeconfig: %v", err)
	}

	//nolint:gosec // G204: runs the binary this test just built, in a test
	run := exec.CommandContext(ctx, binary, "--config", configPath)
	run.Env = append(os.Environ(), "KUBECONFIG="+kubeconfigPath)
	run.Stderr = os.Stderr
	if err := run.Start(); err != nil {
		t.Fatalf("starting scoper binary: %v", err)
	}
	defer func() {
		_ = run.Process.Kill()
		_, _ = run.Process.Wait()
	}()

	waitFor(ctx, t, "healthz endpoint", func() error {
		return probe(fmt.Sprintf("http://127.0.0.1:%d/healthz", healthPort))
	})
	waitFor(ctx, t, "readyz endpoint", func() error {
		return probe(fmt.Sprintf("http://127.0.0.1:%d/readyz", healthPort))
	})
}

// reservePort asks the kernel for a free TCP port and releases it, so the
// spawned binary can bind it. The small race window is acceptable in tests.
func reservePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("releasing reserved port: %v", err)
	}
	return port
}

func probe(url string) error {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s = %d, want 200", url, resp.StatusCode)
	}
	return nil
}
