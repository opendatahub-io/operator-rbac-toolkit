# Testing

How the toolkit's own test tiers are organized and how to run them locally.

## Test tiers

| Tier | Location | Runs against | CI job |
|------|----------|--------------|--------|
| Unit | `pkg/**/*_test.go`, `cmd/**/*_test.go` | fake clients, fake RESTMappers | Vet, build, test |
| Integration | `test/integration/` | real kube-apiserver and etcd via envtest | Integration (envtest) |

Unit tests guard logic (reconcile decisions, validation, backoff math). Integration tests guard behavior that fakes cannot reproduce: post-start deferred controller registration, RoleRef drift correction through the real RBAC API, cross-namespace garbage collection, and ValidatingAdmissionPolicy evaluation.

## Running locally

Unit tests, no prerequisites:

```bash
make test-unit
```

Integration tests need envtest binaries (real kube-apiserver and etcd, downloaded on first use):

```bash
make setup-envtest    # installs the setup-envtest tool, once
make test-integration
```

Both tiers, race detector on:

```bash
make test
```

To see controller-runtime logs during integration runs, set `INTEGRATION_TEST_LOGS=1`.

## What the integration suite covers

- **Deferred registration** (`defer_test.go`): the scoper starts before the CRD exists, the CRD is installed while the manager is running, and the controller must register and reconcile without a restart. Also asserts the `rbac_scoper_deferred_targets_pending` gauge transitions 1 → 0, and that the `fail` policy returns a loud startup error.
- **Drift correction** (`drift_test.go`): tampering with a managed RoleBinding's Subjects is corrected in place; a RoleBinding recreated with a wrong RoleRef (immutable in Kubernetes) is deleted and recreated with the correct one.
- **Cross-namespace garbage collection** (`crossns_gc_test.go`): shrinking the desired RuleSet set removes the stale Role/RoleBinding pair in the foreign namespace while leaving desired and unmanaged neighbors untouched.
- **VAP evaluation** (`vap_templates_test.go`): applies every template in `config/vap/` exactly as a deployer would, including `REPLACE_ME` placeholder substitution, and verifies negative, positive, and out-of-scope (matchCondition skip) admissions for each. Tests that gate on `request.userInfo.username` use impersonated identities (with the `system:masters` group, so RBAC authorization passes and only the policy's decision is under test). Each template test runs against its own throwaway control plane because VAP enforcement lingers past policy deletion; the tests run in parallel as a result.

## Limitations

envtest runs etcd and kube-apiserver only. There is no kube-controller-manager, so ownerReference cascade deletion cannot be exercised, and no kubelet, so nothing scheduling-related applies. The envtest API server also needs the `ValidatingAdmissionPolicy` admission plugin enabled explicitly; the VAP test fixture does this via `ControlPlane.APIServer.Configure()`. One envtest quirk proven by these tests: VAP enforcement lingers a long time past policy deletion, which is why the VAP suite uses a fresh control plane per template.

The envtest binaries are pinned to the Kubernetes minor version matching the `k8s.io/*` dependency line in `go.mod` (`ENVTEST_K8S_VERSION` in the Makefile). When the dependency stack is bumped, bump that variable with it.
