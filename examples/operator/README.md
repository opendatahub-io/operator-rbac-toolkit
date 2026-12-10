# Example: Dashboard Operator

A minimal operator that demonstrates the Operator RBAC Toolkit end to end. It watches `Dashboard` custom resources, lists secrets in the CR's namespace, and writes the observed count into an owned ConfigMap. The workload is deliberately boring: everything interesting is the RBAC lifecycle around the secret list.

The operator's ServiceAccount holds **no secret permissions**. When a `Dashboard` CR appears in a namespace an administrator has labeled, the embedded scoping controller creates a RoleBinding that grants the static `example-dashboard-viewer` ClusterRole in that namespace only. Until then, the reconciler degrades gracefully: the CR reports `PermissionGranted=False`, events are emitted, and reconciliation retries with backoff instead of hot-looping.

This is the "Option A: embedded" integration from the [RBAC scoping guide](../../site/docs/integration/rbac-scoping.md): both `pkg/graceful` and `pkg/scoper` run in the operator's own process. The documented tradeoff applies, the operator's SA carries `bind` on one named ClusterRole. A production deployment with stricter separation would run the scoper standalone instead.

## Layout

```
examples/operator/
  main.go          manager setup, graceful handler, embedded scoper
  reconciler.go    the reconciler, with the secret list wrapped in graceful.Do
  types.go         Dashboard CR types (StatusProvider for graceful status)
  config/
    crd.yaml       the Dashboard CRD
    rbac.yaml      static ClusterRole (secrets, scoped), operator machinery RBAC, no escalate
    manager.yaml   namespace, ServiceAccount, Deployment
    samples/       a Dashboard CR
  README.md        this walkthrough
```

The example lives in the same Go module as the toolkit, so it always builds against the working tree in CI. Copying it into your own operator means importing the published module (`go get github.com/opendatahub-io/operator-rbac-toolkit@v0.2.0` or newer) and moving the three pieces (handler construction, reconciler wrap, `scoper.Setup`) into your `main.go` and reconciler.

## Walkthrough

Requires `kind`, `kubectl`, and a container runtime (podman works with `KIND_EXPERIMENTAL_PROVIDER=podman`). Every command below is the whole story; nothing is left as an exercise.

### 1. Create the cluster and build

```bash
kind create cluster --name rbac-demo

# from the repo root
docker build -t localhost/example-dashboard-operator:dev -f examples/operator/Dockerfile .
kind load docker-image localhost/example-dashboard-operator:dev --name rbac-demo
```

(With podman: `KIND_EXPERIMENTAL_PROVIDER=podman kind create cluster --name rbac-demo`, then `podman build ...` and `KIND_EXPERIMENTAL_PROVIDER=podman kind load docker-image ...`.)

### 2. Deploy

```bash
kubectl apply -k examples/operator/config
kubectl -n dashboard-operator-system rollout status deploy/dashboard-operator
```

### 3. Create a Dashboard in a labeled namespace

```bash
kubectl create ns dashboard-demo
kubectl label ns dashboard-demo examples.rbac-toolkit.io/scoped=true
kubectl -n dashboard-demo create secret generic demo-secret --from-literal=key=value
kubectl apply -n dashboard-demo -f examples/operator/config/samples/dashboard.yaml
```

Within seconds:

```bash
kubectl get dashboards -n dashboard-demo
NAME               SECRETS   READY   PERMISSION
sample-dashboard   2         True    True

kubectl get rolebinding -n dashboard-demo
NAME                       ROLE                             AGE
dashboard-operator-scoped   ClusterRole/dashboard-viewer   10s

kubectl get configmap -n dashboard-demo
NAME                    DATA   AGE
dashboard-sample-dashboard   1      9s
```

The RoleBinding is the toolkit at work: created by the scoper, owned by the CR, granting the static ClusterRole to the operator SA in this namespace only.

### 4. Watch drift correction

Tamper with the managed RoleBinding:

```bash
kubectl -n dashboard-demo patch rolebinding dashboard-operator-scoped --type=merge \
  -p '{"subjects":[{"kind":"ServiceAccount","name":"someone-else","namespace":"default"}]}'
```

Within seconds the scoper reverts the subjects to the operator SA. The same happens if the RoleBinding is deleted (it is recreated) or recreated with a different roleRef.

### 5. Watch garbage collection

```bash
kubectl -n dashboard-demo delete dashboard sample-dashboard
kubectl get rolebinding,configmap -n dashboard-demo
```

Both the RoleBinding and the output ConfigMap disappear: both carry owner references to the CR.

### 6. The deny path

Delete the RoleBinding and remove the namespace label, then create another Dashboard:

```bash
kubectl label ns dashboard-demo examples.rbac-toolkit.io/scoped-
kubectl apply -n dashboard-demo -f examples/operator/config/samples/dashboard.yaml
kubectl get dashboards -n dashboard-demo
```

The new CR reports `PermissionGranted=False`. Because a managed RoleBinding is configured but does not exist yet, the toolkit distinguishes waiting from broken: `Degraded` stays `False` with reason `ProvisioningInProgress`, the message names the missing permission, the reconciler retries with backoff, and nothing crashes. Re-add the label and watch it recover to `Ready`.

### 7. Clean up

```bash
kind delete cluster --name rbac-demo
```

## What this example deliberately does not do

- No `escalate` verb anywhere, and no `bind` beyond the one named ClusterRole.
- No ClusterRoleBinding for the secrets role: secret access exists only via the namespace-scoped RoleBinding.
- No leader election or webhook infrastructure: one replica, one controller, one scoper target, the minimum that shows the lifecycle.
