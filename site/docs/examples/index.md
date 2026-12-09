# Examples

A runnable reference implementation lives in the repository: [`examples/operator`](https://github.com/opendatahub-io/operator-rbac-toolkit/tree/main/examples/operator).

The Dashboard operator is deliberately boring as a workload: it watches `Dashboard` custom resources, lists secrets in the CR namespace, and writes the observed count to a ConfigMap. Everything interesting is the RBAC lifecycle around that list call:

- The operator's ServiceAccount holds no secret permissions.
- A `Dashboard` CR in an administrator-labeled namespace triggers the embedded scoping controller to create a RoleBinding granting the static `example-dashboard-viewer` ClusterRole in that namespace only.
- Before the RoleBinding exists, the reconciler degrades gracefully: `PermissionGranted=False` on the CR status, events emitted, backoff retries instead of hot loops.
- Tampering with the managed RoleBinding is reverted within seconds; deleting the CR garbage-collects it.

The [walkthrough](https://github.com/opendatahub-io/operator-rbac-toolkit/blob/main/examples/operator/README.md) runs the full cycle on a fresh kind cluster: deploy, grant, use, drift, recovery, and cleanup, with every command included.
