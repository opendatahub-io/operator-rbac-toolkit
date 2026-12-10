# Operator RBAC Toolkit Makefile

# Integrations tests use envtest (real etcd + kube-apiserver, no kubelet).
# KUBEBUILDER_ASSETS must point at the binaries; setup-envtest resolves them.
ENVTEST_K8S_VERSION ?= 1.37.0
SETUP_ENVTEST ?= $(shell go env GOPATH)/bin/setup-envtest

.PHONY: setup-envtest
setup-envtest:
	go install sigs.k8s.io/controller-runtime/tools/setup-envtest@release-0.25

.PHONY: test-unit
test-unit:
	go test -race ./pkg/... ./cmd/...

.PHONY: test-integration
test-integration:
	KUBEBUILDER_ASSETS=$$($(SETUP_ENVTEST) use $(ENVTEST_K8S_VERSION) -p path) \
		go test -race -count=1 ./test/integration/...

.PHONY: test
test: test-unit test-integration

.PHONY: check-action-pinning
check-action-pinning:
	sh scripts/check-action-pinning.sh
