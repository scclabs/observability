# Image URLs for manager and gateway
IMG ?= ghcr.io/scclabs/observability:latest
GATEWAY_IMG ?= ghcr.io/scclabs/observability-gateway:latest

ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

CONTAINER_TOOL ?= docker
CONFIG_NAMESPACE ?= observability-system
CONFIG_NAME ?= observability-config

COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w \
	-X github.com/scclabs/observability/pkg/version.Version=$(VERSION) \
	-X github.com/scclabs/observability/pkg/version.Commit=$(COMMIT) \
	-X github.com/scclabs/observability/pkg/version.BuildDate=$(BUILD_DATE)

SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate CRD and RBAC manifests and sync into charts/observability/templates/crd.yaml.
	"$(CONTROLLER_GEN)" crd paths="./api/..." output:crd:artifacts:config=config/crd/bases
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role paths="./internal/controller/..." output:rbac:artifacts:config=config/rbac
	@awk 'FNR==1 && NR!=1 {print "---"} {print}' config/crd/bases/*.yaml > charts/observability/templates/crd.yaml

.PHONY: generate
generate: controller-gen ## Generate DeepCopy methods.
	"$(CONTROLLER_GEN)" object:headerFile="hack/boilerplate.go.txt" paths="./..."

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter.
	"$(GOLANGCI_LINT)" run

.PHONY: verify
verify: ## Run security red-line, decoupling, and RBAC consistency checks.
	bash hack/verify-consistency.sh

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes.
	"$(GOLANGCI_LINT)" run --fix

.PHONY: test
test: manifests generate fmt vet setup-envtest ## Run unit and envtest suites with race detector.
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" go test -race ./...

.PHONY: build
build: manifests generate fmt vet ## Build manager and gateway binaries into bin/.
	@mkdir -p $(LOCALBIN)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(LOCALBIN)/manager ./cmd/manager
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(LOCALBIN)/gateway ./cmd/gateway

.PHONY: run
run: manifests generate fmt vet ## Run the operator manager locally.
	go run ./cmd/manager --config-namespace "$(CONFIG_NAMESPACE)" --config-name "$(CONFIG_NAME)"

##@ Helm

HELM ?= helm
CHART_DIR ?= charts/observability
CHART_VERSION ?= $(shell awk '/^version:/ {print $$2}' $(CHART_DIR)/Chart.yaml)
CHART_REPO ?= oci://ghcr.io/scclabs/charts

.PHONY: helm-lint
helm-lint: ## Lint the Helm chart.
	$(HELM) lint $(CHART_DIR)

.PHONY: helm-template
helm-template: ## Render the Helm chart with default and enabled gateway/grafana values.
	$(HELM) template observability $(CHART_DIR) --namespace observability-system >/dev/null
	$(HELM) template observability $(CHART_DIR) --namespace observability-system \
		--set gateway.upstreamURL=http://vmsingle.mon.svc:8428 \
		--set gateway.externalURL=https://metrics.example.com \
		--set gateway.httpRoute.enabled=true \
		--set gateway.httpRoute.parentName=shared-gw \
		--set gateway.httpRoute.host=metrics.example.com \
		--set grafana.enabled=true \
		--set grafana.adminURL=http://grafana.mon.svc:3000 \
		--set grafana.externalURL=https://grafana.example.com \
		--set grafana.adminSecretName=grafana-admin >/dev/null

.PHONY: helm-package
helm-package: ## Package the Helm chart into dist/.
	mkdir -p dist
	$(HELM) package $(CHART_DIR) --version $(CHART_VERSION) --app-version $(CHART_VERSION) --destination dist

.PHONY: helm-push
helm-push: ## Push the packaged Helm chart to the OCI registry.
	$(HELM) push dist/observability-$(CHART_VERSION).tgz $(CHART_REPO)

##@ Build dependencies

LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT ?= $(LOCALBIN)/golangci-lint

CONTROLLER_TOOLS_VERSION ?= v0.22.0
ENVTEST_VERSION ?= v0.25.2
ENVTEST_K8S_VERSION ?= 1.37
GOLANGCI_LINT_VERSION ?= v2.13.1

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: setup-envtest
setup-envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

define go-install-tool
[ -f "$(1)-$(3)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f "$(1)" || true ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$(1)" "$(1)-$(3)" ;\
} ;\
ln -sf "$(1)-$(3)" "$(1)"
endef
