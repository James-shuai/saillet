SHELL := /bin/sh
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X saillet/internal/buildinfo.Version=$(VERSION) -X saillet/internal/buildinfo.Commit=$(COMMIT) -X saillet/internal/buildinfo.BuildDate=$(BUILD_DATE)

.PHONY: agent runner setup deps web build run dev migrate init-admin test check clean integration init-master-key init-runner-ca init-agent-ca
setup: deps web migrate
deps:
	sh scripts/project-env.sh go mod download
	cd web && sh ../scripts/project-env.sh npm ci --ignore-scripts
web:
	cd web && sh ../scripts/project-env.sh npm run build
	sh scripts/project-env.sh python3 scripts/embed-web.py
build: web
	mkdir -p bin
	sh scripts/project-env.sh go build -trimpath -ldflags "$(LDFLAGS)" -o bin/saillet ./cmd/server
runner:
	mkdir -p bin
	sh scripts/project-env.sh go build -trimpath -ldflags "$(LDFLAGS)" -o bin/saillet-runner ./cmd/runner
agent:
	mkdir -p bin
	sh scripts/project-env.sh go build -trimpath -ldflags "$(LDFLAGS)" -o bin/saillet-agent ./cmd/agent
run:
	sh scripts/project-env.sh go run ./cmd/server serve
dev:
	SAILLET_PUBLIC_URL=http://localhost:5173 sh scripts/project-env.sh go run ./cmd/server serve
migrate:
	sh scripts/project-env.sh go run ./cmd/server migrate
init-master-key:
	sh scripts/project-env.sh go run ./cmd/server init-master-key
init-runner-ca:
	sh scripts/project-env.sh go run ./cmd/server init-runner-ca
init-agent-ca:
	sh scripts/project-env.sh go run ./cmd/server init-agent-ca
init-admin:
	sh scripts/project-env.sh go run ./cmd/server init-admin
test:
	sh scripts/project-env.sh go test -race ./...
check: test
	cd web && sh ../scripts/project-env.sh npm run build

integration: build runner agent
	sh scripts/project-env.sh python3 tests/integration/cli_smoke.py
	sh scripts/project-env.sh python3 tests/integration/git_http_smoke.py
	sh scripts/project-env.sh python3 tests/integration/external_providers_smoke.py
	sh scripts/project-env.sh python3 tests/integration/pipelines_smoke.py
	sh scripts/project-env.sh python3 tests/integration/runners_smoke.py
	sh scripts/project-env.sh python3 tests/integration/runner_leases_smoke.py
	sh scripts/project-env.sh python3 tests/integration/runner_sources_smoke.py
	sh scripts/project-env.sh python3 tests/integration/runner_client_smoke.py
	sh scripts/project-env.sh python3 tests/integration/runner_checkout_smoke.py
	sh scripts/project-env.sh python3 tests/integration/runner_build_input_smoke.py
	sh scripts/project-env.sh python3 tests/integration/merge_requests_smoke.py
	sh scripts/project-env.sh python3 tests/integration/git_ssh_smoke.py
	sh scripts/project-env.sh python3 tests/integration/iam_policies_oidc_smoke.py
	sh scripts/project-env.sh python3 tests/integration/webhooks_smoke.py
	sh scripts/project-env.sh python3 tests/integration/pipeline_execution_smoke.py
	sh scripts/project-env.sh python3 tests/integration/oci_gateway_smoke.py
	sh scripts/project-env.sh python3 tests/integration/releases_smoke.py
	sh scripts/project-env.sh python3 tests/integration/agent_clusters_smoke.py
	sh scripts/project-env.sh python3 tests/integration/backup_offline_smoke.py
