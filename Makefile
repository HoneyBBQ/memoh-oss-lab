.PHONY: help dev dev-down gen proto-check config-schema-check lint migration-lint oss-check test check seed new-domain import-oss-pr

CONFIG ?= deploy/dev/configs/base.yaml

help:
	@echo "Memoh 2.0 (github.com/felinics/memoh/v2) Engineering Commands:"
	@echo "  make dev             Start local PG18 + Redis + Mailpit containers"
	@echo "  make dev-down        Stop local containers"
	@echo "  make gen             Run buf + sqlc + Config JSON Schema generation (OSS + EE)"
	@echo "  make proto-check     Verify buf lint and zero drift in gen/proto (+ ee/gen/proto)"
	@echo "  make lint            Run golangci-lint v2 + migrationlint (OSS + EE)"
	@echo "  make oss-check       Verify GOWORK=off tidy/test + standalone stripped OSS export & frozen lockfile"
	@echo "  make test            Run unit, boundary policy, and integration tests (OSS + EE)"
	@echo "  make check           Full CI gate (lint + proto-check + config-schema-check + oss-check + race tests)"
	@echo "  make new-domain      Scaffold a new domain and proto from domains/_template (NAME=foo)"
	@echo "  make import-oss-pr   Import a public OSS PR into private EE repo (PR=<num> [OSS_REPO=owner/repo])"

dev:
	docker compose -f deploy/dev/compose.yaml up -d --wait

dev-down:
	docker compose -f deploy/dev/compose.yaml down

gen:
	buf generate
	@if [ -f ee/buf.yaml ]; then \
		buf generate --config ee/buf.yaml --template ee/buf.gen.yaml; \
	fi
	sqlc generate
	@if [ -f ee/sqlc.yaml ]; then \
		sqlc generate -f ee/sqlc.yaml; \
	fi
	go run ./cmd/config-schema-export -out deploy/dev/configs
	@if [ -d ee/cmd/config-schema-export ]; then \
		go -C ee run ./cmd/config-schema-export -out deploy/configs; \
	fi

proto-check:
	buf lint
	@tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	cp -R gen/proto "$$tmpdir/before"; \
	buf generate; \
	diff -ru "$$tmpdir/before" gen/proto; \
	if [ -n "$$(git status --porcelain --untracked-files=no gen/proto 2>/dev/null || true)" ]; then \
		echo "error: gen/proto has uncommitted drift after buf generate:"; \
		git status --short gen/proto; \
		git diff gen/proto; \
		exit 1; \
	fi; \
	if [ -f ee/buf.yaml ]; then \
		buf lint --config ee/buf.yaml; \
		cp -R ee/gen/proto "$$tmpdir/before-ee"; \
		buf generate --config ee/buf.yaml --template ee/buf.gen.yaml; \
		diff -ru "$$tmpdir/before-ee" ee/gen/proto; \
		if [ -n "$$(git status --porcelain --untracked-files=no ee/gen/proto 2>/dev/null || true)" ]; then \
			echo "error: ee/gen/proto has uncommitted drift after buf generate:"; \
			git status --short ee/gen/proto; \
			git diff ee/gen/proto; \
			exit 1; \
		fi; \
	fi

config-schema-check:
	@tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	go run ./cmd/config-schema-export -out "$$tmpdir/oss"; \
	diff -u deploy/dev/configs/config.schema.json "$$tmpdir/oss/config.schema.json"; \
	diff -ru deploy/dev/configs/schemas "$$tmpdir/oss/schemas"; \
	if [ -d ee/cmd/config-schema-export ]; then \
		go -C ee run ./cmd/config-schema-export -out "$$tmpdir/ee"; \
		diff -u ee/deploy/configs/config.schema.json "$$tmpdir/ee/config.schema.json"; \
		diff -ru ee/deploy/configs/schemas "$$tmpdir/ee/schemas"; \
	fi

migration-lint:
	go run ./tools/migrationlint -migrations db/migrations -domains domains
	@if [ -d ee/db/migrations ]; then \
		go run ./tools/migrationlint -migrations ee/db/migrations -domains ee/domains; \
	fi

lint: migration-lint
	golangci-lint run ./...
	@if [ -f ee/go.mod ]; then \
		(cd ee && golangci-lint run -c ../.golangci.yml ./...); \
	fi

oss-check:
	GOWORK=off go mod tidy -diff
	GOWORK=off go test -race -count=1 ./...
	@tmpdir=$$(mktemp -d); \
	trap 'rm -rf "$$tmpdir"' EXIT; \
	rsync -a \
		--exclude='/ee' \
		--exclude='/go.work' \
		--exclude='/go.work.sum' \
		--exclude='/copy.bara.sky' \
		--exclude='/.github/workflows/ee-*' \
		--exclude='/.git' \
		--exclude='node_modules' \
		./ "$$tmpdir/"; \
	if [ -e "$$tmpdir/ee" ] || [ -e "$$tmpdir/go.work" ] || [ -e "$$tmpdir/go.work.sum" ] || [ -e "$$tmpdir/copy.bara.sky" ]; then \
		echo "error: proprietary or workspace paths leaked into OSS export tree"; \
		exit 1; \
	fi; \
	(cd "$$tmpdir" && \
		buf lint && \
		go mod tidy -diff && \
		go run ./tools/migrationlint -migrations db/migrations -domains domains && \
		go build ./cmd/... && \
		go test ./... && \
		pnpm --dir web install --frozen-lockfile)

test:
	@if [ -f ee/go.mod ]; then \
		if [ "$${GOWORK:-}" = "off" ]; then \
			go test -race -count=1 ./... && go test -C ee -race -count=1 ./...; \
		else \
			go test -race -count=1 ./... ./ee/...; \
		fi; \
	else \
		go test -race -count=1 ./...; \
	fi

check: lint proto-check config-schema-check oss-check test

seed:
	@if [ -f ee/go.mod ]; then \
		go -C ee run -tags devseed ./cmd/seed -config ../$(CONFIG); \
	else \
		go run -tags devseed ./cmd/seed -config deploy/dev/configs/oss.yaml; \
	fi

new-domain:
	@test -n "$(NAME)" || (echo "Usage: make new-domain NAME=<domain>" && exit 1)
	go run ./tools/scaffold -name $(NAME)
	buf generate

import-oss-pr:
	@if [ ! -x ee/scripts/import-oss-pr.sh ]; then \
		echo "error: import-oss-pr is only available in the private upstream EE repository"; \
		exit 1; \
	fi
	@test -n "$(PR)" || (echo "Usage: make import-oss-pr PR=<number> [OSS_REPO=<owner/repo>]" && exit 1)
	./ee/scripts/import-oss-pr.sh "$(PR)" "$(OSS_REPO)"
