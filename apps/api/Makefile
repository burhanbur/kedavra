.PHONY: setup run worker dispatch-example bootstrap-admin build fmt vet test test-unit test-integration tidy compose-up compose-down

setup:
	@test -f .env || cp .env.example .env
	go mod download

run:
	go run ./cmd/api

worker:
	go run ./cmd/worker

dispatch-example:
	go run ./cmd/dispatch-example

bootstrap-admin:
	go run ./cmd/bootstrap-admin

build:
	go build ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

vet:
	go vet ./...

test:
	go test ./...

test-unit:
	go test ./internal/...

test-integration:
	go test -count=1 -run Integration ./internal/...

tidy:
	go mod tidy

ROOT_COMPOSE := docker compose -f ../../compose.yml --project-directory ../..

compose-up:
	$(ROOT_COMPOSE) up -d postgres redis

compose-down:
	$(ROOT_COMPOSE) down
