.PHONY: setup compose-up compose-down api-run api-worker api-build api-vet api-test api-bootstrap-admin web-install web-dev web-build web-lint web-typecheck web-test verify

setup:
	@test -f apps/api/.env || cp apps/api/.env.example apps/api/.env
	@test -f apps/web/.env || cp apps/web/.env.example apps/web/.env
	$(MAKE) -C apps/api setup
	cd apps/web && npm ci

compose-up:
	docker compose up -d postgres redis

compose-down:
	docker compose down

api-run:
	$(MAKE) -C apps/api run

api-worker:
	$(MAKE) -C apps/api worker

api-build:
	$(MAKE) -C apps/api build

api-vet:
	$(MAKE) -C apps/api vet

api-test:
	$(MAKE) -C apps/api test

api-bootstrap-admin:
	$(MAKE) -C apps/api bootstrap-admin

web-install:
	cd apps/web && npm ci

web-dev:
	cd apps/web && npm run dev

web-build:
	cd apps/web && npm run build

web-lint:
	cd apps/web && npm run lint

web-typecheck:
	cd apps/web && npm run typecheck

web-test:
	cd apps/web && npm run test

verify: api-build api-vet api-test web-lint web-typecheck web-test
