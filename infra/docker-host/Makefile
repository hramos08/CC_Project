# Docker host - shortcuts for docker compose and the project scripts.
# Run `make` (or `make help`) to list the targets.
#
# Targets that act on one service take SVC=<service>, e.g.:
#   make logs SVC=nginx      make restart SVC=db      make shell SVC=app

SHELL   := /bin/bash
COMPOSE := docker compose
SVC     ?=
ALL_SVC := db ejbca-db app nginx ssh

.DEFAULT_GOAL := help
.PHONY: help setup env secrets secrets-force manifests build up up-pki down restart \
        ps logs shell verify test clean

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# --- Preparation ------------------------------------------------------------

setup: env secrets manifests ## First run: .env + secrets + manifests

env: ## Create .env from .env.example (if missing)
	@[ -f .env ] && echo "keep     .env" || { cp .env.example .env && echo "created  .env"; }

secrets: ## Generate missing Docker secrets in secrets/
	@scripts/gen-secrets.sh

secrets-force: ## Regenerate ALL secrets (then: make manifests clean up)
	@read -p "Regenerate every secret? Existing databases will stop accepting the old passwords [y/N] " a; \
	 [ "$$a" = y ] && scripts/gen-secrets.sh --force || echo "cancelled"

manifests: ## Regenerate integrity manifests (all, or SVC=<service>)
	@scripts/gen-manifests.sh $(SVC)

# --- Lifecycle --------------------------------------------------------------

build: ## Build the images
	$(COMPOSE) build $(SVC)

up: ## Build if needed and start the stack (or SVC=<service>)
	$(COMPOSE) up -d --build $(SVC)

up-pki: ## Start the stack including EJBCA (profile pki)
	$(COMPOSE) --profile pki up -d --build

down: ## Stop and remove the containers (volumes are kept)
	$(COMPOSE) --profile pki down

restart: ## Restart the stack (or SVC=<service>)
	$(COMPOSE) restart $(SVC)

# --- Inspection -------------------------------------------------------------

ps: ## Containers, status and health
	@$(COMPOSE) --profile pki ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'

logs: ## Follow logs (all, or SVC=<service>)
	$(COMPOSE) logs -f --tail 100 $(SVC)

shell: ## Open a shell in a container: make shell SVC=nginx
	@[ -n "$(SVC)" ] || { echo "usage: make shell SVC=<service>"; exit 1; }
	$(COMPOSE) exec $(SVC) sh

verify: ## Run the integrity check now in every running container
	@for s in $(or $(SVC),$(ALL_SVC)); do \
	   printf '%-9s ' $$s; \
	   $(COMPOSE) exec -T $$s sh /opt/integrity/integrity.sh verify 2>&1 | tail -n 1; \
	 done

test: ## Run the base infrastructure tests
	@scripts/test-base.sh

# --- Cleanup ----------------------------------------------------------------

clean: ## Stop the stack AND delete the volumes (database data is lost)
	@read -p "Delete the containers and ALL volumes (databases, SoftHSM tokens)? [y/N] " a; \
	 [ "$$a" = y ] && $(COMPOSE) --profile pki down -v || echo "cancelled"
