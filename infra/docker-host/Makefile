# Docker host - shortcuts for docker compose and the project scripts.
# Run `make` (or `make help`) to list the targets.
#
# Targets that act on one service take SVC=<service>, e.g.:
#   make logs SVC=nginx      make restart SVC=db      make shell SVC=app

SHELL   := /bin/bash
COMPOSE := docker compose
SVC     ?=
ALL_SVC := ejbca ejbca-db db app nginx ssh

.DEFAULT_GOAL := help
.PHONY: help setup env secrets secrets-force manifests build up down restart \
        ps logs shell verify test clean pki-setup pki-issue pki-revoke pki-root-crl \
        pki-integrity pki-backup pki-test pki-reset ceremony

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

down: ## Stop and remove the containers (volumes are kept)
	$(COMPOSE) down

restart: ## Restart the stack (or SVC=<service>)
	$(COMPOSE) restart $(SVC)

# --- Inspection -------------------------------------------------------------

ps: ## Containers, status and health
	@$(COMPOSE) ps --format 'table {{.Service}}\t{{.Status}}\t{{.Ports}}'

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

# --- PKI --------------------------------------------------------------------
# Example: make pki-issue NAME=nginx TYPE=server CN=www.cc.local SAN="dns:www.cc.local"

pki-setup: ## Build the PKI (root ceremony, Issuing CA, profiles, admin cert)
	$(COMPOSE) up -d ejbca
	@pki/setup-ca.sh

pki-issue: ## Issue a TLS cert: NAME= TYPE=server|client CN= SAN="dns:x ip:y"
	@[ -n "$(NAME)" ] && [ -n "$(CN)" ] || { echo 'usage: make pki-issue NAME=<service> TYPE=server|client CN=<name> SAN="dns:<name> ..."'; exit 1; }
	@pki/issue-cert.sh $(NAME) $(or $(TYPE),server) $(CN) $(SAN)

pki-revoke: ## Revoke the certificate of a service: NAME= [REASON=1]
	@[ -n "$(NAME)" ] || { echo "usage: make pki-revoke NAME=<service> [REASON=<code>]"; exit 1; }
	@pki/revoke-cert.sh $(NAME) $(or $(REASON),5)

pki-root-crl: ## Offline root ceremony: new root CRL, published via EJBCA
	@pki/root-crl.sh

ceremony: ## Run a root CA command offline: make ceremony CMD=status
	$(COMPOSE) run --rm root-ca $(or $(CMD),status)

pki-integrity: ## Verify the CA database against its sealed baseline
	@pki/ca-db-integrity.sh verify

pki-backup: ## pg_dump of the CA database + HMAC
	@pki/ca-db-integrity.sh backup

pki-test: ## Run the PKI tests
	@pki/test-pki.sh

pki-reset: ## Delete the whole PKI (asks first)
	@pki/reset.sh

# --- Cleanup ----------------------------------------------------------------

clean: ## Stop the stack AND delete the volumes (database data is lost)
	@read -p "Delete the containers and ALL volumes (databases, CA keys)? [y/N] " a; \
	 [ "$$a" = y ] && $(COMPOSE) --profile ceremony down -v || echo "cancelled"
