# CA VM - shortcuts. Run as root:  sudo make <target>   (`make help` lists them)

SHELL   := /bin/bash
COMPOSE := docker compose

.DEFAULT_GOAL := help
.PHONY: help provision config manifests up down restart ps logs verify \
        pki-setup pki-issue pki-revoke pki-root-crl pki-integrity pki-backup pki-test pki-reset

help: ## Show this help
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

provision: ## First installation of the VM (packages, EJBCA-DB, EJBCA)
	@./provision.sh

config: ## Re-install the native configuration (EJBCA-DB, firewall) + manifests
	@./provision.sh config

manifests: ## Regenerate the manifest of the ejbca container (then: make restart)
	@scripts/gen-manifests.sh

up: ## Build if needed and start EJBCA
	$(COMPOSE) up -d --build

down: ## Stop EJBCA
	$(COMPOSE) down

restart: ## Restart EJBCA
	$(COMPOSE) restart

ps: ## EJBCA status and health, native services
	@$(COMPOSE) ps --format 'table {{.Service}}\t{{.Status}}'
	@systemctl --no-pager --plain list-units 'postgresql@*' 'nftables*' 'cc-integrity@*'

logs: ## Follow the EJBCA logs
	$(COMPOSE) logs -f --tail 100 ejbca

verify: ## Run every integrity check now
	@printf '%-9s ' ejbca; $(COMPOSE) exec -T ejbca sh /opt/integrity/integrity.sh verify 2>&1 | tail -n 1
	@for s in ejbca-db host; do printf '%-9s ' $$s; sh /opt/integrity/integrity.sh verify /etc/cc/integrity/$$s.MANIFEST /etc/cc/integrity/$$s.key 2>&1 | tail -n 1; done

# --- PKI --------------------------------------------------------------------
# Example: make pki-issue NAME=nginx TYPE=server CN=www.cc.local SAN="dns:www.cc.local"
#          make pki-issue NAME=db CSR=/tmp/db.csr CN=db.cc.local SAN="dns:db.cc.local ip:10.30.0.10"

pki-setup: ## Build the PKI (Root CA + Issuing CA in EJBCA, profiles, admin cert)
	@pki/setup-ca.sh

pki-issue: ## Issue a TLS cert: NAME= TYPE=server|client CN= SAN="dns:x ip:y" [CSR=file]
	@[ -n "$(NAME)" ] && [ -n "$(CN)" ] || { echo 'usage: make pki-issue NAME=<service> TYPE=server|client CN=<name> SAN="dns:<name> ..." [CSR=<file>]'; exit 1; }
	@CSR="$(CSR)" pki/issue-cert.sh $(NAME) $(or $(TYPE),server) $(CN) $(SAN)

pki-revoke: ## Revoke the certificate of a service: NAME= [REASON=1]
	@[ -n "$(NAME)" ] || { echo "usage: make pki-revoke NAME=<service> [REASON=<code>]"; exit 1; }
	@pki/revoke-cert.sh $(NAME) $(or $(REASON),5)

pki-root-crl: ## Root ceremony: root online, new root CRL, root offline
	@pki/root-crl.sh

pki-integrity: ## Verify the CA database against its sealed baseline
	@pki/ca-db-integrity.sh verify

pki-backup: ## pg_dump of the CA database + HMAC
	@pki/ca-db-integrity.sh backup

pki-test: ## Run the PKI tests
	@pki/test-pki.sh

pki-reset: ## Delete the whole PKI (asks first)
	@pki/reset.sh
