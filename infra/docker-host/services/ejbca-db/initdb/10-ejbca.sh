#!/bin/sh
# Runs once, when the data volume is initialised: role and database for EJBCA.
set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres \
     -v pw="$(cat /run/secrets/ejbca_db_password)" <<'SQL'
CREATE ROLE ejbca LOGIN PASSWORD :'pw';
CREATE DATABASE ejbca OWNER ejbca ENCODING 'UTF8';
REVOKE ALL ON DATABASE ejbca FROM PUBLIC;
\connect ejbca
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO ejbca;
SQL
