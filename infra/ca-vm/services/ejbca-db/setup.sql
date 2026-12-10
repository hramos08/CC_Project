-- EJBCA-DB: role and database of EJBCA (run by provision.sh as postgres; safe to run again).
-- The password is set with \set from stdin, never on a command line.
SELECT 'CREATE ROLE ejbca LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ejbca')\gexec
ALTER ROLE ejbca PASSWORD :'pw';
SELECT 'CREATE DATABASE ejbca OWNER ejbca ENCODING ''UTF8''' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'ejbca')\gexec
REVOKE ALL ON DATABASE ejbca FROM PUBLIC;
\connect ejbca
REVOKE ALL ON SCHEMA public FROM PUBLIC;
ALTER SCHEMA public OWNER TO ejbca;
