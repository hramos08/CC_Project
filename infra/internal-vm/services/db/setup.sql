-- ORG-DB: database and the two application roles (run once by provision.sh as postgres).
-- Passwords come from psql variables (files in /etc/cc/secrets), never from the command line.
SELECT 'CREATE ROLE app_rw LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_rw')\gexec
SELECT 'CREATE ROLE app_ro LOGIN' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_ro')\gexec
ALTER ROLE app_rw PASSWORD :'rw_pw';
ALTER ROLE app_ro PASSWORD :'ro_pw';
SELECT 'CREATE DATABASE org ENCODING ''UTF8''' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'org')\gexec
REVOKE ALL ON DATABASE org FROM PUBLIC;
GRANT CONNECT ON DATABASE org TO app_rw, app_ro;
\connect org
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO app_rw, app_ro;
CREATE TABLE IF NOT EXISTS news (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  title      text NOT NULL,
  body       text NOT NULL,
  author_id  bigint,
  created_at timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON news FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON news TO app_rw;
GRANT SELECT ON news TO app_ro;
