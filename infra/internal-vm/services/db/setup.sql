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

-- Users of the web application (step 3). The password is an Argon2id hash and
-- the TOTP secret is encrypted with AES-256-GCM by the app (key = Docker secret
-- on the DMZ VM): a dump of this table reveals neither. totp_last_step stores the
-- last TOTP time step accepted, so a code that was already used is rejected.
CREATE TABLE IF NOT EXISTS users (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  username        text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9._-]{3,32}$'),
  password_hash   text NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
  totp_secret_enc text NOT NULL,
  totp_last_step  bigint NOT NULL DEFAULT 0,
  role            text NOT NULL CHECK (role IN ('editor', 'reader')),
  created_at      timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON users FROM PUBLIC;
-- app_rw: login (read the hash), create users (cli.js), record the TOTP step.
GRANT SELECT, INSERT ON users TO app_rw;
GRANT UPDATE (totp_last_step) ON users TO app_rw;
-- app_ro: only the public columns (author names next to the news), never the
-- hash or the TOTP secret (column privileges).
GRANT SELECT (id, username, role) ON users TO app_ro;

CREATE TABLE IF NOT EXISTS news (
  id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  title      text NOT NULL,
  body       text NOT NULL,
  author_id  bigint,
  created_at timestamptz NOT NULL DEFAULT now()
);
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'news_author_fk') THEN
    ALTER TABLE news ADD CONSTRAINT news_author_fk FOREIGN KEY (author_id) REFERENCES users (id);
  END IF;
END $$;
REVOKE ALL ON news FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON news TO app_rw;
GRANT SELECT ON news TO app_ro;
