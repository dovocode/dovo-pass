CREATE TABLE IF NOT EXISTS accounts (
  id uuid PRIMARY KEY, email text NOT NULL UNIQUE, profile jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS challenges (
  id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  value jsonb NOT NULL, expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash text PRIMARY KEY, account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS created_at timestamptz;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS last_used_at timestamptz;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS metadata jsonb;
CREATE UNIQUE INDEX IF NOT EXISTS sessions_by_id ON sessions(id);
CREATE INDEX IF NOT EXISTS sessions_by_account ON sessions(account_id,expires_at);
CREATE TABLE IF NOT EXISTS vaults (
  id uuid PRIMARY KEY, epoch integer NOT NULL DEFAULT 1, metadata jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS members (
  vault_id uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  role text NOT NULL CHECK(role IN ('owner','editor','viewer')), envelope jsonb NOT NULL,
  PRIMARY KEY(vault_id,account_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_vault_owner ON members(vault_id) WHERE role='owner';
CREATE TABLE IF NOT EXISTS records (
  id uuid PRIMARY KEY, vault_id uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  revision integer NOT NULL, value jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS records_by_vault ON records(vault_id);
CREATE TABLE IF NOT EXISTS record_history (
  record_id uuid NOT NULL REFERENCES records(id) ON DELETE CASCADE,
  revision integer NOT NULL, value jsonb NOT NULL,
  superseded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(record_id, revision)
);
CREATE INDEX IF NOT EXISTS record_history_by_record ON record_history(record_id, revision DESC);
CREATE TABLE IF NOT EXISTS blobs (
  id uuid PRIMARY KEY, item_id uuid NOT NULL REFERENCES records(id) ON DELETE CASCADE,
  value jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
  id uuid PRIMARY KEY, account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  public_key text NOT NULL, metadata jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), last_seen_at timestamptz,
  revoked_at timestamptz
);
CREATE INDEX IF NOT EXISTS devices_by_account ON devices(account_id,created_at DESC);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS device_id uuid;
CREATE TABLE IF NOT EXISTS mfa_totp (
  account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  secret_cipher text, pending_cipher text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code_hash text NOT NULL, used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(account_id, code_hash)
);
CREATE TABLE IF NOT EXISTS share_links (
  id uuid PRIMARY KEY, vault_id uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  item_id uuid NOT NULL REFERENCES records(id) ON DELETE CASCADE,
  owner_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  ciphertext jsonb NOT NULL, expires_at timestamptz, max_views integer,
  views integer NOT NULL DEFAULT 0, revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS share_links_by_owner ON share_links(owner_id,created_at DESC);
CREATE TABLE IF NOT EXISTS agents (
  id uuid PRIMARY KEY, owner_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  name text, metadata jsonb, box_key text NOT NULL, token_hash text NOT NULL UNIQUE
);
-- Legacy names are encrypted by their owner on the next online unlock, then cleared.
ALTER TABLE agents ALTER COLUMN name DROP NOT NULL;
ALTER TABLE agents ADD COLUMN IF NOT EXISTS metadata jsonb;
CREATE TABLE IF NOT EXISTS grants (
  id uuid PRIMARY KEY, agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  vault_id uuid NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
  item_id uuid NOT NULL REFERENCES records(id) ON DELETE CASCADE,
  issuer_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL, value jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS grants_by_agent ON grants(agent_id,expires_at);
CREATE TABLE IF NOT EXISTS audit (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, actor_id uuid NOT NULL,
  vault_id uuid, action text NOT NULL, subject_id uuid,
  created_at timestamptz NOT NULL DEFAULT now()
);
