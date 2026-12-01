CREATE TABLE domain_offerings (
	domain           TEXT PRIMARY KEY REFERENCES member_domains(domain),
	did              TEXT NOT NULL,
	eligibility_mode TEXT NOT NULL CHECK(eligibility_mode IN ('pdsUsers','allowlist','open')),
	pds_endpoint     TEXT NOT NULL DEFAULT '',
	allowlist_json   TEXT NOT NULL DEFAULT '[]',
	provisioning     TEXT NOT NULL CHECK(provisioning IN ('auto','approval')),
	account_type     TEXT NOT NULL CHECK(account_type IN ('mailbox','sending','both')),
	tie_to_handle    INTEGER NOT NULL DEFAULT 1,
	reserved_json    TEXT NOT NULL DEFAULT '[]',
	min_length       INTEGER NOT NULL DEFAULT 1,
	max_accounts     INTEGER NOT NULL DEFAULT 25,
	per_user_cap     INTEGER NOT NULL DEFAULT 1,
	accountability   TEXT NOT NULL DEFAULT 'operator',
	status           TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published','paused','revoked')),
	record_uri       TEXT NOT NULL DEFAULT '',
	created_at       TEXT NOT NULL,
	updated_at       TEXT NOT NULL
, pds_scope TEXT NOT NULL DEFAULT 'specific' CHECK(pds_scope IN ('account','specific')));
CREATE TABLE domain_offering_claims (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	domain           TEXT NOT NULL REFERENCES domain_offerings(domain),
	claimant_did     TEXT NOT NULL,
	localpart        TEXT NOT NULL,
	address          TEXT NOT NULL,
	account_type     TEXT NOT NULL DEFAULT 'mailbox',
	status           TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','provisioning','active','failed','denied','blocked','cancelled','expired')),
	reason           TEXT NOT NULL DEFAULT '',
	claim_record_uri TEXT NOT NULL DEFAULT '',
	created_at       TEXT NOT NULL,
	decided_at       TEXT NOT NULL DEFAULT '',
	updated_at       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_domain_offerings_did ON domain_offerings(did);
CREATE INDEX idx_domain_offerings_discovery
	ON domain_offerings(status, eligibility_mode, pds_endpoint, domain);
CREATE INDEX idx_domain_offering_claims_domain ON domain_offering_claims(domain);
CREATE INDEX idx_domain_offering_claims_claimant ON domain_offering_claims(claimant_did, created_at);
CREATE UNIQUE INDEX idx_domain_offering_claims_active_localpart
	ON domain_offering_claims(domain, localpart)
	WHERE status IN ('pending','approved','provisioning','active','failed');
CREATE TABLE domain_offering_provider_policies (
	domain             TEXT PRIMARY KEY REFERENCES member_domains(domain),
	provider_did       TEXT NOT NULL,
	auto_allowed       INTEGER NOT NULL DEFAULT 0,
	platform_default   INTEGER NOT NULL DEFAULT 0,
	max_accounts       INTEGER NOT NULL DEFAULT 25,
	service_ready      INTEGER NOT NULL DEFAULT 0,
	created_at         TEXT NOT NULL,
	updated_at         TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_domain_offering_provider_default
	ON domain_offering_provider_policies(platform_default)
	WHERE platform_default = 1;
