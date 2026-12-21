-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Empty Relay v23 schema and ledger from 3fc9e43e.

CREATE TABLE consumed_console_tickets (
			jti        TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL
		);

CREATE TABLE accounts_contacts(did TEXT PRIMARY KEY,operation TEXT NOT NULL,digest TEXT NOT NULL,message_hash TEXT NOT NULL,applied INTEGER NOT NULL DEFAULT 0);

CREATE TABLE inbox_domain_usage (
		domain TEXT NOT NULL PRIMARY KEY REFERENCES member_domains(domain) ON DELETE RESTRICT
	);

CREATE TABLE members (
			did              TEXT PRIMARY KEY,
			status           TEXT NOT NULL DEFAULT 'active',
			suspend_reason   TEXT NOT NULL DEFAULT '',
			send_count       INTEGER NOT NULL DEFAULT 0,
			hourly_limit     INTEGER NOT NULL DEFAULT 50,
			daily_limit      INTEGER NOT NULL DEFAULT 500,
			founding_member  INTEGER NOT NULL DEFAULT 0,
			account_class    TEXT NOT NULL DEFAULT 'standard',
			domain_cap_override INTEGER CHECK(domain_cap_override BETWEEN 1 AND 1000),
			created_at       TEXT NOT NULL,
			updated_at       TEXT NOT NULL
		, did_verified INTEGER NOT NULL DEFAULT 0, terms_accepted_at TEXT NOT NULL DEFAULT '', terms_version TEXT NOT NULL DEFAULT '', contact_email TEXT NOT NULL DEFAULT '', email_verified INTEGER NOT NULL DEFAULT 0, email_verify_token TEXT NOT NULL DEFAULT '', email_verify_expires TEXT NOT NULL DEFAULT '', pending_email TEXT NOT NULL DEFAULT '', deletion_requested_at TEXT NOT NULL DEFAULT '', deletion_cooldown_ends_at TEXT NOT NULL DEFAULT '', deletion_completed_at TEXT NOT NULL DEFAULT '', deletion_reason TEXT NOT NULL DEFAULT '', deletion_export_ready_at TEXT NOT NULL DEFAULT '', deletion_reminder_sent_at TEXT NOT NULL DEFAULT '', deletion_contact_email TEXT NOT NULL DEFAULT '', plan TEXT NOT NULL DEFAULT 'self-host', warming_override TEXT NOT NULL DEFAULT '');

CREATE TABLE member_domains (
			domain           TEXT PRIMARY KEY,
			did              TEXT NOT NULL REFERENCES members(did),
			api_key_hash     BLOB NOT NULL,
			dkim_rsa_privkey BLOB NOT NULL,
			dkim_ed_privkey  BLOB NOT NULL,
			dkim_selector    TEXT NOT NULL,
			created_at       TEXT NOT NULL,
			hourly_limit_override INTEGER NOT NULL DEFAULT 0,
			daily_limit_override  INTEGER NOT NULL DEFAULT 0
		, forward_to TEXT NOT NULL DEFAULT '', contact_email TEXT NOT NULL DEFAULT '', attestation_rkey TEXT NOT NULL DEFAULT '', attestation_published_at TEXT NOT NULL DEFAULT '', email_verify_token TEXT DEFAULT '', email_verify_expires TEXT DEFAULT '', paused_at TEXT NOT NULL DEFAULT '', pause_reason TEXT NOT NULL DEFAULT '', warmup_eligible INTEGER NOT NULL DEFAULT 1, api_key_last_used_at TEXT NOT NULL DEFAULT '', api_key_regenerated_at TEXT NOT NULL DEFAULT '', warming_phase TEXT NOT NULL DEFAULT '', warm_start_at TEXT NOT NULL DEFAULT '', warming_override TEXT NOT NULL DEFAULT '', setup_nudge_count INTEGER NOT NULL DEFAULT 0, setup_nudge_last_at TEXT NOT NULL DEFAULT '', setup_nudge_optout INTEGER NOT NULL DEFAULT 0);

CREATE TABLE api_keys (
			id            TEXT PRIMARY KEY,
			member_did    TEXT NOT NULL REFERENCES members(did),
			key_hash      BLOB NOT NULL,
			name          TEXT NOT NULL DEFAULT '',
			scope_domain  TEXT NOT NULL DEFAULT '',
			created_at    TEXT NOT NULL,
			last_used_at  TEXT NOT NULL DEFAULT '',
			revoked_at    TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE pending_enrollments (
			token       TEXT PRIMARY KEY,
			did         TEXT NOT NULL,
			domain      TEXT NOT NULL UNIQUE,
			created_at  TEXT NOT NULL,
			expires_at  TEXT NOT NULL
		, contact_email TEXT NOT NULL DEFAULT '', terms_accepted INTEGER NOT NULL DEFAULT 0);

CREATE TABLE oauth_auth_requests (
			state                   TEXT PRIMARY KEY,
			authserver_url          TEXT NOT NULL,
			account_did             TEXT NOT NULL DEFAULT '',
			scopes                  TEXT NOT NULL, -- space-delimited
			request_uri             TEXT NOT NULL,
			authserver_token_endpoint TEXT NOT NULL,
			authserver_revocation_endpoint TEXT NOT NULL DEFAULT '',
			pkce_verifier           TEXT NOT NULL,
			dpop_authserver_nonce   TEXT NOT NULL DEFAULT '',
			dpop_privatekey_multibase TEXT NOT NULL,
			pending_domain          TEXT NOT NULL DEFAULT '',
			pending_attestation     TEXT NOT NULL DEFAULT '', -- JSON blob of record to publish
			expires_at              TEXT NOT NULL,
			created_at              TEXT NOT NULL
		, pkce_verifier_ct BLOB, pkce_verifier_nonce BLOB, dpop_privatekey_ct BLOB, dpop_privatekey_nonce BLOB, kek_version INTEGER NOT NULL DEFAULT 0, client_id TEXT NOT NULL DEFAULT '');

CREATE TABLE oauth_sessions (
			account_did             TEXT NOT NULL,
			session_id              TEXT NOT NULL,
			host_url                TEXT NOT NULL,
			authserver_url          TEXT NOT NULL,
			authserver_token_endpoint TEXT NOT NULL,
			authserver_revocation_endpoint TEXT NOT NULL DEFAULT '',
			scopes                  TEXT NOT NULL,
			access_token            TEXT NOT NULL,
			refresh_token           TEXT NOT NULL,
			dpop_authserver_nonce   TEXT NOT NULL DEFAULT '',
			dpop_host_nonce         TEXT NOT NULL DEFAULT '',
			dpop_privatekey_multibase TEXT NOT NULL,
			created_at              TEXT NOT NULL,
			updated_at              TEXT NOT NULL, access_token_ct BLOB, access_token_nonce BLOB, refresh_token_ct BLOB, refresh_token_nonce BLOB, dpop_privatekey_ct BLOB, dpop_privatekey_nonce BLOB, kek_version INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (account_did, session_id)
		);

CREATE TABLE member_review_notes (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did    TEXT NOT NULL,
			action        TEXT NOT NULL,
			actor         TEXT NOT NULL DEFAULT '',
			note          TEXT NOT NULL DEFAULT '',
			reviewed_at   TEXT NOT NULL
		);

CREATE TABLE oauth_signins (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			did         TEXT NOT NULL,
			handle      TEXT NOT NULL DEFAULT '',
			pds         TEXT NOT NULL DEFAULT '',
			domain      TEXT NOT NULL DEFAULT '',
			flow        TEXT NOT NULL,                  -- 'attestation', 'recovery', 'enroll_auth'
			created_at  TEXT NOT NULL
		);

CREATE TABLE app_grants (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did TEXT NOT NULL REFERENCES members(did),
			app_did    TEXT NOT NULL,
			domain     TEXT NOT NULL,
			created_at TEXT NOT NULL,
			revoked_at TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE operator_roles (
			did        TEXT PRIMARY KEY,
			role       TEXT NOT NULL,
			created_at TEXT NOT NULL,
			created_by TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE operator_role_audit (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			did        TEXT NOT NULL,
			action     TEXT NOT NULL,
			role       TEXT NOT NULL DEFAULT '',
			actor      TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		);

CREATE TABLE operator_action_audit (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			actor        TEXT NOT NULL DEFAULT '',
			actor_source TEXT NOT NULL DEFAULT '',
			action       TEXT NOT NULL,
			target       TEXT NOT NULL DEFAULT '',
			detail       TEXT NOT NULL DEFAULT '',
			created_at   TEXT NOT NULL
		);

CREATE TABLE newsletter_subscribers (
		email             TEXT PRIMARY KEY,
		source            TEXT NOT NULL,
		consent_note      TEXT NOT NULL DEFAULT '',
		unsubscribe_token TEXT NOT NULL UNIQUE,
		subscribed_at     TEXT NOT NULL,
		unsubscribed_at   TEXT NOT NULL DEFAULT '',
		status            TEXT NOT NULL DEFAULT 'subscribed'
	);

CREATE TABLE deletion_audit (
			id                INTEGER PRIMARY KEY AUTOINCREMENT,
			anon_did          TEXT NOT NULL,
			completed_at      TEXT NOT NULL,
			reason            TEXT NOT NULL DEFAULT '',
			labeler_revoked   INTEGER NOT NULL DEFAULT 0
		);

CREATE TABLE account_lifetime_counters (
			name TEXT PRIMARY KEY, value INTEGER NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE email_aliases (
	id                INTEGER PRIMARY KEY,
	did               TEXT NOT NULL,
	alias_localpart   TEXT NOT NULL,
	alias_domain      TEXT NOT NULL,
	target_email      TEXT NOT NULL,
	enabled           INTEGER NOT NULL DEFAULT 1,
	created_at        TIMESTAMP NOT NULL,
	revoked_at        TIMESTAMP NULL,
	last_forwarded_at TIMESTAMP NULL,
	bounce_count      INTEGER NOT NULL DEFAULT 0,
	UNIQUE (alias_localpart, alias_domain)
);

CREATE TABLE address_allocations (
	domain       TEXT NOT NULL,
	localpart    TEXT NOT NULL,
	claimant_did TEXT NOT NULL,
	kind         TEXT NOT NULL DEFAULT 'alias' CHECK (kind = 'alias'),
	state        TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'released')),
	source       TEXT NOT NULL DEFAULT 'direct',
	created_at   TEXT NOT NULL,
	updated_at   TEXT NOT NULL,
	PRIMARY KEY (domain, localpart)
);

CREATE TABLE inbound_routes (
	id                  INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_did           TEXT NOT NULL,
	match_localpart     TEXT NOT NULL DEFAULT '*',
	match_domain        TEXT NOT NULL,
	webhook_endpoint_id INTEGER NOT NULL,
	enabled             INTEGER NOT NULL DEFAULT 1,
	created_at          TEXT NOT NULL,
	revoked_at          TEXT NOT NULL DEFAULT '',
	UNIQUE (match_localpart, match_domain)
);

CREATE TABLE domain_inbound_modes (
	domain                  TEXT PRIMARY KEY REFERENCES member_domains(domain) ON DELETE CASCADE,
	desired_mode            TEXT NOT NULL CHECK(desired_mode IN ('external','none','forward_all')),
	effective_mode          TEXT NOT NULL CHECK(effective_mode IN ('external','none','forward_all')),
	transition_status       TEXT NOT NULL DEFAULT 'active' CHECK(transition_status IN ('active','awaiting_dns','propagating','blocked')),
	dns_match_at            TEXT NOT NULL DEFAULT '',
	transition_requested_at TEXT NOT NULL DEFAULT '',
	version                 INTEGER NOT NULL DEFAULT 1,
	updated_at              TEXT NOT NULL
);

CREATE TABLE domain_inbound_mode_events (
	id                     INTEGER PRIMARY KEY AUTOINCREMENT,
	domain                 TEXT NOT NULL REFERENCES member_domains(domain) ON DELETE CASCADE,
	actor_did              TEXT NOT NULL,
	from_desired_mode      TEXT NOT NULL,
	from_effective_mode    TEXT NOT NULL,
	to_desired_mode        TEXT NOT NULL,
	to_effective_mode      TEXT NOT NULL,
	transition_status      TEXT NOT NULL,
	reason                 TEXT NOT NULL DEFAULT '',
	created_at             TEXT NOT NULL
);

CREATE INDEX idx_consumed_console_tickets_expiry
			ON consumed_console_tickets(expires_at);

CREATE INDEX idx_member_domains_did ON member_domains(did);

CREATE INDEX idx_api_keys_member ON api_keys(member_did);

CREATE INDEX idx_pending_enrollments_expires ON pending_enrollments(expires_at);

CREATE INDEX idx_oauth_auth_requests_expires ON oauth_auth_requests(expires_at);

CREATE INDEX idx_member_review_notes_did ON member_review_notes(member_did);

CREATE INDEX idx_member_review_notes_reviewed_at ON member_review_notes(reviewed_at);

CREATE INDEX idx_oauth_signins_created_at ON oauth_signins(created_at);

CREATE INDEX idx_oauth_signins_did ON oauth_signins(did);

CREATE INDEX idx_app_grants_member ON app_grants(member_did);

CREATE INDEX idx_app_grants_app_domain ON app_grants(app_did, domain);

CREATE INDEX idx_operator_role_audit_did ON operator_role_audit(did);

CREATE INDEX idx_operator_action_audit_created ON operator_action_audit(created_at);

CREATE INDEX idx_members_status_created ON members(status, created_at);

CREATE INDEX idx_members_deletion_cooldown
		 ON members(deletion_cooldown_ends_at)
		 WHERE deletion_cooldown_ends_at != '';

CREATE INDEX idx_deletion_audit_completed_at ON deletion_audit(completed_at);

CREATE INDEX idx_email_aliases_did ON email_aliases(did);

CREATE INDEX idx_address_allocations_claimant
	ON address_allocations(claimant_did, state);

CREATE INDEX idx_inbound_routes_did ON inbound_routes(owner_did);

CREATE INDEX idx_domain_inbound_mode_events_domain
	ON domain_inbound_mode_events(domain, id DESC);

CREATE TRIGGER trg_lifetime_signups
			AFTER INSERT ON members
			BEGIN
				INSERT INTO account_lifetime_counters (name, value, updated_at)
					VALUES ('signups_total', 1, strftime('%Y-%m-%dT%H:%M:%SZ','now'))
					ON CONFLICT(name) DO UPDATE SET value = value + 1, updated_at = excluded.updated_at;
			END;

-- Relay-only schema below this line.

CREATE TABLE schema_version (
			version       INTEGER PRIMARY KEY,
			description   TEXT NOT NULL DEFAULT '',
			applied_at    TEXT NOT NULL,
			binary_marker TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE verp_bounce_claims (
	member_did     TEXT NOT NULL,
	recipient_hash TEXT NOT NULL,
	issued_day     TEXT NOT NULL,
	bounce_class   TEXT NOT NULL,
	claimed_at     TEXT NOT NULL,
	PRIMARY KEY (member_did, recipient_hash, issued_day, bounce_class)
);

CREATE TABLE fbl_report_claims (
		member_did TEXT NOT NULL,
		message_id_hash TEXT NOT NULL,
		recipient_hash TEXT NOT NULL DEFAULT '',
		claimed_at TEXT NOT NULL,
		PRIMARY KEY (member_did, message_id_hash, recipient_hash)
	);

CREATE TABLE pds_submission_accounting (member_did TEXT NOT NULL, operation_key TEXT NOT NULL, recipient_key TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('uncharged','charged')), message_id INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(member_did,operation_key,recipient_key));

CREATE TABLE pds_local_delivery_targets (member_did TEXT NOT NULL, operation_key TEXT NOT NULL, recipient_key TEXT NOT NULL, target TEXT NOT NULL CHECK(target<>''), PRIMARY KEY(member_did,operation_key,recipient_key));

CREATE TABLE accounts_mail_receipts(id TEXT PRIMARY KEY,digest TEXT NOT NULL,did TEXT NOT NULL,created_at INTEGER NOT NULL);

CREATE TABLE account_notice_receipts (
		did_hash BLOB PRIMARY KEY NOT NULL, last_id INTEGER NOT NULL
	);

CREATE TABLE sentinel_alert_reviews (
 alert_id INTEGER PRIMARY KEY REFERENCES sentinel_alerts(id) ON DELETE CASCADE,
 actor TEXT NOT NULL, reason TEXT NOT NULL, reviewed_at TEXT NOT NULL);

CREATE TABLE member_support_tiers (
 member_did TEXT PRIMARY KEY, tier TEXT NOT NULL, updated_at TEXT NOT NULL);

CREATE TABLE member_mail_state (
	member_did TEXT PRIMARY KEY,
	send_count INTEGER NOT NULL DEFAULT 0,
	warming_override TEXT NOT NULL DEFAULT '',
	mail_updated_at TEXT NOT NULL DEFAULT ''
, last_account_effect_id INTEGER NOT NULL DEFAULT 0);

CREATE TABLE domain_mail_state (
	domain TEXT PRIMARY KEY,
	member_did TEXT NOT NULL,
	dkim_rsa_privkey BLOB NOT NULL,
	dkim_ed_privkey BLOB NOT NULL,
	paused_at TEXT NOT NULL DEFAULT '',
	pause_reason TEXT NOT NULL DEFAULT '',
	warmup_eligible INTEGER NOT NULL DEFAULT 0,
	warming_phase TEXT NOT NULL DEFAULT '',
	warm_start_at TEXT NOT NULL DEFAULT '',
	warming_override TEXT NOT NULL DEFAULT '',
	api_key_last_used_at TEXT NOT NULL DEFAULT ''
, ownership_id TEXT NOT NULL DEFAULT '', selector TEXT NOT NULL DEFAULT '');

CREATE TABLE api_key_mail_state (
	key_id TEXT PRIMARY KEY,
	member_did TEXT NOT NULL,
	last_used_at TEXT NOT NULL
);

CREATE TABLE alias_mail_state (
	alias_id INTEGER PRIMARY KEY,
	member_did TEXT NOT NULL,
	last_forwarded_at TIMESTAMP,
	bounce_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE member_mail_holds (
			member_did TEXT NOT NULL,
			source     TEXT NOT NULL CHECK (source IN ('bounce', 'sentinel')),
			reason     TEXT NOT NULL CHECK (reason <> ''),
			held_at    TEXT NOT NULL,
			PRIMARY KEY (member_did, source)
		);

CREATE TABLE messages (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did  TEXT NOT NULL,
			from_addr   TEXT NOT NULL,
			to_addr     TEXT NOT NULL,
			message_id  TEXT NOT NULL,
			status      TEXT NOT NULL,
			smtp_code   INTEGER NOT NULL DEFAULT 0,
			created_at  TEXT NOT NULL,
			delivered_at TEXT NOT NULL DEFAULT ''
		, content_fingerprint TEXT NOT NULL DEFAULT '', is_test INTEGER NOT NULL DEFAULT 0, category TEXT NOT NULL DEFAULT '', cleared_at TEXT NOT NULL DEFAULT '', cleared_actor TEXT NOT NULL DEFAULT '', cleared_reason TEXT NOT NULL DEFAULT '');

CREATE TABLE rate_counters (
			member_did   TEXT NOT NULL,
			window_type  TEXT NOT NULL,
			window_start TEXT NOT NULL,
			count        INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (member_did, window_type, window_start)
		);

CREATE TABLE domain_rate_counters (
			member_did   TEXT NOT NULL,
			domain       TEXT NOT NULL,
			window_type  TEXT NOT NULL,
			window_start TEXT NOT NULL,
			count        INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (member_did, domain, window_type, window_start)
		);

CREATE TABLE feedback_events (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did  TEXT NOT NULL,
			event_type  TEXT NOT NULL,
			message_id  TEXT NOT NULL DEFAULT '',
			recipient   TEXT NOT NULL DEFAULT '',
			details     TEXT NOT NULL DEFAULT '',
			created_at  TEXT NOT NULL
		);

CREATE TABLE bypass_dids (
			did        TEXT PRIMARY KEY,
			expires_at TEXT NOT NULL DEFAULT '',
			reason     TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE bypass_audit (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			did        TEXT NOT NULL,
			action     TEXT NOT NULL,             -- 'add' or 'remove'
			reason     TEXT NOT NULL DEFAULT '',
			expires_at TEXT NOT NULL DEFAULT '',  -- only meaningful for 'add'
			created_at TEXT NOT NULL
		);

CREATE TABLE suppressions (
			member_did      TEXT NOT NULL,
			recipient_addr  TEXT NOT NULL,
			source          TEXT NOT NULL,
			created_at      TEXT NOT NULL,
			PRIMARY KEY (member_did, recipient_addr)
		);

CREATE TABLE provider_delivery_holds (
			id                   INTEGER PRIMARY KEY AUTOINCREMENT,
			provider             TEXT NOT NULL,
			active               INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
			reason               TEXT NOT NULL,
			source               TEXT NOT NULL,
			opened_at            TEXT NOT NULL,
			updated_at           TEXT NOT NULL,
			last_blocked_at      TEXT NOT NULL DEFAULT '',
			last_blocked_code    INTEGER NOT NULL DEFAULT 0,
			block_count          INTEGER NOT NULL DEFAULT 0 CHECK (block_count >= 0),
			prevented_count      INTEGER NOT NULL DEFAULT 0 CHECK (prevented_count >= 0),
			last_prevented_at    TEXT NOT NULL DEFAULT '',
			probe_allowance      INTEGER NOT NULL DEFAULT 0 CHECK (probe_allowance IN (0, 1)),
			last_probe_at        TEXT NOT NULL DEFAULT '',
			last_probe_status    TEXT NOT NULL DEFAULT '',
			last_probe_smtp_code INTEGER NOT NULL DEFAULT 0,
			released_at          TEXT NOT NULL DEFAULT '',
			released_by          TEXT NOT NULL DEFAULT '',
			release_reason       TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE send_test_results (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain TEXT NOT NULL,
			receiver TEXT NOT NULL,
			message_id TEXT NOT NULL,
			sent_at INTEGER NOT NULL,
			fetched_at INTEGER NOT NULL DEFAULT 0,
			dkim_result TEXT NOT NULL DEFAULT '',
			spf_result TEXT NOT NULL DEFAULT '',
			dmarc_result TEXT NOT NULL DEFAULT '',
			raw_auth_results TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE application_bounce_reports (
		message_row_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
		route_id INTEGER NOT NULL,
		endpoint_id INTEGER NOT NULL,
		failed_status TEXT NOT NULL DEFAULT '',
		diagnostic TEXT NOT NULL DEFAULT '',
		failed_at TEXT NOT NULL DEFAULT '',
		handled_at TEXT NOT NULL DEFAULT '',
		delivery_id INTEGER NOT NULL DEFAULT 0
	);

CREATE TABLE relay_events (
			id                 INTEGER PRIMARY KEY AUTOINCREMENT,
			action_id          INTEGER NOT NULL,
			kafka_offset       INTEGER NOT NULL UNIQUE,
			ingested_at        TEXT NOT NULL,
			event_timestamp    TEXT NOT NULL,
			action_name        TEXT NOT NULL,
			event_type         TEXT NOT NULL,
			sender_did         TEXT NOT NULL DEFAULT '',
			sender_domain      TEXT NOT NULL DEFAULT '',
			recipient_domain   TEXT NOT NULL DEFAULT '',
			smtp_code          INTEGER,
			delivery_status    TEXT NOT NULL DEFAULT '',
			reject_reason      TEXT NOT NULL DEFAULT '',
			verdicts           TEXT NOT NULL DEFAULT '[]',
			labels_applied     TEXT NOT NULL DEFAULT '[]',
			raw                TEXT NOT NULL
		, content_fingerprint TEXT NOT NULL DEFAULT '');

CREATE TABLE inbound_messages (
			id                INTEGER PRIMARY KEY AUTOINCREMENT,
			received_at       TEXT NOT NULL,
			envelope_from     TEXT NOT NULL,
			envelope_to       TEXT NOT NULL,
			local_part        TEXT NOT NULL,
			domain            TEXT NOT NULL,
			classification    TEXT NOT NULL DEFAULT '',
			member_did        TEXT NOT NULL DEFAULT '',
			subject           TEXT NOT NULL DEFAULT '',
			size_bytes        INTEGER NOT NULL,
			raw_headers       TEXT NOT NULL,
			payload_summary   TEXT NOT NULL DEFAULT '',
			disposition       TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE dmarc_reports (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			inbound_id      INTEGER NOT NULL DEFAULT 0,
			report_id       TEXT    NOT NULL,
			org_name        TEXT    NOT NULL,
			reporter_email  TEXT    NOT NULL DEFAULT '',
			date_begin      TEXT    NOT NULL,
			date_end        TEXT    NOT NULL,
			domain          TEXT    NOT NULL,
			policy          TEXT    NOT NULL DEFAULT '',
			adkim           TEXT    NOT NULL DEFAULT '',
			aspf            TEXT    NOT NULL DEFAULT '',
			ingested_at     TEXT    NOT NULL
		);

CREATE TABLE dmarc_records (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			report_id     INTEGER NOT NULL,
			source_ip     TEXT    NOT NULL,
			count         INTEGER NOT NULL DEFAULT 0,
			disposition   TEXT    NOT NULL DEFAULT 'none',
			dkim_result   TEXT    NOT NULL DEFAULT '',
			spf_result    TEXT    NOT NULL DEFAULT '',
			header_from   TEXT    NOT NULL DEFAULT '',
			dkim_domain   TEXT    NOT NULL DEFAULT '',
			spf_domain    TEXT    NOT NULL DEFAULT ''
		);

CREATE TABLE pending_notifications (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			kind            TEXT NOT NULL,
			recipient       TEXT NOT NULL,
			payload         TEXT NOT NULL,
			created_at      INTEGER NOT NULL,
			attempts        INTEGER NOT NULL DEFAULT 0,
			next_attempt_at INTEGER NOT NULL,
			last_error      TEXT,
			dead_letter     INTEGER NOT NULL DEFAULT 0
		);

CREATE TABLE pending_revocations (
			did             TEXT NOT NULL PRIMARY KEY,
			reason          TEXT NOT NULL DEFAULT '',
			attempt_count   INTEGER NOT NULL DEFAULT 0,
			next_attempt_at TEXT NOT NULL DEFAULT '',
			last_error      TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL
		);

CREATE TABLE pending_unrevocations (
			did             TEXT NOT NULL PRIMARY KEY,
			reason          TEXT NOT NULL DEFAULT '',
			attempt_count   INTEGER NOT NULL DEFAULT 0,
			next_attempt_at TEXT NOT NULL DEFAULT '',
			last_error      TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL
		);

CREATE TABLE warmup_seed_addresses (
			email      TEXT PRIMARY KEY,
			active     INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);

CREATE TABLE operator_warmup_sends (
			id               INTEGER PRIMARY KEY AUTOINCREMENT,
			message_id       TEXT NOT NULL UNIQUE,
			recipient        TEXT NOT NULL,
			recipient_domain TEXT NOT NULL,
			sender_domain    TEXT NOT NULL,
			from_addr        TEXT NOT NULL,
			status           TEXT NOT NULL DEFAULT 'queued',
			smtp_code        INTEGER NOT NULL DEFAULT 0,
			error            TEXT NOT NULL DEFAULT '',
			created_at       TEXT NOT NULL,
			delivered_at     TEXT NOT NULL DEFAULT '',
			subject          TEXT NOT NULL DEFAULT '',
			kind             TEXT NOT NULL DEFAULT 'shared_platform',
			sender_did       TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE sentinel_profiles (
			member_did                 TEXT PRIMARY KEY,
			ema_hourly_volume          REAL NOT NULL DEFAULT 0,
			ema_bounce_rate            REAL NOT NULL DEFAULT 0,
			ema_complaint_rate         REAL NOT NULL DEFAULT 0,
			ema_recipient_entropy      REAL NOT NULL DEFAULT 0,
			ema_send_hour_entropy      REAL NOT NULL DEFAULT 0,
			window_start               TEXT NOT NULL,
			window_sends               INTEGER NOT NULL DEFAULT 0,
			window_bounces             INTEGER NOT NULL DEFAULT 0,
			window_complaints          INTEGER NOT NULL DEFAULT 0,
			window_unique_fingerprints INTEGER NOT NULL DEFAULT 0,
			window_total_fingerprints  INTEGER NOT NULL DEFAULT 0,
			completed_windows          INTEGER NOT NULL DEFAULT 0,
			tier                       TEXT NOT NULL DEFAULT 'green',
			tier_changed_at            TEXT NOT NULL DEFAULT '',
			first_seen                 TEXT NOT NULL,
			last_seen                  TEXT NOT NULL,
			updated_at                 TEXT NOT NULL
		, clean_windows INTEGER NOT NULL DEFAULT 0, window_suppression_bypasses INTEGER NOT NULL DEFAULT 0);

CREATE TABLE sentinel_window_fingerprints (
			member_did          TEXT NOT NULL,
			content_fingerprint TEXT NOT NULL,
			PRIMARY KEY (member_did, content_fingerprint)
		);

CREATE TABLE sentinel_recipient_attempts (
			member_did      TEXT NOT NULL,
			recipient_hash  TEXT NOT NULL,
			bounced         INTEGER NOT NULL DEFAULT 0,
			first_attempted TEXT NOT NULL,
			PRIMARY KEY (member_did, recipient_hash)
		);

CREATE TABLE sentinel_alerts (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did      TEXT NOT NULL,
			alert_tier      TEXT NOT NULL,
			rule_name       TEXT NOT NULL,
			summary         TEXT NOT NULL,
			metrics_json    TEXT NOT NULL,
			action_taken    TEXT NOT NULL,
			acknowledged    INTEGER NOT NULL DEFAULT 0,
			acknowledged_by TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL,
			resolved_at     TEXT NOT NULL DEFAULT ''
		, delivery_attempts INTEGER NOT NULL DEFAULT 0, last_delivery_error TEXT NOT NULL DEFAULT '', delivery_status TEXT NOT NULL DEFAULT 'pending', acknowledged_at TEXT NOT NULL DEFAULT '');

CREATE TABLE sentinel_overrides (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did      TEXT NOT NULL,
			override_type   TEXT NOT NULL,
			threshold_mult  REAL NOT NULL DEFAULT 1.0,
			reason          TEXT NOT NULL,
			created_by      TEXT NOT NULL,
			created_at      TEXT NOT NULL,
			expires_at      TEXT NOT NULL DEFAULT '',
			superseded_at   TEXT NOT NULL DEFAULT '',
			superseded_by   INTEGER
		);

CREATE TABLE sentinel_window_recipient_domains (
			member_did TEXT NOT NULL,
			domain     TEXT NOT NULL,
			count      INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (member_did, domain)
		);

CREATE TABLE sentinel_hourly_baselines (
			member_did   TEXT NOT NULL,
			hour_of_day  INTEGER NOT NULL,
			ema_volume   REAL NOT NULL DEFAULT 0,
			observations INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (member_did, hour_of_day)
		);

CREATE TABLE webhook_endpoints (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did      TEXT NOT NULL,
			url             TEXT NOT NULL,
			secret          TEXT NOT NULL,
			event_filter    TEXT NOT NULL DEFAULT '*',
			active          INTEGER NOT NULL DEFAULT 1,
			description     TEXT NOT NULL DEFAULT '',
			created_at      TEXT NOT NULL,
			updated_at      TEXT NOT NULL,
			last_fired_at   TEXT NOT NULL DEFAULT '',
			last_status     INTEGER NOT NULL DEFAULT 0,
			last_error      TEXT NOT NULL DEFAULT '',
			delivered_count INTEGER NOT NULL DEFAULT 0,
			failed_count    INTEGER NOT NULL DEFAULT 0
		);

CREATE TABLE webhook_deliveries (
			id               TEXT PRIMARY KEY,
			endpoint_id      INTEGER NOT NULL REFERENCES webhook_endpoints(id),
			member_did       TEXT NOT NULL,
			event_type       TEXT NOT NULL,
			payload          BLOB NOT NULL,
			idempotency_key  TEXT NOT NULL DEFAULT '',
			attempt_count    INTEGER NOT NULL DEFAULT 0,
			next_attempt_at  TEXT NOT NULL,
			last_status      INTEGER NOT NULL DEFAULT 0,
			last_error       TEXT NOT NULL DEFAULT '',
			succeeded_at     TEXT NOT NULL DEFAULT '',
			dead_at          TEXT NOT NULL DEFAULT '',
			created_at       TEXT NOT NULL,
			updated_at       TEXT NOT NULL
		);

CREATE TABLE lifetime_counters (
			name       TEXT PRIMARY KEY,
			value      INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		);

CREATE TABLE data_migrations (
			name TEXT PRIMARY KEY,
			applied_at TEXT NOT NULL,
			affected_rows INTEGER NOT NULL DEFAULT 0,
			notes TEXT NOT NULL DEFAULT ''
		);

CREATE TABLE inbound_webhook_endpoints (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	owner_did       TEXT NOT NULL,
	url             TEXT NOT NULL,
	hmac_secret     TEXT NOT NULL,
	payload_mode    TEXT NOT NULL DEFAULT 'raw',
	static_headers  TEXT NOT NULL DEFAULT '',
	created_at      TEXT NOT NULL,
	disabled_at     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE inbound_webhook_deliveries (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	endpoint_id      INTEGER NOT NULL REFERENCES inbound_webhook_endpoints(id),
	alias_id         INTEGER,
	payload          BLOB NOT NULL,
	envelope_from    TEXT NOT NULL DEFAULT '',
	envelope_to      TEXT NOT NULL DEFAULT '',
	auth_results     TEXT NOT NULL DEFAULT '',
	attempts         INTEGER NOT NULL DEFAULT 0,
	next_attempt_at  TEXT NOT NULL,
	status           TEXT NOT NULL DEFAULT 'queued',
	created_at       TEXT NOT NULL,
	delivered_at     TEXT NOT NULL DEFAULT '',
	application_bounce INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE account_cleanup_receipts (
			operation_id TEXT PRIMARY KEY,
			request_digest TEXT NOT NULL
		);

CREATE INDEX idx_verp_bounce_claims_claimed ON verp_bounce_claims(claimed_at);

CREATE INDEX idx_pds_submission_message ON pds_submission_accounting(message_id);

CREATE INDEX accounts_mail_receipts_created ON accounts_mail_receipts(created_at);

CREATE INDEX idx_domain_mail_state_member ON domain_mail_state(member_did);

CREATE INDEX idx_api_key_mail_state_member ON api_key_mail_state(member_did);

CREATE INDEX idx_alias_mail_state_member ON alias_mail_state(member_did);

CREATE INDEX idx_messages_member ON messages(member_did);

CREATE INDEX idx_messages_message_id ON messages(message_id);

CREATE INDEX idx_messages_status ON messages(status);

CREATE INDEX idx_messages_member_created ON messages(member_did, created_at);

CREATE INDEX idx_feedback_events_member ON feedback_events(member_did);

CREATE INDEX bypass_audit_created_at_idx
			ON bypass_audit(created_at);

CREATE INDEX idx_suppressions_recipient ON suppressions(recipient_addr);

CREATE UNIQUE INDEX idx_provider_delivery_holds_one_active
			ON provider_delivery_holds(provider) WHERE active = 1;

CREATE INDEX idx_provider_delivery_holds_recent
			ON provider_delivery_holds(id DESC);

CREATE INDEX idx_messages_status_created ON messages(status, created_at);

CREATE INDEX idx_feedback_events_msg_member ON feedback_events(message_id, member_did);

CREATE INDEX idx_suppressions_created ON suppressions(created_at);

CREATE INDEX idx_send_test_results_domain ON send_test_results(domain, sent_at);

CREATE INDEX idx_send_test_results_message_id ON send_test_results(message_id);

CREATE INDEX idx_messages_fingerprint ON messages(member_did, content_fingerprint, created_at);

CREATE INDEX idx_messages_is_test ON messages(is_test, status);

CREATE INDEX idx_messages_category ON messages(category, created_at);

CREATE INDEX idx_application_bounces_pending ON application_bounce_reports(failed_at)
		WHERE failed_at != '' AND handled_at = '';

CREATE UNIQUE INDEX idx_application_bounce_delivery ON application_bounce_reports(delivery_id) WHERE delivery_id != 0;

CREATE INDEX idx_messages_cleared ON messages(cleared_at) WHERE cleared_at != '';

CREATE INDEX idx_relay_events_sender_did ON relay_events(sender_did, event_timestamp DESC);

CREATE INDEX idx_relay_events_action_name ON relay_events(action_name, event_timestamp DESC);

CREATE INDEX idx_relay_events_event_timestamp ON relay_events(event_timestamp DESC);

CREATE INDEX idx_relay_events_fingerprint ON relay_events(content_fingerprint, event_timestamp DESC) WHERE content_fingerprint != '';

CREATE INDEX idx_inbound_messages_received_at
			ON inbound_messages(received_at DESC);

CREATE INDEX idx_inbound_messages_member_did
			ON inbound_messages(member_did, received_at DESC);

CREATE INDEX idx_inbound_messages_classification
			ON inbound_messages(classification, received_at DESC);

CREATE UNIQUE INDEX idx_dmarc_reports_report_id
			ON dmarc_reports(report_id);

CREATE INDEX idx_dmarc_reports_domain_date
			ON dmarc_reports(domain, date_begin DESC);

CREATE INDEX idx_dmarc_reports_ingested_at
			ON dmarc_reports(ingested_at DESC);

CREATE INDEX idx_dmarc_reports_date_begin
			ON dmarc_reports(date_begin DESC, id DESC);

CREATE INDEX idx_dmarc_records_report
			ON dmarc_records(report_id);

CREATE INDEX idx_dmarc_records_results
			ON dmarc_records(dkim_result, spf_result);

CREATE INDEX idx_pending_notifications_ready
			ON pending_notifications(next_attempt_at)
			WHERE dead_letter = 0;

CREATE INDEX idx_pending_revocations_next
			ON pending_revocations(next_attempt_at);

CREATE INDEX idx_pending_unrevocations_next
			ON pending_unrevocations(next_attempt_at);

CREATE INDEX idx_operator_warmup_sends_created_at ON operator_warmup_sends(created_at DESC);

CREATE INDEX idx_operator_warmup_sends_status ON operator_warmup_sends(status);

CREATE INDEX idx_operator_warmup_sends_message_id ON operator_warmup_sends(message_id);

CREATE INDEX idx_operator_warmup_sends_kind ON operator_warmup_sends(kind);

CREATE INDEX idx_sentinel_profiles_tier ON sentinel_profiles(tier);

CREATE INDEX idx_sentinel_profiles_updated ON sentinel_profiles(updated_at);

CREATE INDEX idx_sentinel_recipient_attempts_member
			ON sentinel_recipient_attempts(member_did, first_attempted);

CREATE INDEX idx_sentinel_alerts_member
			ON sentinel_alerts(member_did, created_at DESC);

CREATE INDEX idx_sentinel_alerts_active
			ON sentinel_alerts(resolved_at) WHERE resolved_at = '';

CREATE INDEX idx_sentinel_overrides_member
			ON sentinel_overrides(member_did) WHERE superseded_at = '';

CREATE INDEX idx_sentinel_alerts_pending_delivery
			ON sentinel_alerts(delivery_status, created_at)
			WHERE delivery_status = 'pending';

CREATE INDEX idx_webhook_endpoints_did ON webhook_endpoints(member_did);

CREATE INDEX idx_webhook_endpoints_active ON webhook_endpoints(active);

CREATE INDEX idx_webhook_deliveries_endpoint ON webhook_deliveries(endpoint_id, created_at DESC);

CREATE INDEX idx_webhook_deliveries_member ON webhook_deliveries(member_did, created_at DESC);

CREATE INDEX idx_webhook_deliveries_pending
			ON webhook_deliveries(next_attempt_at)
			WHERE succeeded_at = '' AND dead_at = '';

CREATE UNIQUE INDEX idx_webhook_deliveries_idempotent
			ON webhook_deliveries(endpoint_id, idempotency_key)
			WHERE idempotency_key != '';

CREATE INDEX idx_inbound_webhook_endpoints_did ON inbound_webhook_endpoints(owner_did);

CREATE INDEX idx_inbound_webhook_deliveries_due
	ON inbound_webhook_deliveries(next_attempt_at)
	WHERE status = 'queued';

CREATE INDEX idx_inbound_webhook_deliveries_endpoint
	ON inbound_webhook_deliveries(endpoint_id, created_at DESC);

CREATE TRIGGER trg_lifetime_messages_sent
			AFTER UPDATE OF status ON messages
			WHEN NEW.status = 'sent' AND OLD.status <> 'sent'
			BEGIN
				INSERT INTO lifetime_counters (name, value, updated_at)
					VALUES ('messages_sent_total', 1, strftime('%Y-%m-%dT%H:%M:%SZ','now'))
					ON CONFLICT(name) DO UPDATE SET value = value + 1, updated_at = excluded.updated_at;
			END;

INSERT INTO schema_version VALUES
    (21, 'Remove foreign keys between Accounts and Relay', '2026-11-21T07:08:45Z', ''),
    (22, 'Separate signup and delivery totals', '2026-11-21T07:08:45Z', ''),
    (23, 'Store Accounts handoff state', '2026-11-21T07:08:45Z', 'complete-v23-f288c4a8281af215');

INSERT INTO data_migrations VALUES
    ('2026-05-08-legacy-member-contact-email', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-11-19-relay-mail-state', '2026-11-21T07:08:45Z', 1, 'no rows'),
    ('2026-05-16-domain-warm-start-backfill', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-05-20-oauth-at-rest-encrypt', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-05-20-pii-at-rest-encrypt', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-05-21-undo-members-contact-email-encrypt', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-05-21-members-email-encrypt', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-05-19-dmarc-report-backfill', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-05-25-webhook-secret-encrypt', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-05-27-founding-member-backfill', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-05-27-founding-member-correction', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-06-02-founder-cutoff-extend-grant', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-06-08-apikeys-backfill-from-domains', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-06-11-email-aliases-schema', '2026-11-21T07:08:45Z', 1, '1 rows: /create-table'),
    ('2026-09-29-relay-alias-allocations-schema', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-07-08-email-aliases-target-type', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-07-08-inbound-webhooks-schema', '2026-11-21T07:08:45Z', 1, '1 rows: /create-tables'),
    ('2026-07-09-inbound-routes-schema', '2026-11-21T07:08:45Z', 1, '1 rows: /create-tables'),
    ('2026-07-09-inbound-routes-backfill', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-07-10-drop-alias-webhook-columns', '2026-11-21T07:08:45Z', 1, '2 rows: /delete; /drop-columns'),
    ('2026-07-21-domain-inbound-modes', '2026-11-21T07:08:45Z', 1, '1 rows: /schema'),
    ('2026-08-27-reconcile-revoked-alias-allocations', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-09-21-sentinel-active-window-baselines', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-11-19-member-mail-holds', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time'),
    ('2026-08-13-webhook-legacy-wildcard-delivery-scope', '2026-11-21T07:08:45Z', 0, 'no rows to migrate at run time');

INSERT INTO lifetime_counters VALUES
    ('messages_sent_total', 0, '2026-11-21T07:08:45Z');
