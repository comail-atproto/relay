// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystoretest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func stamp(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func execAccount(ctx context.Context, store *relaystore.Store, query string, args ...any) error {
	_, err := Accounts(store).ExecContext(ctx, query, args...)
	return err
}

func insertAccount(ctx context.Context, store *relaystore.Store, query string, args ...any) (int64, error) {
	result, err := Accounts(store).ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

func fixtureKey(store *relaystore.Store) relaystore.PIIKey {
	value, _ := fixtures.Load(store)
	return value.(fixture).key
}

// Account fixtures write their own envelopes because Relay's maintenance
// command only converts Relay data.
func encryptAccountText(store *relaystore.Store, value, table, column, row string) (string, error) {
	state, _ := fixtures.Load(store)
	fixture := state.(fixture)
	if value == "" || (fixture.mode != relaystore.PIIModeBound && fixture.mode != relaystore.PIIModeStrict) {
		return relaystore.EncryptPII(fixture.key, value)
	}
	block, err := aes.NewCipher(fixture.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nil, []byte(value), []byte(table+"\x00"+column+"\x00"+row))
	return "ENC:ROW1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func InsertMember(ctx context.Context, store *relaystore.Store, m *relaystore.Member) error {
	plan, class := m.Plan, m.AccountClass
	if plan == "" {
		plan = relaystore.PlanSelfHost
	}
	if class == "" {
		class = relaystore.AccountClassStandard
	}
	contact, err := encryptAccountText(store, m.ContactEmail, "members", "contact_email", m.DID)
	if err != nil {
		return err
	}
	if err := execAccount(ctx, store, `INSERT INTO members
		(did, status, suspend_reason, hourly_limit, daily_limit, plan, account_class, created_at, updated_at,
		 terms_accepted_at, terms_version, did_verified, founding_member, domain_cap_override, contact_email,
		 email_verified, email_verify_token, email_verify_expires)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.DID, m.Status, m.SuspendReason, m.HourlyLimit, m.DailyLimit, plan, class, stamp(m.CreatedAt), stamp(m.UpdatedAt),
		stamp(m.TermsAcceptedAt), m.TermsVersion, m.DIDVerified, m.FoundingMember, m.DomainCapOverride, contact,
		m.EmailVerified, m.EmailVerifyToken, stamp(m.EmailVerifyExpires)); err != nil {
		return err
	}
	if m.SendCount != 0 || m.WarmingOverride != "" {
		_, err = store.SQLDB().ExecContext(ctx, `INSERT INTO member_mail_state
			(member_did, send_count, warming_override) VALUES (?, ?, ?)`, m.DID, m.SendCount, m.WarmingOverride)
	}
	return err
}

func InsertMemberDomain(ctx context.Context, store *relaystore.Store, d *relaystore.MemberDomain) error {
	return insertMemberDomain(ctx, store, d, false)
}

// ProvisionDomain writes the signing keys on the Relay side of the fixture.
func insertMemberDomain(ctx context.Context, store *relaystore.Store, d *relaystore.MemberDomain, forceProvision bool) error {
	contact, err := encryptAccountText(store, d.ContactEmail, "member_domains", "contact_email", d.Domain)
	if err != nil {
		return err
	}
	forward, err := encryptAccountText(store, d.ForwardTo, "member_domains", "forward_to", d.Domain)
	if err != nil {
		return err
	}
	ownership := "legacy:" + d.Domain
	if forceProvision {
		token := d.DID + d.Domain + stamp(time.Now())
		if err := CreatePendingEnrollment(ctx, store, &relaystore.PendingEnrollment{
			Token: token, DID: d.DID, Domain: d.Domain, ExpiresAt: time.Now().Add(time.Hour),
		}); err != nil {
			return err
		}
		digest := sha256.Sum256([]byte(token))
		ownership = hex.EncodeToString(digest[:])
		if _, err := store.ProvisionDomain(ctx, d.DID, d.Domain, ownership, func() (relaystore.DomainSigningKeys, error) {
			return relaystore.DomainSigningKeys{Selector: d.DKIMSelector, RSA: d.DKIMRSAPriv, Ed: d.DKIMEdPriv}, nil
		}); err != nil {
			return err
		}
		if err := execAccount(ctx, store, "DELETE FROM pending_enrollments WHERE token=?", token); err != nil {
			return err
		}
	} else {
		rsa, err := relaystore.EncryptBytes(fixtureKey(store), d.DKIMRSAPriv)
		if err != nil {
			return err
		}
		ed, err := relaystore.EncryptBytes(fixtureKey(store), d.DKIMEdPriv)
		if err != nil {
			return err
		}
		if _, err := store.SQLDB().ExecContext(ctx, `INSERT INTO domain_mail_state
			(domain, member_did, ownership_id, selector, dkim_rsa_privkey, dkim_ed_privkey)
			VALUES (?, ?, ?, ?, ?, ?)`, d.Domain, d.DID, ownership, d.DKIMSelector, rsa, ed); err != nil {
			return err
		}
	}
	hash := d.APIKeyHash
	if hash == nil {
		hash = []byte{}
	}
	if err := execAccount(ctx, store, `INSERT INTO member_domains
		(domain, did, api_key_hash, dkim_rsa_privkey, dkim_ed_privkey, dkim_selector, forward_to, contact_email,
		 created_at, ownership_id, attestation_rkey, hourly_limit_override, daily_limit_override)
		VALUES (?, ?, ?, x'', x'', ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.Domain, d.DID, hash, d.DKIMSelector, forward, contact, stamp(d.CreatedAt), ownership, d.AttestationRkey,
		d.HourlyLimitOverride, d.DailyLimitOverride); err != nil {
		return err
	}
	mode := relaystore.InboundModeExternal
	if d.ForwardTo != "" {
		mode = relaystore.InboundModeForwardAll
	}
	if err := execAccount(ctx, store, `INSERT INTO domain_inbound_modes
		(domain, desired_mode, effective_mode, transition_status, version, updated_at)
		VALUES (?, ?, ?, 'active', 1, ?)`, d.Domain, mode, mode, stamp(d.CreatedAt)); err != nil {
		return err
	}
	return nil
}

func EnrollMember(ctx context.Context, store *relaystore.Store, member *relaystore.Member, domain *relaystore.MemberDomain) error {
	if member != nil {
		if err := InsertMember(ctx, store, member); err != nil {
			return err
		}
	}
	value, _ := fixtures.Load(store)
	opts := value.(fixture)
	return insertMemberDomain(ctx, store, domain, opts.mode == relaystore.PIIModeBound || opts.mode == relaystore.PIIModeStrict)
}

func CreatePendingEnrollment(ctx context.Context, store *relaystore.Store, p *relaystore.PendingEnrollment) error {
	email, err := encryptAccountText(store, p.ContactEmail, "pending_enrollments", "contact_email", p.Token)
	if err != nil {
		return err
	}
	return execAccount(ctx, store, `INSERT OR REPLACE INTO pending_enrollments
		(token, did, domain, contact_email, terms_accepted, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, p.Token, p.DID, p.Domain, email, p.TermsAccepted, stamp(p.CreatedAt), stamp(p.ExpiresAt))
}

func InsertAPIKey(ctx context.Context, store *relaystore.Store, k *relaystore.APIKey) error {
	created := k.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	return execAccount(ctx, store, `INSERT INTO api_keys
		(id, member_did, key_hash, name, scope_domain, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		k.ID, k.MemberDID, k.KeyHash, k.Name, k.ScopeDomain, stamp(created))
}

func RevokeAPIKey(ctx context.Context, store *relaystore.Store, did, id string) error {
	if err := execAccount(ctx, store, `UPDATE member_domains SET api_key_hash=x''
		WHERE did=? AND EXISTS (SELECT 1 FROM api_keys k WHERE k.id=? AND k.member_did=member_domains.did
			AND k.scope_domain=member_domains.domain AND k.name='default (' || member_domains.domain || ')'
			AND k.key_hash=member_domains.api_key_hash)`, did, id); err != nil {
		return err
	}
	return execAccount(ctx, store, "UPDATE api_keys SET revoked_at=? WHERE id=? AND member_did=?", stamp(time.Now()), id, did)
}

func CreateAppGrant(ctx context.Context, store *relaystore.Store, g *relaystore.AppGrant) error {
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now()
	}
	id, err := insertAccount(ctx, store, `INSERT INTO app_grants (member_did, app_did, domain, created_at)
		VALUES (?, ?, ?, ?)`, g.MemberDID, g.AppDID, g.Domain, stamp(g.CreatedAt))
	g.ID = id
	return err
}

func RevokeAppGrant(ctx context.Context, store *relaystore.Store, id int64, did string) error {
	return execAccount(ctx, store, "UPDATE app_grants SET revoked_at=? WHERE id=? AND member_did=?", stamp(time.Now()), id, did)
}

func CreateAlias(ctx context.Context, store *relaystore.Store, did, localpart, domain, target string) (relaystore.Alias, error) {
	a := relaystore.Alias{DID: did, LocalPart: localpart, Domain: domain, TargetEmail: target, Enabled: true, CreatedAt: time.Now()}
	id, err := insertAccount(ctx, store, `INSERT INTO email_aliases
		(did, alias_localpart, alias_domain, target_email, enabled, created_at) VALUES (?, ?, ?, ?, 1, ?)`,
		did, localpart, domain, target, stamp(a.CreatedAt))
	a.ID = id
	return a, err
}

func RevokeAlias(ctx context.Context, store *relaystore.Store, did string, id int64) error {
	return execAccount(ctx, store, "UPDATE email_aliases SET enabled=0, revoked_at=? WHERE id=? AND did=?", stamp(time.Now()), id, did)
}

func CreateInboundRoute(ctx context.Context, store *relaystore.Store, r *relaystore.InboundRoute) (int64, error) {
	localpart := r.MatchLocalpart
	if localpart == "" {
		localpart = "*"
	}
	var id int64
	err := Accounts(store).QueryRowContext(ctx, `INSERT INTO inbound_routes
		(owner_did, match_localpart, match_domain, webhook_endpoint_id, enabled, created_at) VALUES (?, ?, ?, ?, 1, ?)
		ON CONFLICT(match_localpart,match_domain) DO UPDATE SET webhook_endpoint_id=excluded.webhook_endpoint_id, enabled=1, revoked_at=''
		WHERE inbound_routes.revoked_at<>'' AND inbound_routes.owner_did=excluded.owner_did
		RETURNING id`,
		r.OwnerDID, strings.ToLower(localpart), strings.ToLower(r.MatchDomain), r.WebhookEndpointID, stamp(time.Now())).Scan(&id)
	return id, err
}

func GrantOperatorRole(ctx context.Context, store *relaystore.Store, did, role, actor string) error {
	return execAccount(ctx, store, `INSERT INTO operator_roles (did, role, created_at, created_by)
		VALUES (?, ?, ?, ?) ON CONFLICT(did) DO UPDATE SET role=excluded.role`, did, role, stamp(time.Now()), actor)
}

func RevokeOperatorRole(ctx context.Context, store *relaystore.Store, did, _ string) error {
	return execAccount(ctx, store, "DELETE FROM operator_roles WHERE did=?", did)
}

func SetMemberLimits(ctx context.Context, store *relaystore.Store, did string, hourly, daily int) error {
	return execAccount(ctx, store, "UPDATE members SET hourly_limit=?, daily_limit=? WHERE did=?", hourly, daily, did)
}

func SetDomainLimits(ctx context.Context, store *relaystore.Store, did, domain string, hourly, daily int) error {
	return execAccount(ctx, store, "UPDATE member_domains SET hourly_limit_override=?, daily_limit_override=? WHERE did=? AND domain=?", hourly, daily, did, domain)
}

func SetMemberAccountClassAudited(ctx context.Context, store *relaystore.Store, did, class, _, _, _ string) (bool, error) {
	return true, execAccount(ctx, store, "UPDATE members SET account_class=? WHERE did=?", class, did)
}

func SetFoundingMember(ctx context.Context, store *relaystore.Store, did string) (bool, error) {
	return true, execAccount(ctx, store, "UPDATE members SET founding_member=1 WHERE did=?", did)
}

func UpdateMemberPlan(ctx context.Context, store *relaystore.Store, did, plan string) error {
	return execAccount(ctx, store, "UPDATE members SET plan=? WHERE did=?", plan, did)
}

func DeleteMemberDomain(ctx context.Context, store *relaystore.Store, did, domain string) error {
	if err := execAccount(ctx, store, "DELETE FROM member_domains WHERE did=? AND domain=?", did, domain); err != nil {
		return err
	}
	_, err := store.SQLDB().ExecContext(ctx, "DELETE FROM domain_mail_state WHERE member_did=? AND domain=?", did, domain)
	return err
}

func DeleteMember(ctx context.Context, store *relaystore.Store, did string) error {
	accounts := Accounts(store)
	rows, err := accounts.QueryContext(ctx, "SELECT domain, ownership_id FROM member_domains WHERE did=?", did)
	if err != nil {
		return err
	}
	cleanup := relaystore.AccountCleanup{Kind: "delete", OperationID: did + ":" + stamp(time.Now())}
	for rows.Next() {
		var domain relaystore.AccountCleanupDomain
		if err := rows.Scan(&domain.Domain, &domain.OwnershipID); err != nil {
			_ = rows.Close()
			return err
		}
		cleanup.Domains = append(cleanup.Domains, domain)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := execAccount(ctx, store, `UPDATE members SET deletion_operation_id=?, deletion_kind='delete',
		deletion_cleanup_started_at=? WHERE did=?`, cleanup.OperationID, stamp(time.Now()), did); err != nil {
		return err
	}
	if err := store.CleanupAccountMail(ctx, did, cleanup, "", nil); err != nil {
		return err
	}
	return execAccount(ctx, store, "DELETE FROM members WHERE did=?", did)
}

func VerifyMemberEmail(ctx context.Context, store *relaystore.Store, did string) error {
	return execAccount(ctx, store, "UPDATE members SET email_verified=1 WHERE did=?", did)
}

func UpdateMemberStatus(ctx context.Context, store *relaystore.Store, did, status, reason string) error {
	var previous string
	if err := Accounts(store).QueryRowContext(ctx, "SELECT status FROM members WHERE did=?", did).Scan(&previous); err != nil {
		return err
	}
	now := stamp(time.Now())
	if err := execAccount(ctx, store, "UPDATE members SET status=?, suspend_reason=?, updated_at=? WHERE did=?", status, reason, now, did); err != nil {
		return err
	}
	id, err := insertAccount(ctx, store, `INSERT INTO account_effects (did,kind,previous_status,current_status,reason,occurred_at)
		VALUES (?, 'member.status', ?, ?, ?, ?)`, did, previous, status, reason, now)
	if err != nil {
		return err
	}
	return store.ApplyAccountEffect(ctx, relaystore.AccountEffect{DID: did, ID: id, Kind: "member.status"})
}

func CreateDeletionRequest(ctx context.Context, store *relaystore.Store, did, reason string, now time.Time, cooldown time.Duration) (*relaystore.DeletionRequest, error) {
	err := execAccount(ctx, store, `UPDATE members SET deletion_requested_at=?, deletion_cooldown_ends_at=?,
		deletion_reason=? WHERE did=?`, stamp(now), stamp(now.Add(cooldown)), reason, did)
	if err != nil {
		return nil, err
	}
	return store.GetDeletionRequest(ctx, did)
}

func CancelDeletionRequest(ctx context.Context, store *relaystore.Store, did string, _ time.Time) error {
	return execAccount(ctx, store, `UPDATE members SET deletion_requested_at='', deletion_cooldown_ends_at='',
		deletion_reason='' WHERE did=?`, did)
}

func StageContact(ctx context.Context, store *relaystore.Store, did, email, operation, hash string) error {
	address, err := relaystore.EncryptPII(fixtureKey(store), email)
	if err != nil {
		return err
	}
	_, err = Accounts(store).ExecContext(ctx, `INSERT INTO members (did,status,contact_email,created_at,updated_at)
		VALUES (?,'email_unverified',?,?,?) ON CONFLICT(did) DO UPDATE SET contact_email=excluded.contact_email`,
		did, address, stamp(time.Now()), stamp(time.Now()))
	if err != nil {
		return err
	}
	return execAccount(ctx, store, `INSERT INTO accounts_contacts (did,operation,digest,message_hash)
		VALUES (?,?,?,?) ON CONFLICT(did) DO UPDATE SET operation=excluded.operation,message_hash=excluded.message_hash,applied=0`,
		did, operation, operation, hash)
}

func RecordOAuthSignin(ctx context.Context, store *relaystore.Store, row *relaystore.OAuthSignin) error {
	id, err := insertAccount(ctx, store, `INSERT INTO oauth_signins (did,handle,pds,domain,flow,created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, row.DID, row.Handle, row.PDS, row.Domain, row.Flow, stamp(row.CreatedAt))
	row.ID = id
	return err
}

func AddVerifiedDomainEffect(ctx context.Context, store *relaystore.Store, member *relaystore.Member, domain *relaystore.MemberDomain) error {
	if member == nil {
		return errors.New("verified domain fixture requires a member")
	}
	if err := EnrollMember(ctx, store, member, domain); err != nil {
		return err
	}
	id, err := insertAccount(ctx, store, `INSERT INTO account_effects (did,kind,domain,ownership_id,occurred_at)
		VALUES (?, 'domain.verified', ?, ?, ?)`, domain.DID, domain.Domain, "legacy:"+domain.Domain, stamp(time.Now()))
	if err != nil {
		return err
	}
	return store.ApplyAccountEffect(ctx, relaystore.AccountEffect{DID: domain.DID, ID: id, Kind: "domain.verified"})
}

func RevokeInboundRoute(ctx context.Context, store *relaystore.Store, id int64, did string) error {
	return execAccount(ctx, store, "UPDATE inbound_routes SET enabled=0, revoked_at=? WHERE id=? AND owner_did=?", stamp(time.Now()), id, did)
}

func UpdateInboundRouteEndpoint(ctx context.Context, store *relaystore.Store, id int64, did string, endpoint int64) (*relaystore.InboundRoute, error) {
	err := execAccount(ctx, store, "UPDATE inbound_routes SET webhook_endpoint_id=? WHERE id=? AND owner_did=?", endpoint, id, did)
	if err != nil {
		return nil, err
	}
	return store.GetInboundRoute(ctx, id, did)
}

func SetMemberDomainCap(ctx context.Context, store *relaystore.Store, did string, limit *int) (bool, error) {
	return true, execAccount(ctx, store, "UPDATE members SET domain_cap_override=? WHERE did=?", limit, did)
}
