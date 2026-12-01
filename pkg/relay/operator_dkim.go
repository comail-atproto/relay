// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// OperatorDKIMSelector returns the date-derived selector base for the pool-level
// operator DKIM key. Format mirrors the per-member selector convention:
//
//	atmos<YYYYMMDD>
//
// The operator signer appends "r" and "e" for the RSA and Ed25519 selector
// names respectively, so the full published DNS records are:
//
//	atmos<YYYYMMDD>r._domainkey.atmos.email  (RSA)
//	atmos<YYYYMMDD>e._domainkey.atmos.email  (Ed25519)
//
// Use time.Now().UTC() — selector dates are operator-facing and should be
// stable regardless of the host timezone.
func OperatorDKIMSelector(now time.Time) string {
	return "atmos" + now.UTC().Format("20060102")
}

// operatorKeyFile is the on-disk JSON layout for the persisted operator DKIM
// keypair. The private halves are serialized as PKCS#8 base64 — same encoding
// the per-member keys use in SQLite — so operators familiar with one format
// don't need to learn a second.
type operatorKeyFile struct {
	Selector string `json:"selector"`
	Domain   string `json:"domain"`
	RSAPriv  string `json:"rsa_priv"` // PKCS#8, base64
	EdPriv   string `json:"ed_priv"`  // PKCS#8, base64
}

// LoadOrCreateOperatorDKIMKeys reads the operator DKIM keypair from path, or
// generates a fresh one if the file does not exist. The file is written with
// 0600 perms to mirror other private-key state (unsub.key, srs.key).
//
// The selector is baked into the file on first generation so that it remains
// stable across restarts — if we re-derived from today's date at startup, a
// restart after UTC midnight would silently rotate to a new selector with no
// DNS record published yet, breaking DKIM verification for the rotation
// window.
//
// The caller passes the desired domain; it is persisted alongside the keys
// so operators can grep the JSON and immediately know which domain the keys
// sign for.
func LoadOrCreateOperatorDKIMKeys(path, domain string, now time.Time) (*DKIMKeys, bool, error) {
	if domain == "" {
		return nil, false, errors.New("operator DKIM: domain required")
	}

	data, err := os.ReadFile(path)
	if err == nil {
		var f operatorKeyFile
		if err := json.Unmarshal(data, &f); err != nil {
			return nil, false, fmt.Errorf("parse operator DKIM key file: %w", err)
		}
		keys, err := decodeOperatorKeyFile(&f)
		if err != nil {
			return nil, false, err
		}
		return keys, false, nil
	}
	if !os.IsNotExist(err) {
		return nil, false, fmt.Errorf("read operator DKIM key file: %w", err)
	}

	// Generate a fresh keypair. Selector is derived from today's UTC date.
	selector := OperatorDKIMSelector(now)
	keys, err := GenerateDKIMKeys(selector)
	if err != nil {
		return nil, false, fmt.Errorf("generate operator DKIM keys: %w", err)
	}

	rsaBytes, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		return nil, false, fmt.Errorf("marshal operator RSA key: %w", err)
	}
	edBytes, err := x509.MarshalPKCS8PrivateKey(keys.EdPriv)
	if err != nil {
		return nil, false, fmt.Errorf("marshal operator Ed25519 key: %w", err)
	}

	f := operatorKeyFile{
		Selector: keys.Selector,
		Domain:   domain,
		RSAPriv:  base64.StdEncoding.EncodeToString(rsaBytes),
		EdPriv:   base64.StdEncoding.EncodeToString(edBytes),
	}
	out, err := json.MarshalIndent(&f, "", "  ")
	if err != nil {
		return nil, false, fmt.Errorf("marshal operator DKIM key file: %w", err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return nil, false, fmt.Errorf("write operator DKIM key file: %w", err)
	}

	return keys, true, nil
}

func decodeOperatorKeyFile(f *operatorKeyFile) (*DKIMKeys, error) {
	if f.Selector == "" {
		return nil, errors.New("operator DKIM: empty selector")
	}
	rsaBytes, err := base64.StdEncoding.DecodeString(f.RSAPriv)
	if err != nil {
		return nil, fmt.Errorf("decode operator RSA key: %w", err)
	}
	edBytes, err := base64.StdEncoding.DecodeString(f.EdPriv)
	if err != nil {
		return nil, fmt.Errorf("decode operator Ed25519 key: %w", err)
	}

	rsaAny, err := x509.ParsePKCS8PrivateKey(rsaBytes)
	if err != nil {
		return nil, fmt.Errorf("parse operator RSA key: %w", err)
	}
	rsaKey, ok := rsaAny.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("operator RSA key wrong type: %T", rsaAny)
	}

	edAny, err := x509.ParsePKCS8PrivateKey(edBytes)
	if err != nil {
		return nil, fmt.Errorf("parse operator Ed25519 key: %w", err)
	}
	edKey, ok := edAny.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("operator Ed25519 key wrong type: %T", edAny)
	}

	return &DKIMKeys{
		Selector: f.Selector,
		RSAPriv:  rsaKey,
		EdPriv:   edKey,
	}, nil
}
