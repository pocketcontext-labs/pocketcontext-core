package appserver

import (
	"crypto/rsa"
	"crypto/subtle"
	"errors"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const maxHostedIdentityLifetime = 2 * time.Minute

var errHostedIdentity = errors.New("invalid hosted identity assertion")

// HostedIdentityBinding identifies one configured external owner. Keys must
// come from the configured issuer, independently of any URL in the assertion.
// The caller supplies and consumes a one-time nonce bound to the browser's
// original sign-in transaction before issuing the local session.
type HostedIdentityBinding struct {
	Issuer   string
	Audience string
	Subject  string
	Keys     map[string]*rsa.PublicKey
}

type hostedIdentityClaims struct {
	jwt.RegisteredClaims
	Nonce string `json:"nonce"`
}

// Verify checks a short-lived ID token for this exact owner and audience.
// The token and the nonce are never included in an error.
func (binding HostedIdentityBinding) Verify(assertion, nonce string) error {
	if binding.Issuer == "" || binding.Audience == "" || binding.Subject == "" ||
		nonce == "" || len(assertion) > 8192 {
		return errHostedIdentity
	}
	claims := &hostedIdentityClaims{}
	_, err := jwt.ParseWithClaims(assertion, claims, func(token *jwt.Token) (any, error) {
		id, _ := token.Header["kid"].(string)
		key := binding.Keys[id]
		if id == "" || key == nil {
			return nil, errHostedIdentity
		}
		return key, nil
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(binding.Issuer),
		jwt.WithSubject(binding.Subject),
		jwt.WithAudience(binding.Audience),
		jwt.WithIssuedAt(),
		jwt.WithExpirationRequired(),
		jwt.WithStrictDecoding(),
	)
	if err != nil || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(nonce)) != 1 ||
		!slices.Equal(claims.Audience, []string{binding.Audience}) ||
		claims.IssuedAt == nil || !claims.ExpiresAt.After(claims.IssuedAt.Time) ||
		claims.ExpiresAt.Sub(claims.IssuedAt.Time) > maxHostedIdentityLifetime {
		return errHostedIdentity
	}
	return nil
}
