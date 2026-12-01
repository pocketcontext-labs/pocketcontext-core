package appserver

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestHostedIdentityBinding(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	binding := HostedIdentityBinding{
		Issuer:   "https://issuer.example",
		Audience: "workspace-a",
		Subject:  "owner-a",
		Keys:     map[string]*rsa.PublicKey{"active": &key.PublicKey},
	}
	now := time.Now().Truncate(time.Second)
	for _, tc := range []struct {
		name   string
		change func(*hostedIdentityClaims, *jwt.Token)
	}{
		{name: "matching owner"},
		{name: "other issuer", change: func(c *hostedIdentityClaims, _ *jwt.Token) { c.Issuer = "https://other.example" }},
		{name: "other owner", change: func(c *hostedIdentityClaims, _ *jwt.Token) { c.Subject = "owner-b" }},
		{name: "other workspace", change: func(c *hostedIdentityClaims, _ *jwt.Token) { c.Audience = jwt.ClaimStrings{"workspace-b"} }},
		{name: "shared audience", change: func(c *hostedIdentityClaims, _ *jwt.Token) { c.Audience = append(c.Audience, "workspace-b") }},
		{name: "other transaction", change: func(c *hostedIdentityClaims, _ *jwt.Token) { c.Nonce = "other-nonce" }},
		{name: "expired", change: func(c *hostedIdentityClaims, _ *jwt.Token) { c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Second)) }},
		{name: "long lifetime", change: func(c *hostedIdentityClaims, _ *jwt.Token) { c.ExpiresAt = jwt.NewNumericDate(now.Add(time.Hour)) }},
		{name: "unknown key", change: func(_ *hostedIdentityClaims, token *jwt.Token) { token.Header["kid"] = "unknown" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := &hostedIdentityClaims{
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer: binding.Issuer, Subject: binding.Subject,
					Audience: jwt.ClaimStrings{binding.Audience},
					IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
				},
				Nonce: "original-nonce",
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			token.Header["kid"] = "active"
			if tc.change != nil {
				tc.change(claims, token)
			}
			assertion, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			if err := binding.Verify(assertion, "original-nonce"); (err != nil) != (tc.change != nil) {
				t.Fatalf("unexpected verification result: %v", err)
			}
		})
	}
}
