package appserver

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
)

// ParseHostedIdentityLogin reads optional process configuration. The workspace
// audience and callback are provided by the embedding application.
func ParseHostedIdentityLogin(value, audience, callback string) (*HostedIdentityLogin, error) {
	if value == "" {
		return nil, nil
	}
	var config struct {
		Issuer           string `json:"issuer"`
		AuthorizationURL string `json:"authorization_url"`
		TokenURL         string `json:"token_url"`
		Subject          string `json:"subject"`
		KeyID            string `json:"key_id"`
		PublicKey        string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(value), &config); err != nil {
		return nil, errors.New("invalid hosted identity configuration")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(config.PublicKey)
	if err != nil {
		return nil, errors.New("invalid hosted identity public key encoding")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("invalid hosted identity public key")
	}
	key, ok := parsed.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < 2048 || config.KeyID == "" {
		return nil, errors.New("hosted identity requires an RSA public key of at least 2048 bits and a key ID")
	}
	return &HostedIdentityLogin{
		Binding: HostedIdentityBinding{
			Issuer: config.Issuer, Subject: config.Subject, Audience: audience,
			Keys: map[string]*rsa.PublicKey{config.KeyID: key},
		},
		AuthorizationURL: config.AuthorizationURL,
		TokenURL:         config.TokenURL,
		RedirectURL:      callback,
	}, nil
}
