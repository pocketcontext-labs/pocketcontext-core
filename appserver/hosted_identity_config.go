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
		Issuer           string            `json:"issuer"`
		AuthorizationURL string            `json:"authorization_url"`
		TokenURL         string            `json:"token_url"`
		Subject          string            `json:"subject"`
		KeyID            string            `json:"key_id"`
		PublicKey        string            `json:"public_key"`
		Keys             map[string]string `json:"keys,omitempty"`
	}
	if err := json.Unmarshal([]byte(value), &config); err != nil {
		return nil, errors.New("invalid hosted identity configuration")
	}
	parseKey := func(raw string) (*rsa.PublicKey, error) {
		der, err := base64.StdEncoding.Strict().DecodeString(raw)
		if err != nil {
			return nil, errors.New("invalid hosted identity public key encoding")
		}
		parsed, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, errors.New("invalid hosted identity public key")
		}
		key, ok := parsed.(*rsa.PublicKey)
		if !ok || key.N.BitLen() < 2048 {
			return nil, errors.New("hosted identity requires an RSA public key of at least 2048 bits and a key ID")
		}
		return key, nil
	}
	keys := make(map[string]*rsa.PublicKey, 1+len(config.Keys))
	if config.KeyID != "" || config.PublicKey != "" {
		if config.KeyID == "" || config.PublicKey == "" {
			return nil, errors.New("hosted identity requires an RSA public key of at least 2048 bits and a key ID")
		}
		key, err := parseKey(config.PublicKey)
		if err != nil {
			return nil, err
		}
		keys[config.KeyID] = key
	}
	if len(config.Keys) > 8 {
		return nil, errors.New("hosted identity configuration has too many verification keys")
	}
	for id, raw := range config.Keys {
		if id == "" || raw == "" {
			return nil, errors.New("hosted identity requires an RSA public key of at least 2048 bits and a key ID")
		}
		key, err := parseKey(raw)
		if err != nil {
			return nil, err
		}
		if existing, ok := keys[id]; ok && !existing.Equal(key) {
			return nil, errors.New("conflicting hosted identity key for key ID")
		}
		keys[id] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("hosted identity requires an RSA public key of at least 2048 bits and a key ID")
	}
	return &HostedIdentityLogin{
		Binding: HostedIdentityBinding{
			Issuer: config.Issuer, Subject: config.Subject, Audience: audience,
			Keys: keys,
		},
		AuthorizationURL: config.AuthorizationURL,
		TokenURL:         config.TokenURL,
		RedirectURL:      callback,
	}, nil
}
