// Copyright 2026 The Casdoor Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.
package object

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xorm-io/xorm"
)

// A real SQL fixture and distinct RSA keys exercise persistence and issuer-key
// selection. No network services or existing Casdoor data are used.
func TestResourceExchange(t *testing.T) {
	db, err := xorm.NewEngine("sqlite", ":memory:")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	previous := ormer
	ormer = &Ormer{Engine: db}
	t.Cleanup(func() { ormer = previous; _ = db.Close() })
	require.NoError(t, db.Sync2(new(Token), new(Application), new(User), new(Cert), new(Organization), new(Provider)))
	t.Setenv("origin", "https://login.test")
	t.Setenv("originFrontend", "")
	t.Setenv("useGroupPathInToken", "false")
	t.Setenv("oauthTokenExchangeResources", `{"service":["https://knowledge.test/mcp/owner/kb"]}`)
	user := &User{Owner: "org", Name: "alice", Id: "user-id"}
	_, err = db.Insert(user)
	require.NoError(t, err)
	for _, name := range []string{"dynamic", "service"} {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		require.NoError(t, err)
		cert := &Cert{Owner: "admin", Name: name, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})), PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}
		_, err = db.Insert(cert)
		require.NoError(t, err)
	}
	sourceApp := &Application{Owner: "admin", Name: "dynamic", ClientId: "dynamic", ClientSecret: "dynamic-secret", Organization: "org", Type: "MCP", RegistrationAccessToken: "registration-secret", GrantTypes: []string{"authorization_code"}, Cert: "dynamic", TokenFormat: "JWT", ExpireInHours: 1}
	service := &Application{Owner: "admin", Name: "service", ClientId: "service", ClientSecret: "service-secret", Organization: "org", Cert: "service", TokenFormat: "JWT", Scopes: []*ScopeItem{{Name: "mcp:invoke"}}, GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"}}
	_, err = db.Insert(sourceApp, service)
	require.NoError(t, err)
	// Build an authorization-code token using the production signer; persist it as
	// redeemed so no unredeemed code can be used as an access credential.
	raw, _, name, err := generateJwtToken(sourceApp, user, "", "", "", "mcp:invoke", "https://knowledge.test/mcp/owner/kb", "login.test")
	require.NoError(t, err)
	source := &Token{Owner: "admin", Name: name, Application: "dynamic", Organization: "org", User: "alice", AccessToken: raw, ExpiresIn: 3600, Scope: "mcp:invoke", TokenType: "Bearer", CodeIsUsed: true, CodeChallenge: "S256-proof", Resource: "https://knowledge.test/mcp/owner/kb"}
	_, err = AddToken(source)
	require.NoError(t, err)
	result, handled := IntrospectResourceToken(service, raw, "access_token", "login.test")
	require.True(t, handled)
	require.True(t, result.Active)
	assert.Equal(t, "dynamic", result.ClientId)
	assert.True(t, result.ClientDynamicMCP)
	assert.Equal(t, "org", result.ClientOrganization)
	exchanged, tokenErr, err := GetTokenExchangeToken(service, "service-secret", raw, "urn:ietf:params:oauth:token-type:access_token", "service", "mcp:invoke", "login.test")
	require.NoError(t, err)
	require.Nil(t, tokenErr)
	require.NotNil(t, exchanged)
	assert.Empty(t, exchanged.RefreshToken)
	assert.LessOrEqual(t, exchanged.ExpiresIn, 300)
	claims, err := ParseJwtTokenByApplication(exchanged.AccessToken, service)
	require.NoError(t, err)
	assert.Equal(t, "user-id", claims.Subject)
	assert.Equal(t, "service", claims.Azp)
	assert.Equal(t, jwt.ClaimStrings{"service"}, claims.Audience)
	result, handled = IntrospectResourceToken(service, exchanged.AccessToken, "access_token", "login.test")
	require.True(t, handled)
	require.True(t, result.Active)
	assert.Equal(t, "user-id", result.Sub)
	for _, tc := range []struct{ name, secret, tokenType, audience, scope string }{
		{"wrong secret", "bad", "urn:ietf:params:oauth:token-type:access_token", "service", "mcp:invoke"},
		{"wrong audience", "service-secret", "urn:ietf:params:oauth:token-type:access_token", "other", "mcp:invoke"},
		{"scope expansion", "service-secret", "urn:ietf:params:oauth:token-type:access_token", "service", "admin"},
		{"id token", "service-secret", "urn:ietf:params:oauth:token-type:id_token", "service", "mcp:invoke"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, denial, err := GetTokenExchangeToken(service, tc.secret, raw, tc.tokenType, tc.audience, tc.scope, "login.test")
			require.NoError(t, err)
			require.NotNil(t, denial)
			assert.Nil(t, token)
		})
	}
	for _, tc := range []struct {
		name    string
		mutate  func()
		restore func()
	}{
		{"revocation", func() {
			_, err = db.Where("name = ?", source.Name).Cols("expires_in").Update(&Token{ExpiresIn: 0})
			require.NoError(t, err)
		}, func() {
			_, err = db.Where("name = ?", source.Name).Cols("expires_in").Update(&Token{ExpiresIn: 3600})
			require.NoError(t, err)
		}},
		{"unredeemed code", func() {
			_, err = db.Where("name = ?", source.Name).Cols("code_is_used").Update(&Token{CodeIsUsed: false})
			require.NoError(t, err)
		}, func() {
			_, err = db.Where("name = ?", source.Name).Cols("code_is_used").Update(&Token{CodeIsUsed: true})
			require.NoError(t, err)
		}},
		{"identity replaced", func() {
			_, err = db.Where("name = ?", "alice").Cols("id").Update(&User{Id: "other"})
			require.NoError(t, err)
		}, func() {
			_, err = db.Where("name = ?", "alice").Cols("id").Update(&User{Id: "user-id"})
			require.NoError(t, err)
		}},
		{"user disabled", func() {
			_, err = db.Where("name = ?", "alice").Cols("is_forbidden").Update(&User{IsForbidden: true})
			require.NoError(t, err)
		}, func() {
			_, err = db.Where("name = ?", "alice").Cols("is_forbidden").Update(&User{IsForbidden: false})
			require.NoError(t, err)
		}},
		{"resource removed", func() { t.Setenv("oauthTokenExchangeResources", `{"service":["https://knowledge.test/mcp/other/kb"]}`) }, func() { t.Setenv("oauthTokenExchangeResources", `{"service":["https://knowledge.test/mcp/owner/kb"]}`) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.mutate()
			defer tc.restore()
			result, handled := IntrospectResourceToken(service, exchanged.AccessToken, "access_token", "login.test")
			require.True(t, handled)
			assert.False(t, result.Active)
			token, denial, err := GetTokenExchangeToken(service, "service-secret", raw, "urn:ietf:params:oauth:token-type:access_token", "service", "mcp:invoke", "login.test")
			require.NoError(t, err)
			require.NotNil(t, denial)
			assert.Nil(t, token)
		})
	}

	// Signed but unauthorized claims must fail even when a matching row exists.
	cert, err := getCertByApplication(sourceApp)
	require.NoError(t, err)
	key, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(cert.PrivateKey))
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		mutate func(*resourceExchangeClaims)
	}{
		{"expired JWT", func(c *resourceExchangeClaims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute)) }},
		{"no expiration", func(c *resourceExchangeClaims) { c.ExpiresAt = nil }},
		{"future issuance", func(c *resourceExchangeClaims) { c.IssuedAt = jwt.NewNumericDate(time.Now().Add(time.Hour)) }},
		{"wrong issuer", func(c *resourceExchangeClaims) { c.Issuer = "https://other.test" }},
		{"wrong subject", func(c *resourceExchangeClaims) { c.Subject = "other-user" }},
		{"wrong organization", func(c *resourceExchangeClaims) { c.Owner = "other-org" }},
		{"wrong authorized party", func(c *resourceExchangeClaims) { c.Azp = "service" }},
		{"wrong resource", func(c *resourceExchangeClaims) { c.Audience = []string{"https://knowledge.test/mcp/other/kb"} }},
		{"multiple audiences", func(c *resourceExchangeClaims) { c.Audience = append(c.Audience, "service") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, c, err := validateResourceAccessToken(raw, "https://login.test")
			require.NoError(t, err)
			tc.mutate(c)
			signed, err := jwt.NewWithClaims(jwt.SigningMethodRS256, c).SignedString(key)
			require.NoError(t, err)
			row := *source
			row.Name = tc.name
			row.AccessToken = signed
			row.AccessTokenHash = ""
			_, err = AddToken(&row)
			require.NoError(t, err)
			token, denial, err := GetTokenExchangeToken(service, "service-secret", signed, "urn:ietf:params:oauth:token-type:access_token", "service", "mcp:invoke", "login.test")
			require.NoError(t, err)
			require.NotNil(t, denial)
			assert.Nil(t, token)
			info, handled := IntrospectResourceToken(service, signed, "access_token", "login.test")
			if tc.name == "wrong authorized party" {
				// Legacy introspection selects the requester's certificate and
				// rejects this signature; the opt-in hook does not intercept it.
				assert.False(t, handled)
				_, err := ParseJwtTokenByApplication(signed, service)
				require.Error(t, err)
				return
			}
			require.True(t, handled)
			assert.False(t, info.Active)
		})
	}
	// Standard JWT sources use the same verified subject and persisted user.
	sourceApp.TokenFormat = "JWT-Standard"
	_, err = db.Where("name = ?", sourceApp.Name).Cols("token_format").Update(sourceApp)
	require.NoError(t, err)
	standard, _, standardName, err := generateJwtToken(sourceApp, user, "", "", "", "mcp:invoke", source.Resource, "login.test")
	require.NoError(t, err)
	standardRow := *source
	standardRow.Name = standardName
	standardRow.AccessToken = standard
	standardRow.AccessTokenHash = ""
	_, err = AddToken(&standardRow)
	require.NoError(t, err)
	_, _, _, err = validateResourceAccessToken(standard, "https://login.test")
	require.NoError(t, err)
	standardResult, denial, err := GetTokenExchangeToken(service, "service-secret", standard, "urn:ietf:params:oauth:token-type:access_token", "service", "mcp:invoke", "login.test")
	require.NoError(t, err)
	require.Nil(t, denial)
	require.NotNil(t, standardResult)
	sourceApp.TokenFormat = "JWT"
	_, err = db.Where("name = ?", sourceApp.Name).Cols("token_format").Update(sourceApp)
	require.NoError(t, err)
	t.Setenv("oauthTokenExchangeResources", "")
	result, handled = IntrospectResourceToken(service, exchanged.AccessToken, "access_token", "login.test")
	require.True(t, handled)
	assert.False(t, result.Active)
	_, _, _, policyDenial, err := parseAndValidateSubjectToken(standard, "service")
	require.NoError(t, err)
	require.NotNil(t, policyDenial)
	_, denial, err = GetTokenExchangeToken(service, "service-secret", exchanged.AccessToken, "urn:ietf:params:oauth:token-type:access_token", "service", "mcp:invoke", "login.test")
	require.NoError(t, err)
	require.NotNil(t, denial)
	_, handled = IntrospectResourceToken(service, raw, "access_token", "login.test")
	assert.False(t, handled)

	for _, format := range []string{"JWT"} {
		t.Run("legacy "+format, func(t *testing.T) {
			sourceApp.TokenFormat = format
			_, err := db.Where("name = ?", sourceApp.Name).Cols("token_format").Update(sourceApp)
			require.NoError(t, err)
			legacy, _, _, err := generateJwtToken(sourceApp, user, "", "", "", "mcp:invoke", "", "login.test")
			require.NoError(t, err)
			owner, name, scope, denial, err := parseAndValidateSubjectToken(legacy, "dynamic")
			require.NoError(t, err)
			require.Nil(t, denial)
			assert.Equal(t, "org", owner)
			assert.Equal(t, "alice", name)
			assert.Equal(t, "mcp:invoke", scope)
		})
	}
	// Enabling S does not replace its ordinary introspection path.
	t.Setenv("oauthTokenExchangeResources", `{"service":["https://knowledge.test/mcp/owner/kb"]}`)
	legacyService := *service
	legacyService.ExpireInHours = 1
	legacy, _, _, err := generateJwtToken(&legacyService, user, "", "", "", "mcp:invoke", "", "login.test")
	require.NoError(t, err)
	_, handled = IntrospectResourceToken(service, legacy, "access_token", "login.test")
	assert.False(t, handled)
	assert.LessOrEqual(t, claims.ExpiresAt.Unix(), time.Now().Unix()+300)
}
