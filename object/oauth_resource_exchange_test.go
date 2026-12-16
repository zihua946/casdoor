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

func TestResourceTokenStoreUnavailable(t *testing.T) {
	db, err := xorm.NewEngine("sqlite", ":memory:")
	require.NoError(t, err)
	previous := ormer
	ormer = &Ormer{Engine: db}
	t.Cleanup(func() { ormer = previous; _ = db.Close() })
	app := &Application{ClientId: "service"}
	// No token table. A lookup failure cannot prove revocation.
	result, err := RefreshToken(app, "refresh_token", "missing", "", app.ClientId, "", "", "login.test", "")
	require.Error(t, err)
	assert.Nil(t, result)
	raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"azp": "dynamic"}).SignedString([]byte("fixture"))
	require.NoError(t, err)
	info, handled, err := IntrospectResourceToken(app, raw, "access_token", "login.test")
	require.Error(t, err)
	assert.True(t, handled)
	assert.Nil(t, info)
	require.NoError(t, db.Sync2(new(Token)))
	result, err = RefreshToken(app, "refresh_token", "missing", "", app.ClientId, "", "", "login.test", "")
	require.NoError(t, err)
	require.IsType(t, &TokenError{}, result)
	assert.Equal(t, InvalidGrant, result.(*TokenError).Error)

	// A known grant cannot be verified when the issuer loses its signing certificate.
	require.NoError(t, db.Sync2(new(Application)))
	source := &Application{Owner: "admin", Name: "dynamic", ClientId: "dynamic", Cert: "signing"}
	_, err = db.Insert(source)
	require.NoError(t, err)
	token := &Token{Owner: "admin", Name: "grant", Application: source.Name, User: "alice", AccessToken: raw, RefreshToken: "refresh", TokenType: "Bearer", ExpiresIn: 3600, Resource: "https://mcp.test"}
	_, err = AddToken(token)
	require.NoError(t, err)
	for _, scenario := range []string{"store unavailable", "certificate missing"} {
		t.Run(scenario, func(t *testing.T) {
			if scenario == "certificate missing" {
				require.NoError(t, db.Sync2(new(Cert)))
			}
			result, err := RefreshToken(source, "refresh_token", token.RefreshToken, "", source.ClientId, "", token.Resource, "login.test", "")
			require.Error(t, err)
			assert.Nil(t, result)
			info, handled, err := IntrospectResourceToken(app, raw, "access_token", "login.test")
			require.Error(t, err)
			assert.True(t, handled)
			assert.Nil(t, info)
		})
	}
}

func TestResourceExchange(t *testing.T) {
	db, err := xorm.NewEngine("sqlite", ":memory:")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	previous := ormer
	ormer = &Ormer{Engine: db}
	t.Cleanup(func() { ormer = previous; _ = db.Close() })
	require.NoError(t, db.Sync2(new(Token), new(Application), new(User), new(Cert), new(Organization), new(Provider), new(Permission), new(Role), new(Group), new(ThirdPartyLink)))
	t.Setenv("origin", "https://login.test")
	t.Setenv("originFrontend", "")
	t.Setenv("useGroupPathInToken", "false")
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
	sourceApp := &Application{Owner: "admin", Name: "dynamic", ClientId: "dynamic", ClientSecret: "dynamic-secret", Organization: "org", Type: "OAuth", RegistrationAccessToken: "registration-secret", GrantTypes: []string{"authorization_code", "refresh_token"}, RedirectUris: []string{"https://client.test/callback"}, Cert: "dynamic", TokenFormat: "JWT", ExpireInHours: 1, RefreshExpireInHours: 2}
	service := &Application{Owner: "admin", Name: "service", ClientId: "service", ClientSecret: "service-secret", Organization: "org", Cert: "service", TokenFormat: "JWT", ExpireInHours: 1, Scopes: []*ScopeItem{{Name: "system.login"}}, GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"}}
	_, err = db.Insert(sourceApp, service)
	require.NoError(t, err)
	raw, _, name, err := generateJwtToken(sourceApp, user, "", "", "", "system.login", "https://knowledge.test/mcp/owner/kb", "login.test")
	require.NoError(t, err)
	source := &Token{Owner: "admin", Name: name, Application: "dynamic", Organization: "org", User: "alice", AccessToken: raw, ExpiresIn: 3600, Scope: "system.login", TokenType: "Bearer", CodeIsUsed: true, CodeExpireIn: time.Now().Add(5 * time.Minute).Unix(), CodeChallenge: "S256-proof", Resource: "https://knowledge.test/mcp/owner/kb"}
	_, err = AddToken(source)
	require.NoError(t, err)
	result, handled, err := IntrospectResourceToken(service, raw, "access_token", "login.test")
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, result.Active)
	assert.Equal(t, "dynamic", result.ClientId)
	assert.False(t, result.ClientDynamicMCP)
	assert.Equal(t, "org", result.ClientOrganization)
	exchanged, tokenErr, err := GetTokenExchangeToken(service, "service-secret", raw, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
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
	result, handled, err = IntrospectResourceToken(service, exchanged.AccessToken, "access_token", "login.test")
	require.NoError(t, err)
	require.True(t, handled)
	require.True(t, result.Active)
	assert.Equal(t, "user-id", result.Sub)

	another := *source
	another.AccessTokenHash = ""
	another.Resource = "https://another-mcp.test/mcp/owner/other-kb"
	another.AccessToken, _, another.Name, err = generateJwtToken(sourceApp, user, "", "", "", "system.login", another.Resource, "login.test")
	require.NoError(t, err)
	_, err = AddToken(&another)
	require.NoError(t, err)
	otherExchange, denial, err := GetTokenExchangeToken(service, "service-secret", another.AccessToken, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
	require.NoError(t, err)
	require.Nil(t, denial)
	require.NotNil(t, otherExchange)
	otherInfo, handled, err := IntrospectResourceToken(service, otherExchange.AccessToken, "access_token", "login.test")
	require.NoError(t, err)
	require.True(t, handled)
	assert.True(t, otherInfo.Active)
	assert.Equal(t, "user-id", otherInfo.Sub)
	for _, invalid := range []Application{
		{Organization: "other", ClientSecret: "service-secret", GrantTypes: service.GrantTypes},
		{Organization: "org", ClientSecret: "service-secret"},
		{Organization: "org", ClientSecret: "", GrantTypes: service.GrantTypes},
	} {
		invalid.Owner, invalid.Name, invalid.ClientId = service.Owner, service.Name, service.ClientId
		rejected, denial, err := GetTokenExchangeToken(&invalid, invalid.ClientSecret, raw, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
		require.NoError(t, err)
		require.NotNil(t, denial)
		assert.Nil(t, rejected)
	}
	for _, tc := range []struct{ name, secret, tokenType, audience, scope string }{
		{"wrong secret", "bad", "urn:ietf:params:oauth:token-type:access_token", "service", "system.login"},
		{"wrong audience", "service-secret", "urn:ietf:params:oauth:token-type:access_token", "other", "system.login"},
		{"scope expansion", "service-secret", "urn:ietf:params:oauth:token-type:access_token", "service", "admin"},
		{"id token", "service-secret", "urn:ietf:params:oauth:token-type:id_token", "service", "system.login"},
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
		{"source client disabled", func() {
			_, err = db.Where("name = ?", sourceApp.Name).Cols("disable_signin").Update(&Application{DisableSignin: true})
			require.NoError(t, err)
		}, func() {
			_, err = db.Where("name = ?", sourceApp.Name).Cols("disable_signin").Update(&Application{DisableSignin: false})
			require.NoError(t, err)
		}},
		{"parent token hash mismatch", func() {
			_, err = db.Where("name = ?", source.Name).Cols("access_token").Update(&Token{AccessToken: another.AccessToken})
			require.NoError(t, err)
		}, func() {
			_, err = db.Where("name = ?", source.Name).Cols("access_token").Update(&Token{AccessToken: raw})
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.mutate()
			defer tc.restore()
			result, handled, err := IntrospectResourceToken(service, exchanged.AccessToken, "access_token", "login.test")
			require.NoError(t, err)
			require.True(t, handled)
			assert.False(t, result.Active)
			if tc.name == "parent token hash mismatch" {
				return
			}
			token, denial, err := GetTokenExchangeToken(service, "service-secret", raw, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
			require.NoError(t, err)
			require.NotNil(t, denial)
			assert.Nil(t, token)
		})
	}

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
			_, _, c, err := validateResourceAccessToken(raw, "https://login.test", nil, nil)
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
			token, denial, err := GetTokenExchangeToken(service, "service-secret", signed, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
			require.NoError(t, err)
			require.NotNil(t, denial)
			assert.Nil(t, token)
			info, handled, err := IntrospectResourceToken(service, signed, "access_token", "login.test")
			require.NoError(t, err)
			if tc.name == "wrong authorized party" {
				assert.False(t, handled)
				_, err := ParseJwtTokenByApplication(signed, service)
				require.Error(t, err)
				return
			}
			require.True(t, handled)
			assert.False(t, info.Active)
		})
	}
	sourceApp.TokenFormat = "JWT-Standard"
	_, err = db.Where("name = ?", sourceApp.Name).Cols("token_format").Update(sourceApp)
	require.NoError(t, err)
	standard, _, standardName, err := generateJwtToken(sourceApp, user, "", "", "", "system.login", source.Resource, "login.test")
	require.NoError(t, err)
	standardRow := *source
	standardRow.Name = standardName
	standardRow.AccessToken = standard
	standardRow.AccessTokenHash = ""
	_, err = AddToken(&standardRow)
	require.NoError(t, err)
	_, _, _, err = validateResourceAccessToken(standard, "https://login.test", nil, nil)
	require.NoError(t, err)
	standardResult, denial, err := GetTokenExchangeToken(service, "service-secret", standard, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
	require.NoError(t, err)
	require.Nil(t, denial)
	require.NotNil(t, standardResult)
	sourceApp.TokenFormat = "JWT"
	_, err = db.Where("name = ?", sourceApp.Name).Cols("token_format").Update(sourceApp)
	require.NoError(t, err)
	_, _, _, legacyDenial, err := parseAndValidateSubjectToken(standard, "service")
	require.NoError(t, err)
	require.NotNil(t, legacyDenial)
	_, denial, err = GetTokenExchangeToken(service, "service-secret", exchanged.AccessToken, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
	require.NoError(t, err)
	require.NotNil(t, denial)
	result, handled, err = IntrospectResourceToken(service, raw, "access_token", "login.test")
	require.NoError(t, err)
	require.True(t, handled)
	assert.True(t, result.Active)

	for _, format := range []string{"JWT"} {
		t.Run("legacy "+format, func(t *testing.T) {
			sourceApp.TokenFormat = format
			_, err := db.Where("name = ?", sourceApp.Name).Cols("token_format").Update(sourceApp)
			require.NoError(t, err)
			legacy, _, _, err := generateJwtToken(sourceApp, user, "", "", "", "system.login", "", "login.test")
			require.NoError(t, err)
			owner, name, scope, denial, err := parseAndValidateSubjectToken(legacy, "dynamic")
			require.NoError(t, err)
			require.Nil(t, denial)
			assert.Equal(t, "org", owner)
			assert.Equal(t, "alice", name)
			assert.Equal(t, "system.login", scope)
		})
	}
	legacyService := *service
	legacyService.ExpireInHours = 1
	legacy, _, _, err := generateJwtToken(&legacyService, user, "", "", "", "system.login", "", "login.test")
	require.NoError(t, err)
	_, handled, err = IntrospectResourceToken(service, legacy, "access_token", "login.test")
	require.NoError(t, err)
	assert.False(t, handled)
	legacyExchanged, legacyDenial, err := GetTokenExchangeToken(service, "service-secret", legacy, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
	require.NoError(t, err)
	require.Nil(t, legacyDenial)
	require.NotNil(t, legacyExchanged)
	assert.LessOrEqual(t, claims.ExpiresAt.Unix(), time.Now().Unix()+300)
	legacyService.IsShared = true
	shared, _, _, err := generateJwtToken(&legacyService, user, "", "", "", "system.login", "", "login.test")
	require.NoError(t, err)
	sharedExchange, denial, err := GetTokenExchangeToken(service, service.ClientSecret, shared, "urn:ietf:params:oauth:token-type:access_token", service.ClientId, "system.login", "login.test")
	require.NoError(t, err)
	require.Nil(t, denial)
	require.NotNil(t, sharedExchange)

	ordinary := *sourceApp
	ordinary.Name, ordinary.ClientId, ordinary.RegistrationAccessToken = "ordinary", "ordinary", ""
	ordinary.GrantTypes = []string{"authorization_code", "refresh_token", "token"}
	_, err = db.Insert(&ordinary)
	require.NoError(t, err)
	ordinaryToken, err := GetTokenByUser(&ordinary, user, "profile", "", "ordinary-session", "login.test")
	require.NoError(t, err)
	require.NotNil(t, ordinaryToken)
	ordinaryResult, err := RefreshToken(&ordinary, "refresh_token", ordinaryToken.RefreshToken, "", ordinary.ClientId, ordinary.ClientSecret, "", "login.test", "")
	require.NoError(t, err)
	ordinaryRefreshed, ok := ordinaryResult.(*TokenWrapper)
	require.True(t, ok, "ordinary application refresh returned %T", ordinaryResult)
	assert.Equal(t, "profile", ordinaryRefreshed.Scope)

	t.Run("confidential authorization without PKCE", func(t *testing.T) {
		code, err := GetOAuthCode("org/alice", sourceApp.ClientId, "", "password", "code", sourceApp.RedirectUris[0], "system.login", "state", "nonce", "", source.Resource, "login-session", "login.test", "en")
		require.NoError(t, err)
		require.Empty(t, code.Message)
		_, denial, err := GetAuthorizationCodeToken(sourceApp, "", code.Code, "", source.Resource)
		require.NoError(t, err)
		require.NotNil(t, denial)
		assert.Equal(t, InvalidClient, denial.Error)
		result, err := GetOAuthToken("authorization_code", sourceApp.ClientId, sourceApp.ClientSecret, code.Code, "", "", "", "", "", "login.test", "", "", "", "en", "", "", "", "", "", "", source.Resource, "")
		require.NoError(t, err)
		tokens, ok := result.(*TokenWrapper)
		require.True(t, ok, "confidential authorization returned %T", result)
		exchanged, denial, err := GetTokenExchangeToken(service, service.ClientSecret, tokens.AccessToken, "urn:ietf:params:oauth:token-type:access_token", service.ClientId, "system.login", "login.test")
		require.NoError(t, err)
		require.Nil(t, denial)
		require.NotNil(t, exchanged)
	})
	t.Run("dynamic service exchanges static resource token", func(t *testing.T) {
		service.RegistrationAccessToken = "service-registration"
		service.GrantTypes = append(service.GrantTypes, "client_credentials")
		_, err := db.Where("name = ?", service.Name).Cols("registration_access_token", "grant_types").Update(service)
		require.NoError(t, err)
		t.Cleanup(func() {
			service.RegistrationAccessToken = ""
			service.GrantTypes = service.GrantTypes[:1]
			_, err := db.Where("name = ?", service.Name).Cols("registration_access_token", "grant_types").Update(service)
			require.NoError(t, err)
		})
		raw, _, name, err := generateJwtToken(&ordinary, user, "", "", "", "system.login", source.Resource, "login.test")
		require.NoError(t, err)
		_, err = AddToken(&Token{Owner: ordinary.Owner, Name: name, Application: ordinary.Name, Organization: ordinary.Organization, User: user.Name, AccessToken: raw, ExpiresIn: 3600, Scope: "system.login", TokenType: "Bearer", CodeIsUsed: true, Resource: source.Resource})
		require.NoError(t, err)
		result, err := GetOAuthToken("urn:ietf:params:oauth:grant-type:token-exchange", service.ClientId, service.ClientSecret, "", "", "system.login", "", "", "", "login.test", "", "", "", "en", raw, "urn:ietf:params:oauth:token-type:access_token", "", "", "", service.ClientId, "", "")
		require.NoError(t, err)
		tokens, ok := result.(*TokenWrapper)
		require.True(t, ok, "dynamic service exchange returned %T", result)
		assert.Equal(t, "urn:ietf:params:oauth:token-type:access_token", tokens.IssuedTokenType)
		info, handled, err := IntrospectResourceToken(service, tokens.AccessToken, "access_token", "login.test")
		require.NoError(t, err)
		require.True(t, handled)
		require.True(t, info.Active)
		assert.Equal(t, "user-id", info.Sub)
		assert.Equal(t, []string{service.ClientId}, info.Aud)
		result, err = GetOAuthToken("client_credentials", service.ClientId, service.ClientSecret, "", "", "system.login", "", "", "", "login.test", "", "", "", "en", "", "", "", "", "", "", "", "")
		require.NoError(t, err)
		_, ok = result.(*TokenWrapper)
		require.True(t, ok, "dynamic client_credentials returned %T", result)
		result, err = GetOAuthToken("password", service.ClientId, service.ClientSecret, "", "", "system.login", "", "", "", "login.test", "", "", "", "en", "", "", "", "", "", "", "", "")
		require.NoError(t, err)
		denial, ok := result.(*TokenError)
		require.True(t, ok)
		assert.Equal(t, UnsupportedGrantType, denial.Error)

	})

	for _, format := range []string{"JWT", "JWT-Standard"} {
		t.Run("refresh "+format, func(t *testing.T) {
			sourceApp.TokenFormat = format
			_, err := db.Where("name = ?", sourceApp.Name).Cols("token_format").Update(sourceApp)
			require.NoError(t, err)
			verifier := "a-test-pkce-verifier-with-at-least-forty-three-characters"
			code, err := GetOAuthCode("org/alice", "dynamic", "", "password", "code", sourceApp.RedirectUris[0], "system.login", "state", "nonce", pkceChallenge(verifier), source.Resource, "login-session", "login.test", "en")
			require.NoError(t, err)
			require.Empty(t, code.Message)
			require.NotEmpty(t, code.Code)
			_, denial, err := GetAuthorizationCodeToken(sourceApp, "", code.Code, "wrong-verifier", source.Resource)
			require.NoError(t, err)
			require.NotNil(t, denial)
			assert.Equal(t, InvalidGrant, denial.Error)
			result, err := GetOAuthToken("authorization_code", "dynamic", "", code.Code, verifier, "", "", "", "", "login.test", "", "", "", "en", "", "", "", "", "", "", source.Resource, "")
			require.NoError(t, err)
			tokens, ok := result.(*TokenWrapper)
			require.True(t, ok, "authorization-code exchange returned %T", result)
			_, err = db.Where("refresh_token_hash = ?", getTokenHash(tokens.RefreshToken)).Cols("code_challenge", "code_is_used", "code_expire_in").Update(&Token{CodeChallenge: "", CodeIsUsed: false, CodeExpireIn: 0})
			require.NoError(t, err)
			legacyRefresh, err := RefreshToken(sourceApp, "refresh_token", tokens.RefreshToken, "", "dynamic", "", "", "login.test", "")
			require.NoError(t, err)
			tokens, ok = legacyRefresh.(*TokenWrapper)
			require.True(t, ok, "existing refresh tokens must remain usable, got %T", legacyRefresh)
			for _, tc := range []struct{ name, scope, resource string }{
				{"scope expansion", "system.login admin", source.Resource},
				{"resource substitution", "", "https://knowledge.test/mcp/other/kb"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					result, err := RefreshToken(sourceApp, "refresh_token", tokens.RefreshToken, tc.scope, "dynamic", "", tc.resource, "login.test", "")
					require.NoError(t, err)
					_, denied := result.(*TokenError)
					assert.True(t, denied, "refresh must reject an expanded grant")
				})
			}
			for range 2 {
				previousRefresh := tokens.RefreshToken
				result, err := RefreshToken(sourceApp, "refresh_token", previousRefresh, "", "dynamic", "", "", "login.test", "")
				require.NoError(t, err)
				tokens, ok = result.(*TokenWrapper)
				require.True(t, ok, "refresh returned %T", result)
				info, handled, err := IntrospectResourceToken(service, tokens.AccessToken, "access_token", "login.test")
				require.NoError(t, err)
				require.True(t, handled)
				assert.True(t, info.Active)
				assert.Equal(t, []string{source.Resource}, info.Aud)
				assert.Equal(t, "system.login", info.Scope)
				delegated, denial, err := GetTokenExchangeToken(service, "service-secret", tokens.AccessToken, "urn:ietf:params:oauth:token-type:access_token", "service", "system.login", "login.test")
				require.NoError(t, err)
				require.Nil(t, denial)
				require.NotNil(t, delegated)
				info, handled, err = IntrospectResourceToken(service, delegated.AccessToken, "access_token", "login.test")
				require.NoError(t, err)
				require.True(t, handled)
				assert.True(t, info.Active)
				assert.Equal(t, "user-id", info.Sub)
				assert.Equal(t, "system.login", info.Scope)
				result, err = RefreshToken(sourceApp, "refresh_token", previousRefresh, "", "dynamic", "", "", "login.test", "")
				require.NoError(t, err)
				_, denied := result.(*TokenError)
				assert.True(t, denied, "rotated refresh tokens must not be replayed")
			}

		})
	}
}
