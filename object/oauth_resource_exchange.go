// Copyright 2026 The Casdoor Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.
package object

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/casdoor/casdoor/conf"
	"github.com/casdoor/casdoor/util"
	"github.com/golang-jwt/jwt/v5"
)

const resourceExchangeGrant = "resource_token_exchange"

// Policy is operator-owned, never writable through dynamic client registration.
// Entries are exact resource URLs, not prefixes or wildcard grants.
func resourceExchangePolicy(clientID string) ([]string, bool, error) {
	raw := conf.GetConfigString("oauthTokenExchangeResources")
	if raw == "" {
		return nil, false, nil
	}
	var policies map[string][]string
	if err := json.Unmarshal([]byte(raw), &policies); err != nil {
		return nil, false, fmt.Errorf("invalid oauthTokenExchangeResources configuration")
	}
	resources, enabled := policies[clientID]
	return resources, enabled, nil
}

type resourceExchangeClaims struct {
	jwt.RegisteredClaims
	Owner       string `json:"owner"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName,omitempty"`
	Azp         string `json:"azp"`
	Scope       string `json:"scope"`
	TokenType   string `json:"tokenType"`
	ParentOwner string `json:"exchange_parent_owner,omitempty"`
	ParentName  string `json:"exchange_parent_name,omitempty"`
	ParentHash  string `json:"exchange_parent_hash,omitempty"`
}

// Lookup uses persisted token state to choose the verification key; no unverified
// JWT claim controls key selection or authorizes a requester.
func validateResourceAccessToken(raw, issuer string) (*Token, *Application, *resourceExchangeClaims, error) {
	row, err := GetTokenByAccessToken(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	if row == nil || row.ExpiresIn <= 0 || row.TokenType != "Bearer" || row.DPoPJkt != "" || !row.CodeIsUsed || row.User == "" {
		return nil, nil, nil, fmt.Errorf("inactive access token")
	}
	app, err := GetApplication(util.GetId(row.Owner, row.Application))
	if err != nil {
		return nil, nil, nil, err
	}
	if app == nil || app.DisableSignin {
		return nil, nil, nil, fmt.Errorf("inactive application")
	}
	cert, err := getCertByApplication(app)
	if err != nil {
		return nil, nil, nil, err
	}
	if cert == nil {
		return nil, nil, nil, fmt.Errorf("missing signing certificate")
	}
	key, err := jwt.ParseRSAPublicKeyFromPEM([]byte(cert.Certificate))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid signing certificate")
	}
	claims := &resourceExchangeClaims{}
	_, err = jwt.ParseWithClaims(raw, claims, func(*jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithIssuer(issuer))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid access token")
	}
	user, err := getUser(row.Organization, row.User)
	if err != nil {
		return nil, nil, nil, err
	}
	if user == nil || user.IsForbidden || user.IsDeleted || user.Id == "" || claims.Subject != user.Id || claims.Owner != user.Owner || app.Organization != user.Owner || claims.Azp != app.ClientId || claims.Scope != row.Scope || claims.TokenType != "access-token" || claims.IssuedAt == nil || claims.ExpiresAt == nil || len(claims.Audience) != 1 {
		return nil, nil, nil, fmt.Errorf("invalid access identity")
	}
	return row, app, claims, nil
}

func validateResourceDelegation(service *Application, source *Token, sourceApp *Application, claims *resourceExchangeClaims, resources []string) error {
	if service.DisableSignin || service.ClientSecret == "" || service.IsDynamicMCPClient() || !slices.Contains(service.GrantTypes, "urn:ietf:params:oauth:grant-type:token-exchange") || source.CodeChallenge == "" || !sourceApp.IsDynamicMCPClient() || service.Organization != source.Organization || source.GrantType == resourceExchangeGrant || claims.ParentHash != "" || source.Resource == "" || claims.Audience[0] != source.Resource || !slices.Contains(resources, source.Resource) {
		return fmt.Errorf("resource delegation is not allowed")
	}
	return nil
}

func getResourceExchangeToken(app *Application, raw, tokenType, audience, scope, host string, resources []string) (*Token, *TokenError, error) {
	denied := &TokenError{Error: InvalidGrant, ErrorDescription: "resource delegation is not allowed"}
	if tokenType != "urn:ietf:params:oauth:token-type:access_token" || audience != app.ClientId || len(strings.Fields(scope)) == 0 {
		return nil, denied, nil
	}
	_, issuer := getOriginFromHost(host)
	source, sourceApp, claims, err := validateResourceAccessToken(raw, issuer)
	if err != nil {
		return nil, denied, nil
	}
	if validateResourceDelegation(app, source, sourceApp, claims, resources) != nil {
		return nil, denied, nil
	}
	for _, requested := range strings.Fields(scope) {
		if !slices.Contains(strings.Fields(claims.Scope), requested) {
			return nil, denied, nil
		}
		allowed := false
		for _, configured := range app.Scopes {
			if configured.Name == requested {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, denied, nil
		}
	}
	if app.TokenSigningMethod != "" && app.TokenSigningMethod != "RS256" {
		return nil, denied, nil
	}
	cert, err := getCertByApplication(app)
	if err != nil {
		return nil, nil, err
	}
	if cert == nil {
		return nil, denied, nil
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(cert.PrivateKey))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid service signing key")
	}
	now := time.Now().Unix()
	expiry := min(claims.ExpiresAt.Unix(), now+300)
	if expiry <= now {
		return nil, denied, nil
	}
	name := util.GenerateId()
	result := resourceExchangeClaims{
		RegisteredClaims: jwt.RegisteredClaims{Issuer: issuer, Subject: claims.Subject, Audience: []string{app.ClientId}, IssuedAt: jwt.NewNumericDate(time.Unix(now, 0)), NotBefore: jwt.NewNumericDate(time.Unix(now, 0)), ExpiresAt: jwt.NewNumericDate(time.Unix(expiry, 0)), ID: util.GetId(app.Owner, name)},
		Owner:            source.Organization, Name: source.User, DisplayName: claims.DisplayName, Azp: app.ClientId, Scope: scope, TokenType: "access-token", ParentOwner: source.Owner, ParentName: source.Name, ParentHash: source.AccessTokenHash,
	}
	signed := jwt.NewWithClaims(jwt.SigningMethodRS256, result)
	signed.Header["kid"] = cert.Name
	access, err := signed.SignedString(key)
	if err != nil {
		return nil, nil, err
	}
	token := &Token{Owner: app.Owner, Name: name, CreatedTime: util.GetCurrentTime(), Application: app.Name, Organization: source.Organization, User: source.User, Code: util.GenerateClientId(), AccessToken: access, ExpiresIn: int(expiry - now), Scope: scope, TokenType: "Bearer", GrantType: resourceExchangeGrant, CodeIsUsed: true}
	_, err = AddToken(token)
	return token, nil, err
}

// IntrospectResourceToken is isolated from legacy introspection. Disabling the
// policy immediately invalidates these grants, including previously minted ones.
func IntrospectResourceToken(app *Application, raw, hint, host string) (*IntrospectionResponse, bool) {
	resources, enabled, err := resourceExchangePolicy(app.ClientId)
	// Unverified fields only select the stricter branch; they never authorize.
	// Legacy clients incur no additional database lookup or signature verification.
	candidate := &resourceExchangeClaims{}
	_, _, parseErr := jwt.NewParser().ParseUnverified(raw, candidate)
	controlled := parseErr == nil && candidate.ParentHash != ""
	if !controlled && (!enabled || candidate.Azp == app.ClientId) {
		return nil, false
	}
	inactive := &IntrospectionResponse{Active: false}
	if err != nil || parseErr != nil || !enabled || (hint != "" && hint != "access_token") {
		return inactive, true
	}
	_, issuer := getOriginFromHost(host)
	row, sourceApp, claims, err := validateResourceAccessToken(raw, issuer)
	if err != nil {
		return inactive, true
	}
	if controlled {
		if sourceApp.ClientId != app.ClientId || claims.Audience[0] != app.ClientId || claims.ParentHash == "" {
			return inactive, true
		}
		parent, err := getToken(claims.ParentOwner, claims.ParentName)
		if err != nil || parent == nil || subtle.ConstantTimeCompare([]byte(parent.AccessTokenHash), []byte(claims.ParentHash)) != 1 {
			return inactive, true
		}
		parent, parentApp, parentClaims, err := validateResourceAccessToken(parent.AccessToken, issuer)
		if err != nil || validateResourceDelegation(app, parent, parentApp, parentClaims, resources) != nil || parentClaims.Subject != claims.Subject || claims.ExpiresAt.After(parentClaims.ExpiresAt.Time) {
			return inactive, true
		}
		for _, scope := range strings.Fields(claims.Scope) {
			if !slices.Contains(strings.Fields(parentClaims.Scope), scope) {
				return inactive, true
			}
		}
	} else if validateResourceDelegation(app, row, sourceApp, claims, resources) != nil {
		return inactive, true
	}
	return &IntrospectionResponse{Active: true, Scope: claims.Scope, Username: row.User, TokenType: row.TokenType, Exp: claims.ExpiresAt.Unix(), Iat: claims.IssuedAt.Unix(), Sub: claims.Subject, Aud: claims.Audience, Iss: claims.Issuer, Jti: claims.ID, ClientId: sourceApp.ClientId, ClientOrganization: sourceApp.Organization, ClientDynamicMCP: sourceApp.IsDynamicMCPClient()}, true
}
