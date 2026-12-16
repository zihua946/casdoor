// Copyright 2026 The Casdoor Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.
package object

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/casdoor/casdoor/util"
	"github.com/golang-jwt/jwt/v5"
)

const resourceExchangeGrant = "resource_token_exchange"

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

func getResourceExchangeSource(raw string) (*Token, *Application, bool, error) {
	candidate := &resourceExchangeClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(raw, candidate); err != nil {
		return nil, nil, false, nil
	}
	if candidate.ParentHash != "" {
		return nil, nil, true, nil
	}
	row, err := GetTokenByAccessToken(raw)
	if err != nil || row == nil {
		return nil, nil, false, err
	}
	if row.GrantType == resourceExchangeGrant {
		return row, nil, true, nil
	}
	if row.Resource == "" {
		return nil, nil, false, nil
	}
	app, err := GetApplication(util.GetId(row.Owner, row.Application))
	if err != nil {
		return nil, nil, false, err
	}
	return row, app, true, nil
}

var errResourceLookup = errors.New("resource token lookup failed")

func validateResourceAccessToken(raw, issuer string, row *Token, app *Application) (*Token, *Application, *resourceExchangeClaims, error) {
	var err error
	if row == nil {
		row, err = GetTokenByAccessToken(raw)
		if err != nil {
			return nil, nil, nil, errResourceLookup
		}
	}
	if row == nil || row.AccessTokenHash != getTokenHash(raw) || row.ExpiresIn <= 0 || row.TokenType != "Bearer" || row.DPoPJkt != "" || (row.CodeExpireIn > 0 && !row.CodeIsUsed) || row.User == "" {
		return nil, nil, nil, fmt.Errorf("inactive access token")
	}
	if app == nil {
		app, err = GetApplication(util.GetId(row.Owner, row.Application))
		if err != nil {
			return nil, nil, nil, errResourceLookup
		}
	}
	if app == nil || app.DisableSignin {
		return nil, nil, nil, fmt.Errorf("inactive application")
	}
	cert, err := getCertByApplication(app)
	if err != nil {
		return nil, nil, nil, errResourceLookup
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
		return nil, nil, nil, errResourceLookup
	}
	if user == nil || user.IsForbidden || user.IsDeleted || user.Id == "" || claims.Subject != user.Id || claims.Owner != user.Owner || app.Organization != user.Owner || claims.Azp != app.ClientId || claims.Scope != row.Scope || claims.TokenType != "access-token" || claims.IssuedAt == nil || claims.ExpiresAt == nil || len(claims.Audience) != 1 {
		return nil, nil, nil, fmt.Errorf("invalid access identity")
	}
	return row, app, claims, nil
}

func validateResourceDelegation(service *Application, source *Token, claims *resourceExchangeClaims) error {
	if service.DisableSignin || service.ClientSecret == "" || !slices.Contains(service.GrantTypes, "urn:ietf:params:oauth:grant-type:token-exchange") || service.Organization != source.Organization || source.GrantType == resourceExchangeGrant || claims.ParentHash != "" || source.Resource == "" || claims.Audience[0] != source.Resource {
		return fmt.Errorf("resource delegation is not allowed")
	}
	return nil
}

func getResourceExchangeToken(app *Application, raw, tokenType, audience, scope, host string, source *Token, sourceApp *Application) (*Token, *TokenError, error) {
	denied := &TokenError{Error: InvalidGrant, ErrorDescription: "resource delegation is not allowed"}
	if tokenType != "urn:ietf:params:oauth:token-type:access_token" || audience != app.ClientId || len(strings.Fields(scope)) == 0 {
		return nil, denied, nil
	}
	_, issuer := getOriginFromHost(host)
	source, sourceApp, claims, err := validateResourceAccessToken(raw, issuer, source, sourceApp)
	if err != nil {
		return nil, denied, nil
	}
	if validateResourceDelegation(app, source, claims) != nil {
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

func IntrospectResourceToken(app *Application, raw, hint, host string) (*IntrospectionResponse, bool, error) {
	candidate := &resourceExchangeClaims{}
	_, _, parseErr := jwt.NewParser().ParseUnverified(raw, candidate)
	controlled := parseErr == nil && candidate.ParentHash != ""
	if !controlled && candidate.Azp == app.ClientId {
		return nil, false, nil
	}
	inactive := &IntrospectionResponse{Active: false}
	row, sourceApp, resourceToken, err := getResourceExchangeSource(raw)
	if err != nil {
		return nil, true, err
	}
	if !resourceToken {
		return nil, false, nil
	}
	if parseErr != nil || (hint != "" && hint != "access_token") {
		return inactive, true, nil
	}
	_, issuer := getOriginFromHost(host)
	row, sourceApp, claims, err := validateResourceAccessToken(raw, issuer, row, sourceApp)
	if errors.Is(err, errResourceLookup) {
		return nil, true, err
	}
	if err != nil {
		return inactive, true, nil
	}
	if controlled {
		if sourceApp.ClientId != app.ClientId || claims.Audience[0] != app.ClientId || claims.ParentHash == "" {
			return inactive, true, nil
		}
		parent, err := getToken(claims.ParentOwner, claims.ParentName)
		if err != nil {
			return nil, true, err
		}
		if parent == nil || subtle.ConstantTimeCompare([]byte(parent.AccessTokenHash), []byte(claims.ParentHash)) != 1 {
			return inactive, true, nil
		}
		parent, _, parentClaims, err := validateResourceAccessToken(parent.AccessToken, issuer, parent, nil)
		if errors.Is(err, errResourceLookup) {
			return nil, true, err
		}
		if err != nil || validateResourceDelegation(app, parent, parentClaims) != nil || parentClaims.Subject != claims.Subject || claims.ExpiresAt.After(parentClaims.ExpiresAt.Time) {
			return inactive, true, nil
		}
		for _, scope := range strings.Fields(claims.Scope) {
			if !slices.Contains(strings.Fields(parentClaims.Scope), scope) {
				return inactive, true, nil
			}
		}
	} else if validateResourceDelegation(app, row, claims) != nil {
		return inactive, true, nil
	}
	return &IntrospectionResponse{Active: true, Scope: claims.Scope, Username: row.User, TokenType: row.TokenType, Exp: claims.ExpiresAt.Unix(), Iat: claims.IssuedAt.Unix(), Sub: claims.Subject, Aud: claims.Audience, Iss: claims.Issuer, Jti: claims.ID, ClientId: sourceApp.ClientId, ClientOrganization: sourceApp.Organization, ClientDynamicMCP: sourceApp.IsDynamicMCPClient()}, true, nil
}
