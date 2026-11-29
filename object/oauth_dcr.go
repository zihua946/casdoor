// Copyright 2026 The Casdoor Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package object

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/casdoor/casdoor/util"
)

const DefaultDynamicClientOrganization = "knowyet"

// DynamicClientRegistrationRequest represents an RFC 7591 client registration request
type DynamicClientRegistrationRequest struct {
	ClientName              string   `json:"client_name,omitempty"`
	RedirectUris            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	LogoUri                 string   `json:"logo_uri,omitempty"`
	ClientUri               string   `json:"client_uri,omitempty"`
	PolicyUri               string   `json:"policy_uri,omitempty"`
	TosUri                  string   `json:"tos_uri,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
}

// DynamicClientRegistrationResponse represents an RFC 7591/7592 client registration response
type DynamicClientRegistrationResponse struct {
	ClientId                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIdIssuedAt        int64    `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectUris            []string `json:"redirect_uris,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	ApplicationType         string   `json:"application_type,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	LogoUri                 string   `json:"logo_uri,omitempty"`
	ClientUri               string   `json:"client_uri,omitempty"`
	PolicyUri               string   `json:"policy_uri,omitempty"`
	TosUri                  string   `json:"tos_uri,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	RegistrationClientUri   string   `json:"registration_client_uri,omitempty"`
	RegistrationAccessToken string   `json:"registration_access_token,omitempty"`
}

// DcrError represents an RFC 7591/7592 error response
type DcrError struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// RegisterDynamicClient creates a new application based on DCR request (RFC 7591)
func RegisterDynamicClient(req *DynamicClientRegistrationRequest, organization string, registrationClientUri string) (*DynamicClientRegistrationResponse, *DcrError, error) {
	if organization == "" {
		organization = DefaultDynamicClientOrganization
	}
	// Validate organization exists and has DCR enabled
	org, err := GetOrganization(util.GetId("admin", organization))
	if err != nil {
		return nil, nil, err
	}
	if org == nil {
		return nil, &DcrError{
			Error:            "invalid_client_metadata",
			ErrorDescription: "organization not found",
		}, nil
	}

	// Check if DCR is enabled for this organization
	if org.DcrPolicy == "" || org.DcrPolicy == "disabled" {
		return nil, &DcrError{
			Error:            "invalid_client_metadata",
			ErrorDescription: "dynamic client registration is disabled for this organization",
		}, nil
	}

	// Set defaults
	if req.ClientName == "" {
		clientIdPrefix := util.GenerateClientId()
		if len(clientIdPrefix) > 8 {
			clientIdPrefix = clientIdPrefix[:8]
		}
		req.ClientName = fmt.Sprintf("DCR Client %s", clientIdPrefix)
	}
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{"authorization_code"}
	}
	if denial := validateDynamicClientMetadata(req); denial != nil {
		return nil, denial, nil
	}
	if req.TokenEndpointAuthMethod == "" {
		req.TokenEndpointAuthMethod = "client_secret_basic"
	}
	if req.ApplicationType == "" {
		req.ApplicationType = "web"
	}

	// Generate unique application name
	randomName := util.GetRandomName()
	appName := fmt.Sprintf("dcr_%s", randomName)

	// Inherit providers, signin methods, and branding from the organization's default application
	// so that DCR-registered apps have a working sign-in method and correct branding out of the box.
	var inheritedProviders []*ProviderItem
	var inheritedSigninMethods []*SigninMethod
	var inheritedLogo, inheritedFooterHtml, inheritedFormCss string
	var inheritedThemeData *ThemeData
	var inheritedSigninItems []*SigninItem
	var inheritedEnableSigninSession, inheritedEnableWebAuthn, inheritedEnableAutoSignin bool
	var inheritedTags []string
	var inheritedCert string
	var inheritedCustomScopes []*ScopeDescription
	defaultApp, err := GetDefaultApplication(util.GetId("admin", organization))
	if err == nil && defaultApp != nil {
		inheritedProviders = defaultApp.Providers
		inheritedSigninMethods = defaultApp.SigninMethods
		inheritedLogo = defaultApp.Logo
		inheritedThemeData = defaultApp.ThemeData
		inheritedFooterHtml = defaultApp.FooterHtml
		inheritedFormCss = defaultApp.FormCss
		inheritedSigninItems = defaultApp.SigninItems
		inheritedEnableSigninSession = defaultApp.EnableSigninSession
		inheritedEnableWebAuthn = defaultApp.EnableWebAuthn
		inheritedEnableAutoSignin = defaultApp.EnableAutoSignin
		inheritedTags = defaultApp.Tags
		inheritedCert = defaultApp.Cert
		inheritedCustomScopes = defaultApp.CustomScopes
	}

	var scopes []*ScopeItem
	for _, name := range strings.Fields(req.Scope) {
		scopes = append(scopes, &ScopeItem{Name: name, DisplayName: name})
	}

	// Create Application object
	// Note: DCR applications are created under "admin" owner by default
	// This can be made configurable in future versions
	clientId := util.GenerateClientId()
	clientSecret := util.GenerateClientSecret()
	registrationAccessToken := util.GenerateClientSecret()
	createdTime := util.GetCurrentTime()

	application := &Application{
		Owner:                   "admin",
		Name:                    appName,
		Organization:            organization,
		CreatedTime:             createdTime,
		DisplayName:             req.ClientName,
		Category:                "Default",
		Type:                    "OAuth",
		Scopes:                  scopes,
		CustomScopes:            inheritedCustomScopes,
		Cert:                    inheritedCert,
		Logo:                    firstNonEmpty(req.LogoUri, inheritedLogo),
		ThemeData:               inheritedThemeData,
		FooterHtml:              inheritedFooterHtml,
		FormCss:                 inheritedFormCss,
		SigninItems:             inheritedSigninItems,
		HomepageUrl:             req.ClientUri,
		ClientId:                clientId,
		ClientSecret:            clientSecret,
		RedirectUris:            req.RedirectUris,
		GrantTypes:              req.GrantTypes,
		EnablePassword:          true,
		EnableSignUp:            false,
		DisableSignin:           false,
		EnableSigninSession:     inheritedEnableSigninSession,
		EnableCodeSignin:        true,
		EnableAutoSignin:        inheritedEnableAutoSignin,
		EnableWebAuthn:          inheritedEnableWebAuthn,
		TokenFormat:             org.DefaultTokenFormat,
		ExpireInHours:           168,
		RefreshExpireInHours:    168,
		CookieExpireInHours:     720,
		FormOffset:              2,
		Tags:                    inheritedTags,
		TermsOfUse:              req.TosUri,
		Providers:               inheritedProviders,
		SigninMethods:           inheritedSigninMethods,
		RegistrationAccessToken: registrationAccessToken,
	}

	// Add the application
	affected, err := AddApplication(application)
	if err != nil {
		return nil, nil, err
	}
	if !affected {
		return nil, &DcrError{
			Error:            "invalid_client_metadata",
			ErrorDescription: "failed to create client application",
		}, nil
	}

	// Build response
	response := &DynamicClientRegistrationResponse{
		ClientId:                clientId,
		ClientSecret:            clientSecret,
		ClientIdIssuedAt:        time.Now().Unix(),
		ClientSecretExpiresAt:   0,
		ClientName:              req.ClientName,
		RedirectUris:            req.RedirectUris,
		GrantTypes:              req.GrantTypes,
		ResponseTypes:           req.ResponseTypes,
		TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
		ApplicationType:         req.ApplicationType,
		Contacts:                req.Contacts,
		LogoUri:                 req.LogoUri,
		ClientUri:               req.ClientUri,
		PolicyUri:               req.PolicyUri,
		TosUri:                  req.TosUri,
		Scope:                   req.Scope,
		RegistrationClientUri:   fmt.Sprintf("%s/%s", registrationClientUri, clientId),
		RegistrationAccessToken: registrationAccessToken,
	}

	return response, nil, nil
}

// GetDynamicClientByToken finds a DCR application by clientId and validates the registration access token
func GetDynamicClientByToken(clientId, bearerToken string) (*Application, *DcrError) {
	application, err := GetApplicationByClientId(clientId)
	if err != nil {
		return nil, &DcrError{Error: "server_error", ErrorDescription: err.Error()}
	}
	if application == nil {
		return nil, &DcrError{Error: "invalid_token", ErrorDescription: "client not found"}
	}
	if application.RegistrationAccessToken == "" || application.RegistrationAccessToken != bearerToken {
		return nil, &DcrError{Error: "invalid_token", ErrorDescription: "invalid registration access token"}
	}
	return application, nil
}

// GetDynamicClientRegistrationResponse builds a RFC 7592 read response from an application
func GetDynamicClientRegistrationResponse(app *Application, registrationClientUri string) *DynamicClientRegistrationResponse {
	return &DynamicClientRegistrationResponse{
		ClientId:                app.ClientId,
		ClientSecret:            app.ClientSecret,
		ClientIdIssuedAt:        0,
		ClientSecretExpiresAt:   0,
		ClientName:              app.DisplayName,
		RedirectUris:            app.RedirectUris,
		GrantTypes:              app.GrantTypes,
		TokenEndpointAuthMethod: "client_secret_basic",
		ApplicationType:         "web",
		LogoUri:                 app.Logo,
		ClientUri:               app.HomepageUrl,
		TosUri:                  app.TermsOfUse,
		RegistrationClientUri:   fmt.Sprintf("%s/%s", registrationClientUri, app.ClientId),
		RegistrationAccessToken: app.RegistrationAccessToken,
	}
}

// UpdateDynamicClient applies a RFC 7592 PUT update to a DCR application
func UpdateDynamicClient(app *Application, req *DynamicClientRegistrationRequest) (*DynamicClientRegistrationResponse, *DcrError, error) {
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = app.GrantTypes
	}
	if denial := validateDynamicClientMetadata(req); denial != nil {
		return nil, denial, nil
	}

	app.DisplayName = firstNonEmpty(req.ClientName, app.DisplayName)
	app.RedirectUris = req.RedirectUris
	if len(req.GrantTypes) > 0 {
		app.GrantTypes = req.GrantTypes
	}
	if req.LogoUri != "" {
		app.Logo = req.LogoUri
	}
	if req.ClientUri != "" {
		app.HomepageUrl = req.ClientUri
	}
	if req.TosUri != "" {
		app.TermsOfUse = req.TosUri
	}

	_, err := UpdateApplication(util.GetId(app.Owner, app.Name), app, true, "", nil)
	if err != nil {
		return nil, nil, err
	}

	return GetDynamicClientRegistrationResponse(app, ""), nil, nil
}

func validateDynamicClientMetadata(req *DynamicClientRegistrationRequest) *DcrError {
	for _, grant := range req.GrantTypes {
		switch grant {
		case "authorization_code", "refresh_token", "password", "client_credentials", "implicit", "token", "id_token", "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:jwt-bearer", "urn:ietf:params:oauth:grant-type:token-exchange":
		default:
			return &DcrError{Error: "invalid_client_metadata", ErrorDescription: "unsupported grant_type"}
		}
	}
	if req.ResponseTypes == nil {
		if slices.Contains(req.GrantTypes, "authorization_code") {
			req.ResponseTypes = append(req.ResponseTypes, "code")
		}
		if slices.Contains(req.GrantTypes, "implicit") || slices.Contains(req.GrantTypes, "token") {
			req.ResponseTypes = append(req.ResponseTypes, "token")
		}
		if slices.Contains(req.GrantTypes, "id_token") {
			req.ResponseTypes = append(req.ResponseTypes, "id_token")
		}
	}
	for _, response := range req.ResponseTypes {
		grant := response
		if response == "code" {
			grant = "authorization_code"
		} else if response != "token" && response != "id_token" {
			return &DcrError{Error: "invalid_client_metadata", ErrorDescription: "unsupported response_type"}
		}
		if !slices.Contains(req.GrantTypes, grant) && !((response == "token" || response == "id_token") && slices.Contains(req.GrantTypes, "implicit")) {
			return &DcrError{Error: "invalid_client_metadata", ErrorDescription: "response_type is inconsistent with grant_types"}
		}
	}
	if (slices.Contains(req.GrantTypes, "authorization_code") || slices.Contains(req.GrantTypes, "implicit") || slices.Contains(req.GrantTypes, "token") || slices.Contains(req.GrantTypes, "id_token")) && len(req.RedirectUris) == 0 {
		return &DcrError{Error: "invalid_redirect_uri", ErrorDescription: "redirect_uris is required for authorization endpoint grants"}
	}
	return nil
}

func (application *Application) IsGrantTypeAllowed(grantType string) bool {
	if application.RegistrationAccessToken != "" && grantType == "authorization_code" {
		return slices.Contains(application.GrantTypes, grantType)
	}
	return IsGrantTypeValid(grantType, application.GrantTypes)
}

// DeleteDynamicClient removes a DCR-registered application
func DeleteDynamicClient(app *Application) *DcrError {
	affected, err := DeleteApplication(app)
	if err != nil {
		return &DcrError{Error: "server_error", ErrorDescription: err.Error()}
	}
	if !affected {
		return &DcrError{Error: "server_error", ErrorDescription: "failed to delete client"}
	}
	return nil
}

func (application *Application) IsDynamicMCPClient() bool {
	return application != nil && application.RegistrationAccessToken != "" &&
		application.Organization != "" && application.Type == "MCP" &&
		!application.DisableSignin && slices.Contains(application.GrantTypes, "authorization_code")
}
