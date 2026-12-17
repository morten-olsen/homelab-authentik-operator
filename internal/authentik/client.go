/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package authentik

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"

	api "goauthentik.io/api/v3"
)

// Client wraps the Authentik API client
type Client struct {
	api     *api.APIClient
	baseURL string
}

// Reconciliations create short-lived API clients, but their idle connections
// must share a process-wide pool. A fresh transport per client retains its own
// connections and goroutines even after the API client becomes unreachable.
// Authentication headers remain on each client's SDK configuration.
var insecureHTTPClient = &http.Client{
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		MaxIdleConns:        10,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	},
}

// NewClient creates a new Authentik API client
func NewClient(baseURL, token string, insecureSkipVerify bool, serviceURL string) *Client {
	// If serviceURL is provided, use it for API calls
	apiURL := baseURL
	if serviceURL != "" {
		apiURL = serviceURL
	}

	apiURL = strings.TrimSuffix(apiURL, "/")
	if !strings.HasSuffix(apiURL, "/api/v3") {
		apiURL = apiURL + "/api/v3"
	}

	cfg := api.NewConfiguration()
	cfg.Servers = api.ServerConfigurations{
		{URL: apiURL},
	}
	cfg.AddDefaultHeader("Authorization", fmt.Sprintf("Bearer %s", token))

	if insecureSkipVerify {
		cfg.HTTPClient = insecureHTTPClient
	}

	return &Client{
		api:     api.NewAPIClient(cfg),
		baseURL: baseURL,
	}
}

// GetAuthorizationFlow returns the default authorization flow for OAuth2
func (c *Client) GetAuthorizationFlow(ctx context.Context) (*api.Flow, error) {
	flows, _, err := c.api.FlowsAPI.FlowsInstancesList(ctx).Designation(api.FLOWDESIGNATIONENUM_AUTHORIZATION).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to list flows: %w", err)
	}

	if len(flows.Results) == 0 {
		return nil, fmt.Errorf("no authorization flow found")
	}

	return &flows.Results[0], nil
}

// GetInvalidationFlow returns the default invalidation flow
func (c *Client) GetInvalidationFlow(ctx context.Context) (*api.Flow, error) {
	flows, _, err := c.api.FlowsAPI.FlowsInstancesList(ctx).Designation(api.FLOWDESIGNATIONENUM_INVALIDATION).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to list flows: %w", err)
	}

	if len(flows.Results) == 0 {
		return nil, fmt.Errorf("no invalidation flow found")
	}

	return &flows.Results[0], nil
}

// GetScopeMappings returns the property mapping UUIDs for OAuth2 scopes
func (c *Client) GetScopeMappings(ctx context.Context, scopes []string) ([]string, error) {
	mappings, _, err := c.api.PropertymappingsAPI.PropertymappingsProviderScopeList(ctx).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to list scope mappings: %w", err)
	}

	scopeSet := make(map[string]bool)
	for _, scope := range scopes {
		scopeSet[strings.ToLower(scope)] = true
	}

	var mappingIDs []string
	for _, mapping := range mappings.Results {
		scopeName := mapping.GetScopeName()
		if scopeSet[strings.ToLower(scopeName)] {
			mappingIDs = append(mappingIDs, mapping.GetPk())
		}
	}

	return mappingIDs, nil
}

// buildRedirectURIs converts string URIs to RedirectURIRequest slice
func buildRedirectURIs(uris []string) []api.RedirectURIRequest {
	result := make([]api.RedirectURIRequest, len(uris))
	for i, uri := range uris {
		result[i] = *api.NewRedirectURIRequest(api.MATCHINGMODEENUM_STRICT, uri)
	}
	return result
}

// GetCertificateKeyPairByName searches for a certificate/keypair by name.
func (c *Client) GetCertificateKeyPairByName(ctx context.Context, name string) (*api.CertificateKeyPair, error) {
	keyPairs, _, err := c.api.CryptoAPI.CryptoCertificatekeypairsList(ctx).Name(name).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to list certificate keypairs: %w", err)
	}

	for _, keyPair := range keyPairs.Results {
		if keyPair.Name == name {
			return &keyPair, nil
		}
	}

	return nil, nil
}

func convertGrantTypes(grantTypes []string) ([]api.GrantTypeEnum, error) {
	result := make([]api.GrantTypeEnum, 0, len(grantTypes))
	for _, grantType := range grantTypes {
		converted, err := api.NewGrantTypeEnumFromValue(grantType)
		if err != nil {
			return nil, fmt.Errorf("invalid grant type %q: %w", grantType, err)
		}
		result = append(result, *converted)
	}
	return result, nil
}

// oauth2ProviderRequest builds the provider the operator wants. It sets only the
// fields the operator manages; Authentik keeps the rest as they are on update.
func (c *Client) oauth2ProviderRequest(ctx context.Context, name, authFlowUUID, invalidationFlowUUID string, redirectURIs []string, clientType string, propertyMappings []string, clientId string, subjectMode string, grantTypes []string, signingKeyName string) (*api.OAuth2ProviderRequest, error) {
	redirectURIRequests := buildRedirectURIs(redirectURIs)
	req := api.NewOAuth2ProviderRequest(name, authFlowUUID, invalidationFlowUUID, redirectURIRequests)

	if clientType == "public" {
		req.SetClientType(api.CLIENTTYPEENUM_PUBLIC)
	} else {
		req.SetClientType(api.CLIENTTYPEENUM_CONFIDENTIAL)
	}

	// Set client ID if provided
	if clientId != "" {
		req.SetClientId(clientId)
	}

	// Set subject mode if provided
	if subjectMode != "" {
		subMode, err := api.NewSubModeEnumFromValue(subjectMode)
		if err != nil {
			return nil, fmt.Errorf("invalid subject mode: %w", err)
		}
		req.SetSubMode(*subMode)
	}

	convertedGrantTypes, err := convertGrantTypes(grantTypes)
	if err != nil {
		return nil, err
	}
	req.SetGrantTypes(convertedGrantTypes)

	if signingKeyName != "" {
		signingKey, err := c.GetCertificateKeyPairByName(ctx, signingKeyName)
		if err != nil {
			return nil, err
		}
		if signingKey == nil {
			return nil, fmt.Errorf("signing key %q not found", signingKeyName)
		}
		req.SetSigningKey(signingKey.GetPk())
	}

	// Always set property mappings, even if empty, to ensure proper API behavior
	req.SetPropertyMappings(propertyMappings)
	return req, nil
}

// CreateOAuth2Provider creates a new OAuth2 provider
func (c *Client) CreateOAuth2Provider(ctx context.Context, name, authFlowUUID, invalidationFlowUUID string, redirectURIs []string, clientType string, propertyMappings []string, clientId string, subjectMode string, grantTypes []string, signingKeyName string) (*api.OAuth2Provider, error) {
	req, err := c.oauth2ProviderRequest(ctx, name, authFlowUUID, invalidationFlowUUID, redirectURIs, clientType, propertyMappings, clientId, subjectMode, grantTypes, signingKeyName)
	if err != nil {
		return nil, err
	}

	provider, resp, err := c.api.ProvidersAPI.ProvidersOauth2Create(ctx).OAuth2ProviderRequest(*req).Execute()
	if err != nil {
		// SDK errors may embed response bodies containing provider credentials.
		// Expose only operation and status metadata to logs and CR conditions.
		if resp != nil {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			return nil, fmt.Errorf("failed to create OAuth2 provider: HTTP %d", resp.StatusCode)
		}
		return nil, fmt.Errorf("failed to create OAuth2 provider: request failed")
	}

	return provider, nil
}

// GetOAuth2Provider gets an OAuth2 provider by ID
func (c *Client) GetOAuth2Provider(ctx context.Context, id int32) (*api.OAuth2Provider, error) {
	provider, _, err := c.api.ProvidersAPI.ProvidersOauth2Retrieve(ctx, id).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to get OAuth2 provider: %w", err)
	}

	return provider, nil
}

// GetOAuth2ProviderByName searches for an OAuth2 provider by name
func (c *Client) GetOAuth2ProviderByName(ctx context.Context, name string) (*api.OAuth2Provider, error) {
	providers, _, err := c.api.ProvidersAPI.ProvidersOauth2List(ctx).Search(name).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to list OAuth2 providers: %w", err)
	}

	for _, provider := range providers.Results {
		if provider.Name == name {
			return &provider, nil
		}
	}

	return nil, nil
}

// UpdateOAuth2Provider brings an existing provider to the wanted state and
// reports whether it had to write. It writes only when a managed field differs:
// every write is an Authentik event, each event queues tasks that Authentik keeps
// in PostgreSQL, and rewriting every unchanged provider on each 30-second resync
// grew its database to tens of gigabytes.
func (c *Client) UpdateOAuth2Provider(ctx context.Context, existing *api.OAuth2Provider, name, authFlowUUID, invalidationFlowUUID string, redirectURIs []string, clientType string, propertyMappings []string, clientId string, subjectMode string, grantTypes []string, signingKeyName string) (*api.OAuth2Provider, bool, error) {
	req, err := c.oauth2ProviderRequest(ctx, name, authFlowUUID, invalidationFlowUUID, redirectURIs, clientType, propertyMappings, clientId, subjectMode, grantTypes, signingKeyName)
	if err != nil {
		return nil, false, err
	}
	if oauth2ProviderMatches(existing, req) {
		return existing, false, nil
	}

	provider, _, err := c.api.ProvidersAPI.ProvidersOauth2Update(ctx, existing.GetPk()).OAuth2ProviderRequest(*req).Execute()
	if err != nil {
		return nil, false, fmt.Errorf("failed to update OAuth2 provider: %w", err)
	}

	return provider, true, nil
}

// oauth2ProviderMatches reports whether a provider already has every field the
// request sets. Fields the request leaves unset are not compared.
func oauth2ProviderMatches(existing *api.OAuth2Provider, req *api.OAuth2ProviderRequest) bool {
	if existing.Name != req.Name || existing.AuthorizationFlow != req.AuthorizationFlow || existing.InvalidationFlow != req.InvalidationFlow {
		return false
	}
	if existing.GetClientType() != req.GetClientType() {
		return false
	}
	if req.ClientId != nil && existing.GetClientId() != req.GetClientId() {
		return false
	}
	if req.SubMode != nil && existing.GetSubMode() != req.GetSubMode() {
		return false
	}
	if req.SigningKey.IsSet() && existing.GetSigningKey() != req.GetSigningKey() {
		return false
	}
	if !sameElements(existing.PropertyMappings, req.PropertyMappings) || !sameElements(existing.GrantTypes, req.GrantTypes) {
		return false
	}
	if len(existing.RedirectUris) != len(req.RedirectUris) {
		return false
	}
	for i, uri := range existing.RedirectUris {
		wanted := req.RedirectUris[i]
		// The operator sends no type; Authentik stores those as authorization URIs.
		if uri.Url != wanted.Url || uri.MatchingMode != wanted.MatchingMode ||
			(uri.RedirectUriType != nil && *uri.RedirectUriType != api.REDIRECTURITYPEENUM_AUTHORIZATION) {
			return false
		}
	}
	return true
}

// sameElements reports whether two lists hold the same elements, in any order.
func sameElements[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	counts := make(map[T]int, len(a))
	for _, v := range a {
		counts[v]++
	}
	for _, v := range b {
		counts[v]--
		if counts[v] < 0 {
			return false
		}
	}
	return true
}

// DeleteOAuth2Provider deletes an OAuth2 provider
func (c *Client) DeleteOAuth2Provider(ctx context.Context, id int32) error {
	_, err := c.api.ProvidersAPI.ProvidersOauth2Destroy(ctx, id).Execute()
	if err != nil {
		return fmt.Errorf("failed to delete OAuth2 provider: %w", err)
	}

	return nil
}

// CreateApplication creates a new application
func (c *Client) CreateApplication(ctx context.Context, slug, name string, providerID int32) (*api.Application, error) {
	req := api.NewApplicationRequest(name, slug)
	req.SetProvider(providerID)
	req.SetPolicyEngineMode(api.POLICYENGINEMODE_ANY)

	app, _, err := c.api.CoreAPI.CoreApplicationsCreate(ctx).ApplicationRequest(*req).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to create application: %w", err)
	}

	return app, nil
}

// GetApplication gets an application by slug
func (c *Client) GetApplication(ctx context.Context, slug string) (*api.Application, error) {
	app, _, err := c.api.CoreAPI.CoreApplicationsRetrieve(ctx, slug).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to get application: %w", err)
	}

	return app, nil
}

// GetApplicationBySlug searches for an application by slug
func (c *Client) GetApplicationBySlug(ctx context.Context, slug string) (*api.Application, error) {
	apps, _, err := c.api.CoreAPI.CoreApplicationsList(ctx).Search(slug).Execute()
	if err != nil {
		return nil, fmt.Errorf("failed to list applications: %w", err)
	}

	for _, app := range apps.Results {
		if app.Slug == slug {
			return &app, nil
		}
	}

	return nil, nil
}

// UpdateApplication brings an existing application to the wanted name, provider
// and policy mode, and reports whether it had to write. Like providers, it writes
// only when something differs.
func (c *Client) UpdateApplication(ctx context.Context, existing *api.Application, name string, providerID int32) (*api.Application, bool, error) {
	if existing.Name == name && existing.Provider.IsSet() && existing.GetProvider() == providerID &&
		existing.GetPolicyEngineMode() == api.POLICYENGINEMODE_ANY {
		return existing, false, nil
	}
	req := api.NewApplicationRequest(name, existing.Slug)
	req.SetProvider(providerID)
	req.SetPolicyEngineMode(api.POLICYENGINEMODE_ANY)

	app, _, err := c.api.CoreAPI.CoreApplicationsUpdate(ctx, existing.Slug).ApplicationRequest(*req).Execute()
	if err != nil {
		return nil, false, fmt.Errorf("failed to update application: %w", err)
	}

	return app, true, nil
}

// DeleteApplication deletes an application
func (c *Client) DeleteApplication(ctx context.Context, slug string) error {
	_, err := c.api.CoreAPI.CoreApplicationsDestroy(ctx, slug).Execute()
	if err != nil {
		return fmt.Errorf("failed to delete application: %w", err)
	}

	return nil
}

// HealthCheck checks if the Authentik API is available
func (c *Client) HealthCheck(ctx context.Context) error {
	_, _, err := c.api.CoreAPI.CoreApplicationsList(ctx).PageSize(1).Execute()
	return err
}

// GetBaseURL returns the base URL of the Authentik server
func (c *Client) GetBaseURL() string {
	return c.baseURL
}
