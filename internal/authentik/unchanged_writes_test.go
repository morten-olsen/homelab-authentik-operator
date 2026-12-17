package authentik

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	api "goauthentik.io/api/v3"
)

// Every write is an Authentik event, and every event queues tasks Authentik keeps
// in PostgreSQL. A resync that finds nothing to change must not write.

// writeCounter serves `body` to every request and counts the ones that write.
func writeCounter(t *testing.T, body any) (*httptest.Server, *int) {
	t.Helper()
	writes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes++
		}
		w.Header().Set("Content-Type", "application/json")
		checkTestError(t, json.NewEncoder(w).Encode(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &writes
}

func storedProvider() *api.OAuth2Provider {
	authorization := api.REDIRECTURITYPEENUM_AUTHORIZATION
	return &api.OAuth2Provider{
		Pk:                3,
		Name:              "prod-example",
		AuthorizationFlow: "auth-flow",
		InvalidationFlow:  "invalidation-flow",
		PropertyMappings:  []string{"profile", "openid"},
		ClientType:        api.CLIENTTYPEENUM_CONFIDENTIAL.Ptr(),
		ClientId:          api.PtrString("client-id"),
		SubMode:           api.SUBMODEENUM_HASHED_USER_ID.Ptr(),
		GrantTypes:        []api.GrantTypeEnum{api.GRANTTYPEENUM_REFRESH_TOKEN, api.GRANTTYPEENUM_AUTHORIZATION_CODE},
		RedirectUris: []api.RedirectURI{
			{MatchingMode: api.MATCHINGMODEENUM_STRICT, Url: "https://example.test/callback", RedirectUriType: &authorization},
		},
	}
}

type providerSpec struct {
	redirectURIs, mappings, grantTypes []string
	clientType, clientID, subjectMode  string
}

func wantedProvider() providerSpec {
	return providerSpec{
		redirectURIs: []string{"https://example.test/callback"},
		mappings:     []string{"openid", "profile"},
		grantTypes:   []string{"authorization_code", "refresh_token"},
		clientType:   "confidential",
		clientID:     "client-id",
		subjectMode:  "hashed_user_id",
	}
}

func updateProvider(t *testing.T, spec providerSpec) (bool, int) {
	t.Helper()
	stored := storedProvider()
	srv, writes := writeCounter(t, stored)
	_, updated, err := NewClient(srv.URL, "token", false, "").UpdateOAuth2Provider(context.Background(), stored,
		"prod-example", "auth-flow", "invalidation-flow", spec.redirectURIs, spec.clientType, spec.mappings,
		spec.clientID, spec.subjectMode, spec.grantTypes, "")
	if err != nil {
		t.Fatal(err)
	}
	return updated, *writes
}

func TestUpdateOAuth2ProviderSkipsUnchanged(t *testing.T) {
	// Lists in another order are the same provider.
	if updated, writes := updateProvider(t, wantedProvider()); updated || writes != 0 {
		t.Fatalf("unchanged provider written: updated=%v writes=%d", updated, writes)
	}
}

func TestUpdateOAuth2ProviderWritesChanges(t *testing.T) {
	for name, change := range map[string]func(*providerSpec){
		"redirect URI":     func(s *providerSpec) { s.redirectURIs = []string{"https://other.test/callback"} },
		"added URI":        func(s *providerSpec) { s.redirectURIs = append(s.redirectURIs, "https://other.test/callback") },
		"grant type":       func(s *providerSpec) { s.grantTypes = []string{"authorization_code"} },
		"property mapping": func(s *providerSpec) { s.mappings = []string{"openid"} },
		"client type":      func(s *providerSpec) { s.clientType = "public" },
		"client ID":        func(s *providerSpec) { s.clientID = "other-id" },
		"subject mode":     func(s *providerSpec) { s.subjectMode = "user_email" },
	} {
		t.Run(name, func(t *testing.T) {
			spec := wantedProvider()
			change(&spec)
			if updated, writes := updateProvider(t, spec); !updated || writes != 1 {
				t.Fatalf("changed provider not written once: updated=%v writes=%d", updated, writes)
			}
		})
	}
}

func TestUpdateApplicationWritesOnlyChanges(t *testing.T) {
	provider := int32(3)
	stored := &api.Application{
		Name:             "Example",
		Slug:             "prod-example",
		Provider:         *api.NewNullableInt32(&provider),
		PolicyEngineMode: api.POLICYENGINEMODE_ANY.Ptr(),
	}
	for _, tc := range []struct {
		name     string
		provider int32
		want     int
	}{
		{"Example", 3, 0},
		{"Renamed", 3, 1},
		{"Example", 4, 1},
	} {
		srv, writes := writeCounter(t, stored)
		_, updated, err := NewClient(srv.URL, "token", false, "").UpdateApplication(context.Background(), stored, tc.name, tc.provider)
		if err != nil {
			t.Fatal(err)
		}
		if *writes != tc.want || updated != (tc.want > 0) {
			t.Fatalf("%s/%d: updated=%v writes=%d, want %d", tc.name, tc.provider, updated, *writes, tc.want)
		}
	}
}
