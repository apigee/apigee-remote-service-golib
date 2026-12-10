// Copyright 2026 Google LLC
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

package product

import (
	"encoding/json"
	"testing"

	"github.com/apigee/apigee-remote-service-golib/v2/auth"
)

func TestAuthorizePathNormalization(t *testing.T) {
	productsMap := map[string]*APIProduct{
		"legacy-public": {
			Name:         "legacy-public",
			DisplayName:  "legacy-public",
			Environments: []string{"prod"},
			Attributes: []Attribute{
				{Name: TargetsAttr, Value: "api"},
			},
			Resources: []string{"/public/**", "/users/*/profile", "/items/*"},
		},
		"opgroup-public": {
			Name:         "opgroup-public",
			DisplayName:  "opgroup-public",
			Environments: []string{"prod"},
			OperationGroup: &OperationGroup{
				OperationConfigType: "remoteservice",
				OperationConfigs: []OperationConfig{
					{
						APISource: "api",
						Operations: []Operation{
							{Resource: "/public/**", Methods: []string{"GET"}},
							{Resource: "/users/*/profile", Methods: []string{"GET"}},
							{Resource: "/items/*", Methods: []string{"GET"}},
						},
						Quota: &Quota{Limit: "10", Interval: "1", TimeUnit: "minute"},
					},
				},
			},
		},
		"root-product": {
			Name:         "root-product",
			DisplayName:  "root-product",
			Environments: []string{"prod"},
			Attributes: []Attribute{
				{Name: TargetsAttr, Value: "api"},
			},
			Resources: []string{"/"},
		},
		"split-slash": {
			Name:         "split-slash",
			DisplayName:  "split-slash",
			Environments: []string{"prod"},
			Attributes: []Attribute{
				{Name: TargetsAttr, Value: "api"},
			},
			Resources: []string{"/a/b/x/**", "/a/ok"},
		},
	}

	b, err := json.Marshal(productsMap)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &productsMap); err != nil {
		t.Fatal(err)
	}

	authFor := func(productName, path string) []AuthorizedOperation {
		ctx := &auth.Context{
			Context:        &fakeContext{org: "org", env: "prod"},
			APIProducts:    []string{productName},
			DeveloperEmail: "dev@example.com",
			Application:    "app",
			APIKey:         "key",
		}
		ops, _ := authorize(ctx, productsMap, "api", path, "GET", true)
		return ops
	}

	deniedCases := []struct {
		name string
		path string
	}{
		{"direct admin", "/admin/users"},
		{"dotdot literal", "/public/../admin/users"},
		{"percent-encoded dotdot", "/public/%2e%2e/admin/users"},
		{"uppercase percent-encoded dotdot", "/public/%2E%2E/admin/users"},
		{"encoded slash after dotdot", "/public/..%2fadmin/users"},
		{"encoded uppercase slash", "/public/..%2Fadmin/users"},
		{"encoded backslash after dotdot", "/public/..%5cadmin/users"},
		{"literal backslash traversal", `/public/..\admin/users`},
		{"matrix param on dotdot", "/public/..;/admin/users"},
		{"matrix param with kv", "/public/..;v=1/admin/users"},
		{"double-encoded dotdot", "/public/%252e%252e/admin/users"},
		{"triple-encoded dotdot", "/public/%25252e%25252e/admin/users"},
		{"four-level encoded dotdot", "/public/%2525252e%2525252e/admin/users"},
		{"rfc3986 keep-%2F traversal", "/public/a%2Fb/%2e%2e/%2e%2e/admin"},
		{"overlong utf8 dotdot", "/public/%c0%ae%c0%ae/admin"},
		{"overlong utf8 slash", "/public/..%c0%afadmin"},
		{"fullwidth dotdot", "/public/%ef%bc%8e%ef%bc%8e/admin"},
		{"two-dot leader", "/public/\u2025/admin"},
		{"trailing space on dotdot", "/public/..%20/admin"},
		{"merged slashes traversal", "/public//..//admin"},
		{"opposite direction literal", "/admin/../public/x"},
		{"opposite direction encoded slash", "/admin%2f..%2fpublic/x"},
		{"single-star dotdot", "/items/.."},
		{"single-star encoded slash", "/users/alice%2Fbob/profile"},
		{"single-star encoded backslash", "/users/alice%5Cbob/profile"},
		{"single-star encoded question mark", "/users/alice%3F/profile"},
		{"single-star encoded hash", "/users/alice%23/profile"},
		{"encoded nul control char", "/public/%00foo"},
		{"encoded newline control char", "/public/%0afoo"},
		{"overlong utf8 nul", "/public/%c0%80foo"},
		{"raw control char", "/public/a\x00b"},
	}

	for _, prodName := range []string{"legacy-public", "opgroup-public"} {
		for _, tc := range deniedCases {
			t.Run("deny/"+prodName+"/"+tc.name, func(t *testing.T) {
				if ops := authFor(prodName, tc.path); len(ops) != 0 {
					t.Errorf("%s path %q: got %d authorized ops, want 0", prodName, tc.path, len(ops))
				}
			})
		}
	}

	t.Run("deny/rfc3986 empty segment popped by dotdot without merge_slashes", func(t *testing.T) {
		if ops := authFor("split-slash", "/a/b/x//../../ok"); len(ops) != 0 {
			t.Errorf("got %d authorized ops for /a/b/x//../../ok, want 0", len(ops))
		}
	})

	t.Run("deny/too many interpretations", func(t *testing.T) {
		bomb := "/public//a\\b;1/c%20/%c0%ae/%ef%bc%8e/%252e/%252f/%255c/d%3fe%23f/./x/../ok"
		if _, err := expandPathInterpretations(bomb); err != errTooManyPathInterpretations {
			t.Fatalf("expandPathInterpretations(bomb) err = %v, want %v", err, errTooManyPathInterpretations)
		}
		if ops := authFor("legacy-public", bomb); len(ops) != 0 {
			t.Errorf("bomb path: got %d ops, want 0", len(ops))
		}
	})

	allowedCases := []struct {
		name     string
		prodName string
		path     string
	}{
		{"trailing slash", "legacy-public", "/public/"},
		{"trailing slash opgroup", "opgroup-public", "/public/"},
		{"filename with double dots", "legacy-public", "/public/files/v1..v2"},
		{"filename with double dots opgroup", "opgroup-public", "/public/files/v1..v2"},
		{"encoded space", "legacy-public", "/public/hello%20world"},
		{"encoded unicode", "legacy-public", "/public/caf%C3%A9"},
		{"bare percent", "legacy-public", "/public/100%"},
		{"bare percent opgroup", "opgroup-public", "/public/100%"},
		{"single-star normal segment", "legacy-public", "/users/alice/profile"},
		{"single-star normal segment opgroup", "opgroup-public", "/users/alice/profile"},
		{"root resource", "root-product", "/"},
		{"root resource with subpath", "root-product", "/anything/here"},
	}

	for _, tc := range allowedCases {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			ops := authFor(tc.prodName, tc.path)
			if len(ops) != 1 {
				t.Fatalf("%s path %q: got %d ops, want 1", tc.prodName, tc.path, len(ops))
			}
			if tc.prodName == "opgroup-public" && ops[0].QuotaLimit != 10 {
				t.Errorf("expected opgroup quota limit 10, got %d", ops[0].QuotaLimit)
			}
		})
	}
}

func TestRemoveDotSegmentsAndFastPath(t *testing.T) {
	if got := removeDotSegments("/a/b/x//../../ok"); got != "/a/b/ok" {
		t.Errorf("removeDotSegments(\"/a/b/x//../../ok\") = %q, want \"/a/b/ok\"", got)
	}
	if got := removeDotSegments("/public/"); got != "/public/" {
		t.Errorf("removeDotSegments(\"/public/\") = %q, want \"/public/\"", got)
	}
	if !isCleanASCIIPath("/public/files/v1..v2") {
		t.Errorf("expected /public/files/v1..v2 to hit clean ASCII fast path")
	}
	if isCleanASCIIPath("/public/../admin") || isCleanASCIIPath("/a/b/x//../../ok") || isCleanASCIIPath("/public/100%") {
		t.Errorf("expected special paths to bypass clean ASCII fast path")
	}
}
