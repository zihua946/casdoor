// Copyright 2021 The Casdoor Authors. All Rights Reserved.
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
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDiscoveryRegistrationDefaultsToKnowyet(t *testing.T) {
	t.Setenv("oauthRegistrationOrganization", "")
	for _, origin := range []string{"http://127.0.0.1:8000", "https://login.example.com"} {
		t.Run(origin, func(t *testing.T) {
			t.Setenv("origin", origin)
			t.Setenv("originFrontend", "")
			discovery := GetOidcDiscovery("ignored.example.com", "")
			assert.Equal(t, origin+"/api/oauth/register?organization=knowyet", discovery.RegistrationEndpoint)
			assert.Equal(t, origin, discovery.Issuer)
			assert.Equal(t, origin+"/api/login/oauth/access_token", discovery.TokenEndpoint)
			assert.Equal(t, origin+"/.well-known/jwks", discovery.JwksUri)
			assert.Equal(t, []string{"S256"}, discovery.CodeChallengeMethodsSupported)
		})
	}
}

func TestDiscoveryRegistrationConfiguredOrganization(t *testing.T) {
	t.Setenv("origin", "https://login.test")
	t.Setenv("oauthRegistrationOrganization", "team space")
	assert.Equal(t, "https://login.test/api/oauth/register?organization=team+space", GetOidcDiscovery("ignored", "").RegistrationEndpoint)
}
