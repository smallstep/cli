package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDoDeviceAuthorization_PKCE(t *testing.T) {
	tests := []struct {
		name         string
		requiresPKCE bool
		wantRequests int
	}{
		{"server requires PKCE", true, 2},
		{"server does not require PKCE", false, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var challenge, method, verifier string
			var requests int
			var hasVerifier bool

			mux := http.NewServeMux()
			mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
				assert.NoError(t, r.ParseForm())
				requests++
				challenge = r.PostForm.Get("code_challenge")
				method = r.PostForm.Get("code_challenge_method")
				w.Header().Set("Content-Type", "application/json")
				if tt.requiresPKCE && challenge == "" {
					// This is the response of Keycloak when the client
					// enforces PKCE.
					w.WriteHeader(http.StatusBadRequest)
					assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
						"error":             "invalid_request",
						"error_description": "Missing parameter: code_challenge_method",
					}))
					return
				}
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
					"device_code":      "device-code",
					"user_code":        "USER-CODE",
					"verification_uri": "https://example.com/device",
					"expires_in":       60,
					"interval":         1,
				}))
			})
			mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
				assert.NoError(t, r.ParseForm())
				assert.Equal(t, "device-code", r.PostForm.Get("device_code"))
				hasVerifier = r.PostForm.Has("code_verifier")
				verifier = r.PostForm.Get("code_verifier")
				w.Header().Set("Content-Type", "application/json")
				assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
					"access_token": "access-token",
					"id_token":     "id-token",
				}))
			})
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)

			o := &oauth{
				clientID:            "client-id",
				scope:               "openid email",
				deviceAuthzEndpoint: srv.URL + "/device",
				tokenEndpoint:       srv.URL + "/token",
				codeChallenge:       "a-random-code-verifier-that-is-at-least-43-characters-long",
			}

			tok, err := o.DoDeviceAuthorization()
			require.NoError(t, err)
			assert.Equal(t, "id-token", tok.IDToken)
			assert.Equal(t, tt.wantRequests, requests)

			if !tt.requiresPKCE {
				// Google rejects the token request if it has a code_verifier.
				assert.Empty(t, challenge)
				assert.Empty(t, method)
				assert.False(t, hasVerifier)
				return
			}

			// The challenge sent in the device authorization request must be
			// the S256 transformation of the verifier sent in the token request.
			sum := sha256.Sum256([]byte(verifier))
			assert.Equal(t, "S256", method)
			assert.Equal(t, o.codeChallenge, verifier)
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), challenge)
		})
	}
}
