package main

import (
	"context"
	_ "embed"

	"github.com/stretchr/testify/assert"
)

//go:embed python_test.py
var pythonTest string

const pythonImage = "python:3.14-slim"

func (m *E2E) TestPythonSDK(ctx context.Context) error {
	issuer := NewIssuer()
	config := Configuration{
		Audience: "http://ezoidc:3501",
		Listen:   "0.0.0.0:3501",
		Policy:   `allow.read(_)`,
		Variables: map[string]any{
			"plain": map[string]any{
				"value": "value",
			},
			"exported": map[string]any{
				"value":    "exported-value",
				"export":   "EXPORTED_VALUE",
				"redacted": false,
			},
		},
		Issuers: map[string]any{
			"dagger": map[string]any{
				"issuer": "http://localhost:3000",
				"jwks":   issuer.MarshalJWKS(),
			},
		},
	}

	server := m.server(config.MarshalYAML())

	token := issuer.SignToken(map[string]any{
		"iss": "http://localhost:3000",
		"aud": []string{"http://ezoidc:3501"},
		"sub": "python-sdk",
	})

	_, err := dag.Container().
		From(pythonImage).
		WithServiceBinding("ezoidc", server).
		WithMountedDirectory("/sdk", m.PythonSDK).
		WithEnvVariable("EZOIDC_TOKEN", token).
		WithNewFile("/test.py", pythonTest).
		WithExec([]string{"pip", "install", "/sdk"}).
		With(cacheBuster).
		WithExec([]string{"python", "/test.py"}).
		Sync(ctx)
	assert.NoError(t, err)

	return nil
}
