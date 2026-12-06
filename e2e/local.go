package main

import (
	"context"
	"dagger/e-2-e/internal/dagger"
	"encoding/json"
	"strings"

	"github.com/stretchr/testify/assert"
)

func (m *E2E) TestLocal(ctx context.Context) error {
	issuer := NewIssuer()
	config := Configuration{
		Audience: "http://ezoidc:3501",
		Listen:   "0.0.0.0:3501",
		Policy:   `allow.read(_)`,
		Variables: map[string]any{
			"str": map[string]any{
				"value":  "str",
				"export": "STR",
			},
			"env": map[string]any{
				"value": map[string]any{
					"env": "ENV_VAR",
				},
				"export": "ENV",
				"redact": true,
			},
			"file": map[string]any{
				"value": map[string]any{
					"file": "/file.txt",
				},
				"export": "FILE",
			},
			"credential": map[string]any{
				"value": map[string]any{
					"systemd.credential": "api_key",
				},
				"export": "CREDENTIAL",
			},
			"newline\nid": map[string]any{
				"value":  "newline",
				"export": "NEWLINE",
			},
		},
		Issuers: map[string]any{
			"dagger": map[string]any{
				"issuer": "http://localhost:3000",
				"jwks":   issuer.MarshalJWKS(),
			},
		},
	}

	server := m.server(config.MarshalYAML(), func(c *dagger.Container) *dagger.Container {
		return c.WithEnvVariable("ENV_VAR", "value").
			WithNewFile("/file.txt", "content").
			WithEnvVariable("CREDENTIALS_DIRECTORY", "/run/credentials/ezoidc.service").
			WithNewFile("/run/credentials/ezoidc.service/api_key", "credential-value")
	})

	token := issuer.SignToken(map[string]any{
		"iss": "http://localhost:3000",
		"aud": []string{"http://ezoidc:3501"},
		"sub": "foo",
	})

	container := dag.Container().
		From(baseImage).
		WithServiceBinding("ezoidc", server).
		WithMountedFile("/bin/ezoidc", m.Ezoidc).
		WithEnvVariable("EZOIDC_TOKEN", token).
		With(cacheBuster)

	output, err := container.
		WithExec([]string{"/bin/ezoidc", "variables", "json"}).
		Stdout(ctx)
	assert.NoError(t, err)

	variables := &Variables{}
	_ = json.Unmarshal([]byte(output), variables)

	assert.Equal(t, map[string]string{
		"str":         "str",
		"env":         "value",
		"file":        "content",
		"credential":  "credential-value",
		"newline\nid": "newline",
	}, variables.Values())

	envOutput, err := container.
		WithExec([]string{"/bin/ezoidc", "variables", "env"}).
		Stdout(ctx)
	assert.NoError(t, err)

	assert.ElementsMatch(t, []string{
		"# name: \"str\"\nexport STR=str",
		"# name: \"env\"\nexport ENV=value",
		"# name: \"file\"\nexport FILE=content",
		"# name: \"credential\"\nexport CREDENTIAL=credential-value",
		"# name: \"newline\\nid\"\nexport NEWLINE=newline",
	}, strings.Split(strings.TrimSpace(envOutput), "\n\n"))

	return nil
}
