package main

import (
	"context"
	"dagger/e-2-e/internal/dagger"
	"encoding/json"
	"fmt"

	"github.com/stretchr/testify/assert"
)

var flociImage = "floci/floci@sha256:e84b1be922a9406852d88d5c7cdf9f76cdf83045bcf21a39d35b80473e433f39"
var baseImage = "alpine:latest@sha256:25109184c71bdad752c8312a8623239686a9a2071e8825f20acb8f2198c3f659"

func (m *E2E) Floci() *dagger.Service {
	return dag.Container().
		From(flociImage).
		WithExposedPort(4566).
		AsService(dagger.ContainerAsServiceOpts{
			UseEntrypoint: true,
		})
}

func (m *E2E) TestAws(ctx context.Context) error {
	issuer := NewIssuer()
	config := Configuration{
		Audience: "http://ezoidc:3501",
		Listen:   "0.0.0.0:3501",
		Policy:   `allow.read(_)`,
		Variables: map[string]any{
			"env": map[string]any{
				"value": map[string]any{
					"env": "AWS_SECRET_ACCESS_KEY",
				},
				"redact": true,
			},
			"param1": map[string]any{
				"value": map[string]any{
					"aws.ssm": "param1",
				},
				"redact": false,
			},
			"param2": map[string]any{
				"value": map[string]any{
					"aws.ssm": "param2",
				},
				"export": "PARAM2",
			},
			"param3": map[string]any{
				"value": map[string]any{
					"aws.ssm": "param3",
				},
			},
		},
		Issuers: map[string]any{
			"dagger": map[string]any{
				"issuer": "http://localhost:3000",
				"jwks":   issuer.MarshalJWKS(),
			},
		},
	}

	srv := m.Floci()
	if err := seedFloci(ctx, srv); err != nil {
		return fmt.Errorf("seed Floci SSM parameters: %w", err)
	}

	server := m.server(config.MarshalYAML(), func(c *dagger.Container) *dagger.Container {
		return c.WithServiceBinding("floci", srv).
			WithEnvVariable("AWS_ENDPOINT_URL", "http://floci:4566").
			WithEnvVariable("AWS_REGION", "us-east-1").
			WithEnvVariable("AWS_ACCESS_KEY_ID", "000000000000").
			WithEnvVariable("AWS_SECRET_ACCESS_KEY", "ignored")
	})

	output, err := dag.Container().
		From(baseImage).
		WithServiceBinding("ezoidc", server).
		WithMountedFile("/bin/ezoidc", m.Ezoidc).
		WithEnvVariable("EZOIDC_TOKEN", issuer.SignToken(map[string]any{
			"iss": "http://localhost:3000",
			"aud": []string{"http://ezoidc:3501"},
			"sub": "foo",
		})).
		WithExec([]string{"/bin/ezoidc", "variables", "json"}).
		Stdout(ctx)
	if err != nil {
		return fmt.Errorf("read variables: %w", err)
	}

	variables := &Variables{}
	if err := json.Unmarshal([]byte(output), variables); err != nil {
		return fmt.Errorf("decode variables: %w", err)
	}

	assert.Equal(t, map[string]string{
		"env":    "ignored",
		"param1": "value1",
		"param2": "value2",
		"param3": "item1,item2",
	}, variables.Values())

	assert.Equal(t, map[string]string{
		"param2": "PARAM2",
	}, variables.Exports())

	return nil
}

func seedFloci(ctx context.Context, srv *dagger.Service) error {
	client := dag.Container().
		From(flociImage).
		WithServiceBinding("floci", srv).
		WithEnvVariable("AWS_ENDPOINT_URL", "http://floci:4566").
		WithEnvVariable("AWS_DEFAULT_REGION", "us-east-1").
		WithEnvVariable("AWS_ACCESS_KEY_ID", "000000000000").
		WithEnvVariable("AWS_SECRET_ACCESS_KEY", "ignored").
		With(cacheBuster).
		WithExec([]string{"aws", "ssm", "put-parameter", "--name", "param1", "--value", "value1", "--type", "String"}).
		WithExec([]string{"aws", "ssm", "put-parameter", "--name", "param2", "--value", "value2", "--type", "SecureString"}).
		WithExec([]string{"aws", "ssm", "put-parameter", "--name", "param3", "--value", "item1,item2", "--type", "StringList"})

	_, err := client.Sync(ctx)
	return err
}
