package providers

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ezoidc/ezoidc/pkg/models"
	"github.com/stretchr/testify/assert"
)

func TestSystemdCredentialProvider(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "credentials")
	err := os.Mkdir(dir, 0o700)
	assert.NoError(t, err)

	err = os.WriteFile(filepath.Join(dir, "api_key"), []byte("secret"), 0o600)
	assert.NoError(t, err)

	err = os.WriteFile(filepath.Join(parent, "escape"), []byte("escaped"), 0o600)
	assert.NoError(t, err)

	p := &SystemdCredentialProvider{Directory: dir}
	output, err := p.Read(context.TODO(), map[string]string{
		"key":       "api_key",
		"missing":   "missing",
		"traversal": "../escape",
		"absolute":  filepath.Join(dir, "api_key"),
	})
	assert.NoError(t, err)

	assert.Equal(t, map[string]string{
		"key": "secret",
	}, output)
}

func TestSystemdCredentialProviderDirectoryNotSet(t *testing.T) {
	p := &SystemdCredentialProvider{}
	output, err := p.Read(context.TODO(), map[string]string{
		"key": "api_key",
	})
	assert.NoError(t, err)
	assert.Empty(t, output)
}

func TestSystemdCredentialResolverRegistration(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "api_key"), []byte("secret"), 0o600)
	assert.NoError(t, err)
	t.Setenv("CREDENTIALS_DIRECTORY", dir)

	r := NewResolver()
	r.WithDefaultProviders()

	output, err := r.Resolve(context.TODO(), []models.Variable{
		{
			Name: "key",
			Value: models.VariableValue{
				Provider: "systemd.credential",
				ID:       "api_key",
			},
		},
	})
	assert.NoError(t, err)

	assert.ElementsMatch(t, []models.Variable{
		{
			Name: "key",
			Value: models.VariableValue{
				String: "secret",
			},
		},
	}, output)
}
