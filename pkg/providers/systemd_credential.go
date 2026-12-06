package providers

import (
	"context"
	"os"
	"path/filepath"

	"github.com/rs/zerolog/log"
)

type SystemdCredentialProvider struct {
	Directory string
}

func NewSystemdCredentialProvider() *SystemdCredentialProvider {
	return &SystemdCredentialProvider{
		Directory: os.Getenv("CREDENTIALS_DIRECTORY"),
	}
}

func (p *SystemdCredentialProvider) Read(ctx context.Context, variables map[string]string) (map[string]string, error) {
	result := make(map[string]string)
	if p.Directory == "" {
		log.Warn().Msg("CREDENTIALS_DIRECTORY is not set")
		return result, nil
	}

	for k, v := range variables {
		if !validCredentialName(v) {
			log.Warn().
				Str("variable", k).
				Str("credential", v).
				Msg("invalid systemd credential name")
			continue
		}

		content, err := os.ReadFile(filepath.Join(p.Directory, v))
		if err != nil {
			log.Warn().
				Err(err).
				Str("variable", k).
				Str("credential", v).
				Msg("failed to read systemd credential")
			continue
		}
		result[k] = string(content)
	}
	return result, nil
}

func validCredentialName(name string) bool {
	return name != "" &&
		name != "." &&
		name != ".." &&
		name == filepath.Base(name)
}
