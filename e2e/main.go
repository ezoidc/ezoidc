package main

import (
	"context"
	"dagger/e-2-e/internal/dagger"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sync/errgroup"
)

var goImage = "golang:alpine"

type E2E struct {
	Ezoidc       *dagger.File
	EzoidcServer *dagger.File
	PythonSDK    *dagger.Directory
	dockerSocket *dagger.Socket
	githubToken  *dagger.Secret
	HelmChart    *dagger.Directory
}

func (m *E2E) Prebuilt(ctx context.Context,
	ezoidc *dagger.File,
	ezoidcServer *dagger.File,
) *E2E {
	m.Ezoidc = ezoidc
	m.EzoidcServer = ezoidcServer
	return m
}

func (m *E2E) Run(
	ctx context.Context,
	//+default="[]"
	only []string,
	//+optional
	dockerSocket *dagger.Socket,
	//+optional
	githubToken *dagger.Secret,
) (string, error) {
	m.dockerSocket = dockerSocket
	m.githubToken = githubToken
	allTests := map[string]func(context.Context) error{
		"aws":    m.TestAws,
		"k8s":    m.TestK8s,
		"local":  m.TestLocal,
		"ssh":    m.TestSSHCert,
		"github": m.TestGithub,
		"python": m.TestPythonSDK,
	}

	if len(only) == 0 {
		for test := range allTests {
			only = append(only, test)
		}
	}

	var group errgroup.Group
	group.SetLimit(2)
	for _, test := range only {
		group.Go(func() error {
			assert.NoError(t, allTests[test](ctx), "Test `%s` failed", test)
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return "", err
	}

	if err := t.Check(); err != nil {
		return "", err
	}

	return "✅ No tests failed", nil
}

func (m *E2E) Build(ctx context.Context,
	// +ignore=["*", "!cmd/**", "!pkg/**", "!sdk/python/**", "!go.mod", "!go.sum", "**/*_test.go", "!chart/**"]
	src *dagger.Directory,
) (*E2E, error) {
	goCache := dag.CacheVolume("go_cache")
	buildCache := dag.CacheVolume("go_build")

	c, err := dag.Container().
		From(goImage).
		WithMountedDirectory("/src", src.WithoutDirectory("chart")).
		WithMountedCache("/go/pkg/mod", goCache).
		WithMountedCache("/root/.cache/go-build", buildCache).
		WithWorkdir("/src").
		WithEnvVariable("CGO_ENABLED", "0").
		WithExec([]string{"go", "build", "./cmd/ezoidc"}).
		WithExec([]string{"go", "build", "./cmd/ezoidc-server"}).
		Sync(ctx)
	if err != nil {
		return nil, err
	}

	m.Ezoidc = c.File("ezoidc")
	m.EzoidcServer = c.File("ezoidc-server")
	m.HelmChart = src.Directory("chart")
	m.PythonSDK = src.Directory("sdk/python")
	return m, nil
}

func cacheBuster(d *dagger.Container) *dagger.Container {
	return d.WithEnvVariable("CACHE", time.Now().String())
}
