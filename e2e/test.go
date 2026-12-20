package main

import (
	"fmt"
	"strings"
	"sync"

	"dagger/e-2-e/internal/dagger"
	"gopkg.in/yaml.v3"
)

type Test struct {
	mu    sync.Mutex
	Error []string
}

var t = &Test{}

func (t *Test) Errorf(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.Error = append(t.Error, fmt.Sprintf(format, args...))
}

func (t *Test) Check() error {
	if len(t.Error) > 0 {
		return fmt.Errorf("tests failed:\n%s", strings.Join(t.Error, "\n"))
	}
	return nil
}

type Configuration struct {
	LogLevel      string         `yaml:"log_level"`
	Policy        string         `json:"policy"`
	Variables     map[string]any `json:"variables"`
	Audience      string         `json:"audience"`
	Algorithms    []string       `json:"algorithms"`
	Issuers       map[string]any `json:"issuers"`
	Listen        string         `json:"host"`
	MetricsListen string         `yaml:"metrics_listen,omitempty"`
}

type Variables struct {
	Variables []struct {
		Name  string `json:"name"`
		Value struct {
			String string `json:"string"`
		} `json:"value"`
		Export string `json:"export"`
		Redact *bool  `json:"redact,omitempty"`
	}
}

func (v *Variables) Values() map[string]string {
	m := map[string]string{}
	for _, variable := range v.Variables {
		m[variable.Name] = variable.Value.String
	}
	return m
}

func (v *Variables) Exports() map[string]string {
	m := map[string]string{}
	for _, variable := range v.Variables {
		if variable.Export == "" {
			continue
		}
		m[variable.Name] = variable.Export
	}
	return m
}

func (c *Configuration) MarshalYAML() string {
	s, _ := yaml.Marshal(c)
	return string(s)
}

var serverArgs = []string{"/bin/ezoidc-server", "start", "/config.yaml"}

func (m *E2E) server(config string, extra ...func(*dagger.Container) *dagger.Container) *dagger.Service {
	container := dag.Container().
		From(baseImage).
		WithMountedFile("/bin/ezoidc-server", m.EzoidcServer).
		WithNewFile("/config.yaml", config)
	for _, op := range extra {
		container = op(container)
	}
	return container.
		WithExposedPort(3501).
		AsService(dagger.ContainerAsServiceOpts{
			Args: serverArgs,
		})
}
