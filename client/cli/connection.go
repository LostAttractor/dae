// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/daeuniverse/dae/api"
	"github.com/daeuniverse/dae/api/client"
	"github.com/daeuniverse/dae/pkg/terminaltext"
	"github.com/spf13/pflag"
)

// Connection binds a command's API options without opening a connection.
type Connection struct {
	endpoint           string
	keyFile            string
	caFile             string
	timeout            time.Duration
	defaultTimeoutFlag *pflag.Flag
}

func (c *Connection) Bind(flags *pflag.FlagSet) {
	endpoint := os.Getenv("DAE_API_ENDPOINT")
	if endpoint == "" {
		endpoint = client.DefaultEndpoint
	}
	flags.StringVar(&c.endpoint, "api", endpoint, "API origin or unix:///absolute/socket/path (DAE_API_ENDPOINT)")
	flags.StringVar(&c.keyFile, "api-key-file", os.Getenv("DAE_API_KEY_FILE"), "Read the user or administrator API key from a file (DAE_API_KEY_FILE; or set DAE_API_KEY)")
	flags.StringVar(&c.caFile, "api-ca", os.Getenv("DAE_API_CA"), "Trusted API CA PEM file (DAE_API_CA)")
	defaultTimeout := cmp.Or(c.timeout, client.DefaultTimeout)
	useSDKDefault := c.timeout == 0
	flags.DurationVar(&c.timeout, "timeout", defaultTimeout, "API request timeout")
	if useSDKDefault {
		c.defaultTimeoutFlag = flags.Lookup("timeout")
	}
}

type remoteDisplayError struct {
	text  string
	cause error
}

func (e *remoteDisplayError) Error() string { return e.text }
func (e *remoteDisplayError) Unwrap() error { return e.cause }

// wrapError prepares remote messages and local socket hints for the CLI.
func (c *Connection) wrapError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*client.Error](err); ok {
		message := err.Error()
		if line := terminaltext.Line(message); line != message {
			return &remoteDisplayError{text: line, cause: err}
		}
		return err
	}
	endpoint := cmp.Or(c.endpoint, client.DefaultEndpoint)
	scheme, rest, _ := strings.Cut(endpoint, ":")
	if !strings.EqualFold(scheme, "unix") {
		return err
	}
	socket := strings.TrimPrefix(rest, "//")
	switch {
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("cannot access dae API socket %s (try running as root or check socket permissions): %w", socket, err)
	case errors.Is(err, os.ErrNotExist), strings.Contains(strings.ToLower(err.Error()), "connection refused"):
		return fmt.Errorf("cannot connect to dae API socket %s (is dae running?): %w", socket, err)
	default:
		return err
	}
}

func (c *Connection) Status(ctx context.Context) (*api.StatusSnapshot, error) {
	remote, err := c.Open()
	if err != nil {
		return nil, err
	}
	defer remote.Close()
	snapshot, err := remote.Status(ctx)
	return snapshot, c.wrapError(err)
}

func (c *Connection) Plugins(ctx context.Context) (api.PluginStatus, error) {
	snapshot, err := c.Status(ctx)
	if err != nil {
		return api.PluginStatus{}, err
	}
	return snapshot.PluginStatus, nil
}

func (c *Connection) InvokePluginAction(ctx context.Context, instance, action string, req, resp any) error {
	remote, err := c.Open()
	if err != nil {
		return err
	}
	defer remote.Close()
	return c.wrapError(remote.InvokePluginAction(ctx, instance, action, req, resp))
}

// Open creates a client using the bound flags and API credentials. The caller closes it.
func (c *Connection) Open() (*client.Client, error) {
	options := client.Options{Endpoint: c.endpoint, Timeout: c.timeout}
	if c.defaultTimeoutFlag != nil && !c.defaultTimeoutFlag.Changed {
		options.Timeout = 0 // The SDK chooses the default for ordinary requests and downloads.
	}
	scheme, _, _ := strings.Cut(c.endpoint, ":")
	if c.endpoint == "" || strings.EqualFold(scheme, "unix") {
		return client.New(options)
	}
	key := os.Getenv("DAE_API_KEY")
	if c.keyFile != "" {
		data, err := os.ReadFile(c.keyFile)
		if err != nil {
			return nil, fmt.Errorf("read API key file %q: %w", c.keyFile, err)
		}
		key = strings.TrimSpace(string(data))
		if key == "" {
			return nil, fmt.Errorf("API key file %q is empty", c.keyFile)
		}
	}
	var roots *x509.CertPool
	if c.caFile != "" {
		data, err := os.ReadFile(c.caFile)
		if err != nil {
			return nil, fmt.Errorf("read API CA file %q: %w", c.caFile, err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("API CA file %q contains no certificate", c.caFile)
		}
	}
	options.APIKey, options.RootCAs = key, roots
	return client.New(options)
}
