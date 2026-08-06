package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/urfave/cli/v3"
	"golang.org/x/oauth2"
)

const (
	defaultAuthIssuer = "https://as.dedaluslabs.ai"
	deviceClientID    = "cli"
)

var authCommand = cli.Command{
	Name:     "auth",
	Usage:    "Authenticate the Dedalus CLI",
	Category: "CLI",
	Suggest:  true,
	Commands: []*cli.Command{
		{Name: "login", Usage: "Log in with a web browser", UsageText: "dedalus auth login", Action: handleAuthLogin, HideHelpCommand: true},
		{Name: "status", Usage: "Show the current login status", UsageText: "dedalus auth status", Action: handleAuthStatus, HideHelpCommand: true},
		{Name: "logout", Usage: "Remove stored credentials", UsageText: "dedalus auth logout", Action: handleAuthLogout, HideHelpCommand: true},
	},
	HideHelpCommand: true,
}

type authClient struct {
	issuer string
	http   *http.Client
	input  io.Reader
	output io.Writer
	errors io.Writer
	open   func(string) error
	now    func() time.Time
}

type authorizationServer struct {
	Issuer                      string `json:"issuer"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
	TokenEndpoint               string `json:"token_endpoint"`
}

func handleAuthLogin(ctx context.Context, command *cli.Command) error {
	root := command.Root()
	return newAuthClient(root.Reader, root.Writer, root.ErrWriter).login(ctx)
}

func handleAuthStatus(_ context.Context, command *cli.Command) error {
	path, err := authCredentialsPath()
	if err != nil {
		return fmt.Errorf("resolve credentials path: %w", err)
	}
	return printAuthStatus(command.Root().Writer, path, time.Now())
}

func handleAuthLogout(_ context.Context, command *cli.Command) error {
	path, err := authCredentialsPath()
	if err != nil {
		return fmt.Errorf("resolve credentials path: %w", err)
	}
	if err := removeAuthCredentials(path); err != nil {
		return err
	}
	_, err = fmt.Fprintln(command.Root().Writer, "Logged out of Dedalus.")
	return err
}

func newAuthClient(input io.Reader, output, errorOutput io.Writer) *authClient {
	if input == nil {
		input = os.Stdin
	}
	if output == nil {
		output = os.Stdout
	}
	if errorOutput == nil {
		errorOutput = os.Stderr
	}
	issuer := os.Getenv("DEDALUS_AUTH_ISSUER")
	if issuer == "" {
		issuer = defaultAuthIssuer
	}
	return &authClient{
		issuer: issuer,
		http:   &http.Client{Timeout: 10 * time.Second},
		input:  input,
		output: output,
		errors: errorOutput,
		open:   openAuthWindow,
		now:    time.Now,
	}
}

func (c *authClient) login(ctx context.Context) error {
	server, err := c.discover(ctx)
	if err != nil {
		return err
	}
	config := oauth2.Config{
		ClientID: deviceClientID,
		Scopes:   []string{"openid", "offline_access"},
		Endpoint: oauth2.Endpoint{
			DeviceAuthURL: server.DeviceAuthorizationEndpoint,
			TokenURL:      server.TokenEndpoint,
			AuthStyle:     oauth2.AuthStyleInParams,
		},
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, c.http)
	device, err := config.DeviceAuth(ctx)
	if err != nil {
		return fmt.Errorf("request device authorization: %w", err)
	}
	if err := c.authorizeDevice(device); err != nil {
		return err
	}
	token, err := config.DeviceAccessToken(ctx, device)
	if err != nil {
		return fmt.Errorf("wait for authorization: %w", err)
	}
	path, err := authCredentialsPath()
	if err != nil {
		return fmt.Errorf("resolve credentials path: %w", err)
	}
	expiresAt := token.Expiry
	if expiresAt.IsZero() && token.ExpiresIn > 0 {
		expiresAt = c.now().Add(time.Duration(token.ExpiresIn) * time.Second)
	}
	credentials := authCredentials{
		Issuer:       server.Issuer,
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		TokenType:    token.Type(),
		ExpiresAt:    expiresAt,
	}
	if err := saveAuthCredentials(path, credentials); err != nil {
		return fmt.Errorf("save credentials: %w", err)
	}
	_, err = fmt.Fprintln(c.output, "Logged in to Dedalus.")
	return err
}

func (c *authClient) authorizeDevice(device *oauth2.DeviceAuthResponse) error {
	fmt.Fprintf(c.output, "! First copy your one-time code: %s\n", device.UserCode)
	fmt.Fprintf(c.output, "Press Enter to open %s in your browser... ", device.VerificationURI)
	if _, err := bufio.NewReader(c.input).ReadString('\n'); err != nil {
		return fmt.Errorf("wait for Enter: %w", err)
	}
	fmt.Fprintln(c.output)
	if err := c.open(device.VerificationURI); err != nil {
		fmt.Fprintf(c.errors, "browser did not open: %v\n", err)
	}
	fmt.Fprintln(c.output, "Waiting for authorization...")
	return nil
}

func (c *authClient) discover(ctx context.Context) (authorizationServer, error) {
	endpoint := strings.TrimRight(c.issuer, "/") + "/.well-known/oauth-authorization-server"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return authorizationServer{}, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return authorizationServer{}, fmt.Errorf("discover authorization server: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return authorizationServer{}, fmt.Errorf("discover authorization server: got %s", response.Status)
	}
	var server authorizationServer
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&server); err != nil {
		return server, fmt.Errorf("decode authorization server discovery: %w", err)
	}
	if server.Issuer == "" || server.DeviceAuthorizationEndpoint == "" || server.TokenEndpoint == "" {
		return server, errors.New("authorization server discovery is incomplete")
	}
	return server, nil
}
