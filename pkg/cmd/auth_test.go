package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestAuthLoginUsesDeviceFlow(t *testing.T) {
	fixedNow := time.Date(2026, time.August, 6, 12, 0, 0, 0, time.UTC)
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/.well-known/oauth-authorization-server":
			fmt.Fprintf(writer, `{"issuer":%q,"device_authorization_endpoint":%q,"token_endpoint":%q}`,
				server.URL, server.URL+"/device", server.URL+"/token")
		case "/device":
			fmt.Fprintf(writer, `{"device_code":"device-secret","user_code":"ABCD-EFGH","verification_uri":%q,"expires_in":900,"interval":5}`,
				server.URL+"/verify")
		case "/token":
			fmt.Fprint(writer, `{"access_token":"access-secret","refresh_token":"refresh-secret","token_type":"Bearer","expires_in":900}`)
		default:
			http.NotFound(writer, request)
		}
	}))
	t.Cleanup(server.Close)

	var output bytes.Buffer
	var openedURL string
	client := &authClient{
		issuer: server.URL,
		http:   server.Client(),
		input:  strings.NewReader("\n"),
		output: &output,
		errors: &output,
		open: func(target string) error {
			openedURL = target
			return nil
		},
		now: func() time.Time { return fixedNow },
	}
	path := filepath.Join(t.TempDir(), "credentials.json")
	t.Setenv("DEDALUS_AUTH_FILE", path)

	if err := client.login(context.Background()); err != nil {
		t.Fatalf("login() error = %v", err)
	}
	if openedURL != server.URL+"/verify" {
		t.Fatalf("opened URL = %q, want %q", openedURL, server.URL+"/verify")
	}
	for _, expected := range []string{
		"First copy your one-time code: ABCD-EFGH",
		"Press Enter to open " + server.URL + "/verify",
		"Logged in to Dedalus.",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("output = %q, want %q", output.String(), expected)
		}
	}
	credentials, err := loadAuthCredentials(path)
	if err != nil {
		t.Fatalf("loadAuthCredentials() error = %v", err)
	}
	if credentials.AccessToken != "access-secret" || credentials.RefreshToken != "refresh-secret" {
		t.Fatal("stored credentials do not match the token response")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credentials mode = %o, want 600", info.Mode().Perm())
	}
}

func TestAuthWaitsForEnterBeforeOpeningBrowser(t *testing.T) {
	t.Parallel()

	opened := false
	client := &authClient{
		input:  strings.NewReader(""),
		output: &bytes.Buffer{},
		errors: &bytes.Buffer{},
		open: func(string) error {
			opened = true
			return nil
		},
	}
	err := client.authorizeDevice(&oauth2.DeviceAuthResponse{
		UserCode:        "ABCD-EFGH",
		VerificationURI: "https://as.example.com/device",
	})
	if err == nil {
		t.Fatal("authorizeDevice() error = nil without Enter")
	}
	if opened {
		t.Fatal("browser opened before Enter")
	}
}

func TestAuthCommandIsRegistered(t *testing.T) {
	auth := Command.Command("auth")
	if auth == nil {
		t.Fatal("dedalus auth command is not registered")
	}
	for _, name := range []string{"login", "status", "logout"} {
		if auth.Command(name) == nil {
			t.Fatalf("dedalus auth %s command is not registered", name)
		}
	}
}

func TestAuthStatusAndLogoutUseStoredCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	expiresAt := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := saveAuthCredentials(path, authCredentials{
		Issuer:       "https://as.example.com",
		AccessToken:  "access",
		RefreshToken: "refresh",
		TokenType:    "Bearer",
		ExpiresAt:    expiresAt,
	}); err != nil {
		t.Fatalf("saveAuthCredentials() error = %v", err)
	}

	var output bytes.Buffer
	if err := printAuthStatus(&output, path, time.Now()); err != nil {
		t.Fatalf("printAuthStatus() error = %v", err)
	}
	if !strings.Contains(output.String(), "https://as.example.com (valid until") {
		t.Fatalf("status output = %q", output.String())
	}
	if err := removeAuthCredentials(path); err != nil {
		t.Fatalf("removeAuthCredentials() error = %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("credentials remain after logout: %v", err)
	}
}

func TestAuthMacOSWindowUsesAppMode(t *testing.T) {
	t.Parallel()

	command, err := authWindowCommand("darwin", "https://as.example.com/device")
	if err != nil {
		t.Fatalf("authWindowCommand() error = %v", err)
	}
	want := []string{"--app=https://as.example.com/device", "--window-size=520,720"}
	if !slices.Equal(command.Args[1:], want) {
		t.Fatalf("window arguments = %q, want %q", command.Args[1:], want)
	}
}
