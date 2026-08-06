package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

type authCredentials struct {
	Issuer       string    `json:"issuer"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	TokenType    string    `json:"token_type"`
	ExpiresAt    time.Time `json:"expires_at"`
}

func authCredentialsPath() (string, error) {
	if path := os.Getenv("DEDALUS_AUTH_FILE"); path != "" {
		return path, nil
	}
	directory, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(directory, "dedalus", "credentials.json"), nil
}

func saveAuthCredentials(path string, credentials authCredentials) error {
	if credentials.AccessToken == "" || credentials.RefreshToken == "" {
		return errors.New("refusing to save incomplete credentials")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(credentials, "", "  ")
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".credentials-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(append(data, '\n')); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func loadAuthCredentials(path string) (authCredentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return authCredentials{}, err
	}
	var credentials authCredentials
	if err := json.Unmarshal(data, &credentials); err != nil {
		return credentials, err
	}
	if credentials.AccessToken == "" || credentials.RefreshToken == "" || credentials.Issuer == "" {
		return credentials, errors.New("credentials file is incomplete")
	}
	return credentials, nil
}

func printAuthStatus(output io.Writer, path string, now time.Time) error {
	credentials, err := loadAuthCredentials(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("not logged in")
		}
		return err
	}
	state := "valid"
	if !now.Before(credentials.ExpiresAt) {
		state = "expired"
	}
	_, err = fmt.Fprintf(
		output,
		"Logged in to %s (%s until %s).\n",
		credentials.Issuer,
		state,
		credentials.ExpiresAt.Format(time.RFC3339),
	)
	return err
}

func removeAuthCredentials(path string) error {
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("not logged in")
	}
	return err
}
