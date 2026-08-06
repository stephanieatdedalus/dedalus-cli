package cmd

import (
	"errors"
	"fmt"
	"os/exec"
	"runtime"
)

func openAuthWindow(target string) error {
	command, err := authWindowCommand(runtime.GOOS, target)
	if err != nil {
		return err
	}
	return command.Start()
}

func authWindowCommand(goos, target string) (*exec.Cmd, error) {
	const (
		chromeMacOS = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
		windowSize  = "--window-size=520,720"
	)

	switch goos {
	case "darwin":
		return exec.Command(chromeMacOS, "--app="+target, windowSize), nil
	case "linux":
		chrome, err := exec.LookPath("google-chrome")
		if err != nil {
			return nil, errors.New("popup login requires Google Chrome")
		}
		return exec.Command(chrome, "--app="+target, windowSize), nil
	case "windows":
		chrome, err := exec.LookPath("chrome.exe")
		if err != nil {
			return nil, errors.New("popup login requires Google Chrome")
		}
		return exec.Command(chrome, "--app="+target, windowSize), nil
	default:
		return nil, fmt.Errorf("popup login is unsupported on %s", goos)
	}
}
