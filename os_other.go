//go:build !windows

package main

import (
	"os/exec"
	"runtime"
)

func hideCommand(c *exec.Cmd) {}
func openBrowser(u string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", u).Start()
	}
	return exec.Command("xdg-open", u).Start()
}
func listeningPorts() ([]byte, error) { return nil, nil }
