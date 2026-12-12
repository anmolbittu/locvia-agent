//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

func hideCommand(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
func openBrowser(u string) error {
	c := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", u)
	hideCommand(c)
	return c.Start()
}
func listeningPorts() ([]byte, error) {
	c := exec.Command("netstat.exe", "-ano", "-p", "tcp")
	hideCommand(c)
	return c.Output()
}
