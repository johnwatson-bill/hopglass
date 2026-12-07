//go:build darwin

package netcore

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"hopglass/internal/i18n"
)

func connectUnixSSHAgent() (agent.ExtendedAgent, io.Closer, error) {
	sock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	if sock == "" {
		return nil, nil, errors.New(i18n.T("SSH_AUTH_SOCK не задан", "SSH_AUTH_SOCK is not set"))
	}
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	ag := agent.NewClient(conn)
	if _, err := ag.List(); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return ag, conn, nil
}

// DetectSSHAgents probes the running macOS ssh-agent via SSH_AUTH_SOCK.
func DetectSSHAgents() SSHAgentSummary {
	var sum SSHAgentSummary
	if ag, closer, err := connectUnixSSHAgent(); err == nil {
		sum.OpenSSHRunning = true
		if keys, kErr := ag.List(); kErr == nil {
			sum.OpenSSHKeys = len(keys)
			for _, k := range keys {
				c := k.Comment
				if c == "" {
					c = k.Format
				}
				sum.KeyComments = append(sum.KeyComments, "OpenSSH: "+c)
			}
		}
		if closer != nil {
			_ = closer.Close()
		}
	}
	return sum
}

// collectAgentSigners gathers live ssh.Signer callbacks from the macOS SSH agent (SSH_AUTH_SOCK).
func collectAgentSigners() ([]ssh.Signer, func(), []string) {
	var signers []ssh.Signer
	var closers []io.Closer
	var sources []string

	if ag, cl, err := connectUnixSSHAgent(); err == nil {
		if list, lErr := ag.Signers(); lErr == nil && len(list) > 0 {
			signers = append(signers, list...)
			if cl != nil {
				closers = append(closers, cl)
			}
			sources = append(sources, fmt.Sprintf("macOS SSH Agent (%d)", len(list)))
		} else if cl != nil {
			_ = cl.Close()
		}
	}

	cleanup := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}
	return signers, cleanup, sources
}
