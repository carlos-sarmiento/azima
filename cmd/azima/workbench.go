package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const workbenchUsage = `usage: workbench [command...]

  workbench                       open a shell in your workbench
  workbench <command> [args...]   run a command there (arguments are quoted)
  workbench status                show attached devices and their ttys
  workbench push <local>... <dir> copy files or directories into the workbench
  workbench pull <remote> <local> copy a file or directory out of it
  workbench -- <command>          run a command named status, push, or pull

Connection settings come from AZIMA_WORKBENCH_SSH_CONFIG
(default /run/secrets/workbench-ssh-config).`

// Real OpenSSH binaries: ssh wrapper shims earlier in PATH do not serve
// workbenches.
const (
	sshBinary = "/usr/bin/ssh"
	scpBinary = "/usr/bin/scp"
	host      = "workbench"
)

// shellQuote quotes one argument for the remote POSIX shell.
func shellQuote(arg string) string {
	if arg != "" && strings.IndexFunc(arg, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=:,+@%", r))
	}) < 0 {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

// workbenchArgv maps a workbench invocation to the ssh or scp argv to exec.
func workbenchArgv(args []string, config string, interactive bool) ([]string, error) {
	ssh := []string{sshBinary, "-F", config}
	remote := func(cmd []string) []string {
		quoted := make([]string, len(cmd))
		for i, a := range cmd {
			quoted[i] = shellQuote(a)
		}
		return append(ssh, host, "--", strings.Join(quoted, " "))
	}
	if len(args) == 0 {
		if interactive {
			return append(ssh, "-t", host), nil
		}
		return append(ssh, host), nil
	}
	switch args[0] {
	case "-h", "--help", "help":
		return nil, errors.New(workbenchUsage)
	case "--":
		if len(args) == 1 {
			return nil, errors.New(workbenchUsage)
		}
		return remote(args[1:]), nil
	case "status":
		return remote(append([]string{"azima", "status"}, args[1:]...)), nil
	case "push":
		if len(args) < 3 {
			return nil, errors.New("usage: workbench push <local>... <remote-dir>")
		}
		argv := []string{scpBinary, "-F", config, "-r", "-p"}
		argv = append(argv, args[1:len(args)-1]...)
		return append(argv, host+":"+args[len(args)-1]), nil
	case "pull":
		if len(args) != 3 {
			return nil, errors.New("usage: workbench pull <remote> <local>")
		}
		return []string{scpBinary, "-F", config, "-r", "-p", host + ":" + args[1], args[2]}, nil
	}
	return remote(args), nil
}

func isTerminal(fd uintptr) bool {
	_, err := getTermios(fd)
	return err == nil
}

func runWorkbench(args []string) error {
	config := os.Getenv("AZIMA_WORKBENCH_SSH_CONFIG")
	if config == "" {
		config = "/run/secrets/workbench-ssh-config"
	}
	if _, err := os.Stat(config); err != nil {
		return fmt.Errorf("no workbench is configured for this agent (%s: %w)", config, err)
	}
	argv, err := workbenchArgv(args, config, isTerminal(os.Stdin.Fd()) && isTerminal(os.Stdout.Fd()))
	if err != nil {
		return err
	}
	return syscall.Exec(argv[0], argv, os.Environ())
}
