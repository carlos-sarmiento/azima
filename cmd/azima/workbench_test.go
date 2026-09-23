package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestWorkbenchArgv(t *testing.T) {
	const cfg = "/run/secrets/workbench-ssh-config"
	ssh := []string{"/usr/bin/ssh", "-F", cfg}
	cases := []struct {
		args        []string
		interactive bool
		want        []string
	}{
		{nil, true, append(ssh, "-t", "workbench")},
		{nil, false, append(ssh, "workbench")},
		{[]string{"pio", "run", "-t", "upload"}, false, append(ssh, "workbench", "--", "pio run -t upload")},
		{[]string{"sh", "-c", "echo 'hi' && ls $HOME"}, false, append(ssh, "workbench", "--", `sh -c 'echo '\''hi'\'' && ls $HOME'`)},
		{[]string{"status"}, false, append(ssh, "workbench", "--", "azima status")},
		{[]string{"--", "status"}, false, append(ssh, "workbench", "--", "status")},
		{[]string{"push", "fw.bin", "build/", "work"}, false, []string{"/usr/bin/scp", "-F", cfg, "-r", "-p", "fw.bin", "build/", "workbench:work"}},
		{[]string{"pull", "logs/run.txt", "."}, false, []string{"/usr/bin/scp", "-F", cfg, "-r", "-p", "workbench:logs/run.txt", "."}},
	}
	for _, c := range cases {
		got, err := workbenchArgv(c.args, cfg, c.interactive)
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: got %q, %v\nwant %q", c.args, got, err, c.want)
		}
	}
	for _, bad := range [][]string{{"push", "only-one"}, {"pull", "a"}, {"--"}, {"help"}} {
		if _, err := workbenchArgv(bad, cfg, false); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := workbenchArgv([]string{"--help"}, cfg, false); err == nil || !strings.Contains(err.Error(), "workbench push") {
		t.Error("help should print usage")
	}
}

func TestShellQuote(t *testing.T) {
	for in, want := range map[string]string{"plain": "plain", "": "''", "a b": "'a b'", "it's": `'it'\''s'`, "/dev/ttyACM0": "/dev/ttyACM0", "$(x)": "'$(x)'"} {
		if got := shellQuote(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
