package cmd

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

func TestMain(m *testing.M) {
	if os.Getenv("STEP_TEST_PLUGIN_HELPER") == "1" {
		fmt.Fprintln(os.Stdout, "plugin:"+strings.Join(os.Args[1:], " "))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestAppHelpPlugin(t *testing.T) {
	dir := t.TempDir()
	name := "step-test-plugin"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe, err := os.Executable()
	require.NoError(t, err)
	pluginBytes, err := os.ReadFile(exe)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), pluginBytes, 0o755))
	t.Setenv("STEPPATH", dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STEP_TEST_PLUGIN_HELPER", "1")

	oldExiter := cli.OsExiter
	cli.OsExiter = func(int) {}
	t.Cleanup(func() { cli.OsExiter = oldExiter })

	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	app := newApp(stdout, stderr)

	r, w, err := os.Pipe()
	require.NoError(t, err)
	oldStdout := os.Stdout
	os.Stdout = w
	runErr := app.Run([]string{"step", "help", "test"})
	os.Stdout = oldStdout
	require.NoError(t, w.Close())
	out, err := io.ReadAll(r)
	require.NoError(t, err)

	require.NoError(t, runErr)
	require.Equal(t, "plugin:help\n", string(out))
}

func TestAppHelpUnknownPlugin(t *testing.T) {
	oldExiter := cli.OsExiter
	cli.OsExiter = func(int) {}
	t.Cleanup(func() { cli.OsExiter = oldExiter })

	stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
	err := newApp(stdout, stderr).Run([]string{"step", "help", "no-such-plugin"})
	require.ErrorContains(t, err, "No help topic for 'step no-such-plugin'")
}
