//go:build linux && !android

package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSudoSystemProxyCommandPreservesArguments(t *testing.T) {
	directory := t.TempDir()
	// Emulate su's shell handoff without changing users or desktop settings.
	suPath := filepath.Join(directory, "su")
	require.NoError(t, os.WriteFile(suPath, []byte(`#!/bin/sh
shell=/bin/sh
while [ "$#" -gt 0 ]; do
    case "$1" in
        -s) shell=$2; shift 2 ;;
        -c) command=$2; shift 2; break ;;
        *) shift ;;
    esac
done
[ "$1" != -- ] || shift
exec "$shell" -c "$command" "$@"
`), 0o700))
	arguments := []string{
		"--group", "Proxy Settings", "--key", "ProxyType", "1",
		"", "a'b", `a"b`, "$HOME", "$(printf substituted)", "`printf substituted`",
		"; printf injected", "line\nbreak", "string:''",
	}
	printerPath := filepath.Join(directory, "print argv")
	require.NoError(t, os.WriteFile(printerPath, []byte("#!/bin/sh\nprintf '%s\\0' \"$@\"\n"), 0o700))
	command := sudoSystemProxyCommand("desktop-user", printerPath, arguments...)
	command.Path = suPath
	output, err := command.Output()
	require.NoError(t, err)
	require.Equal(t, arguments, strings.Split(strings.TrimSuffix(string(output), "\x00"), "\x00"))
}
