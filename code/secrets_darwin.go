//go:build darwin

package main

// macOS: the wrap key lives in the login keychain as a generic password, written and
// read by /usr/bin/security. Items created by `security` are readable by `security`
// without a prompt. The value is passed on stdin (`security -i`), not on the command
// line, so it never shows up in `ps`.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const securityBin = "/usr/bin/security"

func platformKeyStores() []keyStore { return []keyStore{keychainStore{}} }

type keychainStore struct{}

func (keychainStore) name() string { return "keychain" }

func (keychainStore) where(_, id string) string {
	return fmt.Sprintf("macOS login keychain, item %q account %q", secretService, "secrets-"+id)
}

func (keychainStore) get(_, id string) ([]byte, error) {
	out, err := exec.Command(securityBin, "find-generic-password", "-s", secretService, "-a", "secrets-"+id, "-w").Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 44 { // errSecItemNotFound
		return nil, errNoKey
	}
	if err != nil {
		return nil, fmt.Errorf("keychain: %v", err)
	}
	return hex.DecodeString(strings.TrimSpace(string(out)))
}

func (keychainStore) set(dir, id string, key []byte) error {
	// Arguments are fixed strings or hex, so no quoting issues in `security -i` input.
	line := fmt.Sprintf("add-generic-password -U -s %s -a secrets-%s -l \"backchannel secrets\" -w %s\n",
		secretService, id, hex.EncodeToString(key))
	cmd := exec.Command(securityBin, "-i")
	cmd.Stdin = strings.NewReader(line)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if out, err := cmd.Output(); err != nil || len(bytes.TrimSpace(stderr.Bytes())) > 0 || len(bytes.TrimSpace(out)) > 0 {
		msg := strings.TrimSpace(stderr.String() + string(out))
		if err != nil {
			msg = err.Error() + " " + msg
		}
		return fmt.Errorf("keychain: %s", strings.TrimSpace(msg))
	}
	// Read it back: `security -i` exits 0 even when a command inside it fails.
	got, err := keychainStore{}.get(dir, id)
	if err != nil || !bytes.Equal(got, key) {
		return errors.New("keychain: the item did not read back")
	}
	return nil
}

func (keychainStore) del(_, id string) error {
	err := exec.Command(securityBin, "delete-generic-password", "-s", secretService, "-a", "secrets-"+id).Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 44 {
		return nil
	}
	return err
}
