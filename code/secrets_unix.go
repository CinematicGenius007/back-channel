//go:build !darwin && !windows

package main

// Linux and the BSDs: the wrap key goes to the Secret Service (GNOME Keyring, KWallet)
// through `secret-tool` from libsecret. The value is passed on stdin. On a server with
// no D-Bus session the store call fails and the client falls back to the 0600 file.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

func platformKeyStores() []keyStore {
	if _, err := exec.LookPath("secret-tool"); err != nil {
		return nil
	}
	return []keyStore{secretToolStore{}}
}

type secretToolStore struct{}

func (secretToolStore) name() string { return "secret-tool" }

func (secretToolStore) where(_, id string) string {
	return fmt.Sprintf("Secret Service (secret-tool), service=%s account=secrets-%s", secretService, id)
}

func (secretToolStore) get(_, id string) ([]byte, error) {
	out, err := exec.Command("secret-tool", "lookup", "service", secretService, "account", "secrets-"+id).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(bytes.TrimSpace(out)) == 0 && len(bytes.TrimSpace(ee.Stderr)) == 0 {
			return nil, errNoKey // lookup of a missing item exits 1 silently
		}
		return nil, fmt.Errorf("secret-tool: %v", err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil, errNoKey
	}
	return hex.DecodeString(strings.TrimSpace(string(out)))
}

func (secretToolStore) set(dir, id string, key []byte) error {
	cmd := exec.Command("secret-tool", "store", "--label=backchannel secrets", "service", secretService, "account", "secrets-"+id)
	cmd.Stdin = strings.NewReader(hex.EncodeToString(key))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("secret-tool: %v %s", err, strings.TrimSpace(string(out)))
	}
	got, err := secretToolStore{}.get(dir, id)
	if err != nil || !bytes.Equal(got, key) {
		return errors.New("secret-tool: the item did not read back")
	}
	return nil
}

func (secretToolStore) del(_, id string) error {
	return exec.Command("secret-tool", "clear", "service", secretService, "account", "secrets-"+id).Run()
}
