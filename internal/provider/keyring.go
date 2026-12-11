package provider

import (
	"errors"
	"fmt"

	"github.com/go-keyring/keyring"
)

const (
	keychainService = "secoperator"
	keychainAccount = "model-provider"
)

// Keyring stores the model provider record in the OS credential store.
// On macOS that store is the login keychain. The API key is not written to a file.
type Keyring struct{}

// Load reads the model provider record. A missing record returns ok == false.
func (Keyring) Load() (Info, bool, error) {
	raw, err := keyring.Get(keychainService, keychainAccount)
	if len(raw) > 0 {
		defer clear(raw)
	}
	if errors.Is(err, keyring.ErrNotFound) {
		return Info{}, false, nil
	}
	if err != nil {
		return Info{}, false, fmt.Errorf("read model provider from the secure store: %w", err)
	}
	info, err := decode(raw)
	if err != nil {
		return Info{}, false, fmt.Errorf("read model provider from the secure store: %w", err)
	}
	return info, true, nil
}

// Save writes the model provider record into the OS credential store.
func (Keyring) Save(info Info) error {
	raw, err := encode(info)
	if err != nil {
		return err
	}
	defer clear(raw)
	if err := keyring.Set(keychainService, keychainAccount, raw); err != nil {
		return fmt.Errorf("save model provider to the secure store: %w", err)
	}
	return nil
}
