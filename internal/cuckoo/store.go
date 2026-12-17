package cuckoo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/go-keyring/keyring"
	"golang.org/x/term"
)

const (
	keychainService = "secoperator"
	keychainAccount = "cuckoo"
)

// Store is the local record of the Cuckoo base URL and API token.
type Store interface {
	Load() (Info, bool, error)
	Save(Info) error
}

type record struct {
	BaseURL string `json:"base_url"`
	Token   string `json:"token"`
}

// Keyring stores the Cuckoo record in the OS credential store.
// The account is separate from the model-provider item. The token is not written to a file.
type Keyring struct{}

// Load reads the Cuckoo record. A missing record returns ok == false.
func (Keyring) Load() (Info, bool, error) {
	raw, err := keyring.Get(keychainService, keychainAccount)
	if len(raw) > 0 {
		defer clear(raw)
	}
	if errors.Is(err, keyring.ErrNotFound) {
		return Info{}, false, nil
	}
	if err != nil {
		return Info{}, false, fmt.Errorf("read cuckoo record from the secure store: %w", err)
	}
	info, err := decode(raw)
	if err != nil {
		return Info{}, false, fmt.Errorf("read cuckoo record from the secure store: %w", err)
	}
	return info, true, nil
}

// Save writes the Cuckoo record into the OS credential store.
func (Keyring) Save(info Info) error {
	raw, err := encode(info)
	if err != nil {
		return err
	}
	defer clear(raw)
	if err := keyring.Set(keychainService, keychainAccount, raw); err != nil {
		return fmt.Errorf("save cuckoo record to the secure store: %w", err)
	}
	return nil
}

// Ensure returns the saved Cuckoo record. It prompts only when the store has no record.
func Ensure(ctx context.Context, in io.Reader, w io.Writer, store Store) (Info, error) {
	if store == nil {
		return Info{}, errors.New("cuckoo store is missing")
	}
	info, ok, err := store.Load()
	if err != nil {
		return Info{}, err
	}
	if ok {
		return info, nil
	}
	info, err = Prompt(ctx, in, w)
	if err != nil {
		return Info{}, err
	}
	if err := store.Save(info); err != nil {
		return Info{}, fmt.Errorf("save cuckoo record: %w", err)
	}
	return info, nil
}

// Prompt asks for the Cuckoo base URL and API token. It does not read or write the store.
func Prompt(ctx context.Context, in io.Reader, w io.Writer) (Info, error) {
	if _, err := fmt.Fprint(w, "Cuckoo Sandbox API:\n"); err != nil {
		return Info{}, fmt.Errorf("write prompt: %w", err)
	}
	var base string
	for {
		if _, err := fmt.Fprint(w, "Base URL: "); err != nil {
			return Info{}, fmt.Errorf("write prompt: %w", err)
		}
		line, err := readLine(ctx, in)
		if err != nil {
			return Info{}, err
		}
		normalized, ok := normalizeBase(line)
		if ok {
			base = normalized
			break
		}
		if _, err := fmt.Fprintln(w, "Enter an http or https URL with a host and no credentials."); err != nil {
			return Info{}, fmt.Errorf("write prompt: %w", err)
		}
	}
	if _, err := fmt.Fprint(w, "API token (leave empty if the API has no token): "); err != nil {
		return Info{}, fmt.Errorf("write prompt: %w", err)
	}
	token, err := readSecret(ctx, in, w)
	if err != nil {
		return Info{}, err
	}
	return Info{BaseURL: base, Token: token}, nil
}

func normalizeBase(raw string) (string, bool) {
	normalized, err := endpoint(raw, "")
	if err != nil {
		return "", false
	}
	return normalized, true
}

func readLine(ctx context.Context, in io.Reader) (string, error) {
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := readOneLine(in)
		ch <- result{line: line, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", errors.New("prompt canceled")
	case r := <-ch:
		if r.err != nil {
			return "", fmt.Errorf("read cuckoo response: %w", r.err)
		}
		return strings.TrimSpace(r.line), nil
	}
}

// readOneLine reads through the next newline and no further, so a later
// prompt can use the same reader.
func readOneLine(in io.Reader) (string, error) {
	var buf bytes.Buffer
	tmp := make([]byte, 1)
	for {
		n, err := in.Read(tmp)
		if n == 1 {
			if tmp[0] == '\n' {
				return buf.String(), nil
			}
			buf.WriteByte(tmp[0])
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				return buf.String(), nil
			}
			return "", err
		}
	}
}

func readSecret(ctx context.Context, in io.Reader, w io.Writer) (string, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		secret, err := readPassword(ctx, int(f.Fd()))
		if err != nil {
			return "", err
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return "", fmt.Errorf("write prompt: %w", err)
		}
		return strings.TrimSpace(string(secret)), nil
	}
	return readLine(ctx, in)
}

func readPassword(ctx context.Context, fd int) ([]byte, error) {
	ch := make(chan struct {
		secret []byte
		err    error
	}, 1)
	go func() {
		secret, err := term.ReadPassword(fd)
		ch <- struct {
			secret []byte
			err    error
		}{secret, err}
	}()
	select {
	case <-ctx.Done():
		return nil, errors.New("prompt canceled")
	case r := <-ch:
		if r.err != nil {
			return nil, fmt.Errorf("read API token: %w", r.err)
		}
		return r.secret, nil
	}
}

func validate(info Info) error {
	if _, err := endpoint(info.BaseURL, ""); err != nil {
		return err
	}
	return nil
}

func encode(info Info) ([]byte, error) {
	if err := validate(info); err != nil {
		return nil, err
	}
	normalized, ok := normalizeBase(info.BaseURL)
	if !ok {
		return nil, errors.New("cuckoo base URL is invalid")
	}
	raw, err := json.Marshal(record{BaseURL: normalized, Token: info.Token})
	if err != nil {
		return nil, errors.New("encode cuckoo record")
	}
	return raw, nil
}

func decode(raw []byte) (Info, error) {
	var rec record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Info{}, errors.New("cuckoo record is invalid")
	}
	info := Info{BaseURL: rec.BaseURL, Token: rec.Token}
	if err := validate(info); err != nil {
		return Info{}, errors.New("cuckoo record is invalid")
	}
	return info, nil
}
