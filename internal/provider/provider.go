// Package provider selects a model provider and stores its API key.
package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// Name is a supported model provider.
type Name string

const (
	// OpenAI is the OpenAI API.
	OpenAI Name = "openai"
	// Anthropic is the Anthropic API.
	Anthropic Name = "anthropic"
	// SpaceXAI is the SpaceXAI provider, served by the xAI API.
	SpaceXAI Name = "spacexai"
)

// Label is the name shown in prompts.
func (n Name) Label() string {
	switch n {
	case OpenAI:
		return "OpenAI"
	case Anthropic:
		return "Anthropic"
	case SpaceXAI:
		return "SpaceXAI"
	default:
		return ""
	}
}

// Info is the saved model provider selection. APIKey is a secret.
type Info struct {
	Provider Name
	APIKey   string
}

// Store is a local record of the model provider and its API key.
type Store interface {
	// Load reports whether a record exists. A missing record is ok == false
	// and a nil error. A found record that cannot be read returns an error.
	Load() (Info, bool, error)
	Save(Info) error
}

type record struct {
	Provider string `json:"provider"`
	APIKey   string `json:"api_key"`
}

// Ensure returns the saved provider. It prompts only when the store has no record.
func Ensure(ctx context.Context, in io.Reader, w io.Writer, store Store) (Info, error) {
	if store == nil {
		return Info{}, errors.New("model provider store is missing")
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
		return Info{}, fmt.Errorf("save model provider: %w", err)
	}
	return info, nil
}

// Prompt asks for a model provider and API key. It does not read or write the store.
func Prompt(ctx context.Context, in io.Reader, w io.Writer) (Info, error) {
	if _, err := fmt.Fprint(w, menu); err != nil {
		return Info{}, fmt.Errorf("write prompt: %w", err)
	}
	var name Name
	for {
		if _, err := fmt.Fprint(w, "Choose a provider: "); err != nil {
			return Info{}, fmt.Errorf("write prompt: %w", err)
		}
		line, err := readLine(ctx, in)
		if err != nil {
			return Info{}, err
		}
		var ok bool
		name, ok = parseChoice(line)
		if ok {
			break
		}
		if _, err := fmt.Fprintln(w, "Choose OpenAI, Anthropic, or SpaceXAI."); err != nil {
			return Info{}, fmt.Errorf("write prompt: %w", err)
		}
	}
	for {
		if _, err := fmt.Fprintf(w, "API key for %s: ", name.Label()); err != nil {
			return Info{}, fmt.Errorf("write prompt: %w", err)
		}
		key, err := readSecret(ctx, in, w)
		if err != nil {
			return Info{}, err
		}
		if key != "" {
			return Info{Provider: name, APIKey: key}, nil
		}
		if _, err := fmt.Fprintln(w, "An API key is required."); err != nil {
			return Info{}, fmt.Errorf("write prompt: %w", err)
		}
	}
}

const menu = `Model provider:
  1. OpenAI
  2. Anthropic
  3. SpaceXAI
`

func parseChoice(s string) (Name, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "openai":
		return OpenAI, true
	case "2", "anthropic":
		return Anthropic, true
	case "3", "spacexai", "spacexsi":
		return SpaceXAI, true
	default:
		return "", false
	}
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
			return "", fmt.Errorf("read model provider response: %w", r.err)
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
			return nil, fmt.Errorf("read API key: %w", r.err)
		}
		return r.secret, nil
	}
}

func validate(info Info) error {
	if info.Provider.Label() == "" {
		return fmt.Errorf("unknown model provider %q", info.Provider)
	}
	if strings.TrimSpace(info.APIKey) == "" {
		return errors.New("API key is required")
	}
	return nil
}

func encode(info Info) ([]byte, error) {
	if err := validate(info); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(record{Provider: string(info.Provider), APIKey: info.APIKey})
	if err != nil {
		return nil, errors.New("encode model provider")
	}
	return raw, nil
}

func decode(raw []byte) (Info, error) {
	var rec record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return Info{}, errors.New("model provider record is invalid")
	}
	info := Info{Provider: Name(rec.Provider), APIKey: rec.APIKey}
	if err := validate(info); err != nil {
		return Info{}, errors.New("model provider record is invalid")
	}
	return info, nil
}
