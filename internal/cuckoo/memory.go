package cuckoo

import "sync"

// Memory is an in-memory store for tests.
type Memory struct {
	mu   sync.Mutex
	info Info
	ok   bool
}

// Load returns the saved record.
func (m *Memory) Load() (Info, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ok {
		return Info{}, false, nil
	}
	return m.info, true, nil
}

// Save stores info after the same encode and decode path as the keychain.
func (m *Memory) Save(info Info) error {
	raw, err := encode(info)
	if err != nil {
		return err
	}
	defer clear(raw)
	decoded, err := decode(raw)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.info = decoded
	m.ok = true
	return nil
}
