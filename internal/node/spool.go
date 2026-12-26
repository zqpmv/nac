package node

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/zqpmv/nac/internal/store"
)

// spool копит сообщения для сервера на диске, пока нет связи с сервером.
type spool struct {
	pending, sending string
	max              int

	mu      sync.Mutex
	count   int
	dropped int
}

func newSpool(dir string, max int) (*spool, error) {
	s := &spool{pending: filepath.Join(dir, "events.jsonl"), sending: filepath.Join(dir, "events.sending.jsonl"), max: max}
	old, err := readRecords(s.pending)
	s.count = len(old)
	return s, err
}

func (s *spool) add(r store.Record) {
	b, err := json.Marshal(r)
	if err != nil {
		slog.Error("event not saved", "err", err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count >= s.max {
		if s.dropped++; s.dropped == 1 {
			slog.Error("event queue is full, new events are lost until the server is back", "limit", s.max)
		}
		return
	}
	f, err := os.OpenFile(s.pending, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err == nil {
		// Перевод строки впереди отделяет событие от строки, которую мог оборвать сбой.
		_, err = f.Write(append(append([]byte{'\n'}, b...), '\n'))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		slog.Error("event not saved", "err", err)
		return
	}
	s.count++
}

// take возвращает накопленное. События остаются на диске, пока не вызван done.
func (s *spool) take() ([]store.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(s.sending); errors.Is(err, fs.ErrNotExist) {
		if s.count == 0 {
			return nil, nil
		}
		if err := os.Rename(s.pending, s.sending); err != nil {
			return nil, err
		}
		s.count, s.dropped = 0, 0
	}
	return readRecords(s.sending)
}

func (s *spool) done() error { return os.Remove(s.sending) }

func readRecords(path string) ([]store.Record, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []store.Record
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var r store.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			slog.Warn("damaged event skipped", "err", err)
			continue
		}
		out = append(out, r)
	}
	return out, sc.Err()
}
