package node

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/dynauth"
	"github.com/zqpmv/nac/internal/store"
)

// Столько запросов на отключение идёт одновременно, чтобы большое изменение не завалило коммутаторы.
const parallelDisconnects = 8

type place struct {
	Switch netip.Addr
	MAC    string
}

// admitted запоминает, кого узел впустил и на каких условиях.
type admitted struct {
	Request access.Request
	VLAN    int
	Until   time.Time // к этому времени коммутатор должен был спросить снова
}

// tracker находит устройства, для которых после изменения настроек решение стало другим.
type tracker struct {
	path string

	mu      sync.Mutex
	entries map[place]admitted
	dirty   bool
}

func newTracker(path string) (*tracker, error) {
	t := &tracker{path: path, entries: map[place]admitted{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	var list []admitted
	if err := json.Unmarshal(b, &list); err != nil {
		slog.Warn("list of admitted devices is damaged, starting a new one", "err", err)
		return t, nil
	}
	for _, a := range list {
		t.entries[placeOf(a.Request)] = a
	}
	return t, nil
}

func placeOf(r access.Request) place {
	mac, _ := access.NormalizeMAC(r.CallingMAC)
	return place{r.Switch, mac}
}

func (t *tracker) decided(r access.Request, d access.Decision, now time.Time) {
	p := placeOf(r)
	if len(p.MAC) != 12 {
		return // без MAC-адреса устройство не отключить
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if d.Accept {
		t.entries[p] = admitted{r, d.VLAN, now.Add(d.Recheck + 5*time.Minute)}
	} else {
		delete(t.entries, p)
	}
	t.dirty = true
}

func (t *tracker) forget(p place) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.entries, p)
	t.dirty = true
}

// outdated возвращает устройства, которые сейчас впустили бы иначе.
func (t *tracker) outdated(e *access.Engine, now time.Time) []place {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []place
	for p, a := range t.entries {
		if now.After(a.Until) {
			delete(t.entries, p)
			t.dirty = true
			continue
		}
		if d := e.Decide(a.Request, now); !d.Accept || d.VLAN != a.VLAN {
			out = append(out, p)
		}
	}
	return out
}

// save пишет список на диск, чтобы перезапуск узла его не потерял.
func (t *tracker) save() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.dirty {
		return nil
	}
	list := make([]admitted, 0, len(t.entries))
	for _, a := range t.entries {
		list = append(list, a)
	}
	b, err := json.Marshal(list)
	if err == nil {
		err = writeFile(t.path, b)
	}
	t.dirty = err != nil
	return err
}

// disconnector отправляет запросы коммутаторам и записывает результат.
type disconnector struct {
	tracker *tracker
	record  func(store.Record)
	slots   chan struct{}
	send    func(ctx context.Context, to netip.AddrPort, secret, kind, mac string) string
}

func newDisconnector(t *tracker, record func(store.Record)) *disconnector {
	return &disconnector{t, record, make(chan struct{}, parallelDisconnects), dynauth.Send}
}

// run не ждёт ответа: коммутатор может молчать несколько секунд, а узел должен продолжать работу.
func (d *disconnector) run(ctx context.Context, switches []access.Switch, requests []store.Disconnect) {
	secrets := map[netip.Addr]string{}
	for _, sw := range switches {
		secrets[sw.Address] = sw.Secret
	}
	for _, r := range requests {
		go func() {
			select {
			case d.slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-d.slots }()
			r.Result = dynauth.ResultError
			if secret, ok := secrets[r.Switch]; ok {
				r.Result = d.send(ctx, netip.AddrPortFrom(r.Switch, dynauth.Port), secret, r.Kind, r.MAC)
			}
			if ctx.Err() != nil {
				return
			}
			slog.Info("disconnect", "kind", r.Kind, "mac", r.MAC, "switch", r.Switch, "result", r.Result)
			d.record(store.Record{Disconnect: &r})
		}()
	}
}

// refresh отключает тех, для кого после изменения настроек решение стало другим.
func (d *disconnector) refresh(ctx context.Context, e *access.Engine, switches []access.Switch) {
	var requests []store.Disconnect
	for _, p := range d.tracker.outdated(e, time.Now()) {
		// Если коммутатор не ответит, повторять не будем: он сам спросит снова не позже чем через час.
		d.tracker.forget(p)
		requests = append(requests, store.Disconnect{ID: newUUID(), At: time.Now(), Switch: p.Switch, MAC: p.MAC, Kind: dynauth.KindDisconnect})
	}
	d.run(ctx, switches, requests)
}
