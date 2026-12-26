// Package node управляет узлом RADIUS: держит копию настроек, отвечает FreeRADIUS и копит события.
//
// Связь с сервером NAC нужна узлу один раз, при первом запуске. Дальше он работает и без неё.
package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"time"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/nodeapi"
)

type Config struct {
	ServerURL string
	Token     string
	StateDir  string // переживает перезапуск: настройки, ключ узла, очередь событий
	RunDir    string // временные файлы FreeRADIUS
}

const (
	pollInterval = 2 * time.Second
	sendInterval = time.Second
	maxQueued    = 100_000
	renewBefore  = 60 * 24 * time.Hour
)

type agent struct {
	cfg     Config
	client  *nodeapi.Client
	api     *api
	spool   *spool
	radiusd *radiusd
	tracker *tracker
	disc    *disconnector

	snap      *access.Snapshot
	version   string // пусто, пока сервер не подтвердил снимок после запуска
	connected bool
}

func Run(ctx context.Context, cfg Config) error {
	client, err := nodeapi.NewClient(cfg.ServerURL, cfg.Token)
	if err != nil {
		return err
	}
	for _, dir := range []string{cfg.StateDir, cfg.RunDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	queue, err := newSpool(cfg.StateDir, maxQueued)
	if err != nil {
		return err
	}
	tr, err := newTracker(filepath.Join(cfg.StateDir, "admitted.json"))
	if err != nil {
		return err
	}
	a := &agent{cfg: cfg, client: client, spool: queue, connected: true, tracker: tr, disc: newDisconnector(tr, queue.add),
		api: &api{record: queue.add, decided: tr.decided}, radiusd: &radiusd{runDir: cfg.RunDir, stateDir: cfg.StateDir}}
	return a.run(ctx)
}

func (a *agent) run(ctx context.Context) error {
	if err := a.loadSnapshot(); err != nil {
		return err
	}
	// Первый запуск: без настроек и сертификата отвечать нечем.
	for {
		err := a.sync(ctx)
		if a.snap != nil && a.certificateValid(0) {
			break
		}
		a.report(err)
		if !sleep(ctx, time.Second) {
			return nil
		}
	}

	srv := &http.Server{Addr: agentAddr, Handler: a.api.handler(), ReadHeaderTimeout: 5 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	defer srv.Close()

	if err := a.radiusd.restart(ctx, a.snap.Switches); err != nil {
		return err
	}
	defer a.radiusd.stop()
	a.api.alive.Store(true)

	go a.sendRecords(ctx)
	a.refresh(ctx) // настройки могли измениться, пока узел не работал

	poll := time.NewTicker(pollInterval)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errc:
			return err
		case err := <-a.radiusd.exited:
			a.radiusd.cmd = nil
			return fmt.Errorf("%w: %v", errRadiusdExited, err)
		case <-poll.C:
			switches, cert := a.snap.Switches, a.certificateTime()
			before := a.version
			err := a.sync(ctx)
			a.report(err)
			if !reflect.DeepEqual(switches, a.snap.Switches) || !cert.Equal(a.certificateTime()) {
				slog.Info("switches or certificate changed, restarting radiusd", "switches", len(a.snap.Switches))
				if err := a.radiusd.restart(ctx, a.snap.Switches); err != nil && ctx.Err() == nil {
					return err
				}
			}
			if a.version != before {
				a.refresh(ctx)
			}
			if err == nil {
				a.claim(ctx)
			}
			if err := a.tracker.save(); err != nil {
				slog.Error("list of admitted devices is not saved", "err", err)
			}
		}
	}
}

func (a *agent) refresh(ctx context.Context) {
	if a.snap.AutoDisconnect {
		a.disc.refresh(ctx, a.api.engine.Load(), a.snap.Switches)
	}
}

// claim выполняет запросы администраторов.
func (a *agent) claim(ctx context.Context) {
	requests, err := a.client.ClaimDisconnects(ctx)
	if err != nil {
		slog.Warn("disconnect requests not received", "err", err)
		return
	}
	a.disc.run(ctx, a.snap.Switches, requests)
}

// report пишет в журнал только смену состояния связи, а не каждую попытку.
func (a *agent) report(err error) {
	if ok := err == nil; ok != a.connected {
		if a.connected = ok; ok {
			slog.Info("connection to the server is restored")
		} else {
			slog.Warn("server is unavailable, working with the saved settings", "err", err)
		}
	}
}

// sync получает свежие настройки и при необходимости сертификат.
func (a *agent) sync(ctx context.Context) error {
	snap, version, err := a.client.Snapshot(ctx, a.version)
	if err != nil {
		return err
	}
	if snap != nil {
		engine, err := access.NewEngine(*snap)
		if err != nil {
			return err
		}
		b, err := json.Marshal(snap)
		if err != nil {
			return err
		}
		if err := writeFile(a.path("snapshot.json"), b); err != nil {
			return err
		}
		a.snap, a.version = snap, version
		a.api.engine.Store(engine)
		slog.Info("settings updated", "version", version, "devices", len(snap.Devices), "policies", len(snap.Policies), "switches", len(snap.Switches))
	}
	if !a.certificateValid(renewBefore) {
		return a.renewCertificate(ctx)
	}
	return nil
}

func (a *agent) path(name string) string { return filepath.Join(a.cfg.StateDir, name) }

func (a *agent) loadSnapshot() error {
	b, err := os.ReadFile(a.path("snapshot.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var snap access.Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return fmt.Errorf("snapshot.json: %w", err)
	}
	engine, err := access.NewEngine(snap)
	if err != nil {
		return err
	}
	a.snap = &snap
	a.api.engine.Store(engine)
	return nil
}

func (a *agent) certificate() *x509.Certificate {
	b, err := os.ReadFile(a.path("radius.crt"))
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

func (a *agent) certificateTime() time.Time {
	if c := a.certificate(); c != nil {
		return c.NotAfter
	}
	return time.Time{}
}

func (a *agent) certificateValid(reserve time.Duration) bool {
	return time.Now().Add(reserve).Before(a.certificateTime())
}

// renewCertificate создаёт ключ на узле. Сервер его не видит, только подписывает.
func (a *agent) renewCertificate(ctx context.Context) error {
	key, err := a.key()
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	certs, err := a.client.Certificate(ctx, csr)
	if err != nil {
		return err
	}
	if err := writeFile(a.path("ca.crt"), certs.CA); err != nil {
		return err
	}
	slog.Info("node certificate received")
	return writeFile(a.path("radius.crt"), certs.Chain)
}

// key читает ключ узла или создаёт его. Ключ не меняется при продлении сертификата, поэтому сбой
// между записью двух файлов не оставит ключ от одного сертификата, а сертификат от другого.
func (a *agent) key() (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(a.path("radius.key"))
	if err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("radius.key is damaged")
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		if ec, ok := k.(*ecdsa.PrivateKey); ok {
			return ec, nil
		}
		return nil, errors.New("radius.key has an unexpected type")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, writeFile(a.path("radius.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func (a *agent) sendRecords(ctx context.Context) {
	for sleep(ctx, sendInterval) {
		records, err := a.spool.take()
		if err != nil {
			slog.Error("event queue", "err", err)
			continue
		}
		if records == nil {
			continue
		}
		for len(records) > 0 && err == nil {
			n := min(len(records), nodeapi.MaxRecords)
			err = a.client.SendRecords(ctx, records[:n])
			records = records[n:]
		}
		// При ошибке очередь останется на диске. О потере связи уже сообщил основной цикл.
		if err == nil {
			err = a.spool.done()
		}
		if err != nil {
			slog.Debug("records not sent", "err", err)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// Healthcheck спрашивает агента в том же контейнере.
func Healthcheck(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+agentAddr+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}
