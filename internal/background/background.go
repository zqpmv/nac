// Package background выполняет фоновую работу сервера: уведомления, отправку журналов и очистку истории.
package background

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/zqpmv/nac/internal/i18n"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
)

type Config struct {
	SyslogURL   string // пусто: не отправлять
	HistoryDays int    // 0: хранить всегда
}

// nodeGrace даёт узлам время подключиться после запуска сервера, прежде чем считать их пропавшими.
const nodeGrace = 2 * time.Minute

// Run работает до отмены ctx.
func Run(ctx context.Context, st *store.Store, ca *pki.Authority, cfg Config) error {
	texts, err := i18n.Load()
	if err != nil {
		return err
	}
	sender, err := newGotify(st, ca, texts)
	if err != nil {
		return err
	}
	started := time.Now()
	jobs := []job{
		{"notifications", 5 * time.Second, func(ctx context.Context) error {
			if err := st.CollectAlerts(ctx, time.Since(started) > nodeGrace); err != nil {
				return err
			}
			return sender.sendAll(ctx)
		}},
	}
	if cfg.HistoryDays > 0 {
		jobs = append(jobs, job{"history cleanup", 6 * time.Hour, func(ctx context.Context) error { return st.DeleteHistory(ctx, cfg.HistoryDays) }})
	}
	if cfg.SyslogURL != "" {
		out, err := newSyslog(cfg.SyslogURL)
		if err != nil {
			return err
		}
		defer out.close()
		jobs = append(jobs, job{"syslog", 2 * time.Second, func(ctx context.Context) error { return out.forward(ctx, st) }})
	}
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Go(func() { j.run(ctx) })
	}
	wg.Wait()
	return nil
}

type job struct {
	name  string
	every time.Duration
	do    func(context.Context) error
}

// run повторяет работу. О поломке пишет один раз, пока она не пройдёт.
func (j job) run(ctx context.Context) {
	broken := false
	for {
		err := j.do(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil && !broken:
			slog.Error("background job failed", "job", j.name, "err", err)
		case err == nil && broken:
			slog.Info("background job works again", "job", j.name)
		}
		broken = err != nil
		select {
		case <-ctx.Done():
			return
		case <-time.After(j.every):
		}
	}
}
