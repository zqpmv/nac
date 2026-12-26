package node

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"text/template"
	"time"

	"github.com/zqpmv/nac/internal/access"
)

//go:embed raddb/radiusd.conf.tmpl
var radiusdConf string

var radiusdTmpl = template.Must(template.New("radiusd.conf").Parse(radiusdConf))

// radiusd управляет дочерним процессом FreeRADIUS.
type radiusd struct {
	runDir, stateDir string

	cmd    *exec.Cmd
	exited chan error
}

func (r *radiusd) writeConfig(switches []access.Switch) error {
	var buf bytes.Buffer
	if err := radiusdTmpl.Execute(&buf, map[string]any{
		"Dir": r.runDir, "State": r.stateDir, "Agent": agentAddr, "Switches": switches,
	}); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(r.runDir, "dictionary"), nil); err != nil {
		return err
	}
	return writeFile(filepath.Join(r.runDir, "radiusd.conf"), buf.Bytes())
}

func (r *radiusd) start() error {
	cmd := exec.Command("/opt/sbin/radiusd", "-f", "-l", "stdout", "-d", r.runDir, "-D", "/opt/share/freeradius")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	r.cmd, r.exited = cmd, exited
	slog.Info("radiusd started", "pid", cmd.Process.Pid)
	return nil
}

func (r *radiusd) stop() {
	if r.cmd == nil {
		return
	}
	r.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-r.exited:
	case <-time.After(5 * time.Second):
		r.cmd.Process.Kill()
		<-r.exited
	}
	r.cmd, r.exited = nil, nil
}

// restart нужен при смене коммутаторов и сертификата: на ходу FreeRADIUS их не перечитывает.
// Пропущенные за это время запросы коммутатор повторит.
func (r *radiusd) restart(ctx context.Context, switches []access.Switch) error {
	if err := r.writeConfig(switches); err != nil {
		return err
	}
	r.stop()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return r.start()
}

var errRadiusdExited = errors.New("radiusd exited")

// writeFile заменяет файл целиком, чтобы сбой не оставил половину.
func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
