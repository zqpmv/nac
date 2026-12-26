// Команда nac: сервер контроля доступа к сети.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/zqpmv/nac/internal/background"
	"github.com/zqpmv/nac/internal/config"
	"github.com/zqpmv/nac/internal/db"
	"github.com/zqpmv/nac/internal/node"
	"github.com/zqpmv/nac/internal/nodeapi"
	"github.com/zqpmv/nac/internal/pki"
	"github.com/zqpmv/nac/internal/store"
	"github.com/zqpmv/nac/internal/web"
)

// version подставляется при сборке: -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage: nac <command>

server:
  serve                         apply migrations and start the server
  migrate                       apply migrations and exit
  healthcheck                   exit 1 if the local server is not ready
  setup-code                    print the code for creating the first owner, nothing if there is one already
  admin-reset <login>           enable an administrator, clear TOTP and print a temporary password
  switch-add <name> <address> [no-message-authenticator]
                                add a switch and print its RADIUS secret
  device-cert <name>            replace the certificate of a computer, write PKCS #12 to stdout, password to stderr
  ca-cert                       print the root certificate
  node-add <name>               register a RADIUS node and print its token; an old token stops working

RADIUS node:
  node                          run the node
  node-healthcheck              exit 1 if the local node does not work

  version                       print the version`

func main() {
	// Журнал идёт в stderr: stdout некоторые команды занимают своим результатом.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	commands := map[string]struct {
		minArgs, maxArgs int
		run              func(context.Context, []string) error
	}{
		"serve":            {0, 0, serve},
		"migrate":          {0, 0, migrate},
		"healthcheck":      {0, 0, healthcheck},
		"setup-code":       {0, 0, setupCode},
		"admin-reset":      {1, 1, adminReset},
		"switch-add":       {2, 3, switchAdd},
		"device-cert":      {1, 1, deviceCert},
		"ca-cert":          {0, 0, caCert},
		"node-add":         {1, 1, nodeAdd},
		"node":             {0, 0, runNode},
		"node-healthcheck": {0, 0, func(ctx context.Context, _ []string) error { return node.Healthcheck(ctx) }},
		"version":          {0, 0, func(context.Context, []string) error { fmt.Println(version); return nil }},
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	name, args := os.Args[1], os.Args[2:]
	cmd, ok := commands[name]
	if !ok || len(args) < cmd.minArgs || len(args) > cmd.maxArgs {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err := cmd.run(ctx, args); err != nil {
		slog.Error("command failed", "command", name, "err", err)
		os.Exit(1)
	}
}

// open подключается к базе с настройками из окружения.
func open(ctx context.Context) (config.Config, *pgxpool.Pool, *store.Store, error) {
	cfg, err := config.Load()
	if err != nil {
		return cfg, nil, nil, err
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return cfg, nil, nil, err
	}
	st, err := store.New(pool, cfg.MasterKey, cfg.Timezone)
	if err != nil {
		pool.Close()
		return cfg, nil, nil, fmt.Errorf("NAC_MASTER_KEY: %w", err)
	}
	return cfg, pool, st, nil
}

func migrate(ctx context.Context, _ []string) error {
	_, pool, _, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return db.Migrate(ctx, pool)
}

func serve(ctx context.Context, _ []string) error {
	cfg, pool, st, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	ca, err := st.Authority(ctx)
	if err != nil {
		return err
	}
	if cfg.LocalNodeTokenFile != "" {
		if err := registerLocalNode(ctx, st, ca, cfg.LocalNodeTokenFile); err != nil {
			return err
		}
	}
	panel, err := web.New(st, ca, web.Config{Version: version, Timezone: cfg.Timezone, Names: cfg.Names(), MetricsToken: cfg.MetricsToken})
	if err != nil {
		return err
	}
	webServer := newServer(cfg.ListenAddr, panel)
	if webServer.TLSConfig, err = webTLS(cfg, ca); err != nil {
		return err
	}
	nodeServer := newServer(cfg.NodeAddr, nodeapi.NewHandler(st, ca))
	nodeServer.TLSConfig = nodeapi.ServerTLS(ca, pki.ServerName)

	errc := make(chan error, 3)
	go func() {
		errc <- background.Run(ctx, st, ca, background.Config{SyslogURL: cfg.SyslogURL, HistoryDays: cfg.HistoryDays})
	}()
	go func() { errc <- webServer.ListenAndServeTLS("", "") }()
	go func() { errc <- nodeServer.ListenAndServeTLS("", "") }()
	if needed, err := st.NeedsSetup(ctx); err != nil {
		return err
	} else if needed {
		slog.Info("no administrators yet, get the code with: nac setup-code")
	}
	slog.Info("server started", "addr", cfg.ListenAddr, "node_addr", cfg.NodeAddr, "version", version)

	select {
	case err := <-errc:
		if ctx.Err() == nil {
			return err
		}
	case <-ctx.Done():
	}
	slog.Info("server stopping")
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return errors.Join(webServer.Shutdown(shutdown), nodeServer.Shutdown(shutdown))
}

// webTLS берёт сертификат панели из файлов, а если их нет, выпускает его во встроенном центре.
func webTLS(cfg config.Config, ca *pki.Authority) (*tls.Config, error) {
	if cfg.CertFile == "" {
		return nodeapi.ServerTLS(ca, cfg.Names()...), nil
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("NAC_CERT_FILE: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}

// registerLocalNode выдаёт токен узлу, который стоит рядом с сервером. Действующий токен не меняет, а после
// восстановления базы из копии выдаёт новый.
func registerLocalNode(ctx context.Context, st *store.Store, ca *pki.Authority, path string) error {
	if b, err := os.ReadFile(path); err == nil {
		if secret, ok := nodeapi.TokenSecret(string(b), ca.Fingerprint()); ok {
			if _, err := st.AuthenticateNode(ctx, secret); !errors.Is(err, store.ErrNotFound) {
				return err
			}
		}
	}
	secret, err := st.AddNode(ctx, store.LocalNode)
	if err != nil {
		return err
	}
	slog.Info("local RADIUS node registered")
	return os.WriteFile(path, []byte(nodeapi.FormatToken(ca.Fingerprint(), secret)), 0o600)
}

// setupCode печатает код, с которым создают первого владельца. Если владелец уже есть, не печатает ничего.
func setupCode(ctx context.Context, _ []string) error {
	_, pool, st, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	needed, err := st.NeedsSetup(ctx)
	if err != nil || !needed {
		return err
	}
	fmt.Println(st.SetupCode())
	return nil
}

func adminReset(ctx context.Context, args []string) error {
	_, pool, st, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	id, err := st.AdminID(ctx, args[0])
	if err != nil {
		return err
	}
	password, err := st.ResetAdmin(ctx, store.CLI, id)
	if err != nil {
		return err
	}
	fmt.Println(password)
	return nil
}

func switchAdd(ctx context.Context, args []string) error {
	address, err := netip.ParseAddr(args[1])
	if err != nil {
		return err
	}
	requireMA := len(args) == 2
	if !requireMA && args[2] != "no-message-authenticator" {
		return fmt.Errorf("unknown option %q", args[2])
	}
	_, pool, st, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	id, err := st.CreateSwitch(ctx, store.CLI, store.Switch{Name: args[0], Address: address, RequireMessageAuthenticator: requireMA, Enabled: true, Platform: store.PlatformOther}, "")
	if err != nil {
		return err
	}
	secret, err := st.RevealSwitchSecret(ctx, store.CLI, id)
	if err != nil {
		return err
	}
	fmt.Println(secret)
	return nil
}

func deviceCert(ctx context.Context, args []string) error {
	_, pool, st, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	ca, err := st.Authority(ctx)
	if err != nil {
		return err
	}
	pair, err := st.IssueCertificate(ctx, store.CLI, ca, args[0])
	if err != nil {
		return err
	}
	password := rand.Text()
	p12, err := pkcs12.Modern2023.Encode(pair.Key, pair.Cert, []*x509.Certificate{ca.Issuing.Cert, ca.Root.Cert}, password)
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, password)
	_, err = os.Stdout.Write(p12)
	return err
}

func caCert(ctx context.Context, _ []string) error {
	_, pool, st, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	ca, err := st.Authority(ctx)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(pki.PEM(ca.Root.Cert))
	return err
}

func nodeAdd(ctx context.Context, args []string) error {
	_, pool, st, err := open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	ca, err := st.Authority(ctx)
	if err != nil {
		return err
	}
	secret, err := st.AddNode(ctx, args[0])
	if err != nil {
		return err
	}
	fmt.Println(nodeapi.FormatToken(ca.Fingerprint(), secret))
	return nil
}

func runNode(ctx context.Context, _ []string) error {
	cfg, err := config.LoadNode()
	if err != nil {
		return err
	}
	return node.Run(ctx, node.Config{ServerURL: cfg.ServerURL, Token: cfg.Token,
		StateDir: "/var/lib/nac-node", RunDir: "/run/nac-node"})
}

func healthcheck(ctx context.Context, _ []string) error {
	url, err := config.LocalURL("/readyz")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	// Запрос не выходит за пределы контейнера, а сертификат может быть выпущен на любое имя.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}
