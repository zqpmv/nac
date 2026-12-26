// Package config читает настройки сервера из переменных окружения.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // в образе нет системной базы часовых поясов
)

type Config struct {
	DatabaseURL string
	ListenAddr  string // панель, HTTPS
	NodeAddr    string // адрес, на который приходят узлы RADIUS
	MasterKey   string
	Timezone    string // по этому времени работают расписания в политиках

	// Имена и адреса, по которым открывают панель. Попадают в её сертификат.
	Hostnames string
	// Свой сертификат панели в PEM. Если не задан, его выпускает встроенный центр.
	CertFile, KeyFile string

	// Если задан, сервер при запуске регистрирует узел local и кладёт его токен в этот файл.
	LocalNodeTokenFile string

	MetricsToken string // пусто: показатели Prometheus выключены
	SyslogURL    string // пусто: журналы не отправляются
	HistoryDays  int    // сколько дней хранить историю входов и сеансов, 0: всегда
}

// Load читает настройки. Секреты можно передать файлом: NAC_DATABASE_URL_FILE, NAC_MASTER_KEY_FILE.
func Load() (Config, error) {
	c := Config{
		ListenAddr:         listenAddr(),
		NodeAddr:           env("NAC_NODE_LISTEN_ADDR", ":8443"),
		Timezone:           env("NAC_TIMEZONE", "UTC"),
		Hostnames:          env("NAC_HOSTNAMES", "localhost"),
		CertFile:           os.Getenv("NAC_CERT_FILE"),
		KeyFile:            os.Getenv("NAC_KEY_FILE"),
		LocalNodeTokenFile: os.Getenv("NAC_LOCAL_NODE_TOKEN_FILE"),
	}
	var err error
	if c.HistoryDays, err = strconv.Atoi(env("NAC_HISTORY_DAYS", "365")); err != nil || c.HistoryDays < 0 {
		return Config{}, errors.New("NAC_HISTORY_DAYS must be a number of days, 0 keeps the history forever")
	}
	c.SyslogURL = os.Getenv("NAC_SYSLOG_URL")
	if c.MetricsToken, err = secret("NAC_METRICS_TOKEN"); err != nil {
		return Config{}, err
	}
	if c.DatabaseURL, err = required("NAC_DATABASE_URL"); err != nil {
		return Config{}, err
	}
	if c.MasterKey, err = required("NAC_MASTER_KEY"); err != nil {
		return Config{}, err
	}
	if len(c.Names()) == 0 {
		return Config{}, errors.New("NAC_HOSTNAMES has no names")
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return Config{}, errors.New("set both NAC_CERT_FILE and NAC_KEY_FILE or neither")
	}
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		return Config{}, fmt.Errorf("NAC_LISTEN_ADDR: %w", err)
	}
	if _, _, err := net.SplitHostPort(c.NodeAddr); err != nil {
		return Config{}, fmt.Errorf("NAC_NODE_LISTEN_ADDR: %w", err)
	}
	if _, err := time.LoadLocation(c.Timezone); err != nil {
		return Config{}, fmt.Errorf("NAC_TIMEZONE: %w", err)
	}
	return c, nil
}

// Names возвращает Hostnames списком.
func (c Config) Names() []string {
	return strings.FieldsFunc(c.Hostnames, func(r rune) bool { return r == ',' || r == ' ' })
}

type NodeConfig struct{ ServerURL, Token string }

// LoadNode читает настройки узла RADIUS.
func LoadNode() (NodeConfig, error) {
	token, err := required("NAC_NODE_TOKEN")
	if err != nil {
		return NodeConfig{}, err
	}
	url := os.Getenv("NAC_SERVER_URL")
	if url == "" {
		return NodeConfig{}, errors.New("NAC_SERVER_URL is not set")
	}
	return NodeConfig{url, token}, nil
}

// LocalURL возвращает адрес этого же сервера для проверки изнутри контейнера.
func LocalURL(path string) (string, error) {
	host, port, err := net.SplitHostPort(listenAddr())
	if err != nil {
		return "", fmt.Errorf("NAC_LISTEN_ADDR: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	return "https://" + net.JoinHostPort(host, port) + path, nil
}

func listenAddr() string { return env("NAC_LISTEN_ADDR", ":8080") }

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func required(name string) (string, error) {
	v, err := secret(name)
	if err == nil && v == "" {
		err = fmt.Errorf("%s is not set", name)
	}
	return v, err
}

func secret(name string) (string, error) {
	value, path := os.Getenv(name), os.Getenv(name+"_FILE")
	switch {
	case value != "" && path != "":
		return "", fmt.Errorf("set either %s or %s_FILE, not both", name, name)
	case path == "":
		return value, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s_FILE: %w", name, err)
	}
	return strings.TrimSpace(string(b)), nil
}
