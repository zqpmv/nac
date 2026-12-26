// Package config читает настройки сервера из переменных окружения.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

type Config struct {
	DatabaseURL string
	ListenAddr  string
}

// Load читает настройки. Секреты можно передать файлом: NAC_DATABASE_URL_FILE.
func Load() (Config, error) {
	url, err := secret("NAC_DATABASE_URL")
	if err != nil {
		return Config{}, err
	}
	if url == "" {
		return Config{}, errors.New("NAC_DATABASE_URL is not set")
	}
	addr := listenAddr()
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return Config{}, fmt.Errorf("NAC_LISTEN_ADDR: %w", err)
	}
	return Config{DatabaseURL: url, ListenAddr: addr}, nil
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
	return "http://" + net.JoinHostPort(host, port) + path, nil
}

func listenAddr() string {
	if v := os.Getenv("NAC_LISTEN_ADDR"); v != "" {
		return v
	}
	return ":8080"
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
