package background

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/zqpmv/nac/internal/store"
)

// syslog отправляет журналы в формате RFC 5424.
type syslog struct {
	network, addr, host string
	conn                net.Conn
}

func newSyslog(raw string) (*syslog, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Port() == "" || u.Scheme != "udp" && u.Scheme != "tcp" && u.Scheme != "tls" {
		return nil, fmt.Errorf("NAC_SYSLOG_URL must look like udp://host:514, tcp://host:601 or tls://host:6514")
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "-"
	}
	return &syslog{network: u.Scheme, addr: u.Host, host: host}, nil
}

func (s *syslog) close() {
	if s.conn != nil {
		s.conn.Close()
		s.conn = nil
	}
}

func (s *syslog) forward(ctx context.Context, st *store.Store) error {
	for table, id := range map[string]string{"auth_events": "access", "audit_log": "audit"} {
		for {
			sent := 0
			err := st.ForwardLog(ctx, table, func(list []store.LogRecord) error {
				sent = len(list)
				return s.send(ctx, id, list)
			})
			if err != nil {
				return err
			}
			if sent == 0 {
				break
			}
		}
	}
	return nil
}

func (s *syslog) send(ctx context.Context, id string, list []store.LogRecord) (err error) {
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	if s.conn == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		if s.network == "tls" {
			s.conn, err = (&tls.Dialer{NetDialer: dialer}).DialContext(ctx, "tcp", s.addr)
		} else {
			s.conn, err = dialer.DialContext(ctx, s.network, s.addr)
		}
		if err != nil {
			s.conn = nil // у *tls.Conn в интерфейсе бывает типизированный nil
			return err
		}
	}
	for _, r := range list {
		severity := 6 // information
		if r.Warning {
			severity = 4
		}
		const facility = 16 // local0
		msg := fmt.Sprintf("<%d>1 %s %s nac - %s - %s", facility*8+severity, r.At.UTC().Format("2006-01-02T15:04:05.000000Z"), s.host, id, r.Body)
		if s.network != "udp" {
			msg = fmt.Sprintf("%d %s", len(msg), msg) // RFC 6587: сначала длина
		}
		s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := s.conn.Write([]byte(msg)); err != nil {
			return err
		}
	}
	return nil
}
