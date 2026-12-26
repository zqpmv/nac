// Package dynauth просит коммутатор отключить устройство или перезапустить его порт (RFC 5176).
package dynauth

import (
	"bytes"
	"context"
	"crypto/md5" // так устроена подпись RADIUS
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	Port = 3799

	KindDisconnect = "disconnect" // завершить сеанс, коммутатор сразу спросит о доступе снова
	KindBounce     = "bounce"     // выключить и включить порт, чтобы устройство заново получило IP-адрес

	ResultOK      = "ok"
	ResultTimeout = "timeout"
	ResultRefused = "refused" // к нему добавляется код Error-Cause
	ResultError   = "error"

	codeDisconnect = 40
	codeCoA        = 43

	attrCallingStation = 31
	attrVendor         = 26
	attrErrorCause     = 101

	vendorHuawei      = 2011
	huaweiExtSpecific = 238

	attempts = 3
	wait     = 2 * time.Second
)

// Send отправляет запрос и возвращает результат для журнала. mac состоит из 12 символов без разделителей.
//
// Сеанс указан только MAC-адресом: коммутаторы Huawei молча пропускают запрос, в котором Acct-Session-Id устарел.
func Send(ctx context.Context, to netip.AddrPort, secret, kind, mac string) string {
	request, err := encode(kind, mac, secret)
	if err != nil {
		return ResultError
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		return ResultError
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	buf := make([]byte, 4096)
	for range attempts {
		// Ошибка здесь бывает из-за ICMP на прошлую попытку, ответа тогда просто не будет.
		conn.Write(request)
		conn.SetReadDeadline(time.Now().Add(wait))
		for {
			n, err := conn.Read(buf)
			if ctx.Err() != nil {
				return ResultError
			}
			if err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					time.Sleep(wait / 4) // порт закрыт: коммутатор мог ещё не запустить службу
				}
				break
			}
			if result, ok := decode(buf[:n], request, secret); ok {
				return result
			}
		}
	}
	return ResultTimeout
}

func attr(t byte, value []byte) []byte { return append([]byte{t, byte(len(value) + 2)}, value...) }

func encode(kind, mac, secret string) ([]byte, error) {
	if len(mac) != 12 {
		return nil, errors.New("bad MAC address")
	}
	mac = strings.ToUpper(mac)
	station := mac[:2]
	for i := 2; i < 12; i += 2 {
		station += "-" + mac[i:i+2]
	}
	code, attrs := byte(codeDisconnect), attr(attrCallingStation, []byte(station))
	switch kind {
	case KindDisconnect:
	case KindBounce:
		code = codeCoA
		vsa := binary.BigEndian.AppendUint32(nil, vendorHuawei)
		attrs = append(attrs, attr(attrVendor, append(vsa, attr(huaweiExtSpecific, []byte("user-command=2"))...))...)
	default:
		return nil, fmt.Errorf("unknown request %q", kind)
	}
	var id [1]byte
	rand.Read(id[:])
	p := binary.BigEndian.AppendUint16([]byte{code, id[0]}, uint16(20+len(attrs)))
	p = append(append(p, make([]byte, 16)...), attrs...)
	sum := md5.Sum(append(bytes.Clone(p), secret...))
	copy(p[4:], sum[:])
	return p, nil
}

// decode проверяет подпись ответа. Чужие и повреждённые пакеты пропускает.
func decode(p, request []byte, secret string) (string, bool) {
	if len(p) < 20 || p[1] != request[1] || int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		return "", false
	}
	signed := append(bytes.Clone(p), secret...)
	copy(signed[4:20], request[4:20])
	if sum := md5.Sum(signed); !bytes.Equal(sum[:], p[4:20]) {
		return "", false
	}
	switch p[0] {
	case request[0] + 1:
		return ResultOK, true
	case request[0] + 2:
		for a := p[20:]; len(a) >= 2 && a[1] >= 2 && int(a[1]) <= len(a); a = a[a[1]:] {
			if a[0] == attrErrorCause && a[1] == 6 {
				return fmt.Sprintf("%s %d", ResultRefused, binary.BigEndian.Uint32(a[2:])), true
			}
		}
		return ResultRefused, true
	}
	return "", false
}
