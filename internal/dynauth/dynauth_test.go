package dynauth

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"net"
	"testing"
)

// fakeSwitch отвечает на запросы так, как велит answer.
func fakeSwitch(t *testing.T, secret string, answer func(request []byte) (code byte, attrs []byte)) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := bytes.Clone(buf[:n])
			unsigned := bytes.Clone(req)
			clear(unsigned[4:20])
			if sum := md5.Sum(append(unsigned, secret...)); !bytes.Equal(sum[:], req[4:20]) {
				continue // настоящий коммутатор тоже молчит
			}
			code, attrs := answer(req)
			resp := binary.BigEndian.AppendUint16([]byte{code, req[1]}, uint16(20+len(attrs)))
			resp = append(append(resp, req[4:20]...), attrs...)
			sum := md5.Sum(append(bytes.Clone(resp), secret...))
			copy(resp[4:], sum[:])
			conn.WriteToUDP([]byte("junk"), from)
			conn.WriteToUDP(resp, from)
		}
	}()
	return conn
}

func TestSend(t *testing.T) {
	const secret = "0123456789abcdef"
	requests := make(chan []byte, 1)
	sw := fakeSwitch(t, secret, func(r []byte) (byte, []byte) {
		requests <- r
		if r[0] == codeCoA {
			return codeCoA + 2, []byte{attrErrorCause, 6, 0, 0, 1, 0xf7}
		}
		return codeDisconnect + 1, nil
	})
	to := sw.LocalAddr().(*net.UDPAddr).AddrPort()
	if r := Send(context.Background(), to, secret, KindDisconnect, "00e0fc123456"); r != ResultOK {
		t.Errorf("disconnect: %s", r)
	}
	got := <-requests
	if want := append([]byte{31, 19}, "00-E0-FC-12-34-56"...); !bytes.Equal(got[20:], want) {
		t.Errorf("attributes: %q", got[20:])
	}
	if r := Send(context.Background(), to, secret, KindBounce, "00e0fc123456"); r != "refused 503" {
		t.Errorf("bounce: %s", r)
	}
	got = <-requests
	if want := append([]byte{26, 22, 0, 0, 7, 0xdb, 238, 16}, "user-command=2"...); !bytes.Equal(got[39:], want) {
		t.Errorf("attributes: %v", got[39:])
	}
	if testing.Short() {
		return
	}
	if r := Send(context.Background(), to, "another secret!!", KindDisconnect, "00e0fc123456"); r != ResultTimeout {
		t.Errorf("wrong secret: %s", r)
	}
}
