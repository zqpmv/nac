// Command load измеряет скорость узла RADIUS и панели. Запускать через test/load.sh.
//
//	load mab  <адрес:порт> <ключ RADIUS> <запросов> <одновременно>   вход по MAC, адреса 02bb00000001 и дальше
//	load acct <адрес:порт> <ключ RADIUS> <запросов> <одновременно>   начало сеанса для тех же адресов
//	load pages <https://адрес> <сеанс> <путь>...                     время ответа страниц панели
package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Коммутатор обычно ждёт ответа 5 секунд.
const timeout = 5 * time.Second

func main() {
	log.SetFlags(0)
	args := os.Args[1:]
	switch {
	case len(args) == 5 && (args[0] == "mab" || args[0] == "acct"):
		count, err1 := strconv.Atoi(args[3])
		workers, err2 := strconv.Atoi(args[4])
		if err := errors.Join(err1, err2); err != nil {
			log.Fatal(err)
		}
		if err := radius(args[0] == "acct", args[1], []byte(args[2]), count, workers); err != nil {
			log.Fatal(err)
		}
	case len(args) >= 4 && args[0] == "pages":
		if err := pages(args[1], args[2], args[3:]); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("usage: load mab|acct <address:port> <secret> <requests> <parallel> | load pages <url> <session> <path>...")
	}
}

func attribute(kind byte, value string) []byte {
	return append([]byte{kind, byte(len(value) + 2)}, value...)
}

func number(kind byte, v uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{kind, 6}, v)
}

// packet собирает запрос по RFC 2865, 2866 и 2869.
func packet(accounting bool, secret []byte, n int, id byte) []byte {
	mac := fmt.Sprintf("02bb%08x", n)
	code := byte(1)
	if accounting {
		code = 4
	}
	p := append([]byte{code, id, 0, 0}, make([]byte, 16)...)
	p = append(p, attribute(1, mac)...)  // User-Name
	p = append(p, attribute(31, mac)...) // Calling-Station-Id
	p = append(p, attribute(87, fmt.Sprintf("GigabitEthernet0/0/%d", n%48+1))...)
	if accounting {
		p = append(p, number(40, 1)...) // Acct-Status-Type: Start
		p = append(p, attribute(44, "load-"+mac)...)
		p = append(p, attribute(8, string([]byte{10, byte(n >> 16), byte(n >> 8), byte(n)}))...)
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		sum := md5.Sum(append(slices.Clone(p), secret...))
		copy(p[4:], sum[:])
		return p
	}
	rand.Read(p[4:20])
	hidden := md5.Sum(append(slices.Clone(secret), p[4:20]...))
	for i := range mac {
		hidden[i] ^= mac[i]
	}
	p = append(p, attribute(2, string(hidden[:]))...)
	p = append(p, number(6, 10)...) // Service-Type: Call-Check
	p = append(p, attribute(80, string(make([]byte, 16)))...)
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	h := hmac.New(md5.New, secret)
	h.Write(p)
	copy(p[len(p)-16:], h.Sum(nil))
	return p
}

func radius(accounting bool, address string, secret []byte, count, workers int) error {
	var next, accepted, rejected, lost atomic.Int64
	times := make([][]time.Duration, workers)
	failures := make(chan error, workers)
	var wg sync.WaitGroup
	start := time.Now()
	for w := range workers {
		wg.Go(func() {
			// Свой порт у каждого потока, поэтому номер запроса всегда один из 256 свободных.
			conn, err := net.Dial("udp", address)
			if err != nil {
				failures <- err
				return
			}
			defer conn.Close()
			answer := make([]byte, 4096)
			for id := byte(0); ; id++ {
				n := int(next.Add(1))
				if n > count {
					return
				}
				sent := time.Now()
				if _, err := conn.Write(packet(accounting, secret, n, id)); err != nil {
					failures <- err
					return
				}
				conn.SetReadDeadline(sent.Add(timeout))
				for {
					size, err := conn.Read(answer)
					if err != nil {
						if lost.Add(1) >= int64(workers) && accepted.Load()+rejected.Load() == 0 {
							failures <- errors.New("no answers")
							return
						}
						break
					}
					if size < 20 || answer[1] != id {
						continue // опоздавший ответ на прошлый запрос
					}
					times[w] = append(times[w], time.Since(sent))
					if answer[0] == 3 {
						rejected.Add(1)
					} else {
						accepted.Add(1)
					}
					break
				}
			}
		})
	}
	wg.Wait()
	select {
	case err := <-failures:
		return err
	default:
	}
	took := time.Since(start)
	all := slices.Concat(times...)
	if len(all) == 0 {
		return errors.New("no answers")
	}
	slices.Sort(all)
	fmt.Printf("%d requests in %.1f s: %.0f per second, accepted %d, rejected %d, lost %d, median %s, 99%% %s, max %s\n",
		count, took.Seconds(), float64(len(all))/took.Seconds(), accepted.Load(), rejected.Load(), lost.Load(),
		round(all[len(all)/2]), round(all[len(all)*99/100]), round(all[len(all)-1]))
	return nil
}

func round(d time.Duration) time.Duration { return d.Round(100 * time.Microsecond) }

// pages открывает каждую страницу пять раз.
func pages(base, session string, paths []string) error {
	// Стенд временный, его сертификат проверять не по чему.
	client := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, path := range paths {
		var times []time.Duration
		var size int64
		for range 5 {
			req, err := http.NewRequest(http.MethodGet, base+path, nil)
			if err != nil {
				return err
			}
			req.AddCookie(&http.Cookie{Name: "__Host-nac", Value: session})
			start := time.Now()
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			size, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if err != nil {
				return err
			}
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("%s: %s", path, resp.Status)
			}
			times = append(times, time.Since(start))
		}
		slices.Sort(times)
		fmt.Printf("%-40s median %8s  max %8s  %4d KB\n", path, round(times[2]), round(times[4]), size/1024)
	}
	return nil
}
