package node

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/store"
)

// agentAddr слушает только FreeRADIUS из того же контейнера.
const agentAddr = "127.0.0.1:8081"

// api отвечает на вопросы FreeRADIUS.
type api struct {
	engine  atomic.Pointer[access.Engine]
	alive   atomic.Bool // radiusd работает
	record  func(store.Record)
	decided func(access.Request, access.Decision, time.Time)
}

func (a *api) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /authorize", a.authorize)
	mux.HandleFunc("POST /rejected", a.rejected)
	mux.HandleFunc("POST /accounting", a.accounting)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !a.alive.Load() {
			http.Error(w, "radiusd is not running", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	return mux
}

// ProbeUser это имя, под которым коммутатор проверяет, ожил ли RADIUS. Ему хватает любого ответа,
// поэтому узел всегда отказывает и не пишет такие проверки в историю.
const ProbeUser = "nac-probe"

// attrs разбирает JSON модуля rlm_rest.
type attrs map[string]struct {
	Value []any `json:"value"`
}

func (a attrs) get(names ...string) string {
	for _, n := range names {
		if v := a[n].Value; len(v) > 0 {
			return fmt.Sprint(v[0])
		}
	}
	return ""
}

// port возвращает имя порта. Huawei по умолчанию пишет slot=0;subslot=0;port=1;vlanid=10;interfaceName=GigabitEthernet0/0/1:
// номер VLAN меняется при каждом входе, поэтому для политик и истории нужно только имя.
func (a attrs) port() string {
	port := a.get("NAS-Port-Id", "NAS-Port")
	for part := range strings.SplitSeq(port, ";") {
		if k, v, ok := strings.Cut(part, "="); ok && strings.EqualFold(strings.TrimSpace(k), "interfaceName") && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return port
}

// number читает целое число, для отсутствующего и неверного возвращает ноль.
func (a attrs) number(name string) int64 {
	n, _ := strconv.ParseInt(a.get(name), 10, 64)
	return n
}

func parse(w http.ResponseWriter, r *http.Request) (attrs, netip.Addr, bool) {
	var at attrs
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.UseNumber()
	err := dec.Decode(&at)
	var sw netip.Addr
	if err == nil {
		sw, err = netip.ParseAddr(r.Header.Get("X-Switch"))
	}
	if err != nil {
		slog.Error("request from radiusd is malformed", "err", err)
		http.Error(w, "bad request", http.StatusBadRequest)
		return nil, sw, false
	}
	return at, sw.Unmap(), true
}

func parseAccess(w http.ResponseWriter, r *http.Request) (access.Request, bool) {
	at, sw, ok := parse(w, r)
	return access.Request{
		Switch: sw, Port: at.port(),
		UserName: at.get("User-Name"), CallingMAC: at.get("Calling-Station-Id"),
		CertName: at.get("TLS-Client-Cert-Common-Name"), CertSerial: at.get("TLS-Client-Cert-Serial"),
	}, ok
}

func (a *api) authorize(w http.ResponseWriter, r *http.Request) {
	req, ok := parseAccess(w, r)
	if !ok {
		return
	}
	if req.UserName == ProbeUser {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	now := time.Now()
	var d access.Decision
	for {
		engine := a.engine.Load()
		d = engine.Decide(req, now)
		a.decided(req, d, now)
		// Настройки могли смениться посреди проверки, тогда поиск изменившихся решений её не заметил.
		if a.engine.Load() == engine {
			break
		}
	}
	a.save(req, d)
	if !d.Accept {
		w.WriteHeader(http.StatusUnauthorized) // rlm_rest превращает 401 в reject
		return
	}
	set := func(v string) map[string]any { return map[string]any{"op": ":=", "value": v} }
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"reply:Tunnel-Type":             set("VLAN"),
		"reply:Tunnel-Medium-Type":      set("IEEE-802"),
		"reply:Tunnel-Private-Group-Id": set(strconv.Itoa(d.VLAN)),
		"reply:Session-Timeout":         set(strconv.Itoa(int(d.Recheck.Seconds()))),
		"reply:Termination-Action":      set("RADIUS-Request"),
		"reply:Acct-Interim-Interval":   set("600"),
	})
}

func (a *api) rejected(w http.ResponseWriter, r *http.Request) {
	req, ok := parseAccess(w, r)
	if !ok {
		return
	}
	a.save(req, access.Decision{Method: access.MethodCertificate, Identity: req.UserName, Reason: access.ReasonCertificateFailed})
	w.WriteHeader(http.StatusNoContent)
}

func (a *api) save(r access.Request, d access.Decision) {
	e := store.Event{
		ID: newUUID(), At: time.Now(), Accepted: d.Accept, Observed: d.Observed, Method: d.Method, Identity: d.Identity,
		MAC: r.CallingMAC, DeviceID: d.DeviceID, PolicyID: d.PolicyID, Switch: r.Switch, Port: r.Port, VLAN: d.VLAN, Reason: d.Reason,
	}
	slog.Info("access", "accepted", e.Accepted, "observed", e.Observed, "method", e.Method, "identity", e.Identity,
		"mac", e.MAC, "switch", e.Switch, "port", e.Port, "vlan", e.VLAN, "reason", e.Reason)
	a.record(store.Record{Event: &e})
}

// FreeRADIUS присылает имя значения, а если его нет в словаре, число.
var accountingStatus = map[string]string{
	"Start": store.StatusStart, "1": store.StatusStart, "Stop": store.StatusStop, "2": store.StatusStop,
	"Interim-Update": store.StatusUpdate, "3": store.StatusUpdate,
	"Accounting-On": store.StatusReset, "7": store.StatusReset, "Accounting-Off": store.StatusReset, "8": store.StatusReset,
}

func (a *api) accounting(w http.ResponseWriter, r *http.Request) {
	at, sw, ok := parse(w, r)
	if !ok {
		return
	}
	u := store.SessionUpdate{
		At: time.Now().Add(-time.Duration(at.number("Acct-Delay-Time")) * time.Second), Status: accountingStatus[at.get("Acct-Status-Type")],
		Switch: sw, ID: at.get("Acct-Session-Id"), MAC: at.get("Calling-Station-Id"), Identity: at.get("User-Name"),
		Port: at.port(), IP: at.get("Framed-IP-Address"), Seconds: at.number("Acct-Session-Time"),
		BytesIn:  at.number("Acct-Input-Gigawords")<<32 + at.number("Acct-Input-Octets"),
		BytesOut: at.number("Acct-Output-Gigawords")<<32 + at.number("Acct-Output-Octets"),
		Cause:    at.get("Acct-Terminate-Cause"),
	}
	if u.Status != "" && (u.ID != "" || u.Status == store.StatusReset) {
		a.record(store.Record{Session: &u})
	}
	w.WriteHeader(http.StatusNoContent)
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
