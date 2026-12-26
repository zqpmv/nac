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
	"sync/atomic"
	"time"

	"github.com/zqpmv/nac/internal/access"
	"github.com/zqpmv/nac/internal/store"
)

// agentAddr слушает только FreeRADIUS из того же контейнера.
const agentAddr = "127.0.0.1:8081"

// api отвечает на вопросы FreeRADIUS.
type api struct {
	engine atomic.Pointer[access.Engine]
	alive  atomic.Bool // radiusd работает
	record func(store.Event)
}

func (a *api) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /authorize", a.authorize)
	mux.HandleFunc("POST /rejected", a.rejected)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		if !a.alive.Load() {
			http.Error(w, "radiusd is not running", http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok\n")
	})
	return mux
}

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

func parse(w http.ResponseWriter, r *http.Request) (access.Request, bool) {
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
		return access.Request{}, false
	}
	return access.Request{
		Switch: sw.Unmap(), Port: at.get("NAS-Port-Id", "NAS-Port"),
		UserName: at.get("User-Name"), CallingMAC: at.get("Calling-Station-Id"),
		CertName: at.get("TLS-Client-Cert-Common-Name"), CertSerial: at.get("TLS-Client-Cert-Serial"),
	}, true
}

func (a *api) authorize(w http.ResponseWriter, r *http.Request) {
	req, ok := parse(w, r)
	if !ok {
		return
	}
	d := a.engine.Load().Decide(req, time.Now())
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
	})
}

func (a *api) rejected(w http.ResponseWriter, r *http.Request) {
	req, ok := parse(w, r)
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
	a.record(e)
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
