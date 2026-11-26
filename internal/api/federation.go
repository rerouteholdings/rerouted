package api

import (
	"context"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rerouteholdings/rerouted/internal/chain"
	"github.com/rerouteholdings/rerouted/internal/fed"
	"github.com/rerouteholdings/rerouted/internal/store"
	"github.com/rerouteholdings/rerouted/internal/wire"
)

// ---- finding identities, local or remote ----

// isLocal: the identity lives here. One that moved away is kept only as a tombstone
// (SPEC §6.6), and is remote like any other.
func (s *Server) isLocal(ctx context.Context, id string) bool {
	st, _, err := s.identity(ctx, id)
	return err == nil && st.Home == s.cfg.Name
}

// local is isLocal for callers that mustn't mistake a storage failure for "not here",
// such as delivery, which would drop the item.
func (s *Server) local(ctx context.Context, id string) (bool, error) {
	st, _, err := s.identity(ctx, id)
	if err == nil {
		return st.Home == s.cfg.Name, nil
	}
	if _, serr := s.st.Chains().Entries(ctx, id, -1); serr != nil && !errors.Is(serr, store.ErrNotFound) {
		return false, serr
	}
	return false, nil // unknown here, or a chain that doesn't validate
}

// canonChainFor re-encodes chain entries received from elsewhere as JCS, under wire
// version v's rules, so stored copies compare byte for byte whatever formatting they
// arrived in (SPEC §4.3).
func canonChainFor(v int, in [][]byte) ([][]byte, error) {
	out := make([][]byte, len(in))
	for i, e := range in {
		c, err := wire.CanonicalSignedFor(v, e)
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

// decodeChain decodes and validates a wire version 1 chain. A chain that validated before
// isn't checked again: the state is remembered by a hash of the exact bytes (see
// validChains). decodeChainFor takes the wire version.
func decodeChain(raw [][]byte) (*chain.State, error) { return decodeChainFor(wire.V1, raw) }

func decodeChainFor(v int, raw [][]byte) (*chain.State, error) {
	sum := chainSum(raw)
	if st := validChains.get(sum); st != nil && st.V == v {
		return st, nil
	}
	st, err := validateChain(v, raw)
	if err == nil {
		validChains.put(sum, st)
	}
	return st, err
}

func validateChain(v int, raw [][]byte) (*chain.State, error) {
	entries := make([]wire.Signed, len(raw))
	for i, b := range raw {
		var err error
		if entries[i], err = wire.DecodeSignedFor(v, b); err != nil {
			return nil, err
		}
	}
	return chain.ValidateFor(v, entries)
}

// lookup finds any identity's chain: local, cached from another server, or fetched
// from homeHint if neither (SPEC §6.5). The returned home is where the chain says it lives.
func (s *Server) lookup(ctx context.Context, id, homeHint string) (*chain.State, [][]byte, error) {
	tomb, tombRaw, err := s.identity(ctx, id)
	if err == nil && tomb.Home == s.cfg.Name {
		return tomb, tombRaw, nil
	}
	// A tombstone: the identity moved away (SPEC §6.6), so its chain here stops at the move.
	// Its new home has the current one, with every entry since: answer from our copy of that,
	// or fetch it, and fall back to the tombstone only when neither works. Answering our own
	// clients with the tombstone left them judging a group against history months old.
	// (Other servers asking us with identity/fetch still get the tombstone, as §6.6 says.)
	tombstone := err == nil
	if tombstone && (homeHint == "" || homeHint == s.cfg.Name) {
		homeHint = tomb.Home
	}
	if home, raw, err := s.st.Remote().Get(ctx, id); err == nil && (homeHint == "" || homeHint == home) {
		if st, err := s.decodeChain(raw); err == nil {
			return st, raw, nil
		}
	}
	if homeHint == "" || homeHint == s.cfg.Name || s.fed == nil {
		if tombstone {
			return tomb, tombRaw, nil
		}
		return nil, nil, store.ErrNotFound
	}
	st, raw, err := s.fetchRemote(ctx, id, homeHint, true)
	if err != nil && tombstone {
		return tomb, tombRaw, nil
	}
	return st, raw, err
}

// lookupCached is lookup without asking another server, for requests without a session: a
// local chain, our copy of a remote one (a mover's current one before their tombstone), or
// the tombstone.
func (s *Server) lookupCached(ctx context.Context, id string) ([][]byte, error) {
	tomb, tombRaw, err := s.identity(ctx, id)
	if err == nil && tomb.Home == s.cfg.Name {
		return tombRaw, nil
	}
	if _, raw, rerr := s.st.Remote().Get(ctx, id); rerr == nil {
		if _, derr := s.decodeChain(raw); derr == nil {
			return raw, nil
		}
	}
	if err == nil {
		return tombRaw, nil
	}
	return nil, store.ErrNotFound
}

// tombstoneHome is where an identity we keep a tombstone for moved to, or "".
func (s *Server) tombstoneHome(ctx context.Context, id string) string {
	if st, _, err := s.identity(ctx, id); err == nil && st.Home != s.cfg.Name {
		return st.Home
	}
	return ""
}

// fetchRemote asks a server for a chain, follows one move (set-home), and caches it.
func (s *Server) fetchRemote(ctx context.Context, id, home string, follow bool) (*chain.State, [][]byte, error) {
	raw, err := s.fetchChainRaw(ctx, home, id)
	if err != nil {
		return nil, nil, err
	}
	st, err := s.decodeChain(raw)
	if err != nil {
		return nil, nil, err
	}
	if st.ID != id {
		return nil, nil, errors.New("fetched chain is for a different identity")
	}
	if st.Home != home && follow && st.Home != s.cfg.Name {
		// The chain says it moved (SPEC §5.3): the new home may have more.
		if st2, raw2, err := s.fetchRemote(ctx, id, st.Home, false); err == nil {
			return st2, raw2, nil
		}
	}
	// What we fetch must extend the cache or be a valid recovery fork, and new
	// device-signed entries need the home before them to vouch for them (SPEC §6.5).
	st, raw, _, err = s.acceptChain(ctx, id, raw, home)
	return st, raw, err
}

// ---- outbox (SPEC §10.5) ----

const outboxExpiry = 72 * 3600

func (s *Server) enqueue(ctx context.Context, dest, path string, body any) error {
	b, err := wire.Marshal(body)
	if err != nil {
		return err
	}
	if err := s.st.Outbox().Enqueue(ctx, dest, path, b, now()); err != nil {
		return err
	}
	// Try it now, without waiting for the next round. The outbox is the retry path.
	if base := s.out.running(); base != nil {
		s.wake(base, dest)
	}
	return nil
}

// RunOutbox delivers queued S2S requests until ctx ends: each destination has its own
// worker, so a slow or unreachable server holds up only what's queued for it.
//
// On the version 1 Server, it also runs its version 2 sibling's outbox: each sends only
// its own version's requests.
func (s *Server) RunOutbox(ctx context.Context) {
	if s.v2 != nil {
		go s.v2.RunOutbox(ctx)
	}
	s.out.mu.Lock()
	s.out.base = ctx
	s.out.mu.Unlock()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		s.outboxRound(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// outboxWorkers bounds how many destinations are sent to at once.
const outboxWorkers = 32

// outboxQueues tracks the per-destination workers. A destination has at most one
// worker, which sends its due requests in the order they were queued.
type outboxQueues struct {
	mu   sync.Mutex
	base context.Context // RunOutbox's context, nil until it starts
	dest map[string]*destWorker
	sem  chan struct{}
}

type destWorker struct {
	again bool          // more may be due: go round once more before stopping
	idle  chan struct{} // closed when the worker stops
}

func newOutboxQueues() outboxQueues {
	return outboxQueues{dest: map[string]*destWorker{}, sem: make(chan struct{}, outboxWorkers)}
}

func (q *outboxQueues) running() context.Context {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.base
}

// wake makes sure dest's worker runs, starting one if there's none, and returns a
// channel closed once it has sent everything due and stopped.
func (s *Server) wake(ctx context.Context, dest string) <-chan struct{} {
	q := &s.out
	q.mu.Lock()
	defer q.mu.Unlock()
	if w := q.dest[dest]; w != nil {
		w.again = true
		return w.idle
	}
	w := &destWorker{idle: make(chan struct{})}
	q.dest[dest] = w
	go s.runDest(ctx, dest, w)
	return w.idle
}

func (s *Server) runDest(ctx context.Context, dest string, w *destWorker) {
	q := &s.out
	for {
		select {
		case q.sem <- struct{}{}:
			s.sendDue(ctx, dest)
			<-q.sem
		case <-ctx.Done():
		}
		q.mu.Lock()
		if !w.again || ctx.Err() != nil {
			delete(q.dest, dest)
			close(w.idle)
			q.mu.Unlock()
			return
		}
		w.again = false
		q.mu.Unlock()
	}
}

// outboxRound wakes the worker of every destination with requests due.
func (s *Server) outboxRound(ctx context.Context) []<-chan struct{} {
	dests, err := s.st.Outbox().Dests(ctx, now())
	if err != nil {
		return nil
	}
	idle := make([]<-chan struct{}, len(dests))
	for i, d := range dests {
		idle[i] = s.wake(ctx, d)
	}
	return idle
}

// flushOutbox sends everything due and waits until it's done.
func (s *Server) flushOutbox(ctx context.Context) {
	for _, c := range s.outboxRound(ctx) {
		<-c
	}
}

// backoff is the retry schedule for one destination server (SPEC §10.5): every
// delivery queued for a failing server waits on the same schedule.
type backoff struct {
	attempts int
	until    int64
}

type destBackoff struct {
	mu sync.Mutex
	m  map[string]*backoff
}

// waiting returns when dest may next be tried, or 0 if now.
func (d *destBackoff) waiting(dest string, t int64) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if b := d.m[dest]; b != nil && b.until > t {
		return b.until
	}
	return 0
}

// fail records a failure and returns when to try again: min(10 s × 2^(n−1), 1 h),
// times a random factor in [0.75, 1.25], but never sooner than the server's own hint.
func (d *destBackoff) fail(dest string, t, hint int64) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.m[dest]
	if b == nil {
		b = &backoff{}
		d.m[dest] = b
	}
	b.attempts++
	wait := min(int64(10)<<min(b.attempts-1, 9), 3600)
	wait = (wait*int64(750+mrand.IntN(501)) + 999) / 1000 // round up: never below 0.75 × the step
	if hint > wait {
		wait = min(hint, 6*3600)
	}
	b.until = t + wait
	return b.until
}

// ok resets dest's schedule: it answered.
func (d *destBackoff) ok(dest string) {
	d.mu.Lock()
	delete(d.m, dest)
	d.mu.Unlock()
}

// sendDue sends dest's due requests, oldest first. Only dest's worker calls it.
func (s *Server) sendDue(ctx context.Context, dest string) {
	const batch = 50
	for range 20 { // a bound, in case storage keeps failing to mark items done
		items, err := s.st.Outbox().DueTo(ctx, dest, now(), batch)
		if err != nil {
			return
		}
		for _, it := range items {
			s.sendItem(ctx, it)
		}
		if len(items) < batch || ctx.Err() != nil {
			return
		}
	}
}

func (s *Server) sendItem(ctx context.Context, it store.OutboxItem) {
	t := now()
	if t-it.Created > outboxExpiry {
		s.log.Warn("s2s gave up after 72 hours", "dest", it.Dest, "path", it.Path)
		s.logged("marking an outbox item done", s.st.Outbox().Done(ctx, it.ID))
		s.deliveryFailed(ctx, it, "expired", nil)
		return
	}
	if until := s.retry.waiting(it.Dest, t); until != 0 {
		s.logged("rescheduling an outbox item", s.st.Outbox().Retry(ctx, it.ID, until)) // its server is backing off: wait in line
		return
	}
	_, err := s.fed.Call(ctx, it.Dest, it.Path, it.Body)
	var st *fed.ErrStatus
	isStatus := errors.As(err, &st)
	switch {
	case err == nil:
		s.retry.ok(it.Dest)
		s.logged("marking an outbox item done", s.st.Outbox().Done(ctx, it.ID))
	case isStatus && st.Status/100 == 4 && !retryable(st.Status):
		// A refusal: the server is up, but won't take this one. Don't retry.
		s.retry.ok(it.Dest)
		s.sendFailures.Add(1)
		s.log.Warn("s2s refused", "dest", it.Dest, "path", it.Path, "err", err)
		s.logged("marking an outbox item done", s.st.Outbox().Done(ctx, it.ID))
		s.deliveryFailed(ctx, it, st.Code, st.IDs)
	case ctx.Err() != nil:
		// Shutting down: the item stays due, for the next start.
	default:
		s.sendFailures.Add(1)
		var hint int64
		if isStatus {
			hint = st.RetryAfter
		}
		s.logged("rescheduling an outbox item", s.st.Outbox().Retry(ctx, it.ID, s.retry.fail(it.Dest, t, hint)))
	}
}

// deliveryFailed tells the sender's devices about deliveries that will never arrive
// (stream event delivery-failed, SPEC §10.5).
// ids, if given, narrows it to the deliveries the refusal named.
func (s *Server) deliveryFailed(ctx context.Context, it store.OutboxItem, reason string, ids []wire.Bytes) {
	if it.Path != "deliver" {
		return
	}
	var body struct {
		Deliveries []delivery `json:"deliveries"`
	}
	if wire.Unmarshal(it.Body, &body) != nil {
		return
	}
	for _, d := range body.Deliveries {
		if len(ids) > 0 && !containsBytes(plain(ids), d.ID) {
			continue
		}
		to := d.To
		if reason == wire.ErrCodeMigrated {
			to = s.whoMigrated(ctx, d.To, it.Dest)
		}
		if s.isLocal(ctx, d.From) {
			s.logged("telling a sender a delivery failed", s.notify(ctx, d.From, map[string]any{"t": "delivery-failed", "id": d.ID, "to": to, "reason": reason}))
		}
	}
}

// retryable reports whether a 4xx is temporary: 408 (timeout) and 429 (rate limited).
// Every other 4xx is a refusal (SPEC §10.5).
func retryable(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
}

// ---- S2S endpoints (spec/api/s2s-stage2.md) ----

// s2s wraps an S2S handler: verifies the signed request, then passes the sender and body.
func (s *Server) s2s(path string, h func(http.ResponseWriter, *http.Request, string, wire.Raw)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, wire.ErrCodeTooLarge, "")
			return
		}
		from, body, err := s.fed.Verify(r.Context(), raw, path)
		if err != nil {
			if e, ok := asSkew(err); ok {
				s.writeS2SClockSkew(w, e)
				return
			}
			if _, ok := errors.AsType[*fed.UnavailableError](err); ok {
				s.log.Warn("couldn't check an s2s request", "path", path, "err", err)
				writeError(w, http.StatusServiceUnavailable, wire.ErrCodeUnavailable, "")
				return
			}
			writeError(w, http.StatusUnauthorized, wire.ErrCodeBadSignature, err.Error())
			return
		}
		s.log.Info("s2s in", "from", from, "path", path)
		h(w, r, from, body)
	}
}

func (s *Server) s2sIdentityFetch(w http.ResponseWriter, r *http.Request, _ string, body wire.Raw) {
	var req struct {
		ID string `json:"id"`
	}
	if wire.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, wire.ErrCodeBadRequest, "")
		return
	}
	raw, err := s.st.Chains().Entries(r.Context(), req.ID, -1)
	cached := false
	if err != nil {
		// Not ours, but cached: answer with our copy, marked as such. It says where the
		// identity lives; the caller fetches it from there, and only that copy counts (SPEC
		// §6.5). A cached answer never vouches for a move. Group members on servers that
		// never met each other find each other this way.
		if _, c, cerr := s.st.Remote().Get(r.Context(), req.ID); cerr == nil {
			raw, err, cached = c, nil, true
		}
	}
	if err != nil {
		writeError(w, http.StatusNotFound, wire.ErrCodeNotFound, "")
		return
	}
	entries := make([]wire.Raw, len(raw))
	for i, e := range raw {
		entries[i] = e
	}
	res := map[string]any{"entries": entries, "head": len(raw) - 1}
	if cached {
		res["cached"] = true
	}
	writeBody(w, http.StatusOK, res)
}

// remoteUser checks that an identity really lives on the server that's speaking for it (SPEC §9.2):
// its current home. A move's grace window doesn't count here (see remoteSender).
func (s *Server) remoteUser(ctx context.Context, id, from string) bool {
	return s.speaksFor(ctx, id, from, false)
}

// remoteSender is remoteUser for deliveries: the home an identity moved away from may still
// deliver for it for 72 hours, since it may have had deliveries queued (SPEC §6.6).
func (s *Server) remoteSender(ctx context.Context, id, from string) bool {
	return s.speaksFor(ctx, id, from, true)
}

func (s *Server) speaksFor(ctx context.Context, id, from string, grace bool) bool {
	_, raw, err := s.lookup(ctx, id, from)
	if err == nil && !s.fromHome(raw, from, now(), grace) {
		// The cache may be stale: re-fetch from the sender once.
		_, raw, err = s.fetchRemote(ctx, id, from, false)
	}
	return err == nil && s.fromHome(raw, from, now(), grace)
}

func (s *Server) s2sKeyPackageClaim(w http.ResponseWriter, r *http.Request, from string, body wire.Raw) {
	var req struct {
		ID       string       `json:"id"`
		Claimant string       `json:"claimant"`
		Group    wire.Bytes   `json:"group,omitempty"`
		Devices  []wire.Bytes `json:"devices,omitempty"`
	}
	if wire.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, wire.ErrCodeBadRequest, "")
		return
	}
	if !s.remoteUser(r.Context(), req.Claimant, from) {
		writeError(w, http.StatusForbidden, wire.ErrCodeNotAllowed, "claimant doesn't live on the calling server")
		return
	}
	s.claimFor(w, r, req.ID, req.Claimant, from, req.Group, plain(req.Devices))
}

func (s *Server) s2sContactRequest(w http.ResponseWriter, r *http.Request, from string, body wire.Raw) {
	var req struct {
		Request wire.Raw   `json:"request"`
		Chain   []wire.Raw `json:"chain"`
	}
	if wire.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, wire.ErrCodeBadRequest, "")
		return
	}
	raw := make([][]byte, len(req.Chain))
	for i, e := range req.Chain {
		raw[i] = e
	}
	// The requester's chain goes into the cache under the usual rules (SPEC §6.5), and the
	// request has to come from the requester's home.
	ids, err := s.decodeChain(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, wire.ErrCodeInvalidChain, err.Error())
		return
	}
	st, accepted, _, err := s.acceptChain(r.Context(), ids.ID, raw, from)
	if errors.Is(err, errStorage) {
		s.unavailableRead(w, "caching a requester's chain", err)
		return
	}
	if err != nil || !s.fromHome(accepted, from, now(), false) {
		writeError(w, http.StatusBadRequest, wire.ErrCodeInvalidChain, "requester's chain must name the calling server")
		return
	}
	sig, err := s.decodeSigned(req.Request)
	if err != nil {
		writeError(w, http.StatusBadRequest, wire.ErrCodeBadRequest, "")
		return
	}
	key, err := s.signer(sig, "contact-request")
	if err != nil || !s.deviceSigned(st, sig, "contact-request", key) {
		writeError(w, http.StatusBadRequest, wire.ErrCodeBadSignature, "")
		return
	}
	var cr contactRequestBody
	if sig.OpenClosed(&cr) != nil || cr.From != st.ID {
		writeError(w, http.StatusBadRequest, wire.ErrCodeBadRequest, "")
		return
	}
	if s.isLocal(r.Context(), cr.To) {
		if err := s.receiveContactRequest(r.Context(), cr, req.Request, req.Chain, from); err != nil {
			s.unavailableRead(w, "receiving a contact request", err)
			return
		}
	}
	writeBody(w, http.StatusAccepted, map[string]any{}) // silent either way (SPEC §9.3)
}

func (s *Server) s2sDeliver(w http.ResponseWriter, r *http.Request, from string, body wire.Raw) {
	var req struct {
		Deliveries []delivery `json:"deliveries"`
	}
	if wire.Unmarshal(body, &req) != nil {
		writeError(w, http.StatusBadRequest, wire.ErrCodeBadRequest, "")
		return
	}
	var wrong, migrated []wire.Bytes
	var failed error
	for _, d := range req.Deliveries {
		if d.Kind != "mls" || !mlsKinds[d.MLS] {
			continue
		}
		// The sender has to live on the server delivering for it (SPEC §10.2).
		if !s.remoteSender(r.Context(), d.From, from) {
			if d.Ephemeral {
				continue // never refused out loud: it isn't retried anyway
			}
			s.log.Warn("refused a delivery from a user whose chain doesn't name the sender", "from", d.From, "server", from)
			wrong = append(wrong, d.ID)
			continue
		}
		if d.Ephemeral {
			s.deliverEphemeral(r.Context(), d, from, false)
			continue
		}
		for _, to := range d.To {
			if s.closedLocal(r.Context(), to) {
				migrated = append(migrated, d.ID) // the others still get it
				break
			}
		}
		if err := s.deliverLocal(r.Context(), d, from); err != nil && failed == nil {
			failed = err
		}
	}
	if failed != nil {
		// Nothing half-stored: the sending server retries the whole call later, and
		// recipients drop the deliveries they already have.
		s.log.Error("storing a delivery from another server", "server", from, "err", failed)
		writeError(w, http.StatusServiceUnavailable, wire.ErrCodeUnavailable, "")
		return
	}
	if len(wrong) > 0 {
		// Not silent: it says nothing about the recipient, only that our copy of the
		// sender's chain is behind, which the sender needs to know (SPEC §10.2, §6.6).
		writeBody(w, http.StatusConflict, wire.Error{Code: wire.ErrCodeWrongHome, Msg: "the sender's chain here doesn't name your server as its home", IDs: wrong})
		return
	}
	if len(migrated) > 0 {
		// Not silent either: a recipient's chain ends in migrate, which is public (SPEC
		// §6.8). Everyone else these were for has them; the sender's server tells its user.
		writeBody(w, http.StatusGone, wire.Error{Code: wire.ErrCodeMigrated, Msg: "a recipient migrated to wire version 2", IDs: migrated})
		return
	}
	writeBody(w, http.StatusAccepted, map[string]any{}) // allowlist drops stay silent
}

// ---- on-demand TLS (deployment helper, not protocol) ----

// localAskClient asks the other instances in REROUTED_TLS_ASK_ALSO. Those are the
// operator's own, usually on 127.0.0.1, so it isn't federation's client: that one refuses
// internal addresses, which made every such question fail.
var localAskClient = &http.Client{
	Timeout:       5 * time.Second,
	Transport:     &http.Transport{Proxy: nil},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// tlsAsk answers a reverse proxy's on-demand TLS check: only this server's name
// and real handles get certificates, so nobody can burn the CA's rate limits with
// random subdomains. Caddy: on_demand_tls { ask http://127.0.0.1:PORT/v0/tls-ask }
func (s *Server) tlsAsk(w http.ResponseWriter, r *http.Request) {
	domain := strings.ToLower(r.URL.Query().Get("domain"))
	if domain == s.cfg.Name || slices.Contains(s.cfg.Now().TLSAskAllow, domain) || (s.comm != nil && s.comm.byName[domain] != nil) {
		w.WriteHeader(http.StatusOK)
		return
	}
	if _, err := s.st.Chains().ByHandle(r.Context(), domain); err == nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	// One proxy can only ask one URL, so instances on the same box consult each other.
	if r.URL.Query().Get("local") == "" {
		for _, base := range s.cfg.TLSAskAlso {
			req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, base+"/v0/tls-ask?local=1&domain="+url.QueryEscape(domain), nil)
			if resp, err := localAskClient.Do(req); err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					w.WriteHeader(http.StatusOK)
					return
				}
			}
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

// ---- handle documents (SPEC §5.3) ----

// handleDoc serves GET /.well-known/tieroute/handle for local handles, chosen by Host.
func (s *Server) handleDoc(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	id, err := s.st.Chains().ByHandle(r.Context(), strings.ToLower(host))
	if err != nil {
		writeError(w, http.StatusNotFound, wire.ErrCodeNotFound, "")
		return
	}
	writeBody(w, http.StatusOK, map[string]any{"id": id, "home": s.cfg.Name})
}
