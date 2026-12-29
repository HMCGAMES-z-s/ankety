package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	DATA_FILE   = "/data/polls.json"
	GATEWAY_URL = "https://ankety.hmcgames.com"
	LOCAL_ADDR  = ":8080"
	SECRET_FILE = "hmcg_secret"
)

type VoteEntry struct {
	Username string    `json:"username"`
	OptionID string    `json:"option_id"`
	VotedAt  time.Time `json:"voted_at"`
}

type Poll struct {
	ID        string      `json:"id"`
	Question  string      `json:"question"`
	Options   []Option    `json:"options"`
	Voters    []VoteEntry `json:"voters"`
	CreatedAt time.Time   `json:"created_at"`
	CreatedBy string      `json:"created_by,omitempty"`
}

type Option struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Votes int    `json:"votes"`
}

type Store struct {
	mu          sync.RWMutex
	path        string
	logPath     string
	logMu       sync.Mutex
	trustedNets []netip.Prefix
	Polls       []Poll            `json:"polls"`
	Pins        map[string]string `json:"pins,omitempty"`
}

func newStore(path string) (*Store, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		path:    path,
		logPath: filepath.Join(dir, "access.log"),
		Polls:   []Poll{},
		Pins:    map[string]string{},
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
			return s, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, s); err != nil {
			return nil, err
		}
	}
	if s.Polls == nil {
		s.Polls = []Poll{}
	}
	if s.Pins == nil {
		s.Pins = map[string]string{}
	}
	return s, nil
}

type contextKey string

const emailContextKey contextKey = "anketa_email"

// loadSecret - načte tajný klíč ze souboru a ořízne whitespace
func loadSecret(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// emailFromCtx - vytáhne ověřený e-mail z request contextu
func emailFromCtx(r *http.Request) string {
	if v, ok := r.Context().Value(emailContextKey).(string); ok && v != "" {
		return v
	}
	return "-"
}

// hashPin - zahashuje PIN přes SHA-256 s pevnou solí
func hashPin(pin string) string {
	sum := sha256.Sum256([]byte("ankety_pin_v1:" + pin))
	return hex.EncodeToString(sum[:])
}

// verifySecurityCookie ověří formát a HMAC-SHA256 podpis cookie.
// Při úspěchu vrací dekódovaný email a true.
func verifySecurityCookie(rawVal, secret string) (string, bool) {
	if secret == "" || rawVal == "" {
		return "", false
	}

	// PHP setcookie() URL-enkóduje znaky jako '@', nutné provést unescape
	val, err := url.QueryUnescape(rawVal)
	if err != nil {
		return "", false
	}

	// Kontrola prefixu a rozdělení na přesně 3 části: hmcg_anketa - email - hash
	parts := strings.Split(val, "-")
	if len(parts) != 3 || parts[0] != "hmcg_anketa" {
		return "", false
	}

	email := parts[1]
	sigFromCookie := parts[2]
	if email == "" || len(sigFromCookie) != 64 {
		return "", false
	}

	// HMAC-SHA256
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(email))
	expectedSig := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expectedSig), []byte(sigFromCookie)) {
		return "", false
	}

	return email, true
}

// AnketaAuthMiddleware zkontroluje cookie a při neúspěchu přesměruje na ankety.hmcgames.com
// (pro /api/ vrací 401 JSON, aby se nerozbilo fetch() kvůli CORS)
func AnketaAuthMiddleware(secret string, devMode bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if devMode {
			ctx := context.WithValue(r.Context(), emailContextKey, "dev@localhost")
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		deny := func() {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeJSON(w, http.StatusUnauthorized, map[string]string{
					"error":    "neautorizováno",
					"redirect": GATEWAY_URL,
				})
				return
			}
			http.Redirect(w, r, GATEWAY_URL, http.StatusFound)
		}

		cookie, err := r.Cookie("hmcg_anketa")
		if err != nil {
			deny()
			return
		}

		email, ok := verifySecurityCookie(cookie.Value, secret)
		if !ok {
			deny()
			return
		}

		ctx := context.WithValue(r.Context(), emailContextKey, email)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func parseIP(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func parseTrustedProxies(envVal string) []netip.Prefix {
	var out []netip.Prefix
	for _, part := range strings.Split(envVal, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pfx.Masked())
			continue
		}
		if addr, ok := parseIP(s); ok {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

func clientIP(r *http.Request, trustedNets []netip.Prefix) string {
	remoteHost, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		remoteHost = strings.TrimSpace(r.RemoteAddr)
	}
	remoteAddr, ok := parseIP(remoteHost)
	if !ok {
		return sanitizeLogField(remoteHost)
	}

	isTrusted := func(a netip.Addr) bool {
		for _, p := range trustedNets {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}

	if !isTrusted(remoteAddr) {
		return remoteAddr.String()
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			if addr, ok := parseIP(parts[i]); ok {
				if !isTrusted(addr) {
					return addr.String()
				}
			}
		}
	}

	if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
		if addr, ok := parseIP(xrip); ok {
			return addr.String()
		}
	}

	return remoteAddr.String()
}

func sanitizeLogField(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return s
}

func (s *Store) appendLog(r *http.Request, status int, actor, detail string) {
	ts := time.Now().UTC().Format("02/Jan/2006:15:04:05 -0700")
	line := fmt.Sprintf("%s - %s [%s] \"%s %s %s\" %d %s\n",
		sanitizeLogField(clientIP(r, s.trustedNets)),
		sanitizeLogField(actor),
		ts,
		r.Method,
		r.URL.Path,
		r.Proto,
		status,
		sanitizeLogField(detail),
	)

	s.logMu.Lock()
	defer s.logMu.Unlock()
	f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Printf("access log open failed: %v", err)
		return
	}
	defer f.Close()
	if _, err := f.WriteString(line); err != nil {
		log.Printf("access log write failed: %v", err)
	}
}

func randID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	addr := envOr("ADDR", LOCAL_ADDR)
	dataFile := envOr("DATA_FILE", DATA_FILE)
	secretFile := envOr("SECRET_FILE", SECRET_FILE)
	trustedProxies := envOr("TRUSTED_PROXIES", "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
	devMode := envOr("DEV_MODE", "") == "1" || envOr("DEV_MODE", "") == "true"
	secret := envOr("HMCG_SECRET", "")

	if devMode {
		log.Println("WARNING: DEV_MODE enabled, auth middleware bypassed")
	} else if secret == "" {
		var err error
		secret, err = loadSecret(secretFile)
		if err != nil || secret == "" {
			log.Fatalf("secret init failed (HMCG_SECRET env empty and %s unreadable): %v", secretFile, err)
		}
	}

	store, err := newStore(dataFile)
	if err != nil {
		log.Fatalf("store init failed: %v", err)
	}
	store.trustedNets = parseTrustedProxies(trustedProxies)

	mux := http.NewServeMux()

	// endpoint /
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		email := emailFromCtx(r)
		if email == "-" {
			email = ""
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page := strings.Replace(indexHTML, "__USER_EMAIL__", html.EscapeString(email), 1)
		_, _ = fmt.Fprint(w, page)
	})

	// endpoint /api/pin
	mux.HandleFunc("/api/pin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Username string `json:"username"`
			Pin      string `json:"pin"`
			NewPin   string `json:"new_pin"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "neplatný JSON"})
			return
		}

		username := strings.TrimSpace(req.Username)
		if strings.ContainsAny(username, " \t\r\n") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username nesmí obsahovat mezery"})
			return
		}
		runeLen := utf8.RuneCountInString(username)
		if runeLen < 3 || runeLen > 12 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username musí mít 3–12 znaků"})
			return
		}

		pin := strings.TrimSpace(req.Pin)
		if pin == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "zadej PIN"})
			return
		}

		normUser := strings.ToLower(username)

		store.mu.Lock()
		existingHash, hasPin := store.Pins[normUser]

		if !hasPin {
			store.Pins[normUser] = hashPin(pin)
			err := store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				store.appendLog(r, http.StatusInternalServerError, username, "pin_create:save_error")
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nepodařilo se uložit JSON"})
				return
			}
			store.appendLog(r, http.StatusOK, username, "pin_created")
			writeJSON(w, http.StatusOK, map[string]string{"status": "created"})
			return
		}

		if existingHash != hashPin(pin) {
			store.mu.Unlock()
			store.appendLog(r, http.StatusForbidden, username, "pin_check:invalid")
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "Špatný PIN pro tuto přezdívku!"})
			return
		}

		newPin := strings.TrimSpace(req.NewPin)
		if newPin == "" {
			store.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]string{"status": "exists"})
			return
		}

		store.Pins[normUser] = hashPin(newPin)
		err := store.saveLocked()
		store.mu.Unlock()
		if err != nil {
			store.appendLog(r, http.StatusInternalServerError, username, "pin_update:save_error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nepodařilo se uložit JSON"})
			return
		}
		store.appendLog(r, http.StatusOK, username, "pin_updated")
		writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
	})

	// endpoint /api/polls - get:GET, post:CREATE,
	mux.HandleFunc("/api/polls", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			store.mu.RLock()
			defer store.mu.RUnlock()
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, store.Polls)

			// POST - create poll
		case http.MethodPost:
			actor := emailFromCtx(r)
			var req struct {
				Question string   `json:"question"`
				Options  []string `json:"options"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				store.appendLog(r, http.StatusBadRequest, actor, "create_poll:invalid_json")
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "neplatný JSON"})
				return
			}
			q := strings.TrimSpace(req.Question)
			if utf8.RuneCountInString(q) < 10 {
				store.appendLog(r, http.StatusBadRequest, actor, "create_poll:question_too_short")
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "otázka musí mít alespoň 10 znaků"})
				return
			}
			if utf8.RuneCountInString(q) > 520 {
				store.appendLog(r, http.StatusBadRequest, actor, "create_poll:question_too_long")
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "otázka musí mít max. 500 znaků"})
				return
			}
			var opts []Option
			for _, o := range req.Options {
				t := strings.TrimSpace(o)
				if t != "" {
					opts = append(opts, Option{ID: randID(4), Text: t})
				}
			}
			if len(opts) < 2 || len(opts) > 10 {
				store.appendLog(r, http.StatusBadRequest, actor, fmt.Sprintf("create_poll:invalid_options=%d", len(opts)))
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "počet odpovědí musí být 2 až 10"})
				return
			}

			createdBy := ""
			if actor != "" && actor != "-" {
				createdBy = actor
			}

			poll := Poll{
				ID:        randID(6),
				Question:  q,
				Options:   opts,
				Voters:    []VoteEntry{},
				CreatedAt: time.Now().UTC(),
				CreatedBy: createdBy,
			}

			store.mu.Lock()
			store.Polls = append([]Poll{poll}, store.Polls...)
			err := store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				store.appendLog(r, http.StatusInternalServerError, actor, "create_poll:save_error")
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nepodařilo se uložit JSON"})
				return
			}
			store.appendLog(r, http.StatusCreated, actor, fmt.Sprintf("create_poll:id=%s:opts=%d", poll.ID, len(opts)))
			writeJSON(w, http.StatusCreated, poll)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})

	// endpoint /api/polls/ - delete:DELETE, post:vote
	mux.HandleFunc("/api/polls/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/polls/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] == "" {
			http.NotFound(w, r)
			return
		}
		pollID := parts[0]

		// DELETE /api/polls/{id}
		if len(parts) == 1 && r.Method == http.MethodDelete {
			actor := emailFromCtx(r)
			isEdit := r.URL.Query().Get("edit") == "1"

			store.mu.Lock()
			idx := -1
			for i, p := range store.Polls {
				if p.ID == pollID {
					idx = i
					break
				}
			}
			if idx == -1 {
				store.mu.Unlock()
				store.appendLog(r, http.StatusNotFound, actor, fmt.Sprintf("delete_poll:id=%s:not_found", pollID))
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "anketa nenalezena"})
				return
			}

			target := store.Polls[idx]
			if isEdit {
				if actor == "-" || target.CreatedBy == "" || !strings.EqualFold(target.CreatedBy, actor) {
					store.mu.Unlock()
					store.appendLog(r, http.StatusForbidden, actor, fmt.Sprintf("edit_poll:id=%s:not_author", pollID))
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "Upravit anketu může jen její autor!"})
					return
				}
				if len(target.Voters) > 0 {
					store.mu.Unlock()
					store.appendLog(r, http.StatusConflict, actor, fmt.Sprintf("edit_poll:id=%s:has_votes", pollID))
					writeJSON(w, http.StatusConflict, map[string]string{"error": "Anketa už má hlasy, nelze ji upravit!"})
					return
				}
				if time.Since(target.CreatedAt) > 5*time.Minute {
					store.mu.Unlock()
					store.appendLog(r, http.StatusConflict, actor, fmt.Sprintf("edit_poll:id=%s:expired", pollID))
					writeJSON(w, http.StatusConflict, map[string]string{"error": "Okno pro úpravu již vypršelo!"})
					return
				}
			}

			store.Polls = append(store.Polls[:idx], store.Polls[idx+1:]...)
			err := store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				store.appendLog(r, http.StatusInternalServerError, actor, fmt.Sprintf("delete_poll:id=%s:save_error", pollID))
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nepodařilo se uložit JSON"})
				return
			}
			action := "delete_poll"
			if isEdit {
				action = "edit_poll"
			}
			store.appendLog(r, http.StatusOK, actor, fmt.Sprintf("%s:id=%s", action, pollID))
			writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
			return
		}

		// POST /api/polls/{id}/vote
		if len(parts) == 2 && parts[1] == "vote" && r.Method == http.MethodPost {
			var req struct {
				OptionID string `json:"option_id"`
				Username string `json:"username"`
				Pin      string `json:"pin"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				store.appendLog(r, http.StatusBadRequest, emailFromCtx(r), fmt.Sprintf("vote:id=%s:invalid_json", pollID))
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "neplatný JSON"})
				return
			}

			username := strings.TrimSpace(req.Username)
			pin := strings.TrimSpace(req.Pin)
			if strings.ContainsAny(username, " \t\r\n") {
				store.appendLog(r, http.StatusBadRequest, username, fmt.Sprintf("vote:id=%s:space_in_username", pollID))
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username nesmí obsahovat mezery"})
				return
			}
			runeLen := utf8.RuneCountInString(username)
			if req.OptionID == "" || runeLen < 3 || runeLen > 12 {
				store.appendLog(r, http.StatusBadRequest, username, fmt.Sprintf("vote:id=%s:invalid_input", pollID))
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username musí mít 3-12 znaků + odpověď"})
				return
			}

			normUser := strings.ToLower(username)

			store.mu.Lock()
			if existingHash, hasPin := store.Pins[normUser]; hasPin {
				if pin == "" || hashPin(pin) != existingHash {
					store.mu.Unlock()
					store.appendLog(r, http.StatusForbidden, username, fmt.Sprintf("vote:id=%s:invalid_pin", pollID))
					writeJSON(w, http.StatusForbidden, map[string]string{"error": "Špatný nebo chybějící PIN pro tuto přezdívku!"})
					return
				}
			}

			var updated *Poll
			var foundPoll bool
			var alreadyVoted bool
			var foundOpt bool

			for i := range store.Polls {
				if store.Polls[i].ID == pollID {
					foundPoll = true
					for _, v := range store.Polls[i].Voters {
						if strings.ToLower(v.Username) == normUser {
							alreadyVoted = true
							break
						}
					}
					if alreadyVoted {
						break
					}
					for j := range store.Polls[i].Options {
						if store.Polls[i].Options[j].ID == req.OptionID {
							foundOpt = true
							store.Polls[i].Options[j].Votes++
							store.Polls[i].Voters = append(store.Polls[i].Voters, VoteEntry{
								Username: username,
								OptionID: req.OptionID,
								VotedAt:  time.Now().UTC(),
							})
							cp := store.Polls[i]
							updated = &cp
							break
						}
					}
					break
				}
			}

			if !foundPoll {
				store.mu.Unlock()
				store.appendLog(r, http.StatusNotFound, username, fmt.Sprintf("vote:id=%s:not_found", pollID))
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "anketa nenalezena"})
				return
			}
			if alreadyVoted {
				store.mu.Unlock()
				store.appendLog(r, http.StatusConflict, username, fmt.Sprintf("vote:id=%s:duplicate", pollID))
				writeJSON(w, http.StatusConflict, map[string]string{"error": "Hele kámo, už jsi hlasoval!"})
				return
			}
			if !foundOpt || updated == nil {
				store.mu.Unlock()
				store.appendLog(r, http.StatusBadRequest, username, fmt.Sprintf("vote:id=%s:opt=%s:not_found", pollID, req.OptionID))
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "odpověď nenalezena"})
				return
			}

			err := store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				store.appendLog(r, http.StatusInternalServerError, username, fmt.Sprintf("vote:id=%s:save_error", pollID))
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nepodařilo se uložit JSON"})
				return
			}
			store.appendLog(r, http.StatusOK, username, fmt.Sprintf("vote:id=%s:opt=%s", pollID, req.OptionID))
			writeJSON(w, http.StatusOK, updated)
			return
		}

		w.WriteHeader(http.StatusMethodNotAllowed)
	})

	log.Printf("listening on %s (data: %s, log: %s, secret: %s, devMode: %v)", addr, dataFile, store.logPath, secretFile, devMode)
	log.Fatal(http.ListenAndServe(addr, AnketaAuthMiddleware(secret, devMode, mux)))
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

const indexHTML = `<!doctype html><html lang="cs">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Ankety HMC</title>
  <style>
@view-transition{navigation:auto;animation-duration:50ms}
body{font-family:system-ui,sans-serif;max-width:1000px;min-height:100dvh;margin:0 auto;padding:2rem 1rem;background:linear-gradient(180deg,#000 0%,#141414 58%,#1f1f1f 100%) fixed;color:#eee}
img.q-thumb.is-broken{display:none}
img.site-logo.is-broken{visibility:hidden}
.user-email{margin-left:auto;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.85rem;font-weight:500;color:#93c5fd;background:rgba(30,58,138,.3);border:1px solid rgba(96,165,250,.35);border-radius:999px;padding:.3rem .75rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:45%}
@media (max-width:560px){.user-email{font-size:.75rem;padding:.25rem .55rem;max-width:52%}}
.user-row{display:flex;gap:.45rem;margin:.6rem 0 .5rem;align-items:center}
.user-row .user-input{flex:1;min-width:0}
.user-row .pin-input{width:7.5rem;flex:0 0 auto;font-family:monospace;background:#121a24;border-color:#3a6899}
.user-row .pin-input:focus{outline:none;border-color:#7aa7d9;box-shadow:0 0 0 2px rgba(59,130,246,.18)}
.user-row .pin-save-btn{flex:0 0 auto;padding:.55rem .7rem;line-height:1;background:#1e3a5f;border-color:#3b82f6}
.user-row .pin-save-btn:hover{background:#235390;border-color:#93c5fd}
@media (max-width:480px){.user-row .pin-input{width:5.5rem}}
.site-footer{opacity:0;transform:translateY(8px);transition:opacity .45s ease .8s,transform .45s ease .8s}
.site-footer.is-ready{opacity:1;transform:translateY(0)}
@media (prefers-reduced-motion:reduce){.site-footer{opacity:1;transform:none;transition:none}}
.card{background:#191a1e;border:1px solid #2e3138;border-radius:5px;padding:1rem;margin-bottom:1rem}
.card.create-card{background:#141c26;border-color:#273c57;box-shadow:inset 0 0 0 1px rgba(148,163,184,.08)}
.create-launcher{display:flex;justify-content:flex-start;margin-bottom:1rem}
.card.poll-card{opacity:0;transform:translateY(50px);transition:opacity .45s ease,transform .45s ease}
.card.poll-card.is-visible{opacity:1;transform:translateY(0)}
.card.vote-flash{position:relative}
.card.vote-flash::after{content:"";position:absolute;inset:-1px;border-radius:inherit;padding:2px;pointer-events:none;background:linear-gradient(115deg,transparent 20%,rgba(147,197,253,.95) 50%,transparent 80%) border-box;-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask-composite:exclude;background-size:260% 260%;animation:borderSweep 1s ease-out forwards}
@keyframes borderSweep{0%{background-position:130% 0%;opacity:1}85%{opacity:1}100%{background-position:-30% 100%;opacity:0}}
input,button{font:inherit;padding:.55rem .75rem;border-radius:7px;border:1px solid #3c404a;background:#23252b;color:#fff}
input.user-input{font-family:monospace;background:#121a24;border-color:#3a6899}
input.user-input:focus{outline:none;border-color:#7aa7d9;box-shadow:0 0 0 2px rgba(59,130,246,.18)}
button{cursor:pointer;background:#235390;border-color:#2b62a8}
button.danger{background:#991b1b;border-color:#991b1b}
button.ghost{background:#282b32;border-color:#3f444e}
.row{display:flex;gap:.5rem;margin-bottom:.5rem;align-items:center}
.row input{flex:1}
.create-actions .submit-btn{margin-left:auto}
.opt{font-family:monospace;font-size:1.2rem;font-weight:bold;display:flex;justify-content:space-between;align-items:center;gap:.75rem;margin:.4rem 0}
.opt button.vote-btn{position:relative;overflow:hidden;flex:1;text-align:left;background:#262629;border-color:#3f3f46}
.opt button.vote-btn:hover:not(:disabled){border-color:#60a5fa}
.opt button.vote-btn.mine{border-color:#4b83c8;background:#182942}
.opt-bar{position:absolute;left:0;top:0;bottom:0;width:0;background:rgba(59,130,246,.22);pointer-events:none;transition:width .25s ease}
.opt button.vote-btn.mine .opt-bar{background:rgba(59,130,246,.45)}
.opt-label,.opt-stat{position:relative;z-index:1}
.opt-stat{min-width:7.5rem;text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.head{display:flex;justify-content:space-between;align-items:start;gap:1rem}
.title-wrap{display:flex;align-items:baseline;gap:.55rem;flex-wrap:wrap}
.poll-index{position:relative;top:-5px;display:inline-flex;align-items:baseline;gap:.08rem;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.78rem;font-weight:700;font-variant-numeric:tabular-nums;line-height:1.2;white-space:nowrap;color:#fde68a;background:rgba(180,110,10,.26);border:1px solid rgba(245,158,11,.55);border-radius:999px;padding:.48rem .68rem}
.poll-index-num{font-size:1.2em;line-height:1}
.muted{color:#9ca3af;font-size:.9rem}
.mono{font-family:monospace}
.noselect{-webkit-user-select:none;-ms-user-select:none;user-select:none}
.notap{-webkit-tap-highlight-color:transparent}
.nowrap{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.err{color:#f87171;font-weight:700;text-align:center;margin:.45rem 0}
.total{color:#9ca3af;font-size:.9rem;font-weight:700;text-align:center;margin-top:.35rem}
.site-title{display:flex;align-items:center;gap:.75rem;margin:0 0 1.25rem}
.site-logo{width:64px;height:auto;border-radius:5px;object-fit:contain;flex:0 0 auto}
.emoji-bar{display:flex;flex-wrap:wrap;gap:.35rem;margin:.25rem 0 .65rem;align-items:center}
.emoji-btn{padding:.3rem .52rem;font-size:1rem;line-height:1.1;background:#23252b;border:1px solid #3f444e;border-radius:5px}
.emoji-btn:hover{border-color:#7aa7d9;background:#2c313b}
.emoji-toggle{padding:.32rem .65rem;font-size:.85rem;line-height:1.1;background:#282b32;border:1px dashed #525a68;border-radius:5px;color:#cbd5e1}
.emoji-toggle:hover{border-color:#93c5fd;color:#fff}
.site-footer{margin-top:1rem;padding-top:1rem;text-align:center}
.footer-link{display:inline-flex;align-items:center;gap:.45rem;color:#9ca3af;text-decoration:none;font-size:.9rem}
.footer-link:hover{color:#fff;text-decoration:none}
.footer-link svg{width:18px;height:18px;fill:currentColor;flex:0 0 auto}
.q-link{color:#93c5fd;text-decoration:none;word-break:break-word;font-weight:normal;font-size:.75rem}
.q-link:hover{color:#bfdbfe}
.q-thumb{display:inline-block;vertical-align:baseline;max-height:4rem;max-width:6rem;margin:5px .75rem 0 .5rem;border-radius:4px;border:1px solid #3f444e;object-fit:cover;background:#14161a}
.reload-banner-btn,.scroll-top-btn{position:fixed;right:1.25rem;border-radius:999px;display:inline-flex;align-items:center;justify-content:center;pointer-events:none;transition:opacity .25s ease,transform .25s ease,background-color .2s ease,border-color .2s ease}
.reload-banner-btn{top:1rem;z-index:60;gap:.45rem;padding:.55rem .9rem;background:#991b1b;border:1px solid #f87171;color:#fff;font-weight:700;box-shadow:0 8px 24px rgba(127,29,29,.55);opacity:0;transform:translateY(-14px)}
.reload-banner-btn.is-visible{opacity:1;transform:translateY(0);pointer-events:auto}
.reload-banner-btn:hover{background:#b91c1c}
.scroll-top-btn{right:2rem;bottom:2rem;z-index:50;width:44px;height:44px;padding:0;margin:2rem;font-weight:bold;font-size:2rem;background:#1d293b;border:1px solid #3b82f6;color:#358dff;box-shadow:0 8px 20px rgba(0,0,0,.45);opacity:0;transform:translateY(10px);transition-duration:.28s}
.scroll-top-btn-arrow{position:relative;top:-3px}
.scroll-top-btn.is-visible{opacity:1;transform:translateY(0);pointer-events:auto}
.scroll-top-btn:hover{background:#235390;border-color:#93c5fd}
@media (prefers-reduced-motion:reduce){.card.poll-card{opacity:1;transform:none;transition:none}.card.vote-flash::after{animation:none}.scroll-top-btn,.reload-banner-btn{transition:none}}
.site-brand{display:inline-flex;align-items:center;gap:.75rem;color:#fff;text-decoration:none}
.site-brand:hover,.site-brand:visited{color:#fff;text-decoration:none}
button.danger{background:rgba(153,27,27,.18);border-color:rgba(248,113,113,.45);color:#fca5a5;transition:background .2s ease,border-color .2s ease,color .2s ease}
button.danger:hover{background:#991b1b;border-color:#ef4444;color:#fff}
.help-note{margin:-.25rem 0 1.25rem;padding:.65rem .9rem;font-size:.82rem;line-height:1.5;color:#cbd5e1;background:rgba(30,41,59,.45);border:1px solid rgba(148,163,184,.16);border-left:3px solid #3b82f6;border-radius:6px}
[id^="status-"]{margin-top:.65rem}
.user-row .user-input,.user-row .pin-input,.user-row .pin-save-btn{height:2.4rem;box-sizing:border-box}
.user-row .pin-input{width:8.5rem}
.bigger{font-size:1.2rem}
.question strong{font-size:1.2rem;color:rgb(255,246,195)}
.question em{margin-right:3px;font-weight:bold;display:inline-block;padding:.1rem .25rem;border-radius:5px;background:rgba(141,141,141,.9);border:1px solid rgba(148,163,184,.35);color:#14171c;font-style:italic;line-height:1.25;vertical-align:baseline}
.answers strong{font-size:1.2rem;color:rgb(255,246,195)}
.card.poll-card.is-latest-vote{border-color:#22c55e;box-shadow:0 0 0 1px rgba(34,197,94,.25),0 0 18px rgba(34,197,94,.12)}
.latest-vote-row{display:block;text-align:center;margin-bottom:.65rem}
.latest-vote-dot{width:6px;height:6px;border-radius:50%;background:#4ade80;box-shadow:0 0 6px #4ade80;animation:latestPulse 2s ease-in-out infinite}
.latest-vote-badge{display:inline-flex;align-items:center;gap:.35rem;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.72rem;font-weight:700;color:#86efac;background:rgba(20,83,45,.45);border:1px solid rgba(34,197,94,.55);border-radius:999px;padding:.22rem .6rem;white-space:nowrap}
@keyframes latestPulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.45;transform:scale(.85)}}
@media (prefers-reduced-motion:reduce){.latest-vote-dot{animation:none}}
textarea.question-input{width:100%;min-height:2.6rem;max-height:14rem;padding:.55rem .75rem;border-radius:7px;border:1px solid #3c404a;background:#23252b;color:#fff;font:inherit;line-height:1.4;resize:none;overflow-y:hidden;box-sizing:border-box}
textarea.question-input:focus{outline:none;border-color:#7aa7d9;box-shadow:0 0 0 2px rgba(59,130,246,.18)}
.q-link-icon{font-size:1.2rem;display:inline-block;margin-top:5px;margin-left:.28rem;margin-right:.28rem;font-style:normal;text-decoration:none;line-height:1.4rem;position:relative;top:-3px}
.head-actions{display:flex;gap:.4rem;flex:0 0 auto}
button.warn{background:rgba(180,110,10,.22);border-color:rgba(245,158,11,.55);color:#fde68a}
button.warn:hover{background:#b45309;border-color:#fbbf24;color:#fff}
  </style>
  <meta name="google" content="notranslate">
  <meta name="format-detection" content="address=no">
  <meta name="format-detection" content="date=no">
  <meta name="format-detection" content="email=no">
  <meta name="format-detection" content="telephone=no">
  <meta name="description" content="HMC GAMES: znovuzrozené legendární indie studio. Tvoříme hudbu a počítačové hry od roku 1989.">
  <meta name="author" content="Fred Brooker & Google Gemini">
  <link rel="apple-touch-icon" href="https://hmcgames.com/img/favicon-152.webp" type="image/webp" sizes="152x152">
  <link rel="apple-touch-icon" href="https://hmcgames.com/img/favicon-167.webp" type="image/webp" sizes="167x167">
  <link rel="apple-touch-icon" href="https://hmcgames.com/img/favicon-180.webp" type="image/webp" sizes="180x180">
  <link rel="icon" href="https://hmcgames.com/img/favicon-32.webp" type="image/webp" sizes="32x32">
  <link rel="icon" href="https://hmcgames.com/img/favicon-192.webp" type="image/webp" sizes="192x192">
  <link rel="icon" href="https://hmcgames.com/img/favicon-320.webp" type="image/webp" sizes="320x320">
</head>
<body>
  <button type="button" class="reload-banner-btn noselect notap" id="reloadBannerBtn" aria-label="načíst znovu">↻ načíst znovu</button>
  <h1 class="site-title noselect">
    <a href="/" class="site-brand notap">
      <span>Ankety</span>
      <img src="https://hmcgames.com/img/logo.webp" alt="HMC" class="site-logo">
    </a>
    <span class="user-email nowrap noselect" title="Přihlášený uživatel">__USER_EMAIL__</span>
  </h1>
  <div class="muted help-note" style="margin:-.4rem 0 1rem;font-size:.82rem;line-height:1.45">
    Anketu založíš i smažeš anonymně (jsme přece demokraté, smazat ji může opravdu každý!). Hlasuj v klidu pod vymyšlenou přezdívkou — a zamkni si ji PINem, ať ti ji nikdo nešlohne. Text otázky i odpovědí může obsahovat odkazy - obecné nebo na obrázky a videa - neboj se toho, HMC ANKETY jsou v tomto jedinečné = RICH HTML :) Pokud máš rozstřelený ego, tak počet přezdívek není omezen. Zapomenutý PIN umí ručně zrušit jenom Fred, tak bacha!
  </div>
  <div class="create-launcher">
    <button type="button" class="noselect" id="toggleCreateBtn" aria-expanded="false" aria-controls="createForm"><b>+</b> Vytvoř novou anketu</button>
  </div>
  <form class="card create-card" id="createForm" hidden>
    <div class="row">
      <textarea id="question" rows="1" maxlength="500" class="question-input" placeholder="Závažná otázka života, Vesmíru a vůbec (min. 10 znaků) ..." minlength="10" required></textarea>
    </div>
    <div id="optionsList">
      <div class="row"><input placeholder="Odpověď 1" required></div>
      <div class="row"><input placeholder="Odpověď 2" required></div>
    </div>
    <div class="emoji-bar noselect notap" id="emojiBar" aria-label="rychlé vložení emojis"></div>
    <div class="row create-actions">
      <button type="button" class="ghost noselect" id="addOpt">+ další odpověď</button>
      <button type="button" class="ghost noselect" id="cancelCreateBtn">Zavřít</button>
      <button type="submit" class="submit-btn noselect">Založit</button>
    </div>
    <div class="muted" id="msg" style="color:red;font-weight:bold;font-size:1.3rem;"></div>
  </form>
  <div id="polls"></div>
  <button type="button" class="scroll-top-btn noselect notap" id="scrollTopBtn" aria-label="Zpět nahoru" title="Zpět nahoru">
    <span class="scroll-top-btn-arrow">▲</span>
  </button>
  <footer class="site-footer noselect notap">
    <a class="footer-link" href="https://github.com/HMCGAMES-z-s/ankety/blob/master/CHANGELOG.md" target="_blank" rel="noopener noreferrer">
      <svg viewBox="0 0 16 16" aria-hidden="true">
        <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>
      </svg>
      <span style="text-decoration:underline;">Changelog</span>
    </a>
    <br>
    <br>
    <a class="footer-link" href="https://ankety.hmcgames.com/logout">
      🔑 <span style="text-decoration:underline;">Logout</span>
    </a>
  </footer>
  <script>
    const USER_KEY = 'ankety_username';
    const PIN_KEY = 'ankety_pin';
    const MAX_QUESTION_HEIGHT_PX = 224; // ~14rem
    const EDIT_WINDOW_MS = 5 * 60 * 1000;
    const EMOJI_PREVIEW_LIMIT = 10; // limit ikon zobrazených před rozbalením
    const EMOJIS = [
      '👍', '👎', '✅', '❌', '❓', '💡', '🔥', '❤️', '🤝', '🆓',
      '😃', '😎', '😐', '🤮', '🤡', '👽', '👾', '😻', '😶‍🌫️', '💩',
      '☠️', '🤖', '🎧', '🎵', '🎹', '🍕', '❄️', '🌡️', '🍸', '🥃',
      '🍷', '🍺', '🍄', '☃️', '🐧', '📱', '💥', '💊', '⏳', '⏰',
      '🗑️', '⛔', '☣️', '☯️', '✝️', '🟠', '🟡', '🟢', '🟣', '🟤',
      '🔵', '⚪', '🔴', '⚫', '🔘', '⭕', '💞'
    ];

    const brokenImgUrls = new Set();
    const addOpt = document.getElementById('addOpt');
    const cancelCreateBtn = document.getElementById('cancelCreateBtn');
    const createForm = document.getElementById('createForm');
    const emojiBar = document.getElementById('emojiBar');
    const msg = document.getElementById('msg');
    const optionsList = document.getElementById('optionsList');
    const questionInput = document.getElementById('question');
    const reloadBannerBtn = document.getElementById('reloadBannerBtn');
    const scrollTopBtn = document.getElementById('scrollTopBtn');
    const toggleCreateBtn = document.getElementById('toggleCreateBtn');
    const currentUserEmail = (document.querySelector('.user-email')?.textContent || '').trim().toLowerCase();

    function canEditPoll(p) {
      const voters = p.voters || [];
      if (voters.length > 0) return false;
      if (!currentUserEmail || !p.created_by) return false;
      if (String(p.created_by).trim().toLowerCase() !== currentUserEmail) return false;
      const createdMs = Date.parse(p.created_at || '');
      if (Number.isNaN(createdMs)) return false;
      return (Date.now() - createdMs) <= EDIT_WINDOW_MS;
    }

    function stripAuthorPrefix(question, author) {
      const q = String(question || '').trim();
      const u = String(author || '').trim();
      if (!u) return q;
      const prefix = u + ': ';
      return q.toLowerCase().startsWith(prefix.toLowerCase()) ? q.slice(prefix.length) : q;
    }

    async function editPoll(pollId) {
      const p = lastPolls.find(item => item.id === pollId);
      if (!p || !canEditPoll(p)) return;
      if (!confirm('Smazat tuto anketu a načíst její text do formuláře pro úpravu?')) return;

      const res = await fetch('/api/polls/' + encodeURIComponent(pollId) + '?edit=1', { method: 'DELETE' });
      if (!handleAuth(res)) return;
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        alert(data.error || 'Anketu se nepodařilo otevřít k úpravě.');
        await loadPolls();
        return;
      }

      const authorGuess = (p.question || '').includes(':') ? p.question.split(':', 1)[0] : getSavedUsername();
      questionInput.value = stripAuthorPrefix(p.question, authorGuess);

      const texts = (p.options || []).map(o => o.text || '');
      optionsList.innerHTML = '';
      (texts.length >= 2 ? texts : ['', '']).slice(0, 10).forEach((txt, i) => {
        const div = document.createElement('div');
        div.className = 'row';
        const req = i < 2 ? ' required' : '';
        const rm = i >= 2 ? '<button type="button" class="ghost">×</button>' : '';
        div.innerHTML = '<input placeholder="Odpověď ' + (i + 1) + '"' + req + ' value="' + esc(txt) + '">' + rm;
        const btn = div.querySelector('button');
        if (btn) btn.onclick = () => { div.remove(); updateAddBtn(); };
        optionsList.appendChild(div);
      });
      updateAddBtn();
      setCreateFormOpen(true);
      autoResizeTextarea(questionInput);
      questionInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
      await loadPolls();
    }

    function sanitizeUsername(val) {
      return [...(val || '').replace(/\s+/g, '').trim()].slice(0, 12).join('');
    }

    function autoResizeTextarea(el) {
      if (!(el instanceof HTMLTextAreaElement)) return;
      el.style.height = 'auto';
      const nextHeight = Math.min(el.scrollHeight, MAX_QUESTION_HEIGHT_PX);
      el.style.height = Math.max(nextHeight, 42) + 'px';
      el.style.overflowY = el.scrollHeight > MAX_QUESTION_HEIGHT_PX ? 'auto' : 'hidden';
    }

    questionInput.addEventListener('input', () => autoResizeTextarea(questionInput));
    questionInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        createForm.requestSubmit();
      }
    });

    function getSavedUsername() {
      try {
        return sanitizeUsername(localStorage.getItem(USER_KEY) || '');
      } catch {
        return '';
      }
    }

    function saveUsername(val) {
      try {
        const clean = sanitizeUsername(val);
        if (clean) localStorage.setItem(USER_KEY, clean);
        else localStorage.removeItem(USER_KEY);
      } catch {}
    }

    function handleAuth(res) {
      if (res.status === 401) {
        window.location.href = 'https://ankety.hmcgames.com';
        return false;
      }
      return true;
    }

    function findLatestVotedPollId(polls) {
      let latestId = null;
      let latestTs = 0;
      for (const p of polls) {
        for (const v of (p.voters || [])) {
          const ts = Date.parse(v.voted_at || '');
          if (!Number.isNaN(ts) && ts > latestTs) {
            latestTs = ts;
            latestId = p.id;
          }
        }
      }
      return latestId;
    }

    function markBrokenImg(img) {
      if (!(img instanceof HTMLImageElement)) return;
      const src = img.currentSrc || img.getAttribute('src') || '';
      if (src) brokenImgUrls.add(src);
      if (img.classList.contains('q-thumb')) {
        const link = img.closest('a');
        if (link && link.nextElementSibling && link.nextElementSibling.classList.contains('q-link')) {
          link.remove();
        } else {
          img.remove();
        }
        return;
      }
      img.classList.add('is-broken');
    }

    document.addEventListener('error', (e) => {
      const target = e.target;
      if (target instanceof HTMLImageElement) {
        markBrokenImg(target);
      }
    }, true);

    const footer = document.querySelector('.site-footer');
    if (footer && 'IntersectionObserver' in window) {
      const footerObs = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          window.setTimeout(() => footer.classList.add('is-ready'), 350);
          footerObs.disconnect();
        });
      }, { threshold: 0.2 });
      footerObs.observe(footer);
    } else if (footer) {
      footer.classList.add('is-ready');
    }

    function setCreateFormOpen(open) {
      createForm.hidden = !open;
      toggleCreateBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      toggleCreateBtn.hidden = open;
      if (open) {
        msg.textContent = '';
        questionInput.focus();
        autoResizeTextarea(questionInput);
      }
    }

    toggleCreateBtn.onclick = () => setCreateFormOpen(true);
    cancelCreateBtn.onclick = () => setCreateFormOpen(false);

    let emojisExpanded = false;
    let lastTargetInput = questionInput;

    function isImageUrl(urlStr) {
      try {
        const u = new URL(urlStr);
        if (u.protocol !== 'https:') return false;
        if (u.host.endsWith('gstatic.com') && u.pathname.includes('/images')) return true;
        if (u.host.endsWith('nflxso.net')) return true;
        return /\.(png|jpe?g|gif|webp|avif|svg)(\?.*)?$/i.test(u.pathname + u.search);
      } catch {
        return false;
      }
    }

    function shortUrlLabel(url, maxLen = 25) {
      const displayUrl = url.replace(/^https:\/\//i, '');
      const chars = [...displayUrl];
      if (chars.length <= maxLen) return displayUrl;
      const keep = Math.max(4, maxLen - 1);
      return chars.slice(0, keep).join('') + '…';
    }

    function formatInlineMarkdown(text) {
      let out = '';
      let i = 0;

      while (i < text.length) {
        if (text.startsWith('**', i)) {
          const end = text.indexOf('**', i + 2);
          if (end > i + 2) {
            out += '<strong>' + formatInlineMarkdown(text.slice(i + 2, end)) + '</strong>';
            i = end + 2;
            continue;
          }
        }

        if (text[i] === '*') {
          const end = text.indexOf('*', i + 1);
          if (end > i + 1 && text[end - 1] !== '*') {
            out += '<em>' + esc(text.slice(i + 1, end)) + '</em>';
            i = end + 1;
            continue;
          }
        }

        const nextStar = text.indexOf('*', i);
        if (nextStar === -1) {
          out += esc(text.slice(i));
          break;
        }
        if (nextStar > i) {
          out += esc(text.slice(i, nextStar));
          i = nextStar;
        } else {
          out += esc(text[i]);
          i += 1;
        }
      }

      return out;
    }

    function urlIcon(parsedUrl) {
      const host = parsedUrl.hostname.toLowerCase().replace(/^www\./, '');
      const path = parsedUrl.pathname.toLowerCase();

      if (host === 'docs.google.com' || host === 'drive.google.com') {
        if (path.includes('/spreadsheets')) return '📊 ';
        if (path.includes('/presentation')) return '📽️ ';
        return '📄 ';
      }
      if (host === 'youtube.com' || host === 'm.youtube.com' || host === 'youtu.be' || host === 'vimeo.com' || host === 'twitch.tv' || host === 'clips.twitch.tv') {
        return '🎬 ';
      }
      if (host === 'github.com' || host === 'gitlab.com' || host === 'codeberg.org') {
        return '💻 ';
      }
      if (host === 'store.steampowered.com' || host === 'steamcommunity.com' || host.endsWith('.itch.io')) {
        return '🎮 ';
      }
      if (host === 'open.spotify.com' || host === 'soundcloud.com' || host === 'bandcamp.com') {
        return '🎵 ';
      }
      if (path.endsWith('.pdf')) {
        return '📕 ';
      }
      if (host.endsWith('gstatic.com') && path.includes('/images')) { // Google static CDN
        return '';
      }
      if (host.endsWith('nflxso.net')) { // Netflix static CDN
        return '';
      }
      if (isImageUrl(parsedUrl.href)) { // image detected
        return '';
      }
      return '🔗 ';
    }

    function formatRichText(text) {
      const re = /(https:\/\/[^\s<>"']+)/g;
      let out = '';
      let lastIndex = 0;

      for (const match of text.matchAll(re)) {
        const rawUrl = match[0];
        const idx = match.index ?? 0;
        out += formatInlineMarkdown(text.slice(lastIndex, idx));
        const cleanMatch = rawUrl.match(/^(.*?)([.,!?;:)\]]*)$/);
        const url = cleanMatch ? cleanMatch[1] : rawUrl;
        const trailing = cleanMatch ? cleanMatch[2] : '';

        let parsed = null;
        try {
          const u = new URL(url);
          if (u.protocol === 'https:') parsed = u;
        } catch {
          parsed = null;
        }

        if (!parsed) {
          out += esc(rawUrl);
        } else {
          const safeAttr = esc(parsed.href);
          const icon = urlIcon(parsed).trim();
          const label = shortUrlLabel(url, 25);
          const iconHtml = icon
            ? '<span class="q-link-icon" aria-hidden="true">' + esc(icon) + '</span>'
            : '';
          const linkHtml = '<a class="q-link nowrap" href="' + safeAttr + '" title="' + safeAttr + '" target="_blank" rel="noopener noreferrer">' + iconHtml + esc(label) + '</a>';
          if (isImageUrl(parsed.href) && !brokenImgUrls.has(parsed.href)) {
            out += '<a href="' + safeAttr + '" target="_blank" rel="noopener noreferrer"><img class="q-thumb" src="' + safeAttr + '" alt="náhled obrázku" loading="lazy"></a>' + linkHtml;
          } else {
            out += linkHtml;
          }
        }
        out += esc(trailing);
        lastIndex = idx + rawUrl.length;
      }

      out += formatInlineMarkdown(text.slice(lastIndex));
      return out;
    }

    function isCreateInput(el) {
      return (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) && createForm.contains(el);
    }

    createForm.addEventListener('focusin', (e) => {
      if (isCreateInput(e.target)) lastTargetInput = e.target;
    });

    function insertAtCursor(input, text) {
      const target = isCreateInput(input) ? input : questionInput;
      const start = typeof target.selectionStart === 'number' ? target.selectionStart : target.value.length;
      const end = typeof target.selectionEnd === 'number' ? target.selectionEnd : target.value.length;
      const nextVal = target.value.slice(0, start) + text + target.value.slice(end);
      target.value = nextVal;
      const pos = start + text.length;
      target.focus();
      target.setSelectionRange(pos, pos);
      lastTargetInput = target;
    }

    function renderEmojiBar() {
      emojiBar.innerHTML = '';
      const hasMore = EMOJIS.length > EMOJI_PREVIEW_LIMIT;
      const visibleEmojis = emojisExpanded ? EMOJIS : EMOJIS.slice(0, EMOJI_PREVIEW_LIMIT);

      visibleEmojis.forEach((emo) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'emoji-btn';
        btn.textContent = emo;
        btn.title = 'Vložit ' + emo;
        btn.addEventListener('mousedown', (e) => {
          e.preventDefault();
          insertAtCursor(lastTargetInput, emo);
        });
        emojiBar.appendChild(btn);
      });

      if (hasMore) {
        const toggle = document.createElement('button');
        toggle.type = 'button';
        toggle.className = 'emoji-toggle';
        toggle.textContent = emojisExpanded ? 'skrýt' : '+' + (EMOJIS.length - EMOJI_PREVIEW_LIMIT);
        toggle.title = emojisExpanded ? 'skrýt ikony' : 'zobrazit další ikony';
        toggle.addEventListener('mousedown', (e) => {
          e.preventDefault();
          emojisExpanded = !emojisExpanded;
          renderEmojiBar();
        });
        emojiBar.appendChild(toggle);
      }
    }

    renderEmojiBar();

    function getSavedPin() {
      try {
        return (localStorage.getItem(PIN_KEY) || '').trim();
      } catch {
        return '';
      }
    }

    function savePinLocal(val) {
      try {
        const clean = val.trim();
        if (clean) localStorage.setItem(PIN_KEY, clean);
        else localStorage.removeItem(PIN_KEY);
      } catch {}
    }

    function syncPinInputs(value, exceptId) {
      document.querySelectorAll('input[id^="pin-"]').forEach(inp => {
        if (inp.id !== exceptId && inp.value !== value) {
          inp.value = value;
        }
      });
    }

    function onPinInput(inputEl) {
      const clean = inputEl.value.trim();
      if (inputEl.value !== clean) {
        inputEl.value = clean;
      }
      savePinLocal(clean);
      syncPinInputs(clean, inputEl.id);
    }

    async function savePin(pollId) {
      const userEl = document.getElementById('user-' + pollId);
      const pinEl = document.getElementById('pin-' + pollId);
      const errEl = document.getElementById('err-' + pollId);
      const username = (userEl ? userEl.value : '').trim();
      const pin = (pinEl ? pinEl.value : '').trim();
      if (errEl) errEl.textContent = '';

      if (!username || [...username].length < 3 || [...username].length > 12) {
        if (errEl) errEl.textContent = 'zadej přezdívku (3–12 znaků)';
        return;
      }
      if (!pin) {
        if (errEl) errEl.textContent = 'zadej PIN';
        return;
      }

      saveUsername(username);
      savePinLocal(pin);
      syncUserInputs(username, userEl ? userEl.id : '');
      syncPinInputs(pin, pinEl ? pinEl.id : '');

      const res = await fetch('/api/pin', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ username, pin })
      });
      if (!handleAuth(res)) return;
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (errEl) errEl.textContent = data.error || 'PIN se nepodařilo uložit!';
        return;
      }

      if (data.status === 'created') {
        alert('PIN pro přezdívku "' + username + '" byl uložen.');
        return;
      }

      if (data.status === 'exists') {
        const newPin = prompt('Zadej nový PIN');
        if (newPin === null) return;
        const cleanNew = newPin.trim();
        if (!cleanNew) {
          if (errEl) errEl.textContent = 'nový PIN nesmí být prázdný!';
          return;
        }
        const res2 = await fetch('/api/pin', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({ username, pin, new_pin: cleanNew })
        });
        if (!handleAuth(res2)) return;
        const data2 = await res2.json().catch(() => ({}));
        if (!res2.ok) {
          if (errEl) errEl.textContent = data2.error || 'změna PINu se nezdařila!';
          return;
        }
        savePinLocal(cleanNew);
        syncPinInputs(cleanNew, '');
        alert('Nový PIN pro username "' + username + '" byl uložen.');
      }
    }

    function updateAddBtn() {
      const atMax = optionsList.children.length >= 10;
      addOpt.disabled = atMax;
      addOpt.hidden = atMax;
    }

    updateAddBtn();

    addOpt.onclick = () => {
      if (optionsList.children.length >= 10) return;
      const n = optionsList.children.length + 1;
      const div = document.createElement('div');
      div.className = 'row';
      div.innerHTML = '<input placeholder="Odpověď ' + n + '"><button type="button" class="ghost">×</button>';
      div.querySelector('button').onclick = () => { div.remove(); updateAddBtn(); };
      optionsList.appendChild(div);
      updateAddBtn();
      const inp = div.querySelector('input');
      if (inp) {
        inp.focus();
        lastTargetInput = inp;
      }
    };

    createForm.onsubmit = async (e) => {
      e.preventDefault();
      msg.textContent = '';
      let question = document.getElementById('question').value.trim();

      if ([...question].length < 10) {
        msg.textContent = 'Otázka musí mít alespoň 10 znaků.';
        questionInput.focus();
        return;
      }

      if (!confirm('Opravdu mám založit tuto anketu?')) {
        return;
      }

      const options = [...optionsList.querySelectorAll('input')].map(i => i.value.trim()).filter(Boolean);
      const activeUserInput = document.activeElement && document.activeElement.id?.startsWith('user-')
        ? document.activeElement
        : document.querySelector('input[id^="user-"]');
      const author = ((activeUserInput ? activeUserInput.value : '') || getSavedUsername()).trim();

      if (author && question) {
        const prefix = author + ': ';
        if (!question.toLowerCase().startsWith(prefix.toLowerCase())) {
          question = prefix + question;
        }
      }

      const res = await fetch('/api/polls', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ question, options })
      });
      if (!handleAuth(res)) return;
      const data = await res.json();
      if (!res.ok) { msg.textContent = data.error || 'Chyba!'; return; }
      e.target.reset();
      autoResizeTextarea(questionInput);
      optionsList.innerHTML = '<div class="row"><input placeholder="Odpověď 1" required></div><div class="row"><input placeholder="Odpověď 2" required></div>';
      updateAddBtn();
      setCreateFormOpen(false);
      await loadPolls();
    };

    let pendingFlashPollId = null;

    function triggerVoteFlash(pollId) {
      const card = document.querySelector('.card.poll-card[data-poll-id="' + pollId + '"]');
      if (!card) return;
      card.classList.remove('vote-flash');
      void card.offsetWidth;
      card.classList.add('vote-flash');
      window.setTimeout(() => {
        card.classList.remove('vote-flash');
      }, 1000);
    }

    async function vote(pollId, optionId) {
      const input = document.getElementById('user-' + pollId);
      const pinInput = document.getElementById('pin-' + pollId);
      const errEl = document.getElementById('err-' + pollId);
      const username = (input ? input.value : '').trim();
      const pin = (pinInput ? pinInput.value : '').trim();
      errEl.textContent = '';

      if (!username || [...username].length < 3 || [...username].length > 12) {
        errEl.textContent = 'zadej username (3–12 znaků)';
        return;
      }

      saveUsername(username);
      if (pin) savePinLocal(pin);

      const res = await fetch('/api/polls/' + pollId + '/vote', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ option_id: optionId, username, pin })
      });
      if (!handleAuth(res)) return;
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        errEl.textContent = data.error || 'Hlas se nepodařilo uložit!';
        return;
      }
      pendingFlashPollId = pollId;
      await loadPolls();
    }

    async function delPoll(pollId) {
      if (!confirm('Opravdu chceš smazat tuto anketu?')) return;

      const input = document.getElementById('user-' + pollId);
      const activeInput = document.activeElement && document.activeElement.id?.startsWith('user-')
        ? document.activeElement
        : null;
      const actor = ((input ? input.value : '') || (activeInput ? activeInput.value : '') || getSavedUsername()).trim();
      const qs = actor ? '?user=' + encodeURIComponent(actor) : '';
      const res = await fetch('/api/polls/' + pollId + qs, { method: 'DELETE' });
      if (!handleAuth(res)) return;
      await loadPolls();
    }

    function esc(s) {
      return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    let lastPolls = [];
    let dataSignature = '';
    let hasRemoteUpdate = false;
    let pollObserver = null;
    const revealedPollIds = new Set();

    function computeSignature(polls) {
      return JSON.stringify(polls.map(p => ({
        id: p.id,
        q: p.question,
        opts: (p.options || []).map(o => [o.id, o.text, o.votes]),
        voters: (p.voters || []).map(v => [v.username, v.option_id, v.voted_at])
      })));
    }

    function setReloadBannerVisible(visible) {
      hasRemoteUpdate = visible;
      reloadBannerBtn.classList.toggle('is-visible', visible);
    }

    function setupPollScrollReveal(root) {
      if (pollObserver) pollObserver.disconnect();
      const cards = [...root.querySelectorAll('.poll-card')];
      if (!cards.length) return;

      if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        cards.forEach(c => {
          c.classList.add('is-visible');
          if (c.dataset.pollId) revealedPollIds.add(c.dataset.pollId);
        });
        return;
      }

      const vh = window.innerHeight || document.documentElement.clientHeight;
      let initialDelayIdx = 0;

      cards.forEach(card => {
        const pid = card.dataset.pollId;
        if (revealedPollIds.has(pid)) {
          card.classList.add('is-visible');
          return;
        }
        const rect = card.getBoundingClientRect();
        if (rect.top < vh * 0.95) {
          const delay = Math.min(initialDelayIdx * 100, 800);
          initialDelayIdx++;
          window.setTimeout(() => {
            requestAnimationFrame(() => card.classList.add('is-visible'));
          }, delay);
          if (pid) revealedPollIds.add(pid);
        }
      });

      pollObserver = new IntersectionObserver((entries) => {
        let batchIdx = 0;
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            const card = entry.target;
            const pid = card.dataset.pollId;
            if (pid) revealedPollIds.add(pid);
            const delay = Math.min(batchIdx * 80, 400);
            batchIdx++;
            window.setTimeout(() => {
              card.classList.add('is-visible');
            }, delay);
            pollObserver.unobserve(card);
          }
        });
      }, { threshold: 0.08, rootMargin: '0px 0px -24px 0px' });

      cards.forEach(card => {
        if (!card.classList.contains('is-visible') && !revealedPollIds.has(card.dataset.pollId)) {
          pollObserver.observe(card);
        }
      });
    }

    function syncUserInputs(value, exceptId) {
      document.querySelectorAll('input[id^="user-"]').forEach(inp => {
        if (inp.id !== exceptId && inp.value !== value) {
          inp.value = value;
        }
      });
    }

    function sanitizeVoterOptionLabel(text) {
      return String(text || '')
        .replace(/(https:\/\/[^\s<>"']+)/g, (rawUrl) => {
          const match = rawUrl.match(/^(.*?)([.,!?;:)\]]*)$/);
          const trailing = match ? match[2] : '';
          return 'URL' + trailing;
        })
        .replace(/\*\*([^*]+?)\*\*/g, '$1')
        .replace(/\*([^*]+?)\*/g, '$1');
    }

    function updatePollVoteStates(polls) {
      const savedUser = getSavedUsername().toLowerCase();
      polls.forEach((p) => {
        const voters = p.voters || [];
        const myVote = savedUser
          ? voters.find(v => (v.username || '').trim().toLowerCase() === savedUser)
          : null;

        p.options.forEach((o) => {
          const btn = document.getElementById('opt-' + p.id + '-' + o.id);
          if (!btn) return;
          const isMine = !!(myVote && myVote.option_id === o.id);
          btn.classList.toggle('mine', isMine);
          btn.disabled = !!myVote;
        });

        const statusEl = document.getElementById('status-' + p.id);
        if (statusEl) {
          statusEl.innerHTML = myVote
            ? '<div class="muted" style="text-align:center">už jsi hlasoval pod přezdívkou "<b>' + esc(myVote.username) + '</b>"</div>'
            : '';
        }
      });
    }

    function renderPolls(polls) {
      const currentInput = document.activeElement && (document.activeElement.id?.startsWith('user-') || document.activeElement.id?.startsWith('pin-'))
        ? document.activeElement
        : null;
      const activeInputId = currentInput ? currentInput.id : null;
      const caretPos = currentInput ? currentInput.selectionStart : null;
      const savedUser = getSavedUsername().toLowerCase();
      const root = document.getElementById('polls');
      const totalPolls = polls.length;
      const latestVotedPollId = findLatestVotedPollId(polls);

      root.innerHTML = polls.map((p, idx) => {
        const total = p.options.reduce((a, b) => a + b.votes, 0);
        const optMap = Object.fromEntries(p.options.map(o => [o.id, o.text]));
        const voters = p.voters || [];
        const myVote = savedUser
          ? voters.find(v => (v.username || '').trim().toLowerCase() === savedUser)
          : null;

        const opts = p.options.map(o => {
          const pct = total ? Math.round(o.votes * 100 / total) : 0;
          const isMine = myVote && myVote.option_id === o.id;
          const cls = 'vote-btn' + (isMine ? ' mine' : '');
          const disabled = myVote ? 'disabled' : '';
          return '<div class="opt notap">' +
            '<button id="opt-' + p.id + '-' + o.id + '" ' + disabled + ' class="' + cls + '" onclick="vote(\'' + p.id + '\',\'' + o.id + '\')">' +
              '<span class="opt-bar" style="width:' + pct + '%"></span>' +
              '<span class="opt-label answers">' + formatRichText(o.text) + '</span>' +
            '</button>' +
            '<span class="opt-stat">' + o.votes + ' (' + pct + '%)</span>' +
          '</div>';
        }).join('');

        const votersHtml = voters.length
          ? voters.map(v => '<b>' + esc(v.username) + '</b> (' + esc(sanitizeVoterOptionLabel(optMap[v.option_id] || '')) + ')').join(', ')
          : '—';
        const votersCount = voters.length ? ' [<b class="bigger">' + voters.length + '</b>]' : '';
        const statusHtml = myVote
          ? '<div class="muted" style="text-align:center">už jsi hlasoval pod přezdívkou "<b>' + esc(myVote.username) + '</b>"</div>'
          : '';
        const badgeNum = idx + 1;
        const isLatestVote = p.id === latestVotedPollId;
        const latestBadgeHtml = isLatestVote
          ? '<div class="latest-vote-row"><span class="latest-vote-badge noselect" title="v této anketě se hlasovalo naposledy"><span class="latest-vote-dot"></span>poslední hlasování</span></div>'
          : '';
        const editBtnHtml = canEditPoll(p)
          ? '<button type="button" title="Anketu lze editovat max. 5 minut od vytvoření, pokud se v ní nehlasovalo." class="warn" onclick="editPoll(\'' + p.id + '\')">Edit</button>'
          : '';

        return '<div class="card poll-card' + (isLatestVote ? ' is-latest-vote' : '') + '" data-poll-id="' + p.id + '">' +
          latestBadgeHtml + '<div class="head noselect"><div class="title-wrap"><span class="poll-index"><span class="poll-index-num">' + badgeNum + '</span>/' + totalPolls + '</span><span class="question">' + formatRichText(p.question) + '</span></div>' + editBtnHtml + '<button class="danger" onclick="delPoll(\'' + p.id + '\')">Smazat</button></div>' +
          '<div class="user-row">' +
            '<input id="user-' + p.id + '" class="user-input" maxlength="12" placeholder="Moje přezdívka (max. 12 znaků)" value="' + esc(getSavedUsername()) + '" oninput="onUserInput(this)">' +
            '<input id="pin-' + p.id + '" type="password" class="pin-input" maxlength="30" placeholder="PIN" value="' + esc(getSavedPin()) + '" oninput="onPinInput(this)">' +
            '<button type="button" class="pin-save-btn noselect notap" title="uložit / změnit PIN" aria-label="uložit PIN" onclick="savePin(\'' + p.id + '\')">💾</button>' +
          '</div>' +
          opts +
          '<div id="status-' + p.id + '">' + statusHtml + '</div>' +
          '<div class="err noselect notap" id="err-' + p.id + '"></div>' +
          '<div class="total noselect notap">celkem hlasů: ' + total + '</div>' +
          '<div class="muted" style="margin-top:.5rem;padding-top:1rem;border-top:2px solid #333">hlasy' + votersCount +': ' + votersHtml + '</div>' +
        '</div>';
      }).join('');

      setupPollScrollReveal(root);

      if (pendingFlashPollId) {
        const flashId = pendingFlashPollId;
        pendingFlashPollId = null;
        requestAnimationFrame(() => triggerVoteFlash(flashId));
      }

      if (activeInputId) {
        const restored = document.getElementById(activeInputId);
        if (restored) {
          restored.focus();
          if (caretPos !== null) restored.setSelectionRange(caretPos, caretPos);
        }
      }
    }

    function onUserInput(inputEl) {
      const clean = sanitizeUsername(inputEl.value);
      if (inputEl.value !== clean) {
        inputEl.value = clean;
      }
      saveUsername(clean);
      syncUserInputs(clean, inputEl.id);
      updatePollVoteStates(lastPolls);
    }

    function updateScrollTopBtn() {
      const y = window.scrollY || window.pageYOffset || document.documentElement.scrollTop || 0;
      scrollTopBtn.classList.toggle('is-visible', y > 100);
    }

    scrollTopBtn.addEventListener('click', () => {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    reloadBannerBtn.addEventListener('click', async () => {
      setReloadBannerVisible(false);
      await loadPolls();
    });

    window.addEventListener('scroll', updateScrollTopBtn, { passive: true });
    updateScrollTopBtn();

    async function loadPolls() {
      const res = await fetch('/api/polls', { cache: 'no-store' });
      if (!handleAuth(res)) return;
      const polls = await res.json();
      lastPolls = polls;
      dataSignature = computeSignature(polls);
      setReloadBannerVisible(false);
      renderPolls(lastPolls);
    }

    async function checkRemoteChanges() {
      if (document.hidden) return;
      const activeEl = document.activeElement;
      if (!createForm.hidden && activeEl && createForm.contains(activeEl)) return;
      try {
        const res = await fetch('/api/polls', { cache: 'no-store' });
        if (!handleAuth(res)) return;
        if (!res.ok) return;
        const polls = await res.json();
        const sig = computeSignature(polls);
        if (dataSignature && sig !== dataSignature) {
          setReloadBannerVisible(true);
        }
      } catch {}
    }

    loadPolls();
    window.setInterval(checkRemoteChanges, 12000);
  </script>
</body>
</html>`
