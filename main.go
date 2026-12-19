package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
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
}

type Option struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	Votes int    `json:"votes"`
}

type Store struct {
	mu    sync.RWMutex
	path  string
	Polls []Poll `json:"polls"`
}

func newStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	s := &Store{path: path, Polls: []Poll{}}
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
	return s, nil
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
	addr := envOr("ADDR", ":8080")
	dataFile := envOr("DATA_FILE", "/data/polls.json")

	store, err := newStore(dataFile)
	if err != nil {
		log.Fatalf("store init failed: %v", err)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, indexHTML)
	})

	mux.HandleFunc("/api/polls", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			store.mu.RLock()
			defer store.mu.RUnlock()
			writeJSON(w, http.StatusOK, store.Polls)

		case http.MethodPost:
			var req struct {
				Question string   `json:"question"`
				Options  []string `json:"options"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "neplatný JSON"})
				return
			}
			q := strings.TrimSpace(req.Question)
			if q == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "chybí otázka"})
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
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "počet odpovědí musí být 2 až 10"})
				return
			}

			poll := Poll{
				ID:        randID(6),
				Question:  q,
				Options:   opts,
				Voters:    []VoteEntry{},
				CreatedAt: time.Now().UTC(),
			}

			store.mu.Lock()
			store.Polls = append([]Poll{poll}, store.Polls...)
			err := store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nepodařilo se uložit JSON"})
				return
			}
			writeJSON(w, http.StatusCreated, poll)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})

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
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "anketa nenalezena"})
				return
			}
			store.Polls = append(store.Polls[:idx], store.Polls[idx+1:]...)
			err := store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nepodařilo se uložit JSON"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
			return
		}

		// POST /api/polls/{id}/vote
		if len(parts) == 2 && parts[1] == "vote" && r.Method == http.MethodPost {
			var req struct {
				OptionID string `json:"option_id"`
				Username string `json:"username"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "neplatný JSON"})
				return
			}
			username := strings.TrimSpace(req.Username)
			runeLen := utf8.RuneCountInString(username)
			if req.OptionID == "" || runeLen < 3 || runeLen > 12 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username musí mít 3 až 12 znaků a vyber odpověď"})
				return
			}

			normUser := strings.ToLower(username)

			store.mu.Lock()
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
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "anketa nenalezena"})
				return
			}
			if alreadyVoted {
				store.mu.Unlock()
				writeJSON(w, http.StatusConflict, map[string]string{"error": "Hele kámo, už jsi hlasoval!"})
				return
			}
			if !foundOpt || updated == nil {
				store.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "odpověď nenalezena"})
				return
			}

			err := store.saveLocked()
			store.mu.Unlock()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nepodařilo se uložit JSON"})
				return
			}
			writeJSON(w, http.StatusOK, updated)
			return
		}

		w.WriteHeader(http.StatusMethodNotAllowed)
	})

	log.Printf("listening on %s (data: %s)", addr, dataFile)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

const indexHTML = `<!doctype html>
<html lang="cs">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Interní ankety HMC</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 720px; margin: 2rem auto; padding: 0 1rem; background: #111; color: #eee; }
    .card { background: #1c1c1e; border: 1px solid #333; border-radius: 5px; padding: 1rem; margin-bottom: 1rem; }
    .card.create-card { background: #16202d; border-color: #2b4c7e; box-shadow: inset 0 0 0 1px rgba(59, 130, 246, .15); }
    input, button { font: inherit; padding: .55rem .75rem; border-radius: 5px; border: 1px solid #444; background: #262629; color: #fff; }
    input.user-input { font-family: monospace; background: #172133; border-color: #3b82f6; }
    input.user-input:focus { outline: none; border-color: #93c5fd; box-shadow: 0 0 0 2px rgba(59, 130, 246, .25); }
    button { cursor: pointer; background: #2563eb; border-color: #2563eb; }
    button.danger { background: #991b1b; border-color: #991b1b; }
    button.ghost { background: #2c2c30; border-color: #444; }
    .row { display: flex; gap: .5rem; margin-bottom: .5rem; align-items: center; }
    .row input { flex: 1; }
    .create-actions .submit-btn { margin-left: auto; }
    .opt { font-family: monospace; font-size: 1.2rem; font-weight: bold; display: flex; justify-content: space-between; align-items: center; gap: .75rem; margin: .4rem 0; }
    .opt button.vote-btn { position: relative; overflow: hidden; flex: 1; text-align: left; background: #262629; border-color: #3f3f46; }
    .opt button.vote-btn:hover:not(:disabled) { border-color: #60a5fa; }
    .opt button.vote-btn.mine { border-color: #4b83c8; background: #182942; }
    .opt-bar { position: absolute; left: 0; top: 0; bottom: 0; width: 0; background: rgba(59, 130, 246, .22); pointer-events: none; transition: width .25s ease; }
    .opt button.vote-btn.mine .opt-bar { background: rgba(59, 130, 246, .45); }
    .opt-label { position: relative; z-index: 1; }
    .opt-stat { min-width: 7.5rem; text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
    .head { display: flex; justify-content: space-between; align-items: start; gap: 1rem; }
    .title-wrap { display: flex; align-items: baseline; gap: .55rem; flex-wrap: wrap; }
    .poll-index { display: inline-flex; align-items: center; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .78rem; font-weight: 700; font-variant-numeric: tabular-nums; line-height: 1.2; white-space: nowrap; color: #fde68a; background: rgba(180, 110, 10, .26); border: 1px solid rgba(245, 158, 11, .55); border-radius: 999px; padding: .18rem .58rem; }
    .muted { color: #9ca3af; font-size: .9rem; }
    .err { color: #f87171; font-weight: 700; text-align: center; margin: .45rem 0; }
    .total { color: #9ca3af; font-size: .9rem; font-weight: 700; text-align: center; margin-top: .35rem; }
    .site-title { display: flex; align-items: center; gap: .75rem; margin: 0 0 1.25rem; }
    .site-logo { width: 64px; height: auto; border-radius: 5px; object-fit: contain; flex: 0 0 auto; }
    .emoji-bar { display: flex; flex-wrap: wrap; gap: .35rem; margin: .25rem 0 .65rem; }
    .emoji-btn { padding: .3rem .52rem; font-size: 1rem; line-height: 1.1; background: #23252b; border: 1px solid #3f444e; border-radius: 5px; }
    .emoji-btn:hover { border-color: #7aa7d9; background: #2c313b; }

    /* doladění designu */
    body {
      font-family: system-ui, sans-serif;
      max-width: 1000px;
      min-height: 100dvh;
      margin: 0 auto;
      padding: 2rem 1rem;
      background: linear-gradient(180deg, #000 0%, #141414 58%, #1f1f1f 100%);
      background-attachment: fixed;
      color: #eee;
    }
    .card { background: #191a1e; border: 1px solid #2e3138; border-radius: 5px; padding: 1rem; margin-bottom: 1rem; }
    .card.create-card { background: #141c26; border-color: #273c57; box-shadow: inset 0 0 0 1px rgba(148, 163, 184, .08); }
    input, button { font: inherit; padding: .55rem .75rem; border-radius: 7px; border: 1px solid #3c404a; background: #23252b; color: #fff; }
    input.user-input { background: #121a24; border-color: #3a6899; }
    input.user-input:focus { outline: none; border-color: #7aa7d9; box-shadow: 0 0 0 2px rgba(59, 130, 246, .18); }
    button { cursor: pointer; background: #235390; border-color: #2b62a8; }
    button.danger { background: #991b1b; border-color: #991b1b; }
    button.ghost { background: #282b32; border-color: #3f444e; }
  </style>
  <meta name="google" content="notranslate">
  <meta name="format-detection" content="address=no">
  <meta name="format-detection" content="date=no">
  <meta name="format-detection" content="email=no">
  <meta name="format-detection" content="telephone=no">
  <meta name="description" content="HMC GAMES: znovuzrozené legendární indie studio. Tvoříme hudbu a počítačové hry od roku 1989.">
  <meta name="author" content="Fred Brooker & Google Gemini">
  <link rel="apple-touch-startup-image" href="https://hmcgames.com/img/logo.webp" type="image/webp">
  <link rel="apple-touch-icon" href="https://hmcgames.com/img/favicon-152.webp" type="image/webp" sizes="152x152">
  <link rel="apple-touch-icon" href="https://hmcgames.com/img/favicon-167.webp" type="image/webp" sizes="167x167">
  <link rel="apple-touch-icon" href="https://hmcgames.com/img/favicon-180.webp" type="image/webp" sizes="180x180">
  <link rel="icon" href="https://hmcgames.com/img/favicon-16.webp" type="image/webp" sizes="16x16">
  <link rel="icon" href="https://hmcgames.com/img/favicon-24.webp" type="image/webp" sizes="24x24">
  <link rel="icon" href="https://hmcgames.com/img/favicon-29.webp" type="image/webp" sizes="29x29">
  <link rel="icon" href="https://hmcgames.com/img/favicon-32.webp" type="image/webp" sizes="32x32">
  <link rel="icon" href="https://hmcgames.com/img/favicon-40.webp" type="image/webp" sizes="40x40">
  <link rel="icon" href="https://hmcgames.com/img/favicon-48.webp" type="image/webp" sizes="48x48">
  <link rel="icon" href="https://hmcgames.com/img/favicon-57.webp" type="image/webp" sizes="57x57">
  <link rel="icon" href="https://hmcgames.com/img/favicon-58.webp" type="image/webp" sizes="58x58">
  <link rel="icon" href="https://hmcgames.com/img/favicon-60.webp" type="image/webp" sizes="60x60">
  <link rel="icon" href="https://hmcgames.com/img/favicon-64.webp" type="image/webp" sizes="64x64">
  <link rel="icon" href="https://hmcgames.com/img/favicon-70.webp" type="image/webp" sizes="70x70">
  <link rel="icon" href="https://hmcgames.com/img/favicon-72.webp" type="image/webp" sizes="72x72">
  <link rel="icon" href="https://hmcgames.com/img/favicon-76.webp" type="image/webp" sizes="76x76">
  <link rel="icon" href="https://hmcgames.com/img/favicon-87.webp" type="image/webp" sizes="87x87">
  <link rel="icon" href="https://hmcgames.com/img/favicon-96.webp" type="image/webp" sizes="96x96">
  <link rel="icon" href="https://hmcgames.com/img/favicon-114.webp" type="image/webp" sizes="114x114">
  <link rel="icon" href="https://hmcgames.com/img/favicon-120.webp" type="image/webp" sizes="120x120">
  <link rel="icon" href="https://hmcgames.com/img/favicon-128.webp" type="image/webp" sizes="128x128">
  <link rel="icon" href="https://hmcgames.com/img/favicon-144.webp" type="image/webp" sizes="144x144">
  <link rel="icon" href="https://hmcgames.com/img/favicon-150.webp" type="image/webp" sizes="150x150">
  <link rel="icon" href="https://hmcgames.com/img/favicon-152.webp" type="image/webp" sizes="152x152">
  <link rel="icon" href="https://hmcgames.com/img/favicon-167.webp" type="image/webp" sizes="167x167">
  <link rel="icon" href="https://hmcgames.com/img/favicon-180.webp" type="image/webp" sizes="180x180">
  <link rel="icon" href="https://hmcgames.com/img/favicon-192.webp" type="image/webp" sizes="192x192">
  <link rel="icon" href="https://hmcgames.com/img/favicon-196.webp" type="image/webp" sizes="196x196">
  <link rel="icon" href="https://hmcgames.com/img/favicon-256.webp" type="image/webp" sizes="256x256">
  <link rel="icon" href="https://hmcgames.com/img/favicon-310.webp" type="image/webp" sizes="310x310">
  <link rel="icon" href="https://hmcgames.com/img/favicon-320.webp" type="image/webp" sizes="320x320">
</head>
<body>
  <h1 class="site-title">
    <img src="https://hmcgames.com/img/logo.webp" alt="HMC" class="site-logo">
    Interní ankety
  </h1>
  <form class="card create-card" id="createForm">
    <div class="row">
      <input id="question" placeholder="Tvoje otázka ..." required>
    </div>
    <div id="optionsList">
      <div class="row"><input placeholder="Odpověď 1" required></div>
      <div class="row"><input placeholder="Odpověď 2" required></div>
    </div>
    <div class="emoji-bar" id="emojiBar" aria-label="rychlé vložení emojis"></div>
    <div class="row create-actions">
      <button type="button" class="ghost" id="addOpt">+ další odpověď (10 max)</button>
      <button type="submit" class="submit-btn">Vytvořit anketu</button>
    </div>
    <div class="muted" id="msg"></div>
  </form>
  <div id="polls"></div>
  <script>
    const optionsList = document.getElementById('optionsList');
    const addOpt = document.getElementById('addOpt');
    const msg = document.getElementById('msg');
    const USER_KEY = 'ankety_username';
    const createForm = document.getElementById('createForm');
    const questionInput = document.getElementById('question');
    const emojiBar = document.getElementById('emojiBar');
    const EMOJIS = ['👍', '👎', '❌', '✅', '❓', '💡', '🔥', '🎧', '⏳', '☠️', '🤖', '😃', '😶‍🌫️', '💩'];

    let lastTargetInput = questionInput;

    function isCreateInput(el) {
      return el instanceof HTMLInputElement && createForm.contains(el);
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

    EMOJIS.forEach((emo) => {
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

    function getSavedUsername() {
      try {
        return [...(localStorage.getItem(USER_KEY) || '').trim()].slice(0, 12).join('');
      } catch {
        return '';
      }
    }

    function saveUsername(val) {
      try {
        const clean = [...val.trim()].slice(0, 12).join('');
        if (clean) localStorage.setItem(USER_KEY, clean);
        else localStorage.removeItem(USER_KEY);
      } catch {}
    }

    function updateAddBtn() {
      addOpt.disabled = optionsList.children.length >= 10;
    }

    addOpt.onclick = () => {
      if (optionsList.children.length >= 10) return;
      const n = optionsList.children.length + 1;
      const div = document.createElement('div');
      div.className = 'row';
      div.innerHTML = '<input placeholder="Odpověď ' + n + '"><button type="button" class="ghost">×</button>';
      div.querySelector('button').onclick = () => { div.remove(); updateAddBtn(); };
      optionsList.appendChild(div);
      updateAddBtn();
    };

    createForm.onsubmit = async (e) => {
      e.preventDefault();
      msg.textContent = '';
      let question = document.getElementById('question').value.trim();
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
      const data = await res.json();
      if (!res.ok) { msg.textContent = data.error || 'Chyba'; return; }
      e.target.reset();
      optionsList.innerHTML = '<div class="row"><input placeholder="Odpověď 1" required></div><div class="row"><input placeholder="Odpověď 2" required></div>';
      updateAddBtn();
      loadPolls();
    };

    async function vote(pollId, optionId) {
      const input = document.getElementById('user-' + pollId);
      const errEl = document.getElementById('err-' + pollId);
      const username = (input ? input.value : '').trim();
      errEl.textContent = '';

      if (!username || [...username].length < 3 || [...username].length > 12) {
        errEl.textContent = 'zadej username (3–12 znaků)';
        return;
      }

      saveUsername(username);

      const res = await fetch('/api/polls/' + pollId + '/vote', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ option_id: optionId, username })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        errEl.textContent = data.error || 'hlas se nepodařilo uložit';
        return;
      }
      loadPolls();
    }

    async function delPoll(pollId) {
      const poll = lastPolls.find(p => p.id === pollId);
      const label = poll ? '"' + poll.question + '"' : 'tuto anketu';
      if (!confirm('Opravdu smazat anketu ' + label + '?')) return;
      await fetch('/api/polls/' + pollId, { method: 'DELETE' });
      loadPolls();
    }

    function esc(s) {
      return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    let lastPolls = [];

    function syncUserInputs(value, exceptId) {
      document.querySelectorAll('input[id^="user-"]').forEach(inp => {
        if (inp.id !== exceptId && inp.value !== value) {
          inp.value = value;
        }
      });
    }

    function renderPolls(polls) {
      const currentInput = document.activeElement && document.activeElement.id?.startsWith('user-')
        ? document.activeElement
        : null;
      const activePollId = currentInput ? currentInput.id.replace('user-', '') : null;
      const caretPos = currentInput ? currentInput.selectionStart : null;

      const savedUser = getSavedUsername().toLowerCase();
      const root = document.getElementById('polls');
      const totalPolls = polls.length;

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
          return '<div class="opt">' +
            '<button ' + disabled + ' class="' + cls + '" onclick="vote(\'' + p.id + '\',\'' + o.id + '\')">' +
              '<span class="opt-bar" style="width:' + pct + '%"></span>' +
              '<span class="opt-label">' + esc(o.text) + '</span>' +
            '</button>' +
            '<span class="opt-stat">' + o.votes + ' (' + pct + '%)</span>' +
          '</div>';
        }).join('');

        const votersHtml = voters.length
          ? voters.map(v => '<b>' + esc(v.username) + '</b> (' + esc(optMap[v.option_id] || '') + ')').join(', ')
          : 'zatím nikdo';

        const statusHtml = myVote
          ? '<div class="muted" style="text-align:center">už jsi hlasoval jako <strong>' + esc(myVote.username) + '</strong></div>'
          : '';

        return '<div class="card">' +
          '<div class="head"><div class="title-wrap"><span class="poll-index">' + (idx + 1) + '/' + totalPolls + '</span><strong>' + esc(p.question) + '</strong></div><button class="danger" onclick="delPoll(\'' + p.id + '\')">Smazat</button></div>' +
          '<div class="row" style="margin-top:.6rem"><input id="user-' + p.id + '" class="user-input" maxlength="12" placeholder="Tvůj username (max. 12 znaků)" value="' + esc(getSavedUsername()) + '" oninput="onUserInput(this)"></div>' +
          opts +
          statusHtml +
          '<div class="err" id="err-' + p.id + '"></div>' +
          '<div class="total">celkem hlasů: ' + total + '</div>' +
          '<div class="muted" style="margin-top:.5rem;padding-top:1rem;border-top:2px solid #333">hlasy: ' + votersHtml + '</div>' +
        '</div>';
      }).join('');

      if (activePollId) {
        const restored = document.getElementById('user-' + activePollId);
        if (restored) {
          restored.focus();
          if (caretPos !== null) restored.setSelectionRange(caretPos, caretPos);
        }
      }
    }

    function onUserInput(inputEl) {
      saveUsername(inputEl.value);
      syncUserInputs(inputEl.value, inputEl.id);
      renderPolls(lastPolls);
    }

    async function loadPolls() {
      const res = await fetch('/api/polls');
      lastPolls = await res.json();
      renderPolls(lastPolls);
    }

    loadPolls();
  </script>
</body>
</html>`
