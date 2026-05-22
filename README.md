# Flat Circle · flat²

Hey — welcome to **Flat Circle**, a tiny security reverse-proxy you can actually run.

I like tools you can flip on with a terminal, stare at while it behaves, and *understand*. This one sits in front of your real app (`ORIGIN_URL`), watches how each IP behaves, gives every request an honest numeric risk score (0–100), and then chooses what kind of reality to show the caller:

- **NORMAL** → “You look fine.” Full forward to origin.
- **SUSPICIOUS** → Still forward — but add a deterministic delay and trim extra flourish from the response (smaller payloads, lighter headers).
- **HOSTILE** → **Never** hit your backend. Reply with convincing **fake JSON** so automated junk burns time in Disneyland while your system stays untouched.

Machine learning isn’t steering the verdicts — **rules + session memory** do. Optional **OpenAI** only fires in the hostile lane (`temperature: 0`) to synthesize harmless decoys. No key? You still get a valid static fake API response — the proxy doesn’t implode.

Logs drop as JSON Lines under `logs/events.jsonl` so you can tail them like the old days at the lab bench.

Repo: **[github.com/Joshbrooks237/flat2](https://github.com/Joshbrooks237/flat2)**

---

## How it ticks (mental model)

Think of three layers glued together cleanly:

| Piece | Role |
|--------|------|
| **Session store** | Per‑IP sliding window (~60 s), capped history, rolling average score, hostile decoy cache. |
| **Classifier** | Deterministic score from rate-ish signals, sticky paths, naughty literals (`/admin`, `/login`, `/.env`), missing basic headers. |
| **Routing** | Score → tier → either **forward**, **delayed forward**, or **honeypot JSON**. |

The loop for every HTTP hit:

1. Read client IP · get/create session · append this request · trim old timestamps.
2. `classifyRequest(req, session)` → `{ score, reason[] }`.
3. Snapshot risk onto `riskScoreHistory` (caps apply).
4. Route · log · ship response.

Nothing sneaky routes through the language model — if you inspect `src/` you’ll see the split on purpose.

---

## Quick run

```bash
git clone https://github.com/Joshbrooks237/flat2.git
cd flat2
cp .env.example .env     # EDIT: ORIGIN_URL (required), OPENAI_API_KEY (optional for hostile text)
npm install
npm run dev              # loads .env via dotenv, tsx watches src
# production-ish: npm run build && npm start
```

Flip `ORIGIN_URL` to wherever your innocent app listens. Flip `PORT` if 8080 is busy.

---

## Environment cheat sheet

| Variable | Purpose |
|-----------|---------|
| `ORIGIN_URL` | Required — upstream you protect. |
| `OPENAI_API_KEY` | Optional — blank = static hostile JSON; filled = deterministic LLM honeypots. |
| `PORT` | Listener (default **8080**). |
| `FC_LOG_PATH` | JSONL log path (default `logs/events.jsonl`). |
| `FC_OPENAI_MODEL` | e.g. `gpt-4o-mini` |
| `FC_OPENAI_TIMEOUT_MS` | Abort slow calls (default **12000**) |
| `FC_SUSPICIOUS_MAX_BYTES` | Trunc cap for suspicious tier upstream bodies |

---

## File map (`src/`)

| File | What it does |
|------|----------------|
| `index.ts` | Fastify server, canonical request lifecycle. |
| `sessionStore.ts` | Stateful `Map` of sessions keyed by IP. |
| `classifier.ts` | Pure-ish scoring (`classifyRequest(req, session)`). |
| `routing.ts` | Tiers · delays · decision enums. |
| `proxy.ts` | `fetch`-based forwarding, hop‑by‑hop sanity. |
| `honeypot.ts` | Hostile JSON only (+ per‑session cache). |
| `logger.ts` | Append-only audit glue. |
| `types.ts` | Shared contracts. |

---

## Safety stance (straight talk)

1. Routing never calls OpenAI — only hostile responses do.
2. Hostile tier **never contacts** `ORIGIN_URL`. Your data doesn’t leak through that path.
3. Suspicious tier still proxies — truncation + delay are deterministic; gzipped upstream bodies truncated raw can misbehave (known MVP trade‑off).

---

## License

MIT — hack it, ship it, teach someone else how it works. That part’s the fun.

*— Built small on purpose.*
