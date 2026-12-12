# CRAAP Web Assistant – PHP Native API

PHP 8.1+ (extensions: curl, openssl, intl optional). No framework, no database.

## Run locally
```bash
php -S localhost:8000 -t public public/index.php
```
Apache: point DocumentRoot to `public/` (`.htaccess` included).
Nginx: `try_files $uri /index.php?$query_string;`

Optional env var: `CRAAP_ALLOWED_ORIGIN=https://your-frontend.example` (default `*`).

## Structure
```
data/questions.json        15 questions, answers (value 1 / 0.5 / 0), tips
public/index.php           router
src/QuestionRepository.php reads the JSON
src/UrlInspector.php       HTTPS + SSL/TLS + domain structure + scoring
src/WhoisClient.php        WHOIS over port 43 (no raw output returned)
src/NetGuard.php           SSRF protection (public IPs only)
```

## Endpoints
| Method | Path | Description |
|---|---|---|
| GET | `/questions` | all questions; filter with `?dimension=currency\|relevance\|authority\|accuracy\|purpose` |
| GET | `/questions/{id}` | one question (1–15) |
| POST | `/check-url` | body `{"url":"https://contoh-berita.co.id/artikel"}` |
| GET | `/health` | health check |

```bash
curl http://localhost:8000/questions?dimension=authority
curl -X POST http://localhost:8000/check-url \
     -H "Content-Type: application/json" \
     -d '{"url":"https://example.com/artikel"}'
```

All responses: `{"success":true,"data":{...}}` or `{"success":false,"error":{"code","message"}}`.

## /check-url result (abridged)
`https` (active, final_url, redirect_chain, http_status) · `ssl` (status valid/expired/untrusted/…, issuer,
valid_to, days_remaining) · `whois` (registrar, created_at, expires_at, age_days, name_servers, flags) ·
`domain_structure` (ok/review/suspicious + flags) · `technical_score.percent` (HTTPS 30 + SSL 30 + domain 20 + WHOIS 20) ·
`summary` (ready-to-render rows for the "Audit teknis" card).

## Notes
- URLs are never logged or stored.
- SSRF guard: only ports 80/443, public IPs only, redirects re-validated and connections pinned to the validated IP.
- WHOIS needs outbound TCP port 43; if blocked, `whois.status` = `unavailable` (neutral score, not a failure).
- Registrable-domain detection uses a short built-in list of multi-level suffixes (co.id, go.id, …).
  For full accuracy use the Public Suffix List.
- Add rate limiting (e.g. at nginx / Cloudflare) before public deployment, since each call makes outbound requests.
