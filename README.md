# crowdsec_opengraph

> **Disclaimer:** this module was mostly vibe coded, written largely with an
> AI assistant. It runs on my own servers, but it hasn't had a thorough
> review or a security audit. Read the code before you use it, and test it on
> your own setup first. Use at your own risk.

OpenGraph tags in the CrowdSec bot detection challenge page (nginx + Lua).

## About

CrowdSec's AppSec bot detection answers unknown clients with a challenge
page, a small JavaScript proof of work that a browser solves on its own.
Link preview fetchers can't run it. Messengers (Signal, WhatsApp, iMessage,
Telegram), fediverse servers (Mastodon & co.), Matrix, Slack, forums. They
read the challenge page instead of the real one, and the preview shows the
challenge page's title or nothing.

This module copies what Anubis calls "Open Graph passthrough": the challenge
page itself gets the real page's preview tags (`og:title`, `og:description`,
`og:image`, ...). Previewers read those and everybody else still has to pass 
the challenge to see the page. The tags are public metadata and come from a
cache, so a client that fakes a previewer's user agent gets the preview and
nothing more.

## How a request is handled

The challenge template contains a placeholder, the marker

```html
<meta name="crowdsec-opengraph">
```

Three nginx phases work together, the CrowdSec bouncer runs in between, in
the access phase.

1. **rewrite** – before the bouncer.
   Only requests that could get the challenge *and* could want a preview are
   considered: GET/HEAD, no challenge cookie yet, HTML accepted, no query
   string, no static file. For these, the URL is looked up in the cache.
   On a miss, a link preview user agent on a host known to challenge fetches
   the tags right away. The previewer waits (at most `max_wait_ms`), so its
   one and only request already gets them. Only one fetch per URL runs at a
   time. Previewers arriving in parallel wait for it.

2. **header_filter** – the response headers are about to go out.
   The bouncer writes the challenge page itself, so it has no upstream,
   doesn't come from a cache, isn't a file and isn't a redirect. Such an HTML
   response may be the challenge page. Its body may change, so
   `Content-Length` is dropped and it's marked `no-store`, so a proxy in
   front never caches it and serves it to others.

3. **body_filter** – the body passes through.
   If the marker is in it, this is actually the challenge page:
   - the host is remembered as "challenging" for `challenging_ttl`. Only on
     such hosts do previewers start a fetch in phase 1, so the module needs
     no host list and costs almost nothing on hosts without bot detection.
   - the marker is replaced with the cached tags (or simply removed).
   - on a cache miss, a background fetch fills the cache for the next
     request, whoever sent this one, so unknown previewers profit, too.

### The fetch

nginx fetches the real page itself: from the listener (address:port) the
request arrived on, with `Host` = `$host`, the name nginx picked the server
block by. It reads at most `max_read_bytes`, up to `</head>`, follows at most
two redirects on the same host and keeps only `og:*`, `twitter:*` and
`description`, plus fallbacks: `og:title` from `<title>`, `og:description`
from `description`, `og:url` from the page's address. The tags are rebuilt
from the parsed values and escaped; upstream HTML is never copied into the
challenge page.

CrowdSec has to let the fetch through (see Installation, step 3), or it gets
the challenge itself. The module recognises that and caches nothing.

### Load

Cache: `cache_ttl` for pages with tags, `empty_cache_ttl` for pages without
tags and for errors. At most `previewer_fetch_rate` (previewers) and
`background_fetch_rate` (background) fetches per second for the whole
server. Under a flood, previews pause instead of the backend paying for it.

### Cache keys

Cache entries and the "challenging" flag are kept per listener + host
(+ URI). The fetch always goes to that listener, so an entry can only ever
hold what that listener serves for that host: a Host header sent to another
listener, where another server block may answer it, can't poison these
entries.

## Requirements

- lua-nginx-module >= 0.10.12 (shared dict `incr` with `init_ttl`)
- lua-resty-http >= 0.17 (`connect` with an options table)
- LuaJIT 2.1 (yielding inside `pcall`, used by the nginx snippet)

lua-nginx-module and lua-resty-http are there wherever the CrowdSec nginx
bouncer runs. Without lua-resty-http, or without the shared dict, the module
fails to load and nginx logs why.

## Installation

1. **Challenge template:** put the marker into `<head>`, before `<title>`. It
   has to be a tag, not an HTML comment. Without the marker nothing is
   injected. When the module sees a challenge page without it, it logs a
   warning once per worker (e.g. a stock CrowdSec binary after an upgrade).

2. **nginx:** this module as `/etc/nginx/lua/crowdsec_opengraph.lua`, the
   snippet `crowdsec-opengraph.conf` in the http context (it defines the
   shared dict and hooks the three phases, each call wrapped in `pcall`).

3. **CrowdSec:**
   - Exempt the fetch from the challenge: a known-bot definition (used with
     `MatchKnownBot` in an AppSec config) with `user_agent` =
     `fetch_user_agent` and the addresses the fetch comes from. It connects
     to the listener it serves, so that's the address of each listener, e.g.

     ```json
     {"name": "crowdsec-opengraph-fetch", "user_agent": "crowdsec-opengraph-fetch",
      "ips": ["127.0.0.1", "::1", "192.0.2.10"]}
     ```

   - Recommended: keep served challenges from counting toward a ban for
     previewers (`crowdsecurity/appsec-bot-challenge-too-many-requests`): a
     parser whitelist on `evt.Meta.log_type == 'appsec-challenge'`,
     `evt.Meta.challenge_event == 'requested'` and the previewers' user
     agents (`evt.Meta.http_user_agent`, same list as
     `PREVIEWER_USER_AGENTS` in the module).

4. **Locations that trust addresses** (`allow 127.0.0.1; allow <NETWORK>;`)
   would trust the fetch too – it comes from the server's own address.
   Refuse it there, e.g.

   ```nginx
   if ($http_user_agent = "crowdsec-opengraph-fetch") { return 403; }
   ```

## Settings

All settings are in the `config` table at the top of the module.

| Setting | Default | Meaning |
|---|---|---|
| `marker` | `<meta name="crowdsec-opengraph">` | placeholder in the challenge template |
| `shared_dict_name` | `crowdsec_opengraph` | `lua_shared_dict` for cache, locks, rate counters, learned hosts |
| `fetch_user_agent` | `crowdsec-opengraph-fetch` | user agent of the fetch, exempted in CrowdSec |
| `challenge_cookie` | `__crowdsec_challenge` | cookie the bouncer sets once the challenge is solved |
| `challenge_path` | `/crowdsec-internal/challenge/` | where the challenge page loads its scripts from |
| `socket_timeout_ms` | 1500 | per connect / send / read |
| `fetch_timeout_ms` | 5000 | one whole fetch, redirects included |
| `max_read_bytes` | 65536 | read at most this much of a page |
| `max_uri_length` | 2048 | longer URIs are never fetched |
| `cache_ttl` | 6 h | pages with preview tags |
| `empty_cache_ttl` | 300 s | pages without tags, failed fetches |
| `challenging_ttl` | 24 h | a host counts as challenging this long |
| `max_wait_ms` | 2000 | previewers waiting for a running fetch |
| `previewer_fetch_rate` | 10 | fetches per second started by previewers |
| `background_fetch_rate` | 2 | fetches per second in the background |
| `debug_header` | false | `X-CrowdSec-OpenGraph` response header |

## Testing

With `debug_header = true`, every response the module looked at carries

```
X-CrowdSec-OpenGraph: <state>; fetch via <scheme>://<addr>:<port>
```

state: `cached`, `cached-empty`, `fetched`, `fetched-empty`, `fetch-skipped`,
`miss`.

```sh
curl -s -D - -o page.html -A 'WhatsApp/2' https://example.org/some/page
grep -o '<meta[^>]*og:[^>]*>' page.html
```

The challenge page must have status 200, previewers ignore other pages.
Failed fetches are logged (`crowdsec_opengraph: ...`). The cache survives an
nginx reload; a restart clears it.
