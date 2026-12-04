--[[
crowdsec_opengraph.lua - link previews for the CrowdSec challenge page

CrowdSec's AppSec bot detection answers unknown clients with a JavaScript
challenge page. Link preview fetchers (messengers, fediverse servers, chat
apps) can't solve it, so their previews show the challenge page. This module
puts the real page's preview tags into the challenge page, in place of the
marker <meta name="crowdsec-opengraph">. Everyone else still has to pass the
challenge to see the page.

  rewrite        before the bouncer: cache lookup, link previewers on hosts
                 known to challenge fetch the tags right away
  header_filter  a response that may be the challenge page: drop
                 Content-Length, mark it no-store
  body_filter    the marker is in the body: replace it with the tags; on a
                 cache miss, fetch in the background for the next request

How it works in detail, installation and testing: README.md
]]

local _M = {}

---------------------------------------------------------------- settings ---

local config = {
  -- placeholder in the challenge template, replaced with the preview tags
  marker                = '<meta name="crowdsec-opengraph">',
  -- lua_shared_dict for the cache, fetch locks, rate counters, learned hosts
  shared_dict_name      = "crowdsec_opengraph",
  -- user agent of our own fetch, exempted from the challenge in CrowdSec
  fetch_user_agent      = "crowdsec-opengraph-fetch",
  -- cookie the bouncer sets once the challenge is solved
  challenge_cookie      = "__crowdsec_challenge",
  -- the challenge page loads its scripts from here, with or without marker
  challenge_path        = "/crowdsec-internal/challenge/",

  socket_timeout_ms     = 1500,        -- per connect / send / read
  fetch_timeout_ms      = 5000,        -- one whole fetch, redirects included
  max_read_bytes        = 65536,       -- read at most this much of a page
  max_uri_length        = 2048,        -- longer URIs are never fetched
  cache_ttl             = 6 * 3600,    -- pages with preview tags
  empty_cache_ttl       = 300,         -- pages without tags, failed fetches
  challenging_ttl       = 24 * 3600,   -- a host counts as challenging this long
  max_wait_ms           = 2000,        -- previewers waiting for a running fetch
  previewer_fetch_rate  = 10,          -- fetches per second started by previewers
  background_fetch_rate = 2,           -- fetches per second in the background
  debug_header          = false,       -- X-CrowdSec-OpenGraph response header
}

-- Link preview user agents. A match only means "fetch the tags right away",
-- never "skip the challenge", so the list is broad on purpose. Matched as
-- whole words, case-insensitively. Keep it in sync with the CrowdSec parser
-- whitelist (README.md, Installation, step 3).
local PREVIEWER_USER_AGENTS = {
  -- Fediverse: every server fetches the preview itself
  "mastodon",
  "misskey", "summalybot", "cherrypick", "sharkey", "iceshrimp", "firefish",
  "pleroma", "akkoma",
  "gotosocial", "friendica", "hubzilla", "pixelfed", "peertube", "lemmy",
  "mbin", "kbin", "takahe", "bookwyrm", "snac", "fedify", "nodebb",
  "bridgy fed",
  -- Matrix, Nextcloud, forums, blogs
  "synapse (bot", "nextcloud server crawler", "discourse", "wordpress",
  -- Messengers and chat (Signal sends "WhatsApp/2")
  "whatsapp", "telegrambot", "slackbot", "discordbot", "mattermost",
  "zulipurlpreview", "skypeuripreview",
  -- Social networks (iMessage: "... facebookexternalhit/1.1 Facebot Twitterbot/1.0")
  "facebookexternalhit", "meta-externalfetcher", "twitterbot", "linkedinbot",
  "cardyb", "redditbot", "snap url preview service",
  -- Preview / embed services used by many apps
  "iframely", "embedly", "bufferlinkpreviewbot", "linkpreview",
}

--------------------------------------------------------------- constants ---

-- All previewers as one regex. Every entry escaped and matched as a whole
-- word, plus the many ActivityPub servers whose user agent ends in
-- "; ActivityPub". Compiled once and cached by ngx.re.
local PREVIEWER_REGEX
do
  local escaped = {}
  for i, user_agent in ipairs(PREVIEWER_USER_AGENTS) do
    escaped[i] = user_agent:gsub("[%^%$%(%)%%%.%[%]%*%+%-%?%{%}%|\\/]", "\\%0")
  end
  PREVIEWER_REGEX = [[\b(?:]] .. table.concat(escaped, "|") .. [[)\b|; activitypub$]]
end

-- Any other extension is a static file (image, CSS, feed, ...)
local PAGE_EXTENSIONS = { html = true, htm = true, php = true }

-- Query parameters that only say where a click came from and never select
-- content. A link whose query holds nothing else is previewed, cached and
-- fetched as the same link without a query. The visitor's own request keeps
-- them. A name belongs here only if no site would use it for content, so
-- generic ones (ref, source, cid, s, si, share) stay out. Names compared
-- lowercased.
local TRACKING_PARAMETER_PREFIXES = {
  "utm_",                                     -- Most tools
  "mtm_", "matomo_", "piwik_",                -- Matomo campaigns
  "gad_",                                     -- Google Ads: gad_source, ...
}
local TRACKING_PARAMETERS = {}
for _, name in ipairs({
  -- ad and search click IDs
  "fbclid", "gclid", "gclsrc", "dclid", "gbraid", "wbraid", "srsltid",
  "msclkid", "twclid", "ttclid", "li_fat_id", "yclid", "ysclid", "_openstat",
  "rb_clickid", "s_cid", "wickedid",
  -- cross-domain linkers of Google Analytics and Matomo
  "_gl", "_ga", "pk_vid",
  -- Matomo's old campaign names ("pk_" alone is too generic for a prefix)
  "pk_campaign", "pk_kwd", "pk_keyword", "pk_source", "pk_medium",
  "pk_content", "pk_cid",
  -- newsletters, marketing mail: Mailchimp, HubSpot, Marketo, Drip, Vero,
  -- Omeda, MailerLite, Kit, Klaviyo
  "mc_cid", "mc_eid", "_hsenc", "_hsmi", "__hssc", "__hstc", "__hsfp",
  "hsctatracking", "mkt_tok", "__s", "vero_id", "vero_conv",
  "oly_anon_id", "oly_enc_id", "ml_subscriber", "ml_subscriber_hash",
  "ck_subscriber_id", "_kx",
  -- Instagram share IDs
  "igshid", "igsh",
}) do TRACKING_PARAMETERS[name] = true end

local function is_tracking_parameter(name)
  name = name:lower()
  if TRACKING_PARAMETERS[name] then return true end
  for _, prefix in ipairs(TRACKING_PARAMETER_PREFIXES) do
    if name:sub(1, #prefix) == prefix then return true end
  end
  return false
end

-- Every step of a fetch only gets the time left (see limit_to_deadline), so
-- a fetch ends close to fetch_timeout_ms. Three times that leaves room for
-- the last step. A lock left behind by a crashed worker expires on its own.
local FETCH_LOCK_TTL = 3 * config.fetch_timeout_ms / 1000

local MAX_TAGS     = 40
local DEBUG_HEADER = "X-CrowdSec-OpenGraph"
local LOG_PREFIX   = "crowdsec_opengraph: "

-- Both are required: without lua-resty-http or the shared dict the module
-- fails to load and nginx logs why.
local http = require "resty.http"
local shared_dict = ngx.shared[config.shared_dict_name]
  or error(LOG_PREFIX .. "no 'lua_shared_dict " .. config.shared_dict_name .. "'", 0)

-- Keys in the shared dict besides the cache entries ("og:<site_id><uri>")
-- and the rate counters ("rate:<kind>:<second>")
local function lock_key(cache_key)       return "lock:" .. cache_key end
local function challenging_key(site_id)  return "challenging:" .. site_id end

local warned_missing_marker = false

local function is_html(content_type)
  return type(content_type) == "string"
     and content_type:lower():find("text/html", 1, true) ~= nil
end

----------------------------------------------------------------- parsing ---

local HTML_ESCAPES = { ["<"] = "&lt;", [">"] = "&gt;", ['"'] = "&quot;" }

-- Make a value from the fetched page safe inside a double-quoted attribute:
-- control characters and runs of whitespace become one space, < > " are
-- escaped, so the value can never end the attribute or the tag. Entities
-- (&amp; ...) stay as they are: they mean the same here as on the page.
local function escape_attribute(value)
  value = value:gsub("%c", " "):gsub("%s+", " ")
  value = value:match("^ ?(.-) ?$")
  return (value:gsub('[<>"]', HTML_ESCAPES))
end

-- The attributes of one tag, names lowercased: name="v", name='v', name=v.
-- The first occurrence of a name wins. Before looking for unquoted values,
-- quoted ones are blanked out, so an "a=b" inside a quoted value can't match.
local function parse_attributes(tag)
  local attributes = {}
  for name, _, value in tag:gmatch("([%w_:%-]+)%s*=%s*([\"'])(.-)%2") do
    name = name:lower()
    attributes[name] = attributes[name] or value
  end
  local quoted_blanked = tag:gsub("([\"']).-%1", '""')
  for name, value in quoted_blanked:gmatch("([%w_:%-]+)%s*=%s*([^%s\"'>]+)") do
    name = name:lower()
    attributes[name] = attributes[name] or value
  end
  return attributes
end

local META_TAG_PATTERN = "<[mM][eE][tT][aA]%s[^>]*>"
local TITLE_PATTERN    = "<[tT][iI][tT][lL][eE][^>]*>(.-)</[tT][iI][tT][lL][eE]%s*>"

-- The preview tags of a fetched page as <meta> lines: og:*, twitter:* and
-- description from <head>, at most MAX_TAGS. The values are rebuilt and
-- escaped. The page's HTML is never copied into the challenge page.
-- Fallbacks, because previewers would otherwise take the challenge page's
-- own <title>:
--   no og:title       -> og:title from <title>
--   no og:description -> og:description from description
--   no og:url         -> og:url = origin .. path (the page's own address)
local function extract_preview_tags(html, origin, path)
  local head_end = html:lower():find("</head", 1, true)
  local head = head_end and html:sub(1, head_end - 1) or html
  local lines, found = {}, {}

  local function add(attribute, key, value)
    if #lines < MAX_TAGS then
      lines[#lines + 1] = string.format('<meta %s="%s" content="%s">',
        attribute, escape_attribute(key), escape_attribute(value))
    end
  end

  for tag in head:gmatch(META_TAG_PATTERN) do
    local attributes = parse_attributes(tag)
    local key = (attributes.property or attributes.name or ""):lower()
    local is_opengraph = key:find("^og:") ~= nil
    if attributes.content
       and (is_opengraph or key:find("^twitter:") or key == "description") then
      -- og:* belongs in property=, twitter:* and description in name=
      add(is_opengraph and "property" or "name", key, attributes.content)
      found[key] = found[key] or attributes.content
    end
  end

  local title = head:match(TITLE_PATTERN)
  if not found["og:title"] and title and title:find("%S") then
    add("property", "og:title", title)
  end
  if not found["og:description"] and found["description"] then
    add("property", "og:description", found["description"])
  end
  if not found["og:url"] then
    add("property", "og:url", origin .. path)
  end
  return table.concat(lines, "\n")
end

---------------------------------------------------------------- fetching ---

-- Where and how to fetch the real page: from the listener (address:port)
-- this request arrived on. Built in the rewrite phase, because ngx.var isn't
-- available in the timer that runs background fetches.
local function build_fetch_target(var)
  local address = var.server_addr
  if address:find(":", 1, true) then address = "[" .. address .. "]" end  -- IPv6
  local visitor_used_tls = var.https == "on" or var.http_x_forwarded_proto == "https"
  return {
    address = address,
    port    = tonumber(var.server_port),
    use_tls = var.https == "on",
    origin  = (visitor_used_tls and "https://" or "http://") .. var.host,  -- for og:url
    headers = {
      -- $host, not the Host header: an absolute-form request line overrides
      -- the header (GET http://a/ with Host: b), $host is what nginx picked
      -- the server block by
      ["Host"]              = var.host,
      ["User-Agent"]        = config.fetch_user_agent,
      ["Accept"]            = "text/html",
      ["Accept-Encoding"]   = "identity",
      -- the scheme the visitor used, so the app doesn't redirect the fetch
      -- to https://. No X-Forwarded-For: with real_ip it would change the
      -- fetch's address, and the fetch would lose its CrowdSec exemption.
      ["X-Forwarded-Proto"] = var.https == "on" and "https"
                              or var.http_x_forwarded_proto or "https",
    },
  }
end

-- Before each step of a fetch (connect, request, every read): give the
-- socket the time left until the deadline, at most socket_timeout_ms.
-- false = the deadline has passed. So however slowly the server answers,
-- a whole fetch never takes much longer than fetch_timeout_ms.
local function limit_to_deadline(http_client, deadline)
  local remaining_ms = math.floor((deadline - ngx.now()) * 1000)
  if remaining_ms <= 0 then return false end
  http_client:set_timeout(math.min(remaining_ms, config.socket_timeout_ms))
  return true
end

-- The path a redirect leads to, if it stays on this host (an absolute URL
-- with the same host, or an absolute path), else nil
local function redirect_path(location, host)
  if type(location) ~= "string" then return nil end
  local location_host, location_path = location:match("^https?://([^/?#]+)(.*)$")
  if location_host then
    if location_host:lower() ~= host then return nil end
    return location_path ~= "" and location_path or "/"
  end
  if location:sub(1, 1) == "/" and location:sub(2, 2) ~= "/" then  -- not //other.host
    return location
  end
  return nil
end

-- The beginning of the response body: up to </head>, at most max_read_bytes
local function read_head(http_client, response, deadline)
  local chunks, size = {}, 0
  while size < config.max_read_bytes do
    if not limit_to_deadline(http_client, deadline) then return nil, "timeout" end
    local chunk, err = response.body_reader(8192)
    if err then return nil, "read: " .. tostring(err) end
    if not chunk then break end
    chunks[#chunks + 1] = chunk
    size = size + #chunk
    if chunk:lower():find("</head", 1, true) then break end
  end
  return table.concat(chunks)
end

-- Fetch host + path from the target and return its preview tags.
--   ""            the page has none, isn't HTML, isn't 200, or redirects
--                 to another host
--   nil, error    connection failed, timeout, or we got the challenge page
-- Follows at most two redirects, on the same host only.
local function fetch_preview_tags(host, path, target)
  local deadline = ngx.now() + config.fetch_timeout_ms / 1000
  for _ = 0, 2 do                                    -- the request + 2 redirects
    local http_client = http.new()
    if not limit_to_deadline(http_client, deadline) then return nil, "timeout" end
    local connected, err = http_client:connect({
      scheme          = target.use_tls and "https" or "http",
      host            = target.address,
      port            = target.port,
      ssl_server_name = host,
      ssl_verify      = false,                       -- it's our own nginx
    })
    if not connected then
      return nil, "connect " .. target.address .. ":" .. target.port .. ": " .. tostring(err)
    end
    if not limit_to_deadline(http_client, deadline) then
      http_client:close()
      return nil, "timeout"
    end
    local response
    response, err = http_client:request({ method = "GET", path = path, headers = target.headers })
    if not response then
      http_client:close()
      return nil, "request: " .. tostring(err)
    end

    if response.status >= 300 and response.status < 400 then
      http_client:close()
      path = redirect_path(response.headers["Location"], host)
      if not path then return "" end
    elseif response.status ~= 200 or not is_html(response.headers["Content-Type"]) then
      http_client:close()
      return ""
    else
      local html, read_err = read_head(http_client, response, deadline)
      http_client:close()                -- body not read to the end: no keepalive
      if not html then return nil, read_err end
      -- The fetch got the challenge itself (exemption missing or wrong
      -- address): never cache the challenge page's <title> as the preview
      if html:find(config.marker, 1, true) or html:find(config.challenge_path, 1, true) then
        return nil, "got the challenge page - is " .. config.fetch_user_agent
                    .. " from " .. target.address .. " exempted in CrowdSec?"
      end
      return extract_preview_tags(html, target.origin, path)
    end
  end
  return ""                                          -- too many redirects
end

------------------------------------------------------ locks, rate limits ---

-- true if one more fetch of this kind ("previewer" / "background") fits into
-- the current second. The counters are in the shared dict, so the limit holds
-- for all workers together.
local function within_rate_limit(kind, fetches_per_second)
  local count = shared_dict:incr("rate:" .. kind .. ":" .. ngx.time(), 1, 0, 2)
  if not count then return false end                 -- shared dict full
  if count > fetches_per_second then
    ngx.log(ngx.INFO, LOG_PREFIX, kind, " fetch rate limit reached")
    return false
  end
  return true
end

-- Claim a fetch of this URL: its lock (one fetch per URL at a time, across
-- all workers), then the rate limit. true: the caller must fetch now
-- (fetch_and_cache releases the lock). Otherwise false, and whether another
-- fetch of this URL is already running.
local function claim_fetch(cache_key, kind, fetches_per_second)
  local locked, err = shared_dict:add(lock_key(cache_key), true, FETCH_LOCK_TTL)
  if not locked then return false, err == "exists" end
  if not within_rate_limit(kind, fetches_per_second) then
    shared_dict:delete(lock_key(cache_key))
    return false, false
  end
  return true
end

-- Fetch, cache the result, release the lock. A failed fetch is logged and
-- cached as "no tags" for empty_cache_ttl, so a broken page isn't fetched
-- again on every request. pcall: even a bug can't leave the lock behind.
local function fetch_and_cache(cache_key, host, uri, target)
  local completed, tags, err = pcall(fetch_preview_tags, host, uri, target)
  if not completed then tags, err = nil, tags end    -- pcall returned the error
  if not tags then
    ngx.log(ngx.WARN, LOG_PREFIX, host, uri, ": ", tostring(err))
    tags = ""
  end
  shared_dict:set(cache_key, tags, tags ~= "" and config.cache_ttl or config.empty_cache_ttl)
  shared_dict:delete(lock_key(cache_key))
end

-- Timer callback: body_filter can't open sockets itself.
-- premature: nginx is shutting down, just release the lock.
local function fetch_in_background(premature, cache_key, host, uri, target)
  if premature then
    shared_dict:delete(lock_key(cache_key))
    return
  end
  fetch_and_cache(cache_key, host, uri, target)
end

-- For previewers in the rewrite phase: fetch now, or wait for the fetch
-- another request is already running (at most max_wait_ms). Returns the
-- tags, or nil (rate limit reached, waited too long).
local function fetch_or_wait(cache_key, host, uri, target)
  local claimed, already_running =
    claim_fetch(cache_key, "previewer", config.previewer_fetch_rate)
  if claimed then
    fetch_and_cache(cache_key, host, uri, target)
    return shared_dict:get(cache_key)
  end
  if not already_running then return nil end
  local give_up_at = ngx.now() + config.max_wait_ms / 1000
  while ngx.now() < give_up_at do
    ngx.sleep(0.05)
    local tags = shared_dict:get(cache_key)
    if tags ~= nil then return tags end
  end
  return nil
end

------------------------------------------------------------------ phases ---

-- The request URI without its query, if the query holds only tracking
-- parameters (or nothing). nil if there is any other parameter: it may
-- change the page, and crawlers vary queries to dodge the cache. Varying
-- tracking values doesn't help them, all land on the same cache entry.
local function strip_tracking_parameters(request_uri)
  local path, query = request_uri:match("^([^?]*)%?(.*)$")
  if not path then return request_uri end                            -- no query
  for parameter in query:gmatch("[^&]+") do
    if not is_tracking_parameter(parameter:match("^[^=]*")) then return nil end
  end
  return path
end

-- Could this request get the challenge page AND want a preview? Then the
-- URI to fetch and cache it under (tracking parameters dropped), else nil.
local function candidate_uri(var, user_agent)
  local method = var.request_method
  if method ~= "GET" and method ~= "HEAD" then return nil end
  if user_agent == config.fetch_user_agent then return nil end       -- our own fetch
  local cookie = var["cookie_" .. config.challenge_cookie]
  if cookie and cookie ~= "" then return nil end                     -- challenge solved
  local accept = (var.http_accept or ""):lower()                     -- API, ActivityPub, feeds
  if accept ~= "" and not (accept:find("text/html", 1, true) or accept:find("*/*", 1, true)) then
    return nil
  end
  local extension = var.uri:match("%.(%w+)$")
  if extension and not PAGE_EXTENSIONS[extension:lower()] then return nil end
  local uri = strip_tracking_parameters(var.request_uri)
  if uri and uri:sub(1, 1) == "/" and #uri <= config.max_uri_length then  -- not "*", not too long
    return uri
  end
  return nil
end

-- rewrite phase, before the bouncer: it isn't known yet whether this request
-- will be challenged, so all other requests must stay cheap. Leaves the state
-- for the later phases in ngx.ctx.crowdsec_opengraph.
function _M.rewrite()
  local var = ngx.var
  local user_agent = var.http_user_agent or ""
  local uri = candidate_uri(var, user_agent)
  if not uri then return end

  local host = var.host
  -- Listener + host: the scope of cache entries and of the "challenging"
  -- flag. The fetch always goes to this listener, so a Host header sent to
  -- another listener, where another server block may answer, can't poison
  -- these entries.
  local site_id = var.server_addr .. ":" .. var.server_port .. "|" .. host
  local preview = {
    site_id   = site_id,
    host      = host,
    uri       = uri,
    cache_key = "og:" .. site_id .. uri,
    target    = build_fetch_target(var),
  }
  ngx.ctx.crowdsec_opengraph = preview

  preview.tags = shared_dict:get(preview.cache_key)
  if preview.tags ~= nil then
    preview.cache_status = preview.tags ~= "" and "cached" or "cached-empty"
  elseif var.request_method == "GET"
     and shared_dict:get(challenging_key(site_id))
     and ngx.re.find(user_agent, PREVIEWER_REGEX, "joi") then
    preview.tags = fetch_or_wait(preview.cache_key, host, uri, preview.target)
    preview.cache_status = preview.tags == nil and "fetch-skipped"
                           or preview.tags ~= "" and "fetched" or "fetched-empty"
  else
    preview.cache_status = "miss"          -- body_filter fetches if it's a challenge
  end
end

-- header_filter: may this response be the challenge page? The bouncer
-- writes it itself, so it has no upstream, doesn't come from a cache, isn't
-- a file and isn't a redirect. Then prepare it for a changed body.
function _M.header_filter()
  local preview = ngx.ctx.crowdsec_opengraph
  if not preview then return end
  if config.debug_header then
    local target = preview.target
    ngx.header[DEBUG_HEADER] = preview.cache_status .. "; fetch via "
      .. (target.use_tls and "https://" or "http://") .. target.address .. ":" .. target.port
  end

  local var = ngx.var
  local from_upstream = (var.upstream_addr or "") ~= "" or (var.upstream_cache_status or "") ~= ""
  local from_disk = var.sent_http_last_modified ~= nil
  local is_redirect = ngx.status >= 300 and ngx.status < 400
  if from_upstream or from_disk or is_redirect or not is_html(ngx.header["Content-Type"]) then
    return
  end

  preview.may_be_challenge = true
  ngx.header["Content-Length"] = nil                 -- the body may change
  -- A proxy or CDN in front must never cache a challenge page. CrowdSec
  -- sends no-store, too; this keeps it if the bouncer doesn't.
  ngx.header["Cache-Control"] = "no-store"
end

-- body_filter: the marker in the body means this is the challenge page.
-- Remember the host as challenging (only there do previewers fetch in the
-- rewrite phase), put the tags in place of the marker, and on a cache miss
-- fetch in the background for the next request, whoever sent this one, so
-- unknown previewers profit too. The bouncer writes the page in one piece,
-- so the marker is never split across two chunks.
function _M.body_filter()
  local preview = ngx.ctx.crowdsec_opengraph
  if not preview or not preview.may_be_challenge or preview.marker_replaced then return end
  local chunk = ngx.arg[1]
  local marker_start, marker_end = chunk:find(config.marker, 1, true)
  if not marker_start then
    if not warned_missing_marker and chunk:find(config.challenge_path, 1, true) then
      warned_missing_marker = true                   -- once per worker
      ngx.log(ngx.WARN, LOG_PREFIX, "challenge page without ", config.marker,
              " - stock CrowdSec binary after an upgrade?")
    end
    return
  end
  preview.marker_replaced = true

  shared_dict:set(challenging_key(preview.site_id), true, config.challenging_ttl)

  local tags = preview.tags
  if tags == nil then
    tags = ""
    if claim_fetch(preview.cache_key, "background", config.background_fetch_rate) then
      local started, err = ngx.timer.at(0, fetch_in_background,
        preview.cache_key, preview.host, preview.uri, preview.target)
      if not started then
        ngx.log(ngx.ERR, LOG_PREFIX, "timer: ", tostring(err))
        shared_dict:delete(lock_key(preview.cache_key))
      end
    end
  end
  ngx.arg[1] = chunk:sub(1, marker_start - 1) .. tags .. chunk:sub(marker_end + 1)
end

return _M
