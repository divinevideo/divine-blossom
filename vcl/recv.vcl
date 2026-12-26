# ABOUTME: VCL recv snippet for Divine Blossom VCL caching layer
# ABOUTME: Routes cacheable GET/HEAD requests through cache, passes everything else to Compute

# Pass original host to Compute so it can generate correct URLs
set req.http.X-Original-Host = req.http.Host;

# Divine's pages may be read by AI search, but its media files may not: refuse
# AI crawlers, AI assistants and scrapers here, before a lookup or a pass, so no
# cached copy or origin read answers them. Search engines and link-preview bots
# are left out because video results and share cards need the files. This only
# stops bots that say who they are. The client-facing hop decides; the shield
# never sees a refused request. Keep the names in step with
# BLOCKED_SCRAPER_USER_AGENTS and ASSISTANT_GUIDE_ONLY_USER_AGENTS in
# divine-router/src/main.rs.
if (fastly.ff.visits_this_service == 0 &&
    (req.method == "GET" || req.method == "HEAD") &&
    req.url ~ "^/[0-9a-fA-F]{64}" &&
    req.http.User-Agent ~ "(?i)gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|claude-user|claude-searchbot|anthropic-ai|perplexitybot|perplexity-user|meta-externalagent|meta-externalfetcher|meta-webindexer|facebookbot|googleother|google-cloudvertexbot|applebot-extended|amazonbot|bytespider|ccbot|cohere-ai|cohere-training-data-crawler|deepseekbot|pangubot|mistralai-user|duckassistbot|ai2bot|youbot|diffbot|timpibot|omgilibot|webzio-extended|imagesiftbot|petalbot|semrushbot|ahrefsbot|mj12bot|dotbot|dataforseobot|blexbot|scrapy") {
  error 640;
}

# Authenticate the viewer country across the VCL-to-Compute service chain.
# A shield keeps the first POP's proof. An unconfigured signing key leaves
# the market unknown and Compute selects canonical playback.
if (fastly.ff.visits_this_service == 0 && req.restarts == 0 &&
    req.url.path ~ "^/api/bunny-playback/") {
  declare local var.bunny_geo_key STRING;
  declare local var.bunny_geo_time STRING;
  declare local var.bunny_geo_country STRING;
  unset req.http.X-Divine-Bunny-Market;
  if (req.method == "GET" && req.http.Host == "media.divine.video" &&
      req.url ~ "^/api/bunny-playback/[0-9a-f]{64}$" &&
      !req.http.Authorization && !req.http.Cookie) {
    set var.bunny_geo_key = table.lookup(bunny_playback_geo, "hmac_key");
    set var.bunny_geo_country = client.geo.country_code;
    if (std.strlen(var.bunny_geo_key) >= 32 && var.bunny_geo_country ~ "^[A-Z]{2}$") {
      set var.bunny_geo_time = now.sec;
      set req.http.X-Divine-Bunny-Market = var.bunny_geo_time + ":" + var.bunny_geo_country + ":" +
        digest.hmac_sha256(var.bunny_geo_key, "bunny-playback-v1|GET|" + req.http.Host +
          "|" + req.url.path + "|" + var.bunny_geo_time + "|" + var.bunny_geo_country);
    }
  }
}

# B2 outer request correlation is generated at the client-facing boundary.
# Caller IDs never identify an outer request; a shield continuation preserves
# the trusted edge ID rather than creating another one for the same request.
if (fastly.ff.visits_this_service == 0 && req.restarts == 0 &&
    req.http.Host ~ "(?i)^media-b2(-cdn)?[.]divine[.]video(:[0-9]+)?$") {
  set req.http.X-Request-Id = uuid.version4();
}

# Keep one correlation ID across the outer VCL and chained Compute services.
if (std.strlen(req.http.X-Request-Id) == 0) {
  set req.http.X-Request-Id = uuid.version4();
}
# Preserve the outer service's sanitized value for cross-service correlation.
# The 64-character cap must match blossom-core request_diagnostics
# MAX_REQUEST_ID_LEN so both services truncate caller IDs identically.
set req.http.X-Divine-Edge-Request-Id = substr(regsuball(req.http.X-Request-Id, "[^A-Za-z0-9_-]", ""), 0, 64);
if (std.strlen(req.http.X-Divine-Edge-Request-Id) == 0) {
  set req.http.X-Divine-Edge-Request-Id = uuid.version4();
  set req.http.X-Request-Id = req.http.X-Divine-Edge-Request-Id;
}

# Force all traffic to the Compute backend
set req.backend = F_compute_origin;

# Purge authentication is enforced by Fastly at the generated cache path.
# Override caller input: the special method is not itself an authorization grant.
if (req.method == "FASTLYPURGE") {
  set req.http.Fastly-Purge-Requires-Auth = "1";
}

# Only cache GET and HEAD requests
# Let Fastly's authenticated purge method follow the same cache-key path.
if (req.method != "GET" && req.method != "HEAD" && req.method != "FASTLYPURGE") {
  return(pass);
}

# Don't cache requests with Authorization header (restricted content needs auth check)
if (req.http.Authorization) {
  return(pass);
}

# B2 original delivery has one key per declared host and lowercase hash.
# Only the original parser's bare/.mp4 paths are aliases; arbitrary queries
# do not affect original bytes. Unknown paths and host aliases cannot lookup.
if (req.http.Host ~ "(?i)^media-b2(-cdn)?[.]divine[.]video(:[0-9]+)?$") {
  if (req.http.Host !~ "^media-b2(-cdn)?[.]divine[.]video$" || req.http.Cookie) {
    return(pass);
  }
  if (req.url !~ "^/[0-9a-f]{64}([.]mp4)?([?].*)?$") {
    return(pass);
  }
  set req.url = regsub(req.url, "^/([0-9a-f]{64})([.]mp4)?([?].*)?$", "/\1");
  # Native range objects share this neutral URL and authenticated purge path.
  # The response admission boundary still decides whether bytes may be stored.
  set req.enable_segmented_caching = true;
}

# Cache hash-based content paths: /{64-char-hex}[.ext], /{hash}.hls,
# /{hash}/hls/*, /{hash}.vtt, /{hash}/{quality}. Everything else (uploads,
# admin, API, list, etc.) passes to Compute.
if (req.url !~ "^/[0-9a-fA-F]{64}") {
  return(pass);
}

# Deliberately fall through for cacheable hash paths. Fastly's generated
# vcl_recv code selects the configured shield after this snippet, then performs
# the default lookup. Returning lookup here would bypass that shield selection.
