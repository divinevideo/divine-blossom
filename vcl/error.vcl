# ABOUTME: VCL error snippet for Divine Blossom VCL caching layer
# ABOUTME: Generates synthetic error responses when Compute backend is unreachable

# Log every Fastly-generated 5xx so the record set matches the runbook's
# outer-5xx triage language. The client-facing synthetic JSON response below stays
# scoped to 503; other 5xx statuses keep Fastly's default error delivery.
if (obj.status >= 500 && obj.status < 600) {
  log {"syslog "} req.service_id {" vcl-error-diagnostics :: "}
    {"{"}
      {""schema":"divine.blossom.vcl_error.v1","}
      {""timestamp":"} time.start.sec {","}
      {""request_id":""} json.escape(substr(regsuball(req.http.X-Divine-Edge-Request-Id, "[^A-Za-z0-9_-]", ""), 0, 64)) {"","}
      {""service_id":""} json.escape(req.service_id) {"","}
      {""method":""} json.escape(req.method) {"","}
      {""url":""} json.escape(utf8.substr(req.url, 0, 256)) {"","}
      {""status":"} obj.status {","}
      {""error_reason":""} json.escape(obj.response) {"","}
      {""pop":""} json.escape(server.datacenter) {"","}
      {""backend":""} json.escape(req.backend.name) {"","}
      {""cache_state":""} json.escape(fastly_info.state) {"","}
      {""restart_count":"} req.restarts {","}
      {""elapsed_ms":"} time.elapsed.msec
    {"}"};
}

if (obj.status == 503) {
  set obj.http.Content-Type = "application/json";
  set obj.http.Access-Control-Allow-Origin = "*";
  synthetic {"{"error":"Service temporarily unavailable","status":503}"};
  return(deliver);
}

# recv.vcl refuses media files to AI crawlers and scrapers with 640.
if (obj.status == 640) {
  set obj.status = 403;
  set obj.response = "Forbidden";
  set obj.http.Content-Type = "text/plain; charset=utf-8";
  set obj.http.Cache-Control = "private, no-store";
  synthetic "Divine's media files are not available to AI crawlers or scrapers.";
  return(deliver);
}
