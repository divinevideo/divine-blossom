import * as BunnySDK from "@bunny.net/edgescript-sdk";
import { B2Blobs } from "./adapters.ts";
import { mediaOrigin, parsePolicyCacheConfig, parseRecheckAfterMs } from "./media_origin.ts";

function binding(name: string) {
  const value = Deno.env.get("BLOSSOM_" + name)?.trim();
  if (!value) throw new Error("Missing " + name);
  return value;
}
const bucket = Deno.env.get("BLOSSOM_GCS_BUCKET")?.trim();
const blobs = new B2Blobs({
  region: binding("B2_REGION"),
  bucket: binding("B2_BUCKET"),
  prefix: Deno.env.get("BLOSSOM_B2_PREFIX")?.trim() ?? "",
  id: binding("B2_KEY_ID"),
  key: binding("B2_KEY"),
  allowCanonicalRoot: true,
  gcsFallback: bucket
    ? { bucket, id: binding("GCS_ACCESS_KEY"), key: binding("GCS_SECRET_KEY") }
    : undefined,
});
const upload = Deno.env.get("BLOSSOM_UPLOAD_SERVICE_URL")?.trim().replace(/\/+$/, "");
const token = Deno.env.get("BLOSSOM_THUMBNAIL_TOKEN")?.trim();
const readOriginToken = Deno.env.get("BLOSSOM_READ_ORIGIN_TOKEN")?.trim() || undefined;
const recheckAfterMs = parseRecheckAfterMs(Deno.env.get("BLOSSOM_RECHECK_AFTER_MS"));
const policyCache = parsePolicyCacheConfig(
  Deno.env.get("BLOSSOM_POLICY_CACHE_ORIGIN"),
  Deno.env.get("BLOSSOM_POLICY_READ_TOKEN"),
);
BunnySDK.net.http.serve(
  mediaOrigin(
    binding("POLICY_ORIGIN"),
    blobs,
    fetch,
    upload && token ? { origin: upload, token } : undefined,
    readOriginToken,
    recheckAfterMs !== undefined || policyCache !== undefined
      ? { recheckAfterMs, policyCache }
      : undefined,
  ),
);
