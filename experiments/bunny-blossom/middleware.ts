// Pull Zone Middleware entrypoint for Divine Blossom on Bunny Edge Scripting.
// Cache HITs for unrestricted Active public media are served directly by Bunny's 119-PoP CDN
// with $0 script compute; this middleware runs on cache MISSes and on all bypassed routes
// (Authorization, non-GET/HEAD, /upload*, /admin/*, /list/*, /v1/*, /internal/*, /api/*).

import * as BunnySDK from "@bunny.net/edgescript-sdk";
import { B2Blobs, BunnyPurger, FastlyKvOverlayCatalog, SqlCatalog } from "./adapters.ts";
import { B2Catalog } from "./b2_catalog.ts";
import { createApp } from "./app.ts";
import type { Catalog } from "./types.ts";

function env(name: string, fallback?: string): string | undefined {
  const val = Deno.env.get(name)?.trim();
  return val && val.length > 0 ? val : fallback;
}

function required(primary: string, legacy?: string): string {
  const value = env(primary) ?? (legacy ? env(legacy) : undefined);
  if (!value) throw new Error(`Missing ${primary}${legacy ? ` (or ${legacy})` : ""}`);
  return value;
}

const origin = required("BLOSSOM_PUBLIC_ORIGIN", "SPIKE_PUBLIC_ORIGIN");
const kvB2Bucket = env("BLOSSOM_KV_B2_BUCKET");
const kvB2Region = env("BLOSSOM_KV_B2_REGION") ?? env("BLOSSOM_B2_REGION", "us-east-005");
const kvB2KeyId = env("BLOSSOM_KV_B2_KEY_ID");
const kvB2Key = env("BLOSSOM_KV_B2_KEY");
const kvB2Prefix = env("BLOSSOM_KV_B2_PREFIX") ?? "";
const sqlUrl = env("BLOSSOM_SQL_URL") ?? env("SPIKE_SQL_PRIMARY_URL");
const sqlToken = env("BLOSSOM_SQL_TOKEN") ?? env("SPIKE_SQL_TOKEN");
const b2Region = required("BLOSSOM_B2_REGION", "SPIKE_B2_REGION");
const b2Bucket = required("BLOSSOM_B2_BUCKET", "SPIKE_B2_BUCKET");
const b2KeyId = required("BLOSSOM_B2_KEY_ID", "SPIKE_B2_KEY_ID");
const b2Key = required("BLOSSOM_B2_KEY", "SPIKE_B2_KEY");

const canonicalPrefix = env("BLOSSOM_B2_PREFIX") ?? env("SPIKE_B2_PREFIX") ?? "";
const allowCanonicalRoot = env("BLOSSOM_ALLOW_CANONICAL_ROOT") !== "false";

const eraserId = env("BLOSSOM_B2_ERASER_ID");
const eraserKey = env("BLOSSOM_B2_ERASER_KEY");
const eraserBucketId = env("BLOSSOM_B2_BUCKET_ID");

const gcsBucket = env("BLOSSOM_GCS_BUCKET");
const gcsId = env("BLOSSOM_GCS_ACCESS_KEY");
const gcsKey = env("BLOSSOM_GCS_SECRET_KEY");

const bunnyApiKey = env("BLOSSOM_BUNNY_API_KEY");
const purgeHosts = (env("BLOSSOM_PURGE_HOSTS") ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const originHost = new URL(origin).host.toLowerCase();
const allowedHostsList = (env("BLOSSOM_ALLOWED_HOSTS") ?? "")
  .split(",")
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);
const allowedHostSet = new Set<string>([originHost, ...allowedHostsList]);

const fastlyKvStoreId = env("BLOSSOM_FASTLY_KV_STORE_ID");
const fastlyApiToken = env("BLOSSOM_FASTLY_API_TOKEN");
if (Boolean(fastlyKvStoreId) !== Boolean(fastlyApiToken)) {
  throw new Error(
    "BLOSSOM_FASTLY_KV_STORE_ID and BLOSSOM_FASTLY_API_TOKEN must both be set or both omitted",
  );
}
const fastlyKvReadQuarantine = env("BLOSSOM_FASTLY_KV_READ_QUARANTINE") !== "false";
const fastlyKvBackfillOnRead = env("BLOSSOM_FASTLY_KV_BACKFILL_ON_READ") === "true";

let primaryCatalog: Catalog;
if (kvB2Bucket) {
  if (!kvB2Region || !kvB2KeyId || !kvB2Key) {
    throw new Error(
      "BLOSSOM_KV_B2_REGION, BLOSSOM_KV_B2_KEY_ID, and BLOSSOM_KV_B2_KEY are required when BLOSSOM_KV_B2_BUCKET is set",
    );
  }
  primaryCatalog = new B2Catalog({
    region: kvB2Region,
    bucket: kvB2Bucket,
    prefix: kvB2Prefix,
    id: kvB2KeyId,
    key: kvB2Key,
  });
} else {
  if (!sqlUrl || !sqlToken) {
    throw new Error(
      "Missing BLOSSOM_KV_B2_BUCKET or BLOSSOM_SQL_URL/BLOSSOM_SQL_TOKEN",
    );
  }
  primaryCatalog = new SqlCatalog(sqlUrl, sqlToken);
}
const catalog = fastlyKvStoreId && fastlyApiToken
  ? new FastlyKvOverlayCatalog(primaryCatalog, {
    storeId: fastlyKvStoreId,
    apiToken: fastlyApiToken,
    readQuarantineFallback: fastlyKvReadQuarantine,
    backfillOnRead: fastlyKvBackfillOnRead,
    vanishImportVerified: env("BLOSSOM_FASTLY_KV_VANISH_IMPORT_VERIFIED") === "true",
  })
  : primaryCatalog;

const handler = createApp({
  origin,
  allowedHosts: Array.from(allowedHostSet),
  catalog,
  fastlyKvFallback: Boolean(fastlyKvStoreId && fastlyApiToken),
  blobs: new B2Blobs({
    region: b2Region,
    bucket: b2Bucket,
    prefix: canonicalPrefix,
    id: b2KeyId,
    key: b2Key,
    allowCanonicalRoot,
    eraser: eraserId && eraserKey && eraserBucketId
      ? { id: eraserId, key: eraserKey, bucketId: eraserBucketId }
      : undefined,
    gcsFallback: gcsBucket ? { bucket: gcsBucket, id: gcsId, key: gcsKey } : undefined,
  }),
  purger: bunnyApiKey && purgeHosts.length > 0
    ? new BunnyPurger(bunnyApiKey, purgeHosts)
    : undefined,
  upstreams: {
    uploadServiceUrl: env("BLOSSOM_UPLOAD_SERVICE_URL"),
    transcoderUrl: env("BLOSSOM_TRANSCODER_URL"),
    hetznerTranscodeAdmissionUrl: env("BLOSSOM_HETZNER_TRANSCODE_URL"),
    hetznerTranscodeAdmissionEnabled: env("BLOSSOM_HETZNER_TRANSCODE_ENABLED") === "true",
    moderationApiUrl: env("BLOSSOM_MODERATION_API_URL"),
    moderationApiToken: env("BLOSSOM_MODERATION_API_TOKEN"),
  },
  secrets: {
    adminToken: env("BLOSSOM_ADMIN_TOKEN"),
    webhookSecret: env("BLOSSOM_WEBHOOK_SECRET"),
    transcoderWebhookSecret: env("BLOSSOM_TRANSCODER_WEBHOOK_SECRET"),
    archiveImportToken: env("BLOSSOM_ARCHIVE_IMPORT_TOKEN"),
    purgeDrainToken: env("BLOSSOM_PURGE_DRAIN_TOKEN"),
    thumbnailServiceToken: env("BLOSSOM_THUMBNAIL_TOKEN"),
    mediaStatusReadToken: env("BLOSSOM_MEDIA_STATUS_TOKEN"),
    readOriginToken: env("BLOSSOM_READ_ORIGIN_TOKEN"),
    transcodeAdmissionSecret: env("BLOSSOM_TRANSCODE_ADMISSION_SECRET"),
  },
  cache: {
    publicMediaCaching: env("BLOSSOM_PUBLIC_CACHING") !== "false",
    cachePendingPublic: env("BLOSSOM_CACHE_PENDING_PUBLIC") === "true",
    browserMaxAgeSecs: Number(env("BLOSSOM_BROWSER_MAX_AGE") ?? "300"),
    edgeMaxAgeSecs: Number(env("BLOSSOM_EDGE_MAX_AGE") ?? "86400"),
  },
  writesEnabled: env("BLOSSOM_WRITES_ENABLED") === "true",
  bunnyDeliveryHost: env("BLOSSOM_DELIVERY_HOST"),
});

BunnySDK.net.http.servePullZone({ url: origin })
  .onOriginRequest(async (context: { request: Request }) => {
    const incoming = new URL(context.request.url);
    const reqHost = (context.request.headers.get("host") ?? incoming.host).trim().toLowerCase();
    if (!allowedHostSet.has(reqHost)) {
      return new Response(JSON.stringify({ error: "unrecognized host" }), {
        status: 421,
        headers: {
          "content-type": "application/json",
          "cache-control": "private, no-store",
          "cdn-cache-control": "no-store",
        },
      });
    }
    // Re-target validated incoming pull-zone request URL to canonical public origin before invoking Blossom.
    const rewrittenUrl = `${origin}${incoming.pathname}${incoming.search}`;
    const forwarded = new Request(rewrittenUrl, {
      method: context.request.method,
      headers: context.request.headers,
      body: ["GET", "HEAD"].includes(context.request.method.toUpperCase())
        ? undefined
        : context.request.body,
    });
    return await handler(forwarded);
  });
