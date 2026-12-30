// A read-only origin. The writer remains the authority for visibility, including
// quarantine and audio-only aliases. No catalog snapshot or write credentials needed.
import {
  type Blobs,
  isValidB2VersionId,
  isValidGcsGeneration,
  READ_ORIGIN_TOKEN_HEADER,
  VERIFIED_B2_VERSION_HEADER,
  VERIFIED_GCS_GENERATION_HEADER,
} from "./types.ts";

const MAX_ORIGINAL = 24 * 1024 * 1024;
const common = {
  "access-control-allow-origin": "*",
  "access-control-expose-headers":
    "Content-Length, Content-Range, Accept-Ranges, X-Sha256, X-Content-Length",
  "cache-control": "private, no-store",
  "cdn-cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-blossom-origin": "bunny-read",
};

function deny(status: number) {
  return new Response(null, { status, headers: common });
}

export const metadataPath = "/_metadata";

export function route(path: string) {
  const m = /^\/([0-9a-fA-F]{64})(.*)$/.exec(path);
  if (!m) return;
  const hash = m[1].toLowerCase();
  const suffix = m[2];
  if (suffix === ".jpg" || suffix === "/thumbnail") {
    return { hash, key: hash + ".jpg", type: "image/jpeg" };
  }
  const quality = /^\/(360|480|720|1080)p(\.mp4)?$/.exec(suffix);
  if (quality) {
    const ext = quality[2] ? "mp4" : "ts";
    return {
      hash,
      key: hash + "/hls/stream_" + quality[1] + "p." + ext,
      type: quality[2] ? "video/mp4" : "video/mp2t",
      fallback: !!quality[2],
    };
  }
  if (/^\/hls\/(?:stream_(?:360|480|720|1080)p\.(?:mp4|ts)|segment_\d+\.ts)$/.test(suffix)) {
    return { hash, key: hash + suffix, type: suffix.endsWith(".ts") ? "video/mp2t" : "video/mp4" };
  }
  if (/^(?:\.(?:mp4|mov|webm|png|jpeg|webp|gif|avif|mp3|m4a|wav|ogg))?$/i.test(suffix)) {
    return { hash, key: hash, type: "" };
  }
}

// Only verified originals are content-addressed. A new transcode or poster
// can replace bytes under the same parent hash. Purge both on revocation.
const ORIGINAL_SECONDS = 30 * 86400;
const DERIVATIVE_SECONDS = 7 * 86400;
const BROWSER_SECONDS = 300;
// A missing /720p.mp4 falls back to the verified MP4 original under the parent
// purge tag. Transcode completion and revocation both purge the parent hash on
// Bunny, so the fallback shares the derivative lifetime instead of expiring
// every minute on un-transcoded archive clips.
const MP4_FALLBACK_SECONDS = DERIVATIVE_SECONDS;
// Keep the single-check window strictly below the 2,000 ms gap between durable
// Bunny purge rounds. For buffered originals (and unpinned MP4 fallbacks), this
// bounds full download and SHA-256 verification before Round 2. For streamed
// derivatives and pinned-version originals, it bounds policy-to-storage-headers
// only; body streaming still runs afterward (same post-header window as before,
// plus this pre-header interval if a slow stream outlasts Round 2 and Bunny
// commits post-purge).
export const DEFAULT_RECHECK_AFTER_MS = 500;
export const MAX_RECHECK_AFTER_MS = 1000;

export interface PolicyCacheConfig {
  origin: string;
  token: string;
}

export interface MediaOriginOptions {
  recheckAfterMs?: number;
  now?: () => number;
  policyCache?: PolicyCacheConfig;
}

function validatePolicyCache(config: PolicyCacheConfig) {
  const parsed = new URL(config.origin);
  if (
    parsed.protocol !== "https:" || parsed.origin !== config.origin ||
    !/^[!-~]+$/.test(config.token)
  ) {
    throw new Error("Invalid policy cache configuration");
  }
}

export function parsePolicyCacheConfig(
  origin?: string,
  token?: string,
): PolicyCacheConfig | undefined {
  const trimmedOrigin = origin?.trim().replace(/\/+$/, "");
  const trimmedToken = token?.trim();
  if (!trimmedOrigin && !trimmedToken) return undefined;
  if (!trimmedOrigin || !trimmedToken) {
    throw new Error(
      "BLOSSOM_POLICY_CACHE_ORIGIN and BLOSSOM_POLICY_READ_TOKEN must both be set",
    );
  }
  const config = { origin: trimmedOrigin, token: trimmedToken };
  validatePolicyCache(config);
  return config;
}

export function parseRecheckAfterMs(raw?: string): number | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  if (!/^\d+$/.test(trimmed)) throw new Error("Invalid BLOSSOM_RECHECK_AFTER_MS");
  const value = Number(trimmed);
  if (!Number.isInteger(value) || value < 0 || value > MAX_RECHECK_AFTER_MS) {
    throw new Error("Invalid BLOSSOM_RECHECK_AFTER_MS");
  }
  return value;
}
function publicPolicy(r: Response) {
  return /^public, max-age=(?:86400|31536000, immutable)$/.test(
    r.headers.get("cache-control") ?? "",
  );
}

// Verify a complete original against its content address before slicing. A
// bucket can contain a newer, unconfirmed version under the same key.
async function verifiedBytes(
  blobs: Pick<Blobs, "read">,
  hash: string,
  size: number,
  req: Request,
): Promise<Uint8Array<ArrayBuffer> | number> {
  if (!Number.isSafeInteger(size) || size < 1 || size > MAX_ORIGINAL) return 503;
  const res = await blobs.read(hash, new Request(req.url, { signal: req.signal }));
  if (res.status !== 200 || Number(res.headers.get("content-length")) !== size || !res.body) {
    await res.body?.cancel();
    return res.status === 404 ? 404 : 502;
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for await (const chunk of res.body) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  if (
    offset !== size ||
    Array.from(
        new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
        (b) => b.toString(16).padStart(2, "0"),
      ).join("") !== hash
  ) return 502;
  return bytes;
}

function sliceOriginal(bytes: Uint8Array<ArrayBuffer>, req: Request) {
  const size = bytes.length;
  const headers = new Headers({ "content-length": String(size) });
  const range = /^bytes=(\d*)-(\d*)$/i.exec(req.headers.get("range")?.trim() ?? "");
  if (!range || (!range[1] && !range[2])) return new Response(bytes, { headers });
  const start = range[1] ? Number(range[1]) : Math.max(0, size - Number(range[2]));
  const end = range[1] && range[2] ? Math.min(size - 1, Number(range[2])) : size - 1;
  if (start > end) {
    return new Response(null, { status: 416, headers: { "content-range": "bytes */" + size } });
  }
  headers.set("content-range", "bytes " + start + "-" + end + "/" + size);
  headers.set("content-length", String(end - start + 1));
  return new Response(bytes.subarray(start, end + 1), { status: 206, headers });
}

export function mediaOrigin(
  policyOrigin: string,
  blobs: Pick<Blobs, "read" | "readPinned">,
  fetcher: typeof fetch = fetch,
  thumbnail?: { origin: string; token: string },
  readOriginToken?: string,
  options?: MediaOriginOptions,
) {
  const base = new URL(policyOrigin);
  if (base.protocol !== "https:" || base.origin !== policyOrigin) {
    throw new Error("Invalid policy origin");
  }
  if (
    thumbnail && (new URL(thumbnail.origin).origin !== thumbnail.origin ||
      !thumbnail.origin.startsWith("https://") || !/^[!-~]+$/.test(thumbnail.token))
  ) throw new Error("Invalid thumbnail configuration");
  if (readOriginToken !== undefined && !/^[!-~]+$/.test(readOriginToken)) {
    throw new Error("Invalid read origin token");
  }
  const recheckAfterMs = options?.recheckAfterMs ?? DEFAULT_RECHECK_AFTER_MS;
  if (
    !Number.isInteger(recheckAfterMs) || recheckAfterMs < 0 || recheckAfterMs > MAX_RECHECK_AFTER_MS
  ) {
    throw new Error("Invalid recheck window");
  }
  const policyCache = options?.policyCache;
  if (policyCache) validatePolicyCache(policyCache);
  const now = options?.now ?? (() => performance.now());
  // Only share concurrent reads within this origin instance. Never retain completed
  // bytes or share a Response stream, range, or visibility decision across callers.
  type Fill = {
    data: ReturnType<typeof verifiedBytes>;
    controller: AbortController;
    readers: number;
  };
  const fills = new Map<string, Fill>();
  async function sharedRead(hash: string, size: number, req: Request) {
    req.signal.throwIfAborted();
    const id = hash + ":" + size;
    let fill = fills.get(id);
    if (!fill) {
      const controller = new AbortController();
      const read = new Request(req.url, { signal: controller.signal });
      const data = verifiedBytes(blobs, hash, size, read).finally(() => {
        if (fills.get(id)?.controller === controller) fills.delete(id);
      });
      fill = { data, controller, readers: 0 };
      fills.set(id, fill);
    }
    // Preserve cancellation on abandoned downloads without aborting another range.
    const current = fill;
    current.readers++;
    const leave = () => {
      if (--current.readers === 0 && fills.get(id) === current) {
        fills.delete(id);
        current.controller.abort();
      }
    };
    req.signal.addEventListener("abort", leave, { once: true });
    try {
      const result = await current.data;
      req.signal.throwIfAborted();
      return result;
    } finally {
      req.signal.removeEventListener("abort", leave);
      if (!req.signal.aborted) leave();
    }
  }
  return async (req: Request): Promise<Response> => {
    if (req.method !== "GET" && req.method !== "HEAD") return deny(405);
    const url = new URL(req.url);
    const metadata = url.pathname.startsWith(metadataPath + "/");
    if (metadata) url.pathname = url.pathname.slice(metadataPath.length);
    const media = route(url.pathname);
    if (!media) return deny(404);
    const { hash } = media;
    const head = metadata || req.method === "HEAD";
    type PolicyVerdict =
      | {
        ok: true;
        fromLive: boolean;
        type: string;
        rawContentType: string | null;
        size: number;
        rawContentLength: string | null;
        isPublic: boolean;
        verifiedB2?: string;
        verifiedGcs?: string;
      }
      | { ok: false; response: Response };
    const checkLive = async (): Promise<PolicyVerdict> => {
      const init: RequestInit = {
        method: "HEAD",
        redirect: "error",
        signal: AbortSignal.timeout(6000),
      };
      if (readOriginToken) {
        init.headers = { [READ_ORIGIN_TOKEN_HEADER]: readOriginToken };
      }
      const res = await fetcher(base.origin + "/" + hash, init);
      if (res.status !== 200) {
        return {
          ok: false,
          response: deny([401, 403, 404].includes(res.status) ? res.status : 503),
        };
      }
      if (res.headers.get("x-sha256") !== hash) return { ok: false, response: deny(503) };
      const rawContentType = res.headers.get("content-type");
      const rawContentLength = res.headers.get("x-content-length");
      const rawB2Version = res.headers.get(VERIFIED_B2_VERSION_HEADER);
      const rawGcsGen = res.headers.get(VERIFIED_GCS_GENERATION_HEADER);
      return {
        ok: true,
        fromLive: true,
        type: rawContentType?.split(";")[0].trim().toLowerCase() ?? "",
        rawContentType,
        size: rawContentLength && /^[1-9][0-9]*$/.test(rawContentLength)
          ? Number(rawContentLength)
          : NaN,
        rawContentLength,
        isPublic: publicPolicy(res),
        verifiedB2: isValidB2VersionId(rawB2Version) ? rawB2Version : undefined,
        verifiedGcs: isValidGcsGeneration(rawGcsGen) ? rawGcsGen : undefined,
      };
    };
    const checkInitial = async (): Promise<PolicyVerdict> => {
      // Direct original requests need live verified storage versions when pinned
      // reads are enabled, so bypass the version-free policy cache.
      if (!policyCache || (readOriginToken && blobs.readPinned && media.key === hash)) {
        return await checkLive();
      }
      try {
        const res = await fetcher(policyCache.origin + "/internal/public-policy/" + hash, {
          method: "GET",
          headers: { "x-divine-policy-token": policyCache.token },
          redirect: "error",
          signal: AbortSignal.timeout(4000),
        });
        if ([401, 403, 404].includes(res.status)) {
          await res.body?.cancel();
          return { ok: false, response: deny(res.status) };
        }
        if (res.status === 200) {
          const data = await res.json() as Record<string, unknown>;
          if (
            data && typeof data === "object" &&
            data.sha256 === hash &&
            typeof data.content_type === "string" && data.content_type.length > 0 &&
            typeof data.size === "number" && Number.isSafeInteger(data.size) && data.size >= 0 &&
            typeof data.public_cache === "boolean"
          ) {
            return {
              ok: true,
              fromLive: false,
              type: data.content_type.split(";")[0].trim().toLowerCase(),
              rawContentType: data.content_type,
              size: data.size > 0 ? data.size : NaN,
              rawContentLength: String(data.size),
              isPublic: data.public_cache,
            };
          }
        } else {
          await res.body?.cancel().catch(() => {});
        }
      } catch {
        // Fall back to the direct policy origin on cache outage or malformed payload.
      }
      return await checkLive();
    };
    let source: Response | undefined;
    try {
      const checkStartedAt = now();
      let policy = await checkInitial();
      if (!policy.ok) return policy.response;
      const type = policy.type;
      // A native JPEG uses the same object and digest for both extensions.
      const key = type === "image/jpeg" && url.pathname.endsWith(".jpg") ? hash : media.key;
      const size = policy.size;
      let missing720p = false;
      let generatedThumbnail = false;
      if (key !== hash) {
        // HEAD describes the full representation. Never forward a slice range
        // or start a generator that would fetch and decode the original.
        const read = head ? new Request(req.url, { method: "HEAD", signal: req.signal }) : req;
        source = await blobs.read(key, read);
        const empty = (source.status === 200 && source.headers.get("content-length") === "0") ||
          (source.status === 416 &&
            source.headers.get("content-range")?.toLowerCase() === "bytes */0");
        if (empty) {
          await source.body?.cancel();
          source = deny(404);
        }
        if (
          !head && source.status === 404 && media.type === "image/jpeg" &&
          type.startsWith("video/") &&
          thumbnail
        ) {
          generatedThumbnail = true;
          await source.body?.cancel();
          // Use only the service credential, never viewer headers. Treat the
          // generator's response as storage, including the final policy check.
          source = await fetcher(thumbnail.origin + "/thumbnail/" + hash, {
            method: "GET",
            headers: {
              "x-divine-thumbnail-token": thumbnail.token,
              "x-request-id": "blossom-thumbnail-" + crypto.randomUUID(),
            },
            redirect: "error",
            signal: AbortSignal.timeout(25000),
          });
          if (
            source.status !== 200 || !source.body ||
            source.headers.get("content-type")?.split(";")[0] !== "image/jpeg" ||
            source.headers.get("content-length") === "0"
          ) {
            await source.body?.cancel();
            if (source.status === 503) {
              return new Response(null, {
                status: 503,
                headers: { ...common, "retry-after": "5" },
              });
            }
            return deny([404, 422].includes(source.status) ? source.status : 502);
          }
        }
        if (media.fallback && type === "video/mp4" && source.status === 404) {
          // Keep zero-byte renditions uncached while they are being repaired.
          missing720p = !empty && url.pathname === "/" + hash + "/720p.mp4";
          await source.body?.cancel();
          source = undefined;
        }
      }
      const fallback = key !== hash && !source;
      // Native JPEG aliases and MP4-to-original fallbacks only learn they need
      // the original after the initial check. Upgrade to a live authenticated
      // HEAD so pinned-version streaming remains available for originals > 24 MiB.
      if (!source && readOriginToken && blobs.readPinned && !policy.fromLive) {
        const live = await checkLive();
        if (!live.ok) return live.response;
        if (
          live.rawContentType !== policy.rawContentType ||
          live.rawContentLength !== policy.rawContentLength
        ) {
          return deny(503);
        }
        policy = live;
      }
      const canShare = !head && !url.search && url.pathname === url.pathname.toLowerCase() &&
        !req.headers.has("authorization") && !req.headers.has("cookie") &&
        (!fallback || missing720p) && policy.isPublic;
      const verifiedB2 = policy.verifiedB2;
      const verifiedGcs = policy.verifiedGcs;
      let pinnedUsed: { provider: "b2" | "gcs"; version: string } | undefined;
      if (!source && blobs.readPinned && (verifiedB2 || verifiedGcs)) {
        if (!Number.isSafeInteger(size) || size < 1) return deny(503);
        const pinnedReq = head ? new Request(req.url, { method: "HEAD", signal: req.signal }) : req;
        const pinned = await blobs.readPinned(hash, pinnedReq, {
          expectedSize: size,
          b2Version: verifiedB2,
          gcsGeneration: verifiedGcs,
        });
        if (pinned) {
          pinnedUsed = { provider: pinned.provider, version: pinned.version };
          source = pinned.response;
          if (
            head && (source.status !== 200 || source.headers.get("content-length") !== String(size))
          ) {
            await source.body?.cancel();
            return deny(502);
          }
        }
      }
      if (!source && head) {
        // A writer can confirm catalog metadata even after storage disappears.
        // Check presence and length without opening a GET or joining a fill.
        if (!Number.isSafeInteger(size) || size < 1 || size > MAX_ORIGINAL) return deny(503);
        source = await blobs.read(
          hash,
          new Request(req.url, { method: "HEAD", signal: req.signal }),
        );
        if (source.status !== 200 || source.headers.get("content-length") !== String(size)) {
          await source.body?.cancel();
          return deny(source.status === 404 ? 404 : 502);
        }
      }
      if (!source) {
        const result = canShare
          ? await sharedRead(hash, size, req)
          : await verifiedBytes(blobs, hash, size, req);
        source = typeof result === "number" ? deny(result) : sliceOriginal(result, req);
      }
      if (source.status !== 200 && source.status !== 206) {
        await source.body?.cancel();
        if (source.status === 416) {
          return new Response(null, {
            status: 416,
            headers: {
              ...common,
              "content-range": source.headers.get("content-range") ?? "bytes */0",
            },
          });
        }
        return deny(source.status);
      }
      // Uncached HEAD responses carry no bytes and never populate shared cache.
      // For buffered originals (including unpinned MP4 fallbacks), elapsedMs
      // covers full download and SHA-256 verification before the writer's 2 s
      // Round 2 Bunny purge. For streamed derivatives and pinned-version
      // originals, elapsedMs covers policy check through storage response
      // headers (body streaming happens after returning source.body, accepting
      // the narrow pre-header race if a slow stream outlasts Round 2). Slow
      // reads, clock anomalies, and thumbnail generation always recheck live.
      const elapsedMs = now() - checkStartedAt;
      const needsRecheck = !head && (
        generatedThumbnail ||
        !Number.isFinite(elapsedMs) ||
        elapsedMs < 0 ||
        elapsedMs >= recheckAfterMs
      );
      let latest: PolicyVerdict = policy;
      if (needsRecheck) {
        latest = await checkLive();
        const latestPinnedVersion = pinnedUsed && latest.ok
          ? (pinnedUsed.provider === "b2" ? latest.verifiedB2 : latest.verifiedGcs)
          : undefined;
        if (
          !latest.ok || latest.rawContentType !== policy.rawContentType ||
          latest.rawContentLength !== policy.rawContentLength ||
          (pinnedUsed && latestPinnedVersion !== pinnedUsed.version)
        ) {
          await source.body?.cancel();
          return latest.ok ? deny(503) : latest.response;
        }
      }
      const headers = new Headers(common);
      for (const name of ["content-length", "content-range"]) {
        const v = source.headers.get(name);
        if (v) headers.set(name, v);
      }
      headers.set("accept-ranges", "bytes");
      headers.set("x-sha256", hash);
      headers.set(
        "content-type",
        media.type ||
          (/^(?:image\/(?:jpeg|png|webp|gif|avif)|(?:video|audio)\/[a-z0-9.+-]+)$/.test(type)
            ? type
            : "application/octet-stream"),
      );
      if (fallback || key === hash) headers.set("x-content-length", String(size));
      if (fallback) headers.set("x-blossom-fallback", "original");
      if (canShare && latest.isPublic) {
        // The /720p.mp4 alias can switch to a real rendition once transcoding
        // finishes, which purges the parent hash. Share the derivative TTL and
        // browser lifetime so archive clips without a 720p rendition stay warm.
        const seconds = fallback
          ? MP4_FALLBACK_SECONDS
          : key === hash
          ? ORIGINAL_SECONDS
          : DERIVATIVE_SECONDS;
        headers.set("cache-control", `public, max-age=${BROWSER_SECONDS}, s-maxage=${seconds}`);
        headers.set("cdn-cache-control", `public, max-age=${seconds}`);
        headers.set("cdn-tag", hash);
      }
      if (head) {
        await source.body?.cancel();
        const length = headers.get("content-length");
        if (source.status !== 200 || !length || !/^[1-9][0-9]*$/.test(length)) return deny(502);
        headers.set("x-blossom-metadata", "head");
        if (metadata) {
          // This internal representation always has an empty body. Preserve
          // the real length separately even when a proxy normalizes it to 0.
          headers.set("x-blossom-metadata-length", length);
          headers.set("content-length", "0");
        }
      }
      return new Response(head ? null : source.body, {
        status: source.status,
        headers,
      });
    } catch {
      await source?.body?.cancel().catch(() => {});
      return deny(503);
    }
  };
}
