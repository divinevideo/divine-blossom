// A read-only origin. The writer remains the authority for visibility, including
// quarantine and audio-only aliases. No catalog snapshot or write credentials needed.
import type { Blobs } from "./types.ts";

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
const MP4_FALLBACK_SECONDS = 60;
// Keep the single-check window strictly below the 2,000 ms gap between durable
// Bunny purge rounds so any concurrent revocation sweeps a fast cache fill.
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
  blobs: Pick<Blobs, "read">,
  fetcher: typeof fetch = fetch,
  thumbnail?: { origin: string; token: string },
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
        type: string;
        rawContentType: string | null;
        size: number;
        rawContentLength: string | null;
        isPublic: boolean;
      }
      | { ok: false; response: Response };
    const checkLive = async (): Promise<PolicyVerdict> => {
      const res = await fetcher(base.origin + "/" + hash, {
        method: "HEAD",
        redirect: "error",
        signal: AbortSignal.timeout(6000),
      });
      if (res.status !== 200) {
        return {
          ok: false,
          response: deny([401, 403, 404].includes(res.status) ? res.status : 503),
        };
      }
      if (res.headers.get("x-sha256") !== hash) return { ok: false, response: deny(503) };
      const rawContentType = res.headers.get("content-type");
      const rawContentLength = res.headers.get("x-content-length");
      return {
        ok: true,
        type: rawContentType?.split(";")[0].trim().toLowerCase() ?? "",
        rawContentType,
        size: Number(rawContentLength),
        rawContentLength,
        isPublic: publicPolicy(res),
      };
    };
    const checkInitial = async (): Promise<PolicyVerdict> => {
      if (!policyCache) return await checkLive();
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
              type: data.content_type.split(";")[0].trim().toLowerCase(),
              rawContentType: data.content_type,
              size: data.size,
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
      const policy = await checkInitial();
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
      const canShare = !head && !url.search && url.pathname === url.pathname.toLowerCase() &&
        !req.headers.has("authorization") && !req.headers.has("cookie") &&
        (!fallback || missing720p) && policy.isPublic;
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
      // Fast GET fills within the freshness window rely on the writer's ordered
      // two-round purge (2 s spacing) to sweep concurrent revocations; slow
      // fills, clock anomalies, and thumbnail generation always recheck live.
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
        if (
          !latest.ok || latest.rawContentType !== policy.rawContentType ||
          latest.rawContentLength !== policy.rawContentLength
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
        // The alias can switch to a real rendition at any time. Only the
        // shared cache gets a short lifetime for the verified stand-in.
        const seconds = fallback
          ? MP4_FALLBACK_SECONDS
          : key === hash
          ? ORIGINAL_SECONDS
          : DERIVATIVE_SECONDS;
        const cache = fallback
          ? `public, max-age=0, s-maxage=${seconds}, must-revalidate`
          : `public, max-age=${BROWSER_SECONDS}, s-maxage=${seconds}`;
        headers.set("cache-control", cache);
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
