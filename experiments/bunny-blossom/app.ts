// Native Bunny Edge Scripting Blossom application with full route parity.
// Covers BUD-01/02/04/06/09, NIP-98 viewer auth, HLS/MP4/VTT/audio/provenance,
// subtitle jobs, resumable upload proxy, webhooks, quarantine, erasure/purge outbox, and admin API.

import { fetchTransfer } from "./transfer.ts";
import {
  isAdminRequest,
  isArchiveImportAuthorized,
  isMediaStatusAuthorized,
  isPurgeDrainAuthorized,
  isReadOriginAuthorized,
  isTranscodeWebhook,
  optionalViewerPubkey,
  requireNostrAuth,
  requireNostrAuthEvent,
  validVisibleAsciiToken,
  verifySignedNostrEvent,
} from "./auth.ts";
import { LANDING_HTML } from "./landing.ts";
import {
  type BlobRecord,
  type BlobStatus,
  buildDescriptor,
  type Catalog,
  type Config,
  evaluateAccess,
  isValidB2VersionId,
  normalizeStatus,
  type PurgeItem,
  type QuarantineAction,
  QuarantineConflictError,
  type QuarantineHoldEntry,
  READ_ORIGIN_TOKEN_HEADER,
  StorageWriteRejected,
  type SubtitleJob,
  validateQuarantineHoldId,
  validateQuarantineVersion,
  type VanishLease,
  VERIFIED_B2_VERSION_HEADER,
} from "./types.ts";

export type { BlobRecord as RecordState, Blobs, Catalog, Config } from "./types.ts";

const HASH = /^[0-9a-f]{64}$/;
const DEFAULT_VERSION = "v128-bunny-edge-blossom";
const DIVINE_UPLOAD_EXTENSION_RESUMABLE = "resumable-sessions";
const DEFAULT_MAX_DIRECT_UPLOAD = 16 * 1024 * 1024;
const DEFAULT_MAX_UPLOAD = 50 * 1024 * 1024 * 1024;

export const hex = (bytes: Uint8Array): string =>
  Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

function jsonResp(status: number, value: unknown, extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({
    "content-type": "application/json",
    "cache-control": "private, no-store",
    "cdn-cache-control": "no-store",
    "surrogate-control": "no-store",
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) headers.set(k, v);
  }
  return new Response(JSON.stringify(value), { status, headers });
}

// Mobile treats 409 upload results as a successful deduplication.
function uploadUnavailable(error: string): Response {
  return jsonResp(503, { error }, { "retry-after": "5" });
}

function corsHeaders(existing?: Headers): Headers {
  const headers = new Headers(existing);
  headers.set("access-control-allow-origin", "*");
  headers.set("access-control-allow-methods", "GET, HEAD, PUT, POST, DELETE, OPTIONS");
  headers.set(
    "access-control-allow-headers",
    "Authorization, Content-Type, Range, X-Sha256, X-SHA-256, X-Request-Id, X-Content-Length, X-Content-Type, X-Divine-Video-Processing, X-ProofMode-Manifest, X-ProofMode-Signature, X-ProofMode-Pubkey, X-ProofMode-Attestation, X-C2PA-Manifest-Id",
  );
  headers.set(
    "access-control-expose-headers",
    "Content-Length, Content-Range, Accept-Ranges, X-Sha256, X-Content-Length, X-C2PA-Manifest-Id, X-Source-Sha256, X-Content-SHA256, X-Audio-Duration, X-Audio-Size, X-Blossom-Fallback, X-Divine-Upload-Extensions, X-Divine-Upload-Control-Host, X-Divine-Upload-Data-Host, X-Reason, X-Exists, Retry-After, Content-Language, X-Divine-Machine-Translated, X-Next-Cursor",
  );
  return headers;
}

function canReplaceOwnerDeletion(row: BlobRecord): boolean {
  return row.status === "deleted" && row.ownerDeleted === true && !row.cleanupPending;
}

// A reversible moderation deletion retains its owners. Once the final
// owner detaches, only the ordinary owner-delete repost path may replace it.
function isDetachedDeletion(row: BlobRecord | null): boolean {
  return row?.status === "deleted" && row.owners.length === 0;
}

function isReservation(gate: string): boolean {
  return gate.startsWith("mirror:") || gate.startsWith("upload:");
}

// Withdrawn bytes stay hidden, but no write can land after erasure.
function isWithdrawn(row: BlobRecord): boolean {
  return Boolean(
    row.gate?.startsWith("withdrawn:") && isReservation(row.gate.slice("withdrawn:".length)),
  );
}

function mayStillWrite(row: BlobRecord): boolean {
  return Boolean(row.gate && !isWithdrawn(row) && (!row.owners.length || isReservation(row.gate)));
}

function isUnpublished(row: BlobRecord): boolean {
  return mayStillWrite(row) || isWithdrawn(row);
}

function gateBlocksErasure(row: BlobRecord): boolean {
  return row.gate !== null && !isWithdrawn(row);
}

/** Only after the exact writer has stopped. Never infer this from an expired lease. */
export async function withdrawSettledWrite(
  catalog: Catalog,
  hash: string,
  publication: { gate: string },
  expectedRevision?: number,
): Promise<boolean> {
  const current = await catalog.get(hash);
  if (
    !current || current.gate !== publication.gate || !isReservation(publication.gate) ||
    (expectedRevision !== undefined && current.revision !== expectedRevision)
  ) return false;
  return await catalog.cas(hash, current.revision, {
    ...current,
    revision: current.revision + 1,
    gate: `withdrawn:${publication.gate}`,
  }, { publication });
}

// A withdrawn, never-published write may be retried only by its recorded owner
// with authenticated, hash-verified bytes and a new revision CAS. Never dedupe
// it as live media or let another account replace the recorded owner.
function canRetryWithdrawal(row: BlobRecord, actorPubkey?: string): boolean {
  return isWithdrawn(row) && row.status === "pending" && !row.held &&
    !row.cleanupPending && !row.ageRestricted && row.owners.length === 1 &&
    (actorPubkey === undefined || row.owners[0] === actorPubkey);
}

function isUploadUnavailable(
  row: BlobRecord | null,
  direct = false,
  actorPubkey?: string,
): boolean {
  if (row && direct && canRetryWithdrawal(row, actorPubkey)) return false;
  return Boolean(row?.gate || (row?.status === "deleted" && !canReplaceOwnerDeletion(row)));
}

function isVideoMimeType(mime: string): boolean {
  return mime.trim().toLowerCase().startsWith("video/");
}

function isTranscribableMimeType(mime: string): boolean {
  const normalized = mime.trim().toLowerCase();
  return normalized.startsWith("video/") || normalized.startsWith("audio/");
}

function parseVideoEncodingRequested(req: Request): boolean | null {
  const raw = req.headers.get("x-divine-video-processing");
  if (raw === null) return true;
  if (raw === "copy-only") return false;
  return null;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function allowsVideoEncoding(record: BlobRecord): boolean {
  return record.videoEncodingAllowed === true && !record.archiveStorage;
}

function normalizeThumbnailForOrigin(
  rawThumbnail: unknown,
  hash: string,
  origin: string,
): string | undefined {
  if (typeof rawThumbnail !== "string") return undefined;
  const trimmed = rawThumbnail.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = new URL(trimmed, origin);
    const lowerPath = parsed.pathname.toLowerCase();
    if (lowerPath === `/${hash}.jpg` || lowerPath === `/${hash}/thumbnail`) {
      return `${origin}${lowerPath}`;
    }
  } catch {
    // Fall through to trimmed value if not a parseable URL.
  }
  return trimmed;
}

function trustedUploadServiceTerminalError(
  errorCode: string | undefined,
  uploadServiceTerminal: boolean,
): boolean {
  return uploadServiceTerminal && errorCode === "unsupported_media_type";
}

function sanitizeThumbnailRequestId(raw: string | null): string {
  if (!raw) return "blossom-thumbnail";
  const cleaned = raw.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64);
  return cleaned ? `blossom-thumbnail-${cleaned}` : "blossom-thumbnail";
}

function isValidRetryAfter(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (/^\d+$/.test(trimmed)) return true;
  return !Number.isNaN(Date.parse(trimmed));
}

async function boundedBody(req: Request, max: number): Promise<Uint8Array<ArrayBuffer>> {
  if (req.headers.has("content-length") && Number(req.headers.get("content-length")) > max) {
    throw new RangeError("body limit");
  }
  const reader = req.body?.getReader();
  if (!reader) return new Uint8Array();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const next = await reader.read();
    if (next.done) break;
    size += next.value.length;
    if (size > max) {
      await reader.cancel();
      throw new RangeError("body limit");
    }
    chunks.push(next.value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }
  return bytes;
}

async function readJson<T>(req: Request, maxBytes = 64 * 1024): Promise<T> {
  const bytes = await boundedBody(req, maxBytes);
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as T;
}

interface MediaRoute {
  hash: string;
  storageKey: string;
  kind:
    | "original"
    | "hls_master"
    | "hls_child"
    | "quality"
    | "vtt"
    | "audio"
    | "sound"
    | "thumbnail";
  defaultContentType?: string;
  lang?: string;
}

function parseMediaRoute(pathname: string): MediaRoute | null {
  // /{hash}.hls
  let m = /^\/([0-9a-fA-F]{64})\.hls$/.exec(pathname);
  if (m) {
    const hash = m[1].toLowerCase();
    return {
      hash,
      storageKey: `${hash}/hls/master.m3u8`,
      kind: "hls_master",
      defaultContentType: "application/vnd.apple.mpegurl",
    };
  }

  // /{hash}/hls/{child}
  m =
    /^\/([0-9a-fA-F]{64})\/hls\/(master\.m3u8|stream_(?:1080|720|480|360)p\.(?:m3u8|ts|mp4)|segment_\d+\.ts)$/
      .exec(
        pathname,
      );
  if (m) {
    const hash = m[1].toLowerCase();
    const child = m[2];
    const ct = child.endsWith(".m3u8")
      ? "application/vnd.apple.mpegurl"
      : child.endsWith(".ts")
      ? "video/mp2t"
      : "video/mp4";
    return {
      hash,
      storageKey: `${hash}/hls/${child}`,
      kind: child === "master.m3u8" ? "hls_master" : "hls_child",
      defaultContentType: ct,
    };
  }

  // /{hash}.{lang}.vtt or /{hash}.vtt
  m = /^\/([0-9a-fA-F]{64})(?:\.([a-z]{2}(?:-[a-z0-9]{2,8})?))?\.vtt$/i.exec(pathname);
  if (m) {
    const hash = m[1].toLowerCase();
    const lang = m[2]?.toLowerCase();
    return {
      hash,
      storageKey: lang ? `${hash}/vtt/${lang}.vtt` : `${hash}/vtt/main.vtt`,
      kind: "vtt",
      defaultContentType: "text/vtt; charset=utf-8",
      lang,
    };
  }

  // /{hash}/VTT or /{hash}/vtt or /{hash}/transcript
  m = /^\/([0-9a-fA-F]{64})\/(?:vtt|transcript)$/i.exec(pathname);
  if (m) {
    const hash = m[1].toLowerCase();
    return {
      hash,
      storageKey: `${hash}/vtt/main.vtt`,
      kind: "vtt",
      defaultContentType: "text/vtt; charset=utf-8",
    };
  }

  // /{hash}/sound
  m = /^\/([0-9a-fA-F]{64})\/sound$/.exec(pathname);
  if (m) {
    const hash = m[1].toLowerCase();
    return {
      hash,
      storageKey: `${hash}/audio/analysis.json`,
      kind: "sound",
      defaultContentType: "application/json",
    };
  }

  // /{hash}.audio.m4a or /{hash}/audio
  m = /^\/([0-9a-fA-F]{64})(?:\.audio\.m4a|\/audio)$/.exec(pathname);
  if (m) {
    const hash = m[1].toLowerCase();
    return {
      hash,
      storageKey: `${hash}.audio.m4a`,
      kind: "audio",
      defaultContentType: "audio/mp4",
    };
  }

  // /{hash}/720p, /{hash}/480p, /{hash}/720p.mp4, /{hash}/480p.mp4, /{hash}/1080p, /{hash}/360p
  m = /^\/([0-9a-fA-F]{64})\/(1080p|720p|480p|360p)(?:\.mp4)?$/.exec(pathname);
  if (m) {
    const hash = m[1].toLowerCase();
    const quality = m[2];
    return {
      hash,
      storageKey: `${hash}/hls/stream_${quality}.mp4`,
      kind: "quality",
      defaultContentType: "video/mp4",
    };
  }

  // /{hash}/thumbnail
  m = /^\/([0-9a-fA-F]{64})\/thumbnail$/.exec(pathname);
  if (m) {
    const hash = m[1].toLowerCase();
    return {
      hash,
      storageKey: `${hash}.jpg`,
      kind: "thumbnail",
      defaultContentType: "image/jpeg",
    };
  }

  // /{hash}[.<ext>]
  m = /^\/([0-9a-fA-F]{64})(?:\.([a-z0-9]{1,8}))?$/i.exec(pathname);
  if (m) {
    const hash = m[1].toLowerCase();
    const ext = m[2]?.toLowerCase();
    if (ext === "jpg" || ext === "jpeg") {
      // Allow thumbnail alias fallback if original isn't jpeg; caller checks original or jpg key.
      return { hash, storageKey: hash, kind: "original" };
    }
    return { hash, storageKey: hash, kind: "original" };
  }

  return null;
}

function mapModerationAction(action: string, isWebhook: boolean): BlobStatus | "delete" | null {
  const upper = action.trim().toUpperCase();
  if (upper === "DELETE") return "delete";
  if (isWebhook) {
    switch (upper) {
      case "BLOCK":
      case "BAN":
      case "PERMANENT_BAN":
        return "banned";
      case "AGE_RESTRICTED":
      case "AGE_RESTRICT":
        return "age_restricted";
      case "RESTRICT":
      case "QUARANTINE":
        return "restricted";
      case "APPROVE":
      case "SAFE":
        return "active";
      default:
        return null;
    }
  }
  switch (upper) {
    case "BAN":
    case "BLOCK":
      return "banned";
    case "RESTRICT":
      return "restricted";
    case "AGE_RESTRICT":
    case "AGE_RESTRICTED":
      return "age_restricted";
    case "APPROVE":
    case "ACTIVE":
      return "active";
    case "PENDING":
      return "pending";
    default:
      return null;
  }
}

function assertSafeMirrorUrl(raw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("invalid url");
  }
  if (parsed.protocol !== "https:") throw new Error("https required");
  if (parsed.username || parsed.password) throw new Error("credentials forbidden");
  if (parsed.port && parsed.port !== "443") throw new Error("non-standard port forbidden");
  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  // Reject bare IPv4/IPv6 literals, localhost, single-label names, and internal suffixes.
  if (
    !host ||
    !host.includes(".") ||
    host.includes(":") ||
    host.startsWith("[") ||
    /^\d+(?:\.\d+){1,3}$/.test(host) ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".arpa")
  ) {
    throw new Error("disallowed mirror host");
  }
  return parsed;
}

export function createApp(config: Config): (req: Request) => Promise<Response> {
  const origin = new URL(config.origin).origin;
  if (!origin.startsWith("https://")) throw new Error("HTTPS public origin required");
  const originHost = new URL(origin).host;
  const allowedHosts = new Set<string>([
    originHost.toLowerCase(),
    ...(config.allowedHosts ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean),
  ]);
  const fixture = config.fixture;
  const directUpload = !config.upstreams?.uploadServiceUrl || Boolean(fixture);
  // Delegated and resumable uploads can leave originals upstream even with
  // fallback reads disabled. An empty B2 prefix only proves absence in B2.
  const uncoveredStorage = config.blobs.hasUncoveredStorage ||
    Boolean(config.upstreams?.uploadServiceUrl);
  if (
    fixture &&
    (!HASH.test(fixture.hash) || !fixture.owners.length || fixture.owners.length > 4 ||
      fixture.owners.some((owner) => !HASH.test(owner)))
  ) {
    throw new Error("invalid fixture guard configuration");
  }

  const now = config.now ?? (() => Math.floor(Date.now() / 1000));
  let drainFinalizationsFirst = false;
  const fetcher = config.upstreams?.fetcher ?? fetch;
  const maxDirectUpload = config.maxDirectUploadBytes ?? config.maxUploadBytes ??
    DEFAULT_MAX_DIRECT_UPLOAD;
  const maxUpload = config.maxUploadBytes ?? DEFAULT_MAX_UPLOAD;
  const publicCaching = Boolean(config.cache?.publicMediaCaching);
  const cachePendingPublic = Boolean(config.cache?.cachePendingPublic);
  const browserMaxAge = config.cache?.browserMaxAgeSecs ?? 300;
  const edgeMaxAge = config.cache?.edgeMaxAgeSecs ?? 86400;

  async function listForVanish(owner: string, cursor: string | null, limit = 100) {
    try {
      return await config.catalog.list(owner, limit, cursor, {
        includeRestricted: true,
        includeQuarantined: true,
        includeAllOwned: true,
      });
    } catch (err) {
      if (err instanceof Error && err.message === "invalid cursor") return null;
      throw err;
    }
  }

  async function reconcileCommittedDeleteCdn(
    hash: string,
    expectedRevision: number,
    inlineCdnPurges: Map<string, Promise<void>>,
  ): Promise<void> {
    if (!config.purger || inlineCdnPurges.has(hash)) return;
    try {
      const latest = await config.catalog.get(hash, { backfill: false });
      if (
        latest &&
        (latest.deletionRevision ?? latest.revision) === expectedRevision &&
        latest.status === "deleted" &&
        latest.owners.length === 0
      ) {
        const p = Promise.resolve().then(() => config.purger!.purgeHash(hash));
        p.catch(() => {});
        inlineCdnPurges.set(hash, p);
      }
    } catch {
      // Catalog read also unavailable; retry/drain will invalidate.
    }
  }

  // After an isolated failure a client cursor alone cannot tell us
  // whether an earlier page still contains an owner. Look for one other
  // entry. A partial or unavailable listing leaves verification pending.
  async function hasOtherOwnership(owner: string, failedHash: string): Promise<boolean> {
    let cursor: string | null = null;
    for (let step = 0; step < 10; step++) {
      const page = await listForVanish(owner, cursor, 2);
      if (!page || page.items.some((row) => row.hash !== failedHash)) return true;
      if (page.nextCursor === null) return false;
      cursor = page.nextCursor;
    }
    return true;
  }

  type PurgeLimiters = {
    fast: <T>(fn: () => Promise<T>) => Promise<T>;
    b2: <T>(fn: () => Promise<T>) => Promise<T>;
  };

  function createConcurrencyLimiter(max: number): <T>(fn: () => Promise<T>) => Promise<T> {
    const cap = Math.max(1, max);
    let active = 0;
    const waiters: Array<() => void> = [];
    return async <T>(fn: () => Promise<T>): Promise<T> => {
      if (active >= cap) {
        await new Promise<void>((resolve) => waiters.push(resolve));
      }
      active++;
      try {
        return await fn();
      } finally {
        active--;
        const next = waiters.shift();
        if (next) next();
      }
    };
  }

  async function executePurgeItem(
    item: PurgeItem,
    completedHashes?: Set<string>,
    inlineCdnPurges?: ReadonlyMap<string, Promise<void>>,
    limits?: PurgeLimiters,
  ): Promise<"completed" | "superseded" | "deferred" | "error"> {
    const withFast = <T>(fn: () => Promise<T>): Promise<T> => limits ? limits.fast(fn) : fn();
    const withB2 = <T>(fn: () => Promise<T>): Promise<T> => limits ? limits.b2(fn) : fn();
    try {
      // Validate the committed deletion and dispatch CDN invalidation under
      // the fast limiter so blocked B2 erasures in the separate B2 limiter
      // never stall CDN invalidation for other queued hashes.
      const inlineCdn = inlineCdnPurges?.get(item.hash) ?? null;
      const dispatched = await withFast(async (): Promise<
        | { early: "superseded" | "deferred" }
        | {
          early: null;
          currentRow: BlobRecord | null;
          needsErasure: boolean;
          cdnResult: { ok: true } | { ok: false; reason: unknown } | null;
          b2Step: Promise<
            | { ok: true; value: "erased" | "remaining" | "deferred" }
            | { ok: false; reason: unknown }
          >;
        }
      > => {
        const currentRow = await config.catalog.get(item.hash, { backfill: false });
        // A moderation delete can survive a restore and subsequent owner
        // deletion. Only the attributed job may erase or acknowledge that
        // tombstone, including its mandatory CDN purge.
        if (
          !item.vanishOwner && item.deleteB2 && currentRow?.deletionRevision !== undefined &&
          isDetachedDeletion(currentRow)
        ) {
          await config.catalog.completePurge(item.id);
          return { early: "superseded" };
        }
        // A B2 vanish job is visible before the metadata write. It is not
        // safe to consume it until the last owner has actually been detached.
        if (item.vanishOwner) {
          // A job can outlive a successful erase and even a later repost
          // and deletion. Match the original detachment, not the mutable
          // revision of subsequent moderation and cleanup writes.
          const superseded = item.deletionRevision !== undefined
            ? currentRow && currentRow.revision >= item.deletionRevision &&
              currentRow.deletionRevision !== item.deletionRevision
            : currentRow?.owners.length &&
              (item.reason === "owner_delete" || !currentRow.owners.includes(item.vanishOwner));
          if (superseded) {
            await config.catalog.completePurge(item.id);
            return { early: "superseded" };
          }
          if (
            !currentRow || currentRow.status !== "deleted" || currentRow.owners.length ||
            // An explicit owner DELETE may detach an old gated row. Keep
            // its publication gate intact while draining that deletion.
            (gateBlocksErasure(currentRow) && item.reason !== "owner_delete")
          ) {
            await config.catalog.deferPurge(item.id, item.attempts + 1, now() + 5);
            return { early: "deferred" };
          }
        }
        // Once deletion has committed, start CDN invalidation immediately so
        // quarantine-hold read failures, active holds, uncovered storage, or
        // slow/blocked/failing B2 erasures never delay revoking cached copies.
        // Keep physical erasure fail-closed and retain cleanupPending and the
        // durable purge job until both B2 erasure and CDN purge succeed.
        const needsErasure = item.deleteB2 &&
          (!currentRow || (currentRow.status === "deleted" && currentRow.cleanupPending));
        const b2Step: Promise<
          | { ok: true; value: "erased" | "remaining" | "deferred" }
          | { ok: false; reason: unknown }
        > = needsErasure
          ? withB2(async (): Promise<"erased" | "remaining" | "deferred"> => {
            if (
              uncoveredStorage || currentRow?.held ||
              (!item.vanishOwner && currentRow && mayStillWrite(currentRow))
            ) {
              return "deferred";
            }
            const currentHolds = await config.catalog.getQuarantineHolds(item.hash);
            if (currentHolds.length > 0) {
              return "deferred";
            }
            if (!config.blobs.deletePrefix) throw new Error("blob erasure unavailable");
            const res = await config.blobs.deletePrefix(item.hash, async () => {
              // Run revision and hold checks sequentially so each B2 erasure
              // worker issues at most one fetch at a time.
              const latest = await config.catalog.get(item.hash, { backfill: false });
              if ((latest?.revision ?? null) !== (currentRow?.revision ?? null)) return false;
              const holds = await config.catalog.getQuarantineHolds(item.hash);
              return holds.length === 0;
            });
            return res.remaining ? "remaining" : "erased";
          }).then(
            (value) => ({ ok: true as const, value }),
            (reason) => ({ ok: false as const, reason }),
          )
          : Promise.resolve({ ok: true as const, value: "erased" as const });

        if (inlineCdn) {
          return { early: null, currentRow, needsErasure, cdnResult: null, b2Step };
        }
        let cdnResult: { ok: true } | { ok: false; reason: unknown };
        try {
          if (!config.purger) throw new Error("CDN purge unavailable");
          await config.purger.purgeHash(item.hash);
          cdnResult = { ok: true };
        } catch (reason) {
          cdnResult = { ok: false, reason };
        }
        return { early: null, currentRow, needsErasure, cdnResult, b2Step };
      });

      if (dispatched.early !== null) return dispatched.early;
      const { currentRow, needsErasure, b2Step } = dispatched;
      const cdnResult = dispatched.cdnResult ?? await inlineCdn!.then(
        () => ({ ok: true as const }),
        (reason) => ({ ok: false as const, reason }),
      );
      const b2Result = await b2Step;
      if (!cdnResult.ok) throw cdnResult.reason;
      if (!b2Result.ok) throw b2Result.reason;
      if (b2Result.value === "remaining" || b2Result.value === "deferred") {
        await withFast(() =>
          config.catalog.deferPurge(
            item.id,
            item.attempts + 1,
            now() + (b2Result.value === "remaining" ? 5 : 60),
          )
        );
        return "deferred";
      }
      const allowB2Delete = needsErasure;
      return await withFast(async () => {
        if (allowB2Delete) {
          if (currentRow) {
            if (
              !await config.catalog.cas(item.hash, currentRow.revision, {
                ...currentRow,
                revision: currentRow.revision + 1,
                cleanupPending: false,
              }, { requireUnquarantined: true, retireSubtitles: true })
            ) {
              await config.catalog.deferPurge(item.id, item.attempts + 1, now() + 5);
              return "deferred";
            }
            // The cleanup CAS is the single durable transition confirming
            // physical absence, subtitle retirement, and CDN purge. Credit it
            // even if removing the queue entry fails. Retries see
            // cleanupPending=false and cannot claim the same physical deletion
            // again.
            completedHashes?.add(item.hash);
          } else {
            const latest = await config.catalog.get(item.hash, { backfill: false });
            if (latest !== null) {
              await config.catalog.deferPurge(item.id, item.attempts + 1, now() + 5);
              return "deferred";
            }
            const holds = await config.catalog.getQuarantineHolds(item.hash);
            if (holds.length > 0) {
              await config.catalog.deferPurge(item.id, item.attempts + 1, now() + 60);
              return "deferred";
            }
            const subRes = await config.catalog.deleteSubtitleJobs?.(item.hash);
            if (subRes?.remaining) {
              await config.catalog.deferPurge(item.id, item.attempts + 1, now() + 5);
              return "deferred";
            }
          }
        }
        await config.catalog.completePurge(item.id);
        // Retrying an acknowledgement after cleanup must not count (or erase)
        // a second generation that may already be uploading.
        return item.vanishOwner && !allowB2Delete ? "superseded" : "completed";
      });
    } catch {
      const backoff = Math.min(300, 10 * Math.pow(2, Math.min(item.attempts, 5)));
      // The original job stays durable if scheduling fails. Continue the
      // batch and report this attempt once even if the queue is unavailable.
      try {
        await withFast(() =>
          config.catalog.deferPurge(item.id, item.attempts + 1, now() + backoff)
        );
      } catch {
        return "error";
      }
      return "error";
    }
  }

  // An interrupted B2 tombstone PUT can leave several durable jobs for
  // one deletion revision. Never spend a second physical batch on it in
  // the same request. Each job still needs its own acknowledgement.
  function purgeBatch(
    completedHashes?: Set<string>,
    inlineCdnPurges?: ReadonlyMap<string, Promise<void>>,
    limits?: PurgeLimiters,
  ) {
    const outcomes = new Map<string, Awaited<ReturnType<typeof executePurgeItem>>>();
    return async (item: PurgeItem) => {
      if (!item.vanishOwner || item.deletionRevision === undefined) {
        return executePurgeItem(item, completedHashes, inlineCdnPurges, limits);
      }
      const key = `${item.hash}:${item.deletionRevision}`;
      const prior = outcomes.get(key);
      if (!prior) {
        const result = await executePurgeItem(item, completedHashes, inlineCdnPurges, limits);
        outcomes.set(key, result);
        return result;
      }
      const withFast = <T>(fn: () => Promise<T>): Promise<T> => limits ? limits.fast(fn) : fn();
      try {
        if (prior === "completed" || prior === "superseded") {
          await withFast(() => config.catalog.completePurge(item.id));
          return "superseded";
        }
        await withFast(() => config.catalog.deferPurge(item.id, item.attempts + 1, now() + 5));
        return prior;
      } catch {
        return "error";
      }
    };
  }

  // Schedule validated CDN invalidations and B2 erasures on separate bounded
  // concurrency limiters (max 4 fast + max 4 B2 <= 8 simultaneous fetches,
  // within Bunny's 10-concurrent-fetch limit) so occupied or blocked B2 erasure
  // workers never delay CDN invalidation for remaining queued hashes, while
  // keeping duplicate jobs for the same hash strictly sequential.
  async function runPurgeBatch(
    items: readonly PurgeItem[],
    completedHashes?: Set<string>,
    inlineCdnPurges?: ReadonlyMap<string, Promise<void>>,
    shared?: {
      limits: PurgeLimiters;
      run: ReturnType<typeof purgeBatch>;
      perHashChain: Map<string, Promise<void>>;
    },
  ): Promise<Array<{ item: PurgeItem; outcome: Awaited<ReturnType<typeof executePurgeItem>> }>> {
    const limits: PurgeLimiters = shared?.limits ?? {
      fast: createConcurrencyLimiter(4),
      b2: createConcurrencyLimiter(4),
    };
    const run = shared?.run ?? purgeBatch(completedHashes, inlineCdnPurges, limits);
    const perHashChain = shared?.perHashChain ?? new Map<string, Promise<void>>();
    const groups = new Map<string, PurgeItem[]>();
    for (const item of items) {
      const group = groups.get(item.hash);
      if (group) group.push(item);
      else groups.set(item.hash, [item]);
    }
    const results: Array<{
      item: PurgeItem;
      outcome: Awaited<ReturnType<typeof executePurgeItem>>;
    }> = [];
    await Promise.all(
      Array.from(groups.entries(), ([hash, group]) => {
        const prev = perHashChain.get(hash) ?? Promise.resolve();
        const next = prev.then(async () => {
          for (const item of group) {
            results.push({ item, outcome: await run(item) });
          }
        });
        perHashChain.set(hash, next);
        return next;
      }),
    );
    return results;
  }

  async function serveMedia(
    req: Request,
    media: MediaRoute,
    forceAdminBypass = false,
  ): Promise<Response> {
    const isAdmin = forceAdminBypass || isAdminRequest(req, config.secrets);
    const [row, holds] = await Promise.all([
      config.catalog.get(media.hash),
      config.catalog.getQuarantineHolds(media.hash),
    ]);
    if (!row) return jsonResp(404, { error: "not found" });

    const viewer = isAdmin ? null : optionalViewerPubkey(req, now(), media.hash, origin);
    const access = evaluateAccess(row, holds, viewer, isAdmin);

    if (access === "not_found") {
      return jsonResp(404, { error: "not found" });
    }
    if (access === "age_gated") {
      return jsonResp(401, { error: "age_restricted" });
    }

    // Try primary storage key (and alternate quality / thumbnail / legacy vtt fallbacks).
    // Never fall back to raw MP4 video bytes when a video thumbnail (.jpg) is missing.
    const isVideoThumbnail = media.kind === "thumbnail" ||
      (media.kind === "original" &&
        isVideoMimeType(row.type) &&
        /^\/[0-9a-fA-F]{64}\.(jpg|jpeg)$/i.test(new URL(req.url).pathname));
    const targetKey = isVideoThumbnail ? `${media.hash}.jpg` : media.storageKey;
    const primaryReadOpts = media.kind === "original" && !isVideoThumbnail && row.size > 0
      ? { expectedSize: row.size }
      : undefined;
    let storageResp = await config.blobs.read(targetKey, req, primaryReadOpts);
    let usedOriginalFallback = false;
    if (storageResp.status === 404 && media.kind === "quality") {
      const altKey = media.storageKey.replace("/hls/stream_", "/");
      storageResp = await config.blobs.read(altKey, req);
      // Parity with #429: serve original MP4 for copy-only videos (e.g. classic Vines) or failed transcodes.
      if (storageResp.status === 404 && row.type.trim().toLowerCase() === "video/mp4") {
        const fallbackResp = await config.blobs.read(
          media.hash,
          req,
          row.size > 0 ? { expectedSize: row.size } : undefined,
        );
        if (fallbackResp.status === 200 || fallbackResp.status === 206) {
          storageResp = fallbackResp;
          usedOriginalFallback = true;
        } else {
          await fallbackResp.body?.cancel().catch(() => {});
        }
      }
    }
    if (storageResp.status === 404 && media.kind === "vtt") {
      const legacyVtt = media.lang ? `${media.hash}.${media.lang}.vtt` : `${media.hash}.vtt`;
      storageResp = await config.blobs.read(legacyVtt, req);
    }
    let thumbError:
      | { status: number; message: string; headers?: Record<string, string> }
      | null = null;
    if (
      storageResp.status === 404 &&
      isVideoThumbnail &&
      req.method === "GET" &&
      config.upstreams?.uploadServiceUrl
    ) {
      const thumbUrl = `${
        config.upstreams.uploadServiceUrl.replace(/\/+$/, "")
      }/thumbnail/${media.hash}`;
      const thumbReqHeaders = new Headers({
        "x-request-id": sanitizeThumbnailRequestId(req.headers.get("x-request-id")),
      });
      const thumbToken = validVisibleAsciiToken(config.secrets?.thumbnailServiceToken);
      if (thumbToken) {
        thumbReqHeaders.set("x-divine-thumbnail-token", thumbToken);
      }
      let thumbRes: Response | null = null;
      try {
        thumbRes = await fetcher(thumbUrl, {
          method: "GET",
          headers: thumbReqHeaders,
          redirect: "error",
          signal: AbortSignal.timeout(25_000),
        });
      } catch {
        thumbError = { status: 502, message: "Thumbnail generation unavailable" };
      }
      if (thumbRes) {
        if (thumbRes.status === 200) {
          await storageResp.body?.cancel().catch(() => {});
          const thumbHeaders = new Headers({
            "content-type": "image/jpeg",
            "accept-ranges": "bytes",
          });
          const cl = thumbRes.headers.get("content-length");
          if (cl) thumbHeaders.set("content-length", cl);
          storageResp = new Response(thumbRes.body, {
            status: 200,
            headers: thumbHeaders,
          });
        } else {
          await thumbRes.body?.cancel().catch(() => {});
          if (thumbRes.status === 404) {
            thumbError = { status: 404, message: "Thumbnail not found" };
          } else if (thumbRes.status === 422) {
            thumbError = { status: 422, message: "Thumbnail cannot be generated for this video" };
          } else if (thumbRes.status === 503) {
            const rawRetry = thumbRes.headers.get("retry-after")?.trim() ?? "";
            const retryAfter = isValidRetryAfter(rawRetry) ? rawRetry : "5";
            thumbError = {
              status: 503,
              message: "Thumbnail generation is busy",
              headers: { "retry-after": retryAfter },
            };
          } else {
            thumbError = { status: 502, message: "Thumbnail generation unavailable" };
          }
        }
      }
    } else if (storageResp.status === 404 && !isVideoThumbnail && targetKey !== media.storageKey) {
      storageResp = await config.blobs.read(media.storageKey, req);
    }

    // Re-check policy after storage headers return to close race windows.
    let latest: BlobRecord | null;
    let latestHolds: string[];
    try {
      [latest, latestHolds] = await Promise.all([
        config.catalog.get(media.hash),
        config.catalog.getQuarantineHolds(media.hash),
      ]);
    } catch (error) {
      await storageResp.body?.cancel().catch(() => {});
      throw error;
    }

    if (
      !latest || latest.revision !== row.revision ||
      evaluateAccess(latest, latestHolds, viewer, isAdmin) !== "allowed"
    ) {
      await storageResp.body?.cancel().catch(() => {});
      return jsonResp(404, { error: "policy changed during origin read" });
    }

    if (thumbError) {
      await storageResp.body?.cancel().catch(() => {});
      return jsonResp(thumbError.status, { error: thumbError.message }, thumbError.headers);
    }

    if (storageResp.status === 404) {
      await storageResp.body?.cancel().catch(() => {});
      return jsonResp(404, { error: "blob bytes not found" });
    }

    const isVerifiedReadOrigin = req.method === "HEAD" &&
      media.kind === "original" &&
      !isVideoThumbnail &&
      new URL(req.url).pathname.toLowerCase() === `/${media.hash}` &&
      isReadOriginAuthorized(req, config.secrets);

    const headers = new Headers(storageResp.headers);
    if (isVideoThumbnail) {
      headers.set("content-type", "image/jpeg");
    } else if (usedOriginalFallback) {
      headers.set("content-type", latest.type);
      headers.set("x-blossom-fallback", "original");
      if (latest.size > 0) {
        headers.set("x-content-length", String(latest.size));
      }
    } else if (media.kind === "original") {
      if (latest.size > 0) {
        headers.set("x-content-length", String(latest.size));
      }
      if (isVerifiedReadOrigin && isValidB2VersionId(latest.verifiedB2Version)) {
        headers.set(VERIFIED_B2_VERSION_HEADER, latest.verifiedB2Version);
      }
      if (!headers.has("content-type") && media.defaultContentType) {
        headers.set("content-type", media.defaultContentType);
      }
    } else if (!headers.has("content-type") && media.defaultContentType) {
      headers.set("content-type", media.defaultContentType);
    }
    if (!headers.has("accept-ranges")) {
      headers.set("accept-ranges", "bytes");
    }
    headers.set("x-sha256", media.hash);
    if (latest.c2paManifestId) {
      headers.set("x-c2pa-manifest-id", latest.c2paManifestId);
    }
    if (media.lang) {
      headers.set("content-language", media.lang);
    }

    const statusCacheable = latest.status === "active" ||
      (cachePendingPublic && latest.status === "pending");
    const isPubliclyCacheable = publicCaching &&
      !isAdmin &&
      viewer === null &&
      !req.headers.has("authorization") &&
      statusCacheable &&
      !latest.ageRestricted &&
      !latest.held &&
      latestHolds.length === 0 &&
      (storageResp.status === 200 || storageResp.status === 206);

    if (isVerifiedReadOrigin) {
      headers.set(
        "cache-control",
        isPubliclyCacheable ? "public, max-age=86400" : "private, no-store",
      );
      headers.set("cdn-cache-control", "no-store");
      headers.set("surrogate-control", "no-store");
      headers.set("vary", READ_ORIGIN_TOKEN_HEADER);
    } else if (isPubliclyCacheable) {
      headers.set("cache-control", `public, max-age=${browserMaxAge}, s-maxage=${edgeMaxAge}`);
      headers.set("cdn-cache-control", `public, max-age=${edgeMaxAge}`);
      headers.delete("surrogate-control");
    } else {
      headers.set("cache-control", "private, no-store");
      headers.set("cdn-cache-control", "no-store");
      headers.set("surrogate-control", "no-store");
    }

    return new Response(req.method === "HEAD" ? null : storageResp.body, {
      status: storageResp.status,
      headers,
    });
  }

  function effectiveMaxUploadBytes(): number {
    return config.upstreams?.uploadServiceUrl ? maxUpload : maxDirectUpload;
  }

  function uploadCapabilityHeaders(): Record<string, string> {
    const out: Record<string, string> = {
      "x-content-length": String(effectiveMaxUploadBytes()),
      "x-divine-upload-control-host": originHost,
      "cache-control": "private, no-store",
      "cdn-cache-control": "no-store",
      "surrogate-control": "no-store",
    };
    if (config.upstreams?.uploadServiceUrl) {
      out["x-divine-upload-extensions"] = DIVINE_UPLOAD_EXTENSION_RESUMABLE;
      out["x-divine-upload-data-host"] = new URL(config.upstreams.uploadServiceUrl).host;
    }
    return out;
  }

  async function checkUpload(hash: string, actorPubkey: string, direct = false): Promise<{
    existing: BlobRecord | null;
    blocked: "forbidden" | "unavailable" | null;
  }> {
    const [existing, holds] = await Promise.all([
      config.catalog.get(hash),
      config.catalog.getQuarantineHolds(hash),
    ]);
    if (
      existing?.held ||
      existing?.status === "banned" ||
      holds.length > 0 ||
      (existing?.status === "restricted" &&
        (!actorPubkey || !existing.owners.includes(actorPubkey)))
    ) {
      return { existing, blocked: "forbidden" };
    }
    return {
      existing,
      blocked: isUploadUnavailable(existing, direct, actorPubkey) ? "unavailable" : null,
    };
  }

  async function triggerModerationScan(hash: string, pubkey: string): Promise<void> {
    if (!config.upstreams?.moderationApiUrl || !config.upstreams.moderationApiToken) return;
    try {
      const res = await fetcher(
        `${config.upstreams.moderationApiUrl.replace(/\/+$/, "")}/api/v1/scan`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${config.upstreams.moderationApiToken.trim()}`,
          },
          body: JSON.stringify({ sha256: hash, source: "blossom", pubkey }),
          redirect: "error",
          signal: AbortSignal.timeout(5_000),
        },
      );
      await res.body?.cancel();
    } catch {
      // Moderation queuing is best-effort and must not fail uploads.
    }
  }

  async function forwardUpstream(
    upstreamBase: string,
    targetPath: string,
    req: Request,
    options?: {
      body?: BodyInit | null;
      extraHeaders?: Record<string, string>;
      timeoutMs?: number;
      maxBodyBytes?: number;
    },
  ): Promise<Response> {
    const reqUrl = new URL(req.url);
    const targetUrl = `${upstreamBase.replace(/\/+$/, "")}${targetPath}${reqUrl.search}`;
    const headers = new Headers();
    for (
      const name of [
        "authorization",
        "content-type",
        "content-length",
        "x-request-id",
        "accept",
      ]
    ) {
      const val = req.headers.get(name);
      if (val !== null) headers.set(name, val);
    }
    const shaHeader = req.headers.get("x-sha-256") ?? req.headers.get("x-sha256");
    if (shaHeader !== null) headers.set("x-sha256", shaHeader);
    for (const [key, val] of req.headers.entries()) {
      const lower = key.toLowerCase();
      if (lower.startsWith("x-proofmode-") || lower.startsWith("x-c2pa-")) {
        headers.set(key, val);
      }
    }
    headers.set("x-original-host", originHost);
    if (options?.extraHeaders) {
      for (const [k, v] of Object.entries(options.extraHeaders)) headers.set(k, v);
    }
    const hasBody = !["GET", "HEAD"].includes(req.method.toUpperCase());
    let body: BodyInit | undefined;
    if (options && "body" in options) {
      body = options.body ?? undefined;
      headers.delete("content-length");
    } else if (hasBody && req.body) {
      body = req.body;
    }
    return await fetchTransfer(
      fetcher,
      targetUrl,
      {
        method: req.method,
        headers,
        body,
        redirect: "error",
        signal: req.signal,
      },
      options?.timeoutMs ?? 60_000,
      options?.maxBodyBytes,
    );
  }

  async function proxyUpstream(
    upstreamBase: string,
    targetPath: string,
    req: Request,
    extraHeaders?: Record<string, string>,
  ): Promise<Response> {
    const res = await forwardUpstream(upstreamBase, targetPath, req, { extraHeaders });
    const outHeaders = new Headers(res.headers);
    outHeaders.set("cache-control", "private, no-store");
    return new Response(res.body, { status: res.status, headers: outHeaders });
  }

  async function mapUpstreamErrorResponse(
    res: Response,
    options?: { uploadResult?: boolean },
  ): Promise<Response> {
    const uploadConflict = options?.uploadResult && res.status === 409;
    const status = uploadConflict ? 503 : res.status >= 400 && res.status <= 599 ? res.status : 502;
    const extra: Record<string, string> = uploadConflict ? { "retry-after": "5" } : {};
    const retryAfter = res.headers.get("retry-after");
    if (retryAfter && (status === 503 || status === 429) && isValidRetryAfter(retryAfter)) {
      extra["retry-after"] = retryAfter.trim();
    }
    let message = status === 503
      ? "Upload service unavailable"
      : `Upload service error (${status})`;
    try {
      const rawBytes = await boundedBody(
        new Request("https://upstream.invalid/", { method: "POST", body: res.body }),
        16 * 1024,
      );
      const rawText = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes).trim();
      if (rawText) {
        try {
          const parsed = JSON.parse(rawText) as { error?: unknown };
          if (typeof parsed.error === "string" && parsed.error.trim().length > 0) {
            message = parsed.error.trim().slice(0, 512);
          } else {
            message = rawText.slice(0, 512);
          }
        } catch {
          message = rawText.slice(0, 512);
        }
      }
    } catch {
      await res.body?.cancel().catch(() => {});
    }
    return jsonResp(status, { error: message }, extra);
  }

  interface DelegatedUploadPayload {
    expectedDeletionRevision?: number;
    sha256: string;
    size: number;
    contentType: string;
    thumbnailUrl?: string;
    dim?: string;
    derivativesEvaluated: boolean;
    transcodeErrorCode?: string;
    transcodeErrorMessage?: string;
    transcodeTerminal: boolean;
    transcriptErrorCode?: string;
    transcriptErrorMessage?: string;
    transcriptTerminal: boolean;
  }

  async function publishDelegatedUpload(
    owner: string,
    authHashes: string[],
    encodingRequested: boolean,
    upload: DelegatedUploadPayload,
    createdStatus: 200 | 201,
  ): Promise<Response> {
    const hash = upload.sha256.toLowerCase();
    if (!HASH.test(hash) || !Number.isInteger(upload.size) || upload.size < 0) {
      return jsonResp(502, { error: "Invalid upload service response" });
    }
    if (authHashes.length > 0 && !authHashes.includes(hash)) {
      return jsonResp(401, { error: "upload hash mismatch" });
    }
    const contentType = upload.contentType.trim() || "application/octet-stream";
    const isVideo = isVideoMimeType(contentType);
    const isTranscribable = isTranscribableMimeType(contentType);
    const ts = now();
    const failureRecordedAt = upload.transcodeErrorCode || upload.transcriptErrorCode
      ? new Date(ts * 1000).toISOString().replace(/\.\d{3}Z$/, "Z")
      : undefined;

    for (let attempt = 0; attempt < 3; attempt++) {
      const [existing, holds] = await Promise.all([
        config.catalog.get(hash),
        config.catalog.getQuarantineHolds(hash),
      ]);
      if (existing?.held || holds.length > 0) {
        return jsonResp(403, { error: "content blocked by legal hold or quarantine" });
      }
      if (existing?.status === "banned") {
        return jsonResp(403, { error: "content banned" });
      }
      if (existing?.status === "restricted" && !existing.owners.includes(owner)) {
        return jsonResp(403, { error: "content blocked" });
      }
      if (
        isUploadUnavailable(existing) ||
        (existing?.status === "deleted" && existing.revision !== upload.expectedDeletionRevision)
      ) {
        return uploadUnavailable("parent unavailable");
      }

      if (existing && existing.status !== "deleted") {
        const next: BlobRecord = {
          ...existing,
          revision: existing.revision + 1,
          owners: existing.owners.includes(owner) ? existing.owners : [...existing.owners, owner],
          thumbnail: existing.thumbnail ?? upload.thumbnailUrl,
          dim: existing.dim ?? upload.dim,
          videoEncodingAllowed: !encodingRequested ? false : existing.videoEncodingAllowed,
        };
        const existingIsVideo = isVideoMimeType(existing.type);
        const existingIsTranscribable = isTranscribableMimeType(existing.type);
        const canEncode = allowsVideoEncoding(next);

        if (
          upload.transcodeErrorCode &&
          existing.transcodeStatus !== "complete" &&
          existing.transcodeStatus !== "processing"
        ) {
          next.transcodeStatus = "failed";
          next.transcodeErrorCode = upload.transcodeErrorCode;
          next.transcodeErrorMessage = upload.transcodeErrorMessage;
          next.transcodeLastAttemptAt = failureRecordedAt;
          next.transcodeAttemptCount = Math.max(existing.transcodeAttemptCount ?? 0, 1);
          next.transcodeTerminal = Boolean(existing.transcodeTerminal || upload.transcodeTerminal);
        } else if (
          canEncode &&
          upload.derivativesEvaluated &&
          !upload.transcodeErrorCode &&
          existingIsVideo &&
          (existing.transcodeStatus === undefined || existing.transcodeStatus === "failed")
        ) {
          next.transcodeStatus = "pending";
          next.transcodeErrorCode = undefined;
          next.transcodeErrorMessage = undefined;
          next.transcodeLastAttemptAt = undefined;
          next.transcodeAttemptCount = 0;
          next.transcodeTerminal = false;
        }

        if (
          upload.transcriptErrorCode &&
          existing.transcriptStatus !== "complete" &&
          existing.transcriptStatus !== "processing"
        ) {
          next.transcriptStatus = "failed";
          next.transcriptErrorCode = upload.transcriptErrorCode;
          next.transcriptErrorMessage = upload.transcriptErrorMessage;
          next.transcriptLastAttemptAt = failureRecordedAt;
          next.transcriptAttemptCount = Math.max(existing.transcriptAttemptCount ?? 0, 1);
          next.transcriptTerminal = Boolean(
            existing.transcriptTerminal || upload.transcriptTerminal,
          );
        } else if (
          upload.derivativesEvaluated &&
          !upload.transcriptErrorCode &&
          existingIsTranscribable &&
          (existing.transcriptStatus === undefined || existing.transcriptStatus === "failed")
        ) {
          next.transcriptStatus = "pending";
          next.transcriptErrorCode = undefined;
          next.transcriptErrorMessage = undefined;
          next.transcriptLastAttemptAt = undefined;
          next.transcriptAttemptCount = 0;
          next.transcriptTerminal = false;
        }

        if (
          await config.catalog.cas(hash, existing.revision, next, { requireUnquarantined: true })
        ) {
          return jsonResp(200, buildDescriptor(next, origin));
        }
        continue;
      }

      const fresh: BlobRecord = {
        revision: (existing?.revision ?? 0) + 1,
        hash,
        size: upload.size,
        type: contentType,
        uploaded: ts,
        owners: [owner],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
        thumbnail: upload.thumbnailUrl,
        dim: upload.dim,
        videoEncodingAllowed: encodingRequested && isVideo,
        transcodeStatus: isVideo ? (upload.transcodeErrorCode ? "failed" : "pending") : undefined,
        transcodeErrorCode: upload.transcodeErrorCode,
        transcodeErrorMessage: upload.transcodeErrorMessage,
        transcodeLastAttemptAt: upload.transcodeErrorCode ? failureRecordedAt : undefined,
        transcodeAttemptCount: isVideo && upload.transcodeErrorCode ? 1 : 0,
        transcodeTerminal: upload.transcodeTerminal,
        transcriptStatus: isTranscribable
          ? (upload.transcriptErrorCode ? "failed" : "pending")
          : undefined,
        transcriptErrorCode: upload.transcriptErrorCode,
        transcriptErrorMessage: upload.transcriptErrorMessage,
        transcriptLastAttemptAt: upload.transcriptErrorCode ? failureRecordedAt : undefined,
        transcriptAttemptCount: isTranscribable && upload.transcriptErrorCode ? 1 : 0,
        transcriptTerminal: upload.transcriptTerminal,
      };
      if (
        await config.catalog.cas(hash, existing?.revision ?? null, fresh, {
          requireUnquarantined: true,
        })
      ) {
        if (isVideo) {
          await triggerModerationScan(hash, owner);
        }
        return jsonResp(createdStatus, buildDescriptor(fresh, origin));
      }
    }
    return uploadUnavailable("concurrent parent change");
  }

  async function handleDirectUpload(
    req: Request,
    encodingRequested: boolean,
    declaredSha: string | null,
  ): Promise<Response> {
    const body = await boundedBody(req, maxDirectUpload);
    if (body.length === 0) {
      return jsonResp(400, { error: "File cannot be empty" });
    }
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", body)));
    if (declaredSha && hash !== declaredSha) {
      return jsonResp(400, { error: "Declared X-Sha256 does not match uploaded content" });
    }
    if (fixture && hash !== fixture.hash) {
      return jsonResp(403, { error: "fixture digest required" });
    }
    let owner: string;
    try {
      owner = requireNostrAuth(req, "upload", now(), hash, { publicOrigin: origin });
    } catch {
      return jsonResp(401, { error: "upload hash mismatch" });
    }
    if (fixture && !fixture.owners.includes(owner)) {
      return jsonResp(403, { error: "fixture signer required" });
    }

    const [old, holds] = await Promise.all([
      config.catalog.get(hash),
      config.catalog.getQuarantineHolds(hash),
    ]);
    if (old?.held || holds.length > 0) {
      return jsonResp(403, { error: "content blocked by legal hold or quarantine" });
    }
    if (old?.status === "banned") {
      return jsonResp(403, { error: "content banned" });
    }
    if (old?.status === "restricted" && !old.owners.includes(owner)) {
      return jsonResp(403, { error: "content blocked" });
    }
    if (isUploadUnavailable(old, true, owner)) {
      return uploadUnavailable("parent unavailable");
    }

    // Deduplicate existing live blobs without rewriting storage bytes.
    if (old && old.status !== "deleted" && !old.gate) {
      const deduped: BlobRecord = {
        ...old,
        revision: old.revision + 1,
        owners: old.owners.includes(owner) ? old.owners : [...old.owners, owner],
        videoEncodingAllowed: !encodingRequested ? false : old.videoEncodingAllowed,
      };
      if (!await config.catalog.cas(hash, old.revision, deduped, { requireUnquarantined: true })) {
        return uploadUnavailable("concurrent parent change");
      }
      return jsonResp(200, buildDescriptor(deduped, origin));
    }

    const contentType = req.headers.get("content-type")?.trim() || "application/octet-stream";
    return await publishStoredBlob(
      "upload",
      hash,
      owner,
      body,
      contentType,
      encodingRequested,
      old?.revision ?? null,
    );
  }

  async function publishStoredBlob(
    source: "upload" | "mirror",
    hash: string,
    owner: string,
    body: Uint8Array<ArrayBuffer>,
    contentType: string,
    encodingRequested: boolean,
    previousRevision: number | null,
  ): Promise<Response> {
    const isVideo = isVideoMimeType(contentType);
    const isTranscribable = isTranscribableMimeType(contentType);
    const mirror = source === "mirror";
    const unavailable = (error: string) =>
      mirror ? jsonResp(409, { error }) : uploadUnavailable(error);
    const gate = `${source}:${crypto.randomUUID()}`;
    const publication = { gate };
    const row: BlobRecord = {
      revision: (previousRevision ?? 0) + 1,
      hash,
      size: body.length,
      type: contentType,
      uploaded: now(),
      // Index the owner before writing so vanish remains pending
      // until the write settles. The gate hides it from ordinary readers.
      owners: [owner],
      status: "pending",
      ageRestricted: false,
      held: false,
      gate,
      cleanupPending: false,
      videoEncodingAllowed: encodingRequested && isVideo,
      transcodeStatus: isVideo ? "pending" : undefined,
      transcriptStatus: isTranscribable ? "pending" : undefined,
    };

    if (
      !await config.catalog.cas(hash, previousRevision, row, {
        requireUnquarantined: true,
        publication,
      })
    ) {
      return unavailable("concurrent parent change");
    }

    // Only a confirmed outcome lets cleanup proceed. An ambiguous reply
    // retains the live gate for offline reconciliation.
    let verifiedB2Version: string | undefined;
    try {
      const writtenVersion = await config.blobs.write(hash, body, row.type);
      if (isValidB2VersionId(writtenVersion)) {
        verifiedB2Version = writtenVersion;
      }
    } catch (error) {
      if (error instanceof StorageWriteRejected) {
        await withdrawSettledWrite(config.catalog, hash, publication);
      }
      throw error;
    }

    const current = await config.catalog.get(hash);
    if (
      !current || current.revision !== row.revision || current.gate !== gate ||
      current.status === "deleted" || current.held
    ) {
      if (current?.gate === gate) {
        await withdrawSettledWrite(config.catalog, hash, publication, current.revision);
      }
      return unavailable("publication withdrawn");
    }

    const ready: BlobRecord = {
      ...current,
      revision: current.revision + 1,
      gate: null,
      owners: [...new Set([...current.owners, owner])],
      verifiedB2Version,
    };
    if (
      !await config.catalog.cas(hash, current.revision, ready, {
        requireUnquarantined: true,
        publication,
      })
    ) {
      await withdrawSettledWrite(config.catalog, hash, publication);
      return unavailable("publication changed");
    }
    if (!mirror && isVideo) {
      await triggerModerationScan(hash, owner);
    }
    return jsonResp(mirror ? 200 : 201, buildDescriptor(ready, origin));
  }

  async function route(req: Request): Promise<Response> {
    const url = new URL(req.url);
    if (url.protocol !== "https:" || !allowedHosts.has(url.host.toLowerCase())) {
      return jsonResp(421, { error: "unrecognized host" });
    }
    const method = req.method.toUpperCase();
    const path = url.pathname;

    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    // Landing, health, version
    if (path === "/" && (method === "GET" || method === "HEAD")) {
      return new Response(method === "HEAD" ? null : LANDING_HTML, {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "public, max-age=300",
        },
      });
    }
    if (path === "/version" && method === "GET") {
      return new Response(config.versionBanner ?? DEFAULT_VERSION, {
        status: 200,
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "private, no-store",
          "cdn-cache-control": "no-store",
        },
      });
    }
    if (path === "/health" && (method === "GET" || method === "HEAD")) {
      return jsonResp(200, {
        runtime: "bunny-blossom",
        status: "ok",
        cachingEnabled: publicCaching,
        uploadDelegation: Boolean(config.upstreams?.uploadServiceUrl),
        fastlyKvFallback: Boolean(config.fastlyKvFallback),
      });
    }

    // Offline public-media status check (parity with #428): dedicated mediaStatusReadToken only.
    if (path.startsWith("/internal/media-status/") && method === "GET") {
      if (!validVisibleAsciiToken(config.secrets?.mediaStatusReadToken)) {
        return jsonResp(
          503,
          { error: "Media status is not available" },
          { "retry-after": "5" },
        );
      }
      if (!isMediaStatusAuthorized(req, config.secrets)) {
        return jsonResp(401, { error: "Media status token required" });
      }
      const rawHash = path.slice("/internal/media-status/".length);
      if (!/^[0-9a-fA-F]{64}$/.test(rawHash) || url.search) {
        return jsonResp(400, { error: "Invalid media hash" });
      }
      const hash = rawHash.toLowerCase();
      const [row, holds] = await Promise.all([
        config.catalog.get(hash),
        config.catalog.getQuarantineHolds(hash),
      ]);
      if (!row) {
        return jsonResp(404, { error: "Blob not found" });
      }
      return jsonResp(200, {
        sha256: hash,
        status: row.status,
        quarantined: holds.length > 0,
      });
    }

    // Bunny playback selection endpoint (parity with #440 and divine-mobile/divine-web selectors).
    if (path.startsWith("/api/bunny-playback/") && method === "GET") {
      const parent = path.slice("/api/bunny-playback/".length).toLowerCase();
      if (!HASH.test(parent) || url.search) return jsonResp(404, { error: "Not found" });
      if (req.headers.has("authorization") || req.headers.has("cookie")) {
        return jsonResp(200, {
          version: 1,
          host: config.bunnyDeliveryHost ?? originHost,
          paths: [],
        });
      }
      const row = await config.catalog.get(parent);
      const holds = row ? await config.catalog.getQuarantineHolds(parent) : [];
      if (!row || evaluateAccess(row, holds, null, false) !== "allowed") {
        return jsonResp(404, { error: "Not found" });
      }
      // Reactive moderation serves Active and Pending public videos; age-gated, restricted,
      // banned, deleted, held, and quarantined blobs stay off Bunny.
      if (
        (row.status !== "active" && row.status !== "pending") ||
        !isVideoMimeType(row.type) ||
        row.size <= 0
      ) {
        return jsonResp(200, {
          version: 1,
          host: config.bunnyDeliveryHost ?? originHost,
          paths: [],
        });
      }
      const paths: string[] = [];
      if (row.type.trim().toLowerCase() === "video/mp4") paths.push(`/${parent}`);
      if (row.transcodeStatus === "complete") {
        paths.push(`/${parent}/720p.mp4`, `/${parent}/480p.mp4`, `/${parent}/hls/master.m3u8`);
      }
      return jsonResp(200, { version: 1, host: config.bunnyDeliveryHost ?? originHost, paths });
    }

    // BUD-06: HEAD /upload (also handle GET when a proxy converts HEAD to GET)
    if (path === "/upload" && (method === "HEAD" || method === "GET")) {
      if (!config.writesEnabled) {
        return new Response(null, { status: 503 });
      }
      const capHeaders = uploadCapabilityHeaders();
      const preHyphenatedSha = req.headers.get("x-sha-256");
      const preCompactSha = req.headers.get("x-sha256");
      if (
        preHyphenatedSha !== null &&
        preCompactSha !== null &&
        preHyphenatedSha.trim().toLowerCase() !== preCompactSha.trim().toLowerCase()
      ) {
        return new Response(null, {
          status: 400,
          headers: {
            ...capHeaders,
            "x-reason": "Conflicting X-SHA-256 and X-Sha256 headers",
          },
        });
      }
      const preSha = preHyphenatedSha ?? preCompactSha;
      const preLenRaw = req.headers.get("x-content-length");
      const preType = req.headers.get("x-content-type");

      if (preSha !== null || preLenRaw !== null || preType !== null) {
        if (preSha !== null) {
          const normalizedSha = preSha.trim().toLowerCase();
          if (!HASH.test(normalizedSha)) {
            return new Response(null, {
              status: 400,
              headers: {
                ...capHeaders,
                "x-reason": "Invalid X-SHA-256 format (must be 64 hex characters)",
              },
            });
          }
          const [existing, holds] = await Promise.all([
            config.catalog.get(normalizedSha),
            config.catalog.getQuarantineHolds(normalizedSha),
          ]);
          if (existing?.held || existing?.status === "banned" || holds.length > 0) {
            return new Response(null, {
              status: 403,
              headers: {
                ...capHeaders,
                "x-reason": "This content has been removed and cannot be re-uploaded",
              },
            });
          }
          if (isUploadUnavailable(existing, directUpload)) {
            return new Response(null, {
              status: 409,
              headers: { ...capHeaders, "x-reason": "Parent unavailable" },
            });
          }
          if (
            existing && !existing.gate &&
            existing.status !== "deleted" &&
            existing.status !== "restricted"
          ) {
            return new Response(null, {
              status: 200,
              headers: {
                ...capHeaders,
                "x-reason": "Blob already exists",
                "x-exists": "true",
              },
            });
          }
        }
        if (preLenRaw !== null) {
          const trimmedLen = preLenRaw.trim();
          const parsedLen = /^\d+$/.test(trimmedLen) ? Number(trimmedLen) : NaN;
          const allowedMax = effectiveMaxUploadBytes();
          if (!Number.isSafeInteger(parsedLen) || parsedLen === 0) {
            return new Response(null, {
              status: 400,
              headers: {
                ...capHeaders,
                "x-reason": parsedLen === 0
                  ? "File cannot be empty"
                  : "Invalid X-Content-Length header",
              },
            });
          }
          if (parsedLen > allowedMax) {
            return new Response(null, {
              status: 413,
              headers: {
                ...capHeaders,
                "x-reason": `File too large. Maximum size is ${allowedMax} bytes`,
              },
            });
          }
        }
        return new Response(null, {
          status: 200,
          headers: {
            ...capHeaders,
            "x-reason": "Upload would be accepted",
          },
        });
      }

      return jsonResp(
        200,
        {
          max_size: effectiveMaxUploadBytes(),
          allowed_types: null,
          extensions: config.upstreams?.uploadServiceUrl ? [DIVINE_UPLOAD_EXTENSION_RESUMABLE] : [],
        },
        capHeaders,
      );
    }

    // BUD-02: PUT /upload
    if (path === "/upload" && method === "PUT") {
      if (url.search) return jsonResp(400, { error: "unsupported query" });
      if (!config.writesEnabled) return jsonResp(503, { error: "writes disabled" });
      const encodingRequested = parseVideoEncodingRequested(req);
      if (encodingRequested === null) {
        return jsonResp(400, {
          error: "X-Divine-Video-Processing must be copy-only when supplied",
        });
      }
      let auth;
      try {
        auth = requireNostrAuthEvent(req, "upload", now(), fixture?.hash, { publicOrigin: origin });
      } catch {
        return jsonResp(401, { error: "invalid upload authorization" });
      }

      const hyphenatedSha = req.headers.get("x-sha-256");
      const compactSha = req.headers.get("x-sha256");
      if (
        hyphenatedSha !== null &&
        compactSha !== null &&
        hyphenatedSha.trim().toLowerCase() !== compactSha.trim().toLowerCase()
      ) {
        return jsonResp(400, { error: "Conflicting X-SHA-256 and X-Sha256 headers" });
      }
      const declaredShaHeader = hyphenatedSha ?? compactSha;
      let declaredSha: string | null = null;
      if (declaredShaHeader !== null) {
        const normalized = declaredShaHeader.trim().toLowerCase();
        if (!HASH.test(normalized)) {
          return jsonResp(400, {
            error: "Invalid X-SHA-256 format (must be 64 hex characters)",
          });
        }
        if (auth.hashes.length > 0 && !auth.hashes.includes(normalized)) {
          return jsonResp(401, { error: "upload hash mismatch" });
        }
        declaredSha = normalized;
      }

      // Pre-check legal hold / ban / quarantine / deleted status before streaming bytes upstream.
      const precheckHashes = new Set<string>();
      if (declaredSha) precheckHashes.add(declaredSha);
      for (const authHash of auth.hashes) {
        if (HASH.test(authHash)) precheckHashes.add(authHash);
      }
      const deletionRevisions = new Map<string, number>();
      for (const candidate of precheckHashes) {
        const { existing, blocked } = await checkUpload(
          candidate,
          auth.pubkey,
          directUpload,
        );
        if (blocked === "forbidden") {
          return jsonResp(403, { error: "content blocked" });
        }
        if (blocked === "unavailable") {
          return uploadUnavailable("parent unavailable");
        }
        if (existing?.status === "deleted") deletionRevisions.set(candidate, existing.revision);
      }

      // Delegate streaming uploads to Cloud Run upload service when configured (production mode),
      // then publish the verified upload into the Blossom catalog so reads/lists/moderation stay authoritative.
      if (config.upstreams?.uploadServiceUrl && !fixture) {
        const contentType = req.headers.get("content-type")?.trim() || "application/octet-stream";
        const contentLengthHeader = req.headers.get("content-length");
        let declaredContentLength: number | null = null;
        if (contentLengthHeader !== null) {
          const trimmedLen = contentLengthHeader.trim();
          const parsedLen = /^\d+$/.test(trimmedLen) ? Number(trimmedLen) : NaN;
          if (!Number.isSafeInteger(parsedLen) || parsedLen === 0) {
            return jsonResp(400, { error: "Invalid Content-Length header" });
          }
          if (parsedLen > maxUpload) {
            return jsonResp(413, { error: `File too large. Maximum size is ${maxUpload} bytes` });
          }
          declaredContentLength = parsedLen;
        }
        const extraHeaders: Record<string, string> = {
          authorization: auth.headerValue,
        };
        if (!encodingRequested) {
          extraHeaders["x-divine-video-processing"] = "copy-only";
        }
        let upstreamRes: Response;
        try {
          upstreamRes = await forwardUpstream(
            config.upstreams.uploadServiceUrl,
            "/upload",
            req,
            { extraHeaders, maxBodyBytes: maxUpload },
          );
        } catch (error) {
          if (error instanceof RangeError) {
            return jsonResp(413, { error: `File too large. Maximum size is ${maxUpload} bytes` });
          }
          throw error;
        }
        if (!upstreamRes.ok) {
          return await mapUpstreamErrorResponse(upstreamRes, { uploadResult: true });
        }
        let rawBody: unknown;
        try {
          rawBody = await readJson<unknown>(
            new Request("https://upstream.invalid/", { method: "POST", body: upstreamRes.body }),
            64 * 1024,
          );
        } catch {
          return jsonResp(502, { error: "Invalid Cloud Run upload response" });
        }
        if (!isPlainObject(rawBody)) {
          return jsonResp(502, { error: "Invalid Cloud Run upload response" });
        }
        const body = rawBody;
        const sha256 = typeof body.sha256 === "string" ? body.sha256.toLowerCase() : "";
        if (declaredSha && sha256 !== declaredSha) {
          return jsonResp(400, { error: "Declared X-Sha256 does not match uploaded content" });
        }
        if (body.size === 0) {
          return jsonResp(400, { error: "File cannot be empty" });
        }
        const size = typeof body.size === "number" && Number.isInteger(body.size) && body.size > 0
          ? body.size
          : declaredContentLength ?? -1;
        const resolvedType = typeof body.type === "string" && body.type.trim().length > 0
          ? body.type.trim()
          : contentType;
        const transcodeErrorCode = typeof body.transcode_error_code === "string"
          ? body.transcode_error_code
          : undefined;
        const transcriptErrorCode = typeof body.transcript_error_code === "string"
          ? body.transcript_error_code
          : undefined;
        return await publishDelegatedUpload(auth.pubkey, auth.hashes, encodingRequested, {
          sha256,
          expectedDeletionRevision: deletionRevisions.get(sha256),
          size,
          contentType: resolvedType,
          thumbnailUrl: normalizeThumbnailForOrigin(body.thumbnail_url, sha256, origin),
          dim: typeof body.dim === "string" ? body.dim : undefined,
          derivativesEvaluated: isVideoMimeType(resolvedType),
          transcodeErrorCode,
          transcodeErrorMessage: typeof body.transcode_error_message === "string"
            ? body.transcode_error_message
            : undefined,
          transcodeTerminal: trustedUploadServiceTerminalError(
            transcodeErrorCode,
            Boolean(body.transcode_terminal),
          ),
          transcriptErrorCode,
          transcriptErrorMessage: typeof body.transcript_error_message === "string"
            ? body.transcript_error_message
            : undefined,
          transcriptTerminal: trustedUploadServiceTerminalError(
            transcriptErrorCode,
            Boolean(body.transcript_terminal),
          ),
        }, 201);
      }
      return await handleDirectUpload(req, encodingRequested, declaredSha);
    }

    // Resumable upload control plane
    if (path === "/upload/init" && method === "POST") {
      if (!config.writesEnabled) return jsonResp(503, { error: "writes disabled" });
      if (!config.upstreams?.uploadServiceUrl) {
        return jsonResp(503, { error: "upload service not configured" });
      }
      const encodingRequested = parseVideoEncodingRequested(req);
      if (encodingRequested === null) {
        return jsonResp(400, {
          error: "X-Divine-Video-Processing must be copy-only when supplied",
        });
      }
      if (!encodingRequested) {
        return jsonResp(400, { error: "Copy-only uploads must use PUT /upload or PUT /mirror" });
      }
      let auth;
      try {
        auth = requireNostrAuthEvent(req, "upload", now(), undefined, { publicOrigin: origin });
      } catch {
        return jsonResp(401, { error: "invalid upload authorization" });
      }

      let rawBody: string;
      let initReq: Record<string, unknown>;
      try {
        const bytes = await boundedBody(req, 64 * 1024);
        rawBody = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        if (!rawBody.trim()) return jsonResp(400, { error: "Request body required" });
        const parsed = JSON.parse(rawBody);
        if (!isPlainObject(parsed)) return jsonResp(400, { error: "Invalid JSON" });
        initReq = parsed;
      } catch {
        return jsonResp(400, { error: "Invalid JSON" });
      }

      const hash = typeof initReq.sha256 === "string" ? initReq.sha256.trim().toLowerCase() : "";
      const size = initReq.size;
      const contentTypeRaw = initReq.contentType ?? initReq.content_type;
      const contentType = typeof contentTypeRaw === "string" ? contentTypeRaw.trim() : "";
      if (!HASH.test(hash)) {
        return jsonResp(400, { error: "sha256 must be a 64-character hexadecimal string" });
      }
      if (typeof size !== "number" || !Number.isInteger(size) || size <= 0) {
        return jsonResp(400, { error: "Upload size must be greater than zero" });
      }
      if (size > maxUpload) {
        return jsonResp(400, { error: `File too large. Maximum size is ${maxUpload} bytes` });
      }
      if (!contentType) {
        return jsonResp(400, { error: "Content type is required" });
      }
      if (auth.hashes.length > 0 && !auth.hashes.includes(hash)) {
        return jsonResp(401, { error: "Hash in auth event doesn't match init request" });
      }

      const capHeaders = uploadCapabilityHeaders();
      const [existing, holds] = await Promise.all([
        config.catalog.get(hash),
        config.catalog.getQuarantineHolds(hash),
      ]);
      if (
        existing?.held ||
        existing?.status === "banned" ||
        holds.length > 0 ||
        (existing?.status === "restricted" && !existing.owners.includes(auth.pubkey))
      ) {
        return jsonResp(403, {
          error: "This content has been removed and cannot be re-uploaded",
        });
      }
      if (existing?.status === "deleted" || existing?.gate) {
        if (existing && canReplaceOwnerDeletion(existing)) {
          return jsonResp(400, { error: "Use PUT /upload to repost a deleted blob" }, capHeaders);
        }
        return uploadUnavailable("parent unavailable");
      }
      if (existing) {
        return jsonResp(
          409,
          { error: "Blob already exists", descriptor: buildDescriptor(existing, origin) },
          capHeaders,
        );
      }

      const upstreamRes = await forwardUpstream(
        config.upstreams.uploadServiceUrl,
        "/upload/init",
        req,
        {
          body: rawBody,
          extraHeaders: {
            authorization: auth.headerValue,
            "content-type": "application/json",
          },
        },
      );
      if (!upstreamRes.ok) {
        return await mapUpstreamErrorResponse(upstreamRes);
      }
      let initResp: unknown;
      try {
        initResp = await readJson<unknown>(
          new Request("https://upstream.invalid/", { method: "POST", body: upstreamRes.body }),
          64 * 1024,
        );
      } catch {
        return jsonResp(502, { error: "Invalid upload service init response" });
      }
      if (!isPlainObject(initResp)) {
        return jsonResp(502, { error: "Invalid upload service init response" });
      }
      return jsonResp(200, initResp, capHeaders);
    }

    if (path.startsWith("/upload/") && path.endsWith("/complete") && method === "POST") {
      if (!config.writesEnabled) return jsonResp(503, { error: "writes disabled" });
      if (!config.upstreams?.uploadServiceUrl) {
        return jsonResp(503, { error: "upload service not configured" });
      }
      const uploadId = path.slice("/upload/".length, -"/complete".length);
      if (!/^[a-zA-Z0-9_-]{1,128}$/.test(uploadId)) {
        return jsonResp(400, { error: "Invalid upload complete path" });
      }
      const encodingRequested = parseVideoEncodingRequested(req);
      if (encodingRequested === null) {
        return jsonResp(400, {
          error: "X-Divine-Video-Processing must be copy-only when supplied",
        });
      }
      let auth;
      try {
        auth = requireNostrAuthEvent(req, "upload", now(), undefined, { publicOrigin: origin });
      } catch {
        return jsonResp(401, { error: "invalid upload authorization" });
      }

      let rawBody = "";
      let expectedRequestHash: string | null = null;
      try {
        const bytes = await boundedBody(req, 64 * 1024);
        rawBody = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        if (rawBody.trim().length > 0) {
          const parsed = JSON.parse(rawBody);
          if (!isPlainObject(parsed)) {
            return jsonResp(400, { error: "Invalid JSON in completion request" });
          }
          if (parsed.sha256 !== undefined) {
            if (
              typeof parsed.sha256 !== "string" || !HASH.test(parsed.sha256.trim().toLowerCase())
            ) {
              return jsonResp(400, { error: "Invalid sha256 in completion request" });
            }
            expectedRequestHash = parsed.sha256.trim().toLowerCase();
          }
        }
      } catch {
        return jsonResp(400, { error: "Invalid JSON in completion request" });
      }

      if (
        expectedRequestHash && auth.hashes.length > 0 && !auth.hashes.includes(expectedRequestHash)
      ) {
        return jsonResp(401, { error: "Hash in auth event doesn't match completion request" });
      }

      // Pre-check legal hold / ban / quarantine / deleted status before finalizing upload in Cloud Run.
      const completePrecheckHashes = new Set<string>();
      if (expectedRequestHash) completePrecheckHashes.add(expectedRequestHash);
      for (const authHash of auth.hashes) {
        if (HASH.test(authHash)) completePrecheckHashes.add(authHash);
      }
      for (const candidate of completePrecheckHashes) {
        const { existing, blocked } = await checkUpload(candidate, auth.pubkey);
        if (blocked === "forbidden") {
          return jsonResp(403, { error: "content blocked" });
        }
        // Cloud Run may replay a finalized session without writing again.
        if (blocked === "unavailable" || existing?.status === "deleted") {
          return uploadUnavailable("parent unavailable");
        }
      }

      const extraHeaders: Record<string, string> = {
        authorization: auth.headerValue,
      };
      if (!encodingRequested) {
        extraHeaders["x-divine-video-processing"] = "copy-only";
      }
      if (rawBody.trim().length > 0) {
        extraHeaders["content-type"] = "application/json";
      }

      const upstreamRes = await forwardUpstream(
        config.upstreams.uploadServiceUrl,
        `/upload/${uploadId}/complete`,
        req,
        {
          body: rawBody.trim().length > 0 ? rawBody : null,
          extraHeaders,
        },
      );
      if (!upstreamRes.ok) {
        // Preserve Cloud Run's deterministic 409 Conflict ("Upload incomplete: X of Y bytes committed").
        return await mapUpstreamErrorResponse(upstreamRes);
      }

      let rawComplete: unknown;
      try {
        rawComplete = await readJson<unknown>(
          new Request("https://upstream.invalid/", { method: "POST", body: upstreamRes.body }),
          64 * 1024,
        );
      } catch {
        return jsonResp(502, { error: "Invalid upload service completion response" });
      }
      if (!isPlainObject(rawComplete)) {
        return jsonResp(502, { error: "Invalid upload service completion response" });
      }

      const completeHash = typeof rawComplete.sha256 === "string"
        ? rawComplete.sha256.trim().toLowerCase()
        : "";
      if (expectedRequestHash && completeHash !== expectedRequestHash) {
        return jsonResp(502, { error: "Completion response hash did not match requested hash" });
      }
      const rawContentType = rawComplete.contentType ?? rawComplete.content_type;
      const resolvedContentType =
        typeof rawContentType === "string" && rawContentType.trim().length > 0
          ? rawContentType.trim()
          : "application/octet-stream";
      const rawThumb = rawComplete.thumbnailUrl ?? rawComplete.thumbnail_url;
      const resolvedThumb = normalizeThumbnailForOrigin(rawThumb, completeHash, origin);

      return await publishDelegatedUpload(auth.pubkey, auth.hashes, encodingRequested, {
        sha256: completeHash,
        size: typeof rawComplete.size === "number" && Number.isInteger(rawComplete.size) &&
            rawComplete.size > 0
          ? rawComplete.size
          : -1,
        contentType: resolvedContentType,
        thumbnailUrl: resolvedThumb,
        dim: typeof rawComplete.dim === "string" ? rawComplete.dim : undefined,
        derivativesEvaluated: false,
        transcodeTerminal: false,
        transcriptTerminal: false,
      }, 200);
    }

    // Synchronous transcription proxy
    if (path === "/transcribe" && method === "POST") {
      if (!config.upstreams?.uploadServiceUrl) {
        return jsonResp(503, { error: "transcription upstream not configured" });
      }
      let auth;
      try {
        auth = requireNostrAuthEvent(req, "media", now(), undefined, { publicOrigin: origin });
      } catch {
        return jsonResp(401, { error: "invalid transcribe authorization" });
      }
      return await proxyUpstream(config.upstreams.uploadServiceUrl, "/transcribe", req, {
        authorization: auth.headerValue,
      });
    }

    // Subtitle jobs API
    if (path === "/v1/subtitles/jobs" && method === "POST") {
      const isAdmin = isAdminRequest(req, config.secrets);
      let callerPubkey: string | null = null;
      if (!isAdmin) {
        try {
          callerPubkey = requireNostrAuth(req, "media", now(), undefined, { publicOrigin: origin });
        } catch {
          try {
            callerPubkey = requireNostrAuth(req, "upload", now(), undefined, {
              publicOrigin: origin,
            });
          } catch {
            return jsonResp(401, { error: "subtitle job authorization required" });
          }
        }
      }
      const body = await readJson<{ video_sha256?: string; lang?: string; force?: boolean }>(req);
      const hash = body.video_sha256?.toLowerCase() ?? "";
      const lang = (body.lang ?? "en").toLowerCase();
      if (!HASH.test(hash) || !/^[a-z]{2}(?:-[a-z0-9]{2,8})?$/.test(lang)) {
        return jsonResp(400, { error: "invalid video_sha256 or lang" });
      }
      let blob = await config.catalog.get(hash);
      const holds = blob ? await config.catalog.getQuarantineHolds(hash) : [];
      if (
        !blob || blob.gate !== null || blob.status === "deleted" || blob.status === "banned" ||
        blob.held ||
        holds.length > 0
      ) {
        return jsonResp(404, { error: "video not found" });
      }
      if (!isAdmin && (!callerPubkey || !blob.owners.includes(callerPubkey))) {
        return jsonResp(403, { error: "owner or admin authorization required" });
      }
      // In copy-on-write Fastly KV overlay mode, promote the legacy row
      // conditionally before guarding subtitle creation against a primary revision.
      if (blob.revision === 0) {
        const promoted: BlobRecord = { ...blob, revision: 1 };
        const inserted = await config.catalog.cas(hash, 0, promoted, {
          requireUnquarantined: true,
        });
        if (inserted) {
          blob = promoted;
        } else {
          blob = await config.catalog.get(hash);
          const refreshedHolds = blob ? await config.catalog.getQuarantineHolds(hash) : [];
          if (
            !blob || blob.revision === 0 || blob.gate !== null || blob.status === "deleted" ||
            blob.status === "banned" || blob.held || refreshedHolds.length > 0
          ) {
            return jsonResp(404, { error: "video not found" });
          }
          if (!isAdmin && (!callerPubkey || !blob.owners.includes(callerPubkey))) {
            return jsonResp(403, { error: "owner or admin authorization required" });
          }
        }
      }
      const existing = await config.catalog.getSubtitleByHash(hash, lang);
      if (existing && !body.force && existing.status !== "failed") {
        // Confirm the canonical by-job record exists before reusing; recover
        // any pre-existing partial by-hash entry whose by-job record is absent.
        const existingById = await config.catalog.getSubtitleJob(existing.job_id);
        if (existingById) {
          return jsonResp(200, existingById);
        }
      }
      const ts = now();
      const job: SubtitleJob = {
        job_id: crypto.randomUUID(),
        video_sha256: hash,
        lang,
        status: "queued",
        vtt_key: lang === "en" ? `${hash}.vtt` : `${hash}.${lang}.vtt`,
        error: null,
        created_at: ts,
        updated_at: ts,
      };
      const created = await config.catalog.upsertSubtitleJob(job, {
        expectedRevision: blob.revision,
        requireUnquarantined: true,
      });
      if (!created) {
        const latest = await config.catalog.get(hash, { backfill: false });
        const latestHolds = latest ? await config.catalog.getQuarantineHolds(hash) : [];
        if (
          !latest || latest.gate !== null || latest.status === "deleted" ||
          latest.status === "banned" || latest.held || latestHolds.length > 0
        ) {
          return jsonResp(404, { error: "video not found" });
        }
        if (!isAdmin && (!callerPubkey || !latest.owners.includes(callerPubkey))) {
          return jsonResp(403, { error: "owner or admin authorization required" });
        }
        return jsonResp(409, { error: "video changed; retry subtitle request" });
      }
      return jsonResp(202, job);
    }
    if (path.startsWith("/v1/subtitles/jobs/") && method === "GET") {
      const jobId = path.slice("/v1/subtitles/jobs/".length);
      if (!jobId || jobId.includes("/")) return jsonResp(400, { error: "invalid job id" });
      const job = await config.catalog.getSubtitleJob(jobId);
      return job ? jsonResp(200, job) : jsonResp(404, { error: "job not found" });
    }
    if (path.startsWith("/v1/subtitles/by-hash/") && method === "GET") {
      const hash = path.slice("/v1/subtitles/by-hash/".length).toLowerCase();
      if (!HASH.test(hash)) return jsonResp(400, { error: "invalid sha256" });
      const lang = url.searchParams.get("lang")?.toLowerCase() ?? undefined;
      const job = await config.catalog.getSubtitleByHash(hash, lang);
      return job ? jsonResp(200, job) : jsonResp(404, { error: "subtitle job not found" });
    }

    // Provenance endpoint
    if (path.endsWith("/provenance") && method === "GET") {
      const hash = path.slice(1, -"/provenance".length).toLowerCase();
      if (!HASH.test(hash)) return jsonResp(400, { error: "invalid sha256" });
      const row = await config.catalog.get(hash);
      const holds = row ? await config.catalog.getQuarantineHolds(hash) : [];
      if (
        !row || evaluateAccess(row, holds, null, isAdminRequest(req, config.secrets)) !== "allowed"
      ) {
        return jsonResp(404, { error: "not found" });
      }
      return jsonResp(200, {
        sha256: row.hash,
        owner: row.owners[0] ?? null,
        uploaders: row.owners,
        uploaded: new Date(row.uploaded * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
        c2pa_manifest_id: row.c2paManifestId ?? null,
      });
    }

    // BUD-02: GET /list/<pubkey> with cursor pagination
    const listMatch = /^\/list\/([0-9a-fA-F]{64})$/.exec(path);
    if (listMatch && method === "GET") {
      const targetPubkey = listMatch[1].toLowerCase();
      let isAuthenticatedOwner = false;
      if (req.headers.has("authorization")) {
        let authPubkey: string;
        try {
          authPubkey = requireNostrAuth(req, "list", now(), undefined, {
            allowLegacyOptionalExpiry: true,
            publicOrigin: origin,
          });
        } catch {
          return jsonResp(401, { error: "invalid list authorization" });
        }
        if (authPubkey !== targetPubkey) return jsonResp(403, { error: "owner mismatch" });
        isAuthenticatedOwner = true;
      } else if (fixture) {
        return jsonResp(401, { error: "invalid list authorization" });
      }
      const limitParam = url.searchParams.get("limit");
      const cursor = url.searchParams.get("cursor");
      const limit = limitParam ? Number(limitParam) : 100;
      if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
        return jsonResp(400, { error: "invalid limit" });
      }
      let page;
      try {
        page = await config.catalog.list(targetPubkey, limit, cursor, {
          includeRestricted: isAuthenticatedOwner,
          includeQuarantined: false,
        });
      } catch (err) {
        if (err instanceof Error && err.message === "invalid cursor") {
          return jsonResp(400, { error: "invalid cursor" });
        }
        throw err;
      }
      const extra: Record<string, string> = {};
      if (page.nextCursor) extra["x-next-cursor"] = page.nextCursor;
      return jsonResp(200, page.items.map((r) => buildDescriptor(r, origin)), extra);
    }

    // BUD-02: DELETE /<sha256>
    const delMatch = /^\/([0-9a-fA-F]{64})$/.exec(path);
    if (delMatch && method === "DELETE") {
      if (!config.writesEnabled) return jsonResp(503, { error: "writes disabled" });
      const hash = delMatch[1].toLowerCase();
      let owner: string;
      try {
        owner = requireNostrAuth(req, "delete", now(), hash, { publicOrigin: origin });
      } catch {
        return jsonResp(401, { error: "invalid delete authorization" });
      }
      if (fixture && (hash !== fixture.hash || !fixture.owners.includes(owner))) {
        return jsonResp(403, { error: "fixture signer required" });
      }
      const row = await config.catalog.get(hash);
      if (!row) return jsonResp(404, { error: "not found" });
      if (!row.owners.includes(owner)) return jsonResp(403, { error: "owner mismatch" });
      // A live write can still land after a delete. Legacy gated rows
      // remain eligible for explicit cleanup.
      if (mayStillWrite(row)) {
        return jsonResp(409, { error: "publication pending" });
      }
      const holds = await config.catalog.getQuarantineHolds(hash);
      if (row.held || holds.length > 0) {
        return jsonResp(403, { error: "content under legal hold or quarantine" });
      }

      const owners = row.owners.filter((k) => k !== owner);
      const last = owners.length === 0;
      const next: BlobRecord = {
        ...row,
        owners,
        revision: row.revision + 1,
        status: last ? "deleted" : row.status,
        cleanupPending: last || row.cleanupPending,
        deletedAt: last ? now() : row.deletedAt,
        ownerDeleted: last && !row.ageRestricted && !row.gate &&
            (row.status === "active" || row.status === "pending")
          ? true
          : undefined,
      };
      const inlineCdnPurges = new Map<string, Promise<void>>();
      let applied: boolean;
      try {
        applied = await config.catalog.cas(row.hash, row.revision, next, {
          requireUnquarantined: true,
          onCommitted: last && config.purger
            ? () => {
              if (!inlineCdnPurges.has(row.hash)) {
                const p = Promise.resolve().then(() => config.purger!.purgeHash(row.hash));
                p.catch(() => {});
                inlineCdnPurges.set(row.hash, p);
              }
            }
            : undefined,
          purge: last
            ? { reason: "owner_delete", deleteB2: true, createdAt: now(), vanishOwner: owner }
            : undefined,
        });
      } catch (err) {
        if (last) {
          await reconcileCommittedDeleteCdn(row.hash, next.revision, inlineCdnPurges);
        }
        if (inlineCdnPurges.size > 0) {
          await Promise.allSettled(inlineCdnPurges.values());
        }
        throw err;
      }
      if (!applied) {
        return jsonResp(409, { error: "concurrent parent change" });
      }
      if (inlineCdnPurges.size > 0) {
        await Promise.allSettled(inlineCdnPurges.values());
      }
      return jsonResp(202, { status: last ? "cleanup_pending" : "reference_removed" });
    }

    // GDPR Vanish: DELETE /vanish
    if (path === "/vanish" && method === "DELETE") {
      if (!config.writesEnabled) return jsonResp(503, { error: "writes disabled" });
      let owner: string;
      try {
        owner = requireNostrAuth(req, "vanish", now(), undefined, { publicOrigin: origin });
      } catch {
        return jsonResp(401, { error: "invalid vanish authorization" });
      }
      const cursor = url.searchParams.get("cursor");
      let revisit = false;
      let scanCursor = cursor;
      if (cursor?.startsWith("r:")) {
        revisit = true;
        scanCursor = cursor.slice(2);
        if (!scanCursor || scanCursor.startsWith("r:")) {
          return jsonResp(400, { error: "invalid cursor" });
        }
      }
      // Phase 2 of user vanish: drain deferred owner-index/version cleanup
      // independently after the live owner scan has reached the end.
      if (scanCursor?.startsWith("v:")) {
        if (!config.catalog.drainOwnerIndexCleanup) {
          return jsonResp(400, { error: "invalid cursor" });
        }
        let drained: Awaited<ReturnType<NonNullable<Catalog["drainOwnerIndexCleanup"]>>>;
        try {
          drained = await config.catalog.drainOwnerIndexCleanup(owner, 10, scanCursor);
        } catch (err) {
          if (err instanceof Error && err.message === "invalid cursor") {
            return jsonResp(400, { error: "invalid cursor" });
          }
          throw err;
        }
        const moreCleanup = drained.nextVersionCursor !== null ||
          drained.pendingHashes.length > 0 || drained.pendingMalformedKeys.length > 0;
        const nextCleanupCursor = drained.nextVersionCursor ?? scanCursor;
        return jsonResp(202, {
          pubkey: owner,
          erased: 0,
          unlinked: drained.completedUnlinkHashes.length,
          skipped_held: 0,
          remaining: moreCleanup || revisit,
          next_cursor: moreCleanup
            ? (revisit ? `r:${nextCleanupCursor}` : nextCleanupCursor)
            : null,
        });
      }
      const page = await listForVanish(owner, scanCursor);
      if (!page) return jsonResp(400, { error: "invalid cursor" });
      let erased = 0;
      const completedUnlinkHashes = new Set<string>(page.completedUnlinkHashes ?? []);
      const pendingCleanupHashes = new Set<string>(page.pendingIndexCleanupHashes ?? []);
      const pendingMalformedKeys = new Set<string>(page.pendingMalformedKeys ?? []);
      const inlineCdnPurges = new Map<string, Promise<void>>();
      let skippedHeld = 0;
      let sawGated = false;
      let casSkipped = false;
      try {
        for (const row of page.items) {
          if (
            row.held || (await config.catalog.getQuarantineHolds(row.hash)).length > 0
          ) {
            skippedHeld++;
            continue;
          }
          if (gateBlocksErasure(row)) {
            skippedHeld++;
            sawGated = true;
            continue;
          }
          const owners = row.owners.filter((k) => k !== owner);
          const last = owners.length === 0;
          let ownerIndexDeferred = false;
          const next: BlobRecord = {
            ...row,
            owners,
            revision: row.revision + 1,
            status: last ? "deleted" : row.status,
            cleanupPending: last || row.cleanupPending,
            deletedAt: last ? now() : row.deletedAt,
            ownerDeleted: undefined,
          };
          let applied: boolean;
          try {
            applied = await config.catalog.cas(row.hash, row.revision, next, {
              requireUnquarantined: true,
              onCommitted: last && config.purger
                ? () => {
                  if (!inlineCdnPurges.has(row.hash)) {
                    const p = Promise.resolve().then(() => config.purger!.purgeHash(row.hash));
                    p.catch(() => {});
                    inlineCdnPurges.set(row.hash, p);
                  }
                }
                : undefined,
              onOwnerIndexDeferred: () => {
                ownerIndexDeferred = true;
              },
              purge: last
                ? { reason: "user_vanish", deleteB2: true, createdAt: now(), vanishOwner: owner }
                : undefined,
            });
          } catch (err) {
            if (last) {
              await reconcileCommittedDeleteCdn(row.hash, next.revision, inlineCdnPurges);
            }
            throw err;
          }
          if (applied) {
            if (last) {
              erased++;
              if (ownerIndexDeferred) pendingCleanupHashes.add(row.hash);
            } else if (ownerIndexDeferred) {
              pendingCleanupHashes.add(row.hash);
            } else {
              completedUnlinkHashes.add(row.hash);
            }
          } else {
            casSkipped = true;
          }
        }
      } finally {
        if (inlineCdnPurges.size > 0) {
          await Promise.allSettled(inlineCdnPurges.values());
        }
      }
      const needsRevisit = revisit || sawGated;
      if (casSkipped) {
        return jsonResp(202, {
          pubkey: owner,
          erased,
          unlinked: completedUnlinkHashes.size,
          skipped_held: skippedHeld,
          remaining: true,
          next_cursor: scanCursor !== null && needsRevisit ? `r:${scanCursor}` : scanCursor,
        });
      }
      if (page.nextCursor !== null) {
        return jsonResp(202, {
          pubkey: owner,
          erased,
          unlinked: completedUnlinkHashes.size,
          skipped_held: skippedHeld,
          remaining: true,
          next_cursor: needsRevisit ? `r:${page.nextCursor}` : page.nextCursor,
        });
      }
      // Live owner scan finished. Run the first page of deferred/version cleanup
      // and hand back an explicit "v:..." cursor only if more cleanup remains.
      let nextVersionCursor: string | null = null;
      if (config.catalog.drainOwnerIndexCleanup) {
        const drained = await config.catalog.drainOwnerIndexCleanup(owner, 10, null);
        for (const h of drained.completedUnlinkHashes) {
          pendingCleanupHashes.delete(h);
          completedUnlinkHashes.add(h);
        }
        for (const h of drained.pendingHashes) pendingCleanupHashes.add(h);
        for (const k of drained.pendingMalformedKeys) pendingMalformedKeys.add(k);
        nextVersionCursor = drained.nextVersionCursor;
      }
      const hasPendingCleanup = nextVersionCursor !== null || pendingCleanupHashes.size > 0 ||
        pendingMalformedKeys.size > 0;
      const nextCleanupCursor = nextVersionCursor ?? "v:";
      return jsonResp(202, {
        pubkey: owner,
        erased,
        unlinked: completedUnlinkHashes.size,
        skipped_held: skippedHeld,
        remaining: hasPendingCleanup || needsRevisit,
        next_cursor: hasPendingCleanup
          ? (needsRevisit ? `r:${nextCleanupCursor}` : nextCleanupCursor)
          : null,
      });
    }

    // BUD-09: PUT /report
    if (path === "/report" && method === "PUT") {
      const event = await readJson<{ kind?: number; id?: string }>(req, 32 * 1024);
      if (event.kind !== 1984 || !verifySignedNostrEvent(event)) {
        return jsonResp(400, { error: "signed NIP-56 kind 1984 report event required" });
      }
      if (config.upstreams?.moderationApiUrl) {
        const modHeaders: Record<string, string> = { "content-type": "application/json" };
        if (config.upstreams.moderationApiToken) {
          modHeaders["authorization"] = `Bearer ${config.upstreams.moderationApiToken}`;
        }
        await fetcher(`${config.upstreams.moderationApiUrl.replace(/\/+$/, "")}/report`, {
          method: "POST",
          headers: modHeaders,
          body: JSON.stringify(event),
          signal: AbortSignal.timeout(10_000),
        }).then((r) => r.body?.cancel()).catch(() => {});
      }
      return jsonResp(200, { reported: true, event_id: event.id ?? null });
    }

    // BUD-04: PUT /mirror
    if (path === "/mirror" && method === "PUT") {
      if (!config.writesEnabled) return jsonResp(503, { error: "writes disabled" });
      const encodingRequested = parseVideoEncodingRequested(req);
      if (encodingRequested === null) {
        return jsonResp(400, {
          error: "X-Divine-Video-Processing must be copy-only when supplied",
        });
      }
      let owner: string;
      try {
        owner = requireNostrAuth(req, "mirror", now(), undefined, { publicOrigin: origin });
      } catch {
        return jsonResp(401, { error: "invalid mirror authorization" });
      }
      if (fixture && !fixture.owners.includes(owner)) {
        return jsonResp(403, { error: "fixture signer required" });
      }
      const body = await readJson<{ url?: string }>(req, 8 * 1024);
      let mirrorUrl: URL;
      try {
        mirrorUrl = assertSafeMirrorUrl(body.url ?? "");
      } catch {
        return jsonResp(400, { error: "public HTTPS mirror url required" });
      }
      const remote = await fetcher(mirrorUrl.toString(), {
        redirect: "error",
        signal: AbortSignal.timeout(20_000),
      });
      if (!remote.ok) {
        await remote.body?.cancel();
        return jsonResp(502, { error: "mirror source unavailable" });
      }
      const bytes = await boundedBody(
        new Request(mirrorUrl.toString(), {
          method: "POST",
          body: remote.body,
          headers: remote.headers,
        }),
        maxDirectUpload,
      );
      const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
      if (fixture && hash !== fixture.hash) {
        return jsonResp(403, { error: "fixture digest required" });
      }
      const [existing, existingHolds] = await Promise.all([
        config.catalog.get(hash),
        config.catalog.getQuarantineHolds(hash),
      ]);
      if (
        existing?.held || existing?.status === "banned" || existing?.status === "restricted" ||
        existingHolds.length > 0
      ) {
        return jsonResp(403, { error: "content blocked" });
      }
      if (!existing || canRetryWithdrawal(existing, owner)) {
        const mime = remote.headers.get("content-type")?.trim() || "application/octet-stream";
        return await publishStoredBlob(
          "mirror",
          hash,
          owner,
          bytes,
          mime,
          encodingRequested,
          existing?.revision ?? null,
        );
      }
      if (existing.status === "deleted" || existing.gate) {
        return jsonResp(409, { error: "parent unavailable" });
      }
      const needsOwner = !existing.owners.includes(owner);
      const needsRestrict = !encodingRequested && existing.videoEncodingAllowed !== false;
      if (needsOwner || needsRestrict) {
        const updated: BlobRecord = {
          ...existing,
          revision: existing.revision + 1,
          owners: needsOwner ? [...existing.owners, owner] : existing.owners,
          videoEncodingAllowed: needsRestrict ? false : existing.videoEncodingAllowed,
        };
        if (
          !await config.catalog.cas(hash, existing.revision, updated, {
            requireUnquarantined: true,
          })
        ) {
          return jsonResp(409, { error: "concurrent parent change" });
        }
        return jsonResp(200, buildDescriptor(updated, origin));
      }
      return jsonResp(200, buildDescriptor(existing, origin));
    }

    // Webhook: POST /admin/transcode-status
    if (path === "/admin/transcode-status" && method === "POST") {
      if (!isTranscodeWebhook(req, config.secrets)) {
        return jsonResp(401, { error: "Webhook authentication required" });
      }
      const body = await readJson<{
        sha256?: string;
        status?: string;
        generation?: number;
        dim?: string;
        thumbnail?: string;
        error_code?: string;
        error_message?: string;
        terminal?: boolean;
      }>(req);
      const hash = body.sha256?.toLowerCase() ?? "";
      if (!HASH.test(hash) || !body.status) return jsonResp(400, { error: "invalid payload" });
      const row = await config.catalog.get(hash);
      if (!row) return jsonResp(404, { error: "blob not found" });
      if (isUnpublished(row)) return uploadUnavailable("publication pending");
      if (
        typeof row.transcodeGeneration === "number" &&
        typeof body.generation === "number" &&
        body.generation < row.transcodeGeneration
      ) {
        return jsonResp(200, { ignored: true, reason: "stale_generation" });
      }
      const next: BlobRecord = {
        ...row,
        revision: row.revision + 1,
        transcodeStatus: body.status.toLowerCase() as BlobRecord["transcodeStatus"],
        transcodeGeneration: body.generation ?? row.transcodeGeneration,
        dim: body.dim ?? row.dim,
        thumbnail: body.thumbnail ?? row.thumbnail,
        transcodeErrorCode: body.error_code ?? row.transcodeErrorCode,
        transcodeErrorMessage: body.error_message ?? row.transcodeErrorMessage,
        transcodeTerminal: body.terminal ?? row.transcodeTerminal,
        transcodeLastAttemptAt: new Date(now() * 1000).toISOString(),
      };
      if (!await config.catalog.cas(hash, row.revision, next)) {
        return jsonResp(409, { error: "concurrent update" });
      }
      return jsonResp(200, { success: true, sha256: hash, transcode_status: next.transcodeStatus });
    }

    // Webhook: POST /admin/transcript-status
    if (path === "/admin/transcript-status" && method === "POST") {
      if (!isTranscodeWebhook(req, config.secrets)) {
        return jsonResp(401, { error: "Webhook authentication required" });
      }
      const body = await readJson<{
        sha256?: string;
        status?: string;
        generation?: number;
        error_code?: string;
        error_message?: string;
        terminal?: boolean;
      }>(req);
      const hash = body.sha256?.toLowerCase() ?? "";
      if (!HASH.test(hash) || !body.status) return jsonResp(400, { error: "invalid payload" });
      const row = await config.catalog.get(hash);
      if (!row) return jsonResp(404, { error: "blob not found" });
      if (isUnpublished(row)) return uploadUnavailable("publication pending");
      if (
        typeof row.transcriptGeneration === "number" &&
        typeof body.generation === "number" &&
        body.generation < row.transcriptGeneration
      ) {
        return jsonResp(200, { ignored: true, reason: "stale_generation" });
      }
      const next: BlobRecord = {
        ...row,
        revision: row.revision + 1,
        transcriptStatus: body.status.toLowerCase() as BlobRecord["transcriptStatus"],
        transcriptGeneration: body.generation ?? row.transcriptGeneration,
        transcriptErrorCode: body.error_code ?? row.transcriptErrorCode,
        transcriptErrorMessage: body.error_message ?? row.transcriptErrorMessage,
        transcriptTerminal: body.terminal ?? row.transcriptTerminal,
        transcriptLastAttemptAt: new Date(now() * 1000).toISOString(),
      };
      if (!await config.catalog.cas(hash, row.revision, next)) {
        return jsonResp(409, { error: "concurrent update" });
      }
      return jsonResp(200, {
        success: true,
        sha256: hash,
        transcript_status: next.transcriptStatus,
      });
    }

    // Internal archive import: /internal/archive/v1/*
    if (path.startsWith("/internal/archive/v1/")) {
      if (!isArchiveImportAuthorized(req, config.secrets)) {
        return jsonResp(401, { error: "Archive import authorization required" });
      }
      if (method === "POST") {
        const body = await readJson<{
          sha256?: string;
          size?: number;
          type?: string;
          owner?: string;
          uploaded?: number;
          status?: string;
          archive_storage?: { bucket: string; file_id: string };
        }>(req);
        const hash = body.sha256?.toLowerCase() ?? "";
        const owner = body.owner?.toLowerCase() ?? "";
        if (!HASH.test(hash) || !HASH.test(owner) || !body.size || body.size <= 0) {
          return jsonResp(400, { error: "invalid archive registration" });
        }
        const existing = await config.catalog.get(hash);
        if (existing?.held || existing?.status === "banned") {
          return jsonResp(403, { error: "content blocked" });
        }
        if (existing?.gate) return jsonResp(409, { error: "publication pending" });
        if (isDetachedDeletion(existing)) return jsonResp(409, { error: "owner removed" });
        const rec: BlobRecord = existing
          ? {
            ...existing,
            revision: existing.revision + 1,
            owners: [...new Set([...existing.owners, owner])],
            archiveStorage: body.archive_storage ?? existing.archiveStorage,
          }
          : {
            revision: 1,
            hash,
            size: body.size,
            type: body.type ?? "video/mp4",
            uploaded: body.uploaded ?? now(),
            owners: [owner],
            status: body.status ? normalizeStatus(body.status) : "active",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: false,
            archiveStorage: body.archive_storage,
          };
        if (!await config.catalog.cas(hash, existing?.revision ?? null, rec)) {
          return jsonResp(409, { error: "concurrent update" });
        }
        return jsonResp(200, { registered: true, sha256: hash, revision: rec.revision });
      }
      return jsonResp(405, { error: "method not allowed" });
    }

    // Durable purge & B2 erasure outbox drain: POST /admin/api/b2-cdn-purge/drain
    if (path === "/admin/api/b2-cdn-purge/drain") {
      if (method !== "POST") return jsonResp(405, { error: "POST required" });
      if (!isPurgeDrainAuthorized(req, config.secrets)) {
        return jsonResp(401, { error: "Purge drain authorization required" });
      }
      const maxParam = Number(url.searchParams.get("max") ?? "5");
      const limit = Number.isInteger(maxParam) && maxParam > 0 ? Math.min(maxParam, 25) : 5;
      let completed = 0;
      let deferred = 0;
      let errors = 0;
      const failedDrainIds = new Set<string>();

      const recordDrained = (
        drained: Awaited<ReturnType<typeof runPurgeBatch>>,
      ) => {
        for (const { item, outcome } of drained) {
          if (outcome === "completed" || outcome === "superseded") {
            completed++;
          } else if (outcome === "error") {
            errors++;
            deferred++;
            failedDrainIds.add(String(item.id));
          } else {
            deferred++;
          }
        }
      };

      const hasFinalizations = Boolean(config.catalog.drainPurgeFinalizations);
      if (!hasFinalizations) {
        let due: PurgeItem[];
        try {
          due = await config.catalog.listDuePurges(now(), limit);
        } catch {
          return jsonResp(503, { result: 0, pending: 0, errors: 1, unknown: 0 });
        }
        recordDrained(await runPurgeBatch(due));
        return jsonResp(200, { result: completed, pending: deferred, errors, unknown: 0 });
      }

      if (limit === 1) {
        // Persist turn priority across cold handler instances when only one work
        // slot is requested so neither queue can starve the other. Surface
        // checkpoint failures instead of silently falling back to one queue.
        let turn: "due" | "finalizations";
        if (config.catalog.nextDrainTurn) {
          try {
            turn = await config.catalog.nextDrainTurn();
          } catch {
            return jsonResp(503, { result: 0, pending: 0, errors: 1, unknown: 0 });
          }
        } else {
          turn = drainFinalizationsFirst ? "finalizations" : "due";
          drainFinalizationsFirst = !drainFinalizationsFirst;
        }
        let remainingBudget = 1;
        if (turn === "finalizations") {
          try {
            const finalized = await config.catalog.drainPurgeFinalizations!(1, undefined, 1);
            completed += finalized.completed;
            deferred += finalized.pending;
            errors += finalized.errors;
            remainingBudget = Math.max(0, remainingBudget - finalized.attempted);
          } catch {
            errors++;
            deferred++;
            remainingBudget = 0;
          }
        }
        if (remainingBudget > 0) {
          let due: PurgeItem[];
          try {
            due = await config.catalog.listDuePurges(now(), 1);
          } catch {
            return jsonResp(503, {
              result: completed,
              pending: deferred,
              errors: errors + 1,
              unknown: 0,
            });
          }
          const drained = await runPurgeBatch(due);
          remainingBudget = Math.max(0, remainingBudget - drained.length);
          recordDrained(drained);
        }
        if (turn === "due" && remainingBudget > 0) {
          try {
            const finalized = await config.catalog.drainPurgeFinalizations!(1, failedDrainIds, 1);
            completed += finalized.completed;
            deferred += finalized.pending;
            errors += finalized.errors;
          } catch {
            errors++;
            deferred++;
          }
        }
        return jsonResp(200, { result: completed, pending: deferred, errors, unknown: 0 });
      }

      // List up to `limit` due jobs once up front so no job can ever be
      // attempted twice in one request and unused finalization slots can
      // dispatch overflow due jobs immediately without waiting for paused B2
      // erasures. Mixed execution enforces <= 4 active items and <= 4 concurrent
      // storage/CDN operations (2 fast/CDN + 1 B2 erasure + 1 finalization).
      const finAllowance = limit <= 5 ? 1 : Math.min(2, Math.floor(limit / 3));
      const dueAllowance = limit - finAllowance;
      let dueListFailed = false;
      const dueAll: PurgeItem[] = [];
      const allDueIds = new Set<string>();
      try {
        for (const item of await config.catalog.listDuePurges(now(), limit)) {
          const idKey = String(item.id);
          if (allDueIds.has(idKey)) continue;
          allDueIds.add(idKey);
          dueAll.push(item);
          if (dueAll.length >= limit) break;
        }
      } catch {
        dueListFailed = true;
      }

      if (!dueListFailed && dueAll.length === 0) {
        try {
          const finalized = await config.catalog.drainPurgeFinalizations!(limit);
          completed += finalized.completed;
          deferred += finalized.pending;
          errors += finalized.errors;
        } catch {
          errors++;
          deferred++;
        }
        return jsonResp(200, {
          result: completed,
          pending: deferred,
          errors,
          unknown: 0,
        });
      }

      const duePrimary = dueAll.slice(0, dueAllowance);
      const dueOverflow = dueAll.slice(dueAllowance);
      const actualFinAllowance = dueListFailed ? finAllowance : limit - duePrimary.length;
      const sharedLimits: PurgeLimiters = {
        fast: createConcurrencyLimiter(2),
        b2: createConcurrencyLimiter(1),
      };
      const sharedBatch = {
        limits: sharedLimits,
        run: purgeBatch(undefined, undefined, sharedLimits),
        perHashChain: new Map<string, Promise<void>>(),
      };

      const dueTask = duePrimary.length > 0
        ? (async () => {
          recordDrained(await runPurgeBatch(duePrimary, undefined, undefined, sharedBatch));
        })()
        : Promise.resolve();

      let dispatchedOverflow = 0;
      const finTask = (async () => {
        let finAttempted = actualFinAllowance;
        try {
          const finalized = await config.catalog.drainPurgeFinalizations!(
            actualFinAllowance,
            allDueIds,
            1,
          );
          completed += finalized.completed;
          deferred += finalized.pending;
          errors += finalized.errors;
          finAttempted = finalized.attempted;
        } catch {
          errors++;
          deferred++;
        }
        // Immediately assign any unused finalization slots to overflow due jobs
        // without waiting for unrelated paused B2 erasures in duePrimary.
        const extraSlots = Math.max(0, limit - duePrimary.length - finAttempted);
        if (!dueListFailed && extraSlots > 0 && dueOverflow.length > 0) {
          const overflowBatch = dueOverflow.slice(0, extraSlots);
          dispatchedOverflow = overflowBatch.length;
          recordDrained(
            await runPurgeBatch(
              overflowBatch,
              undefined,
              undefined,
              sharedBatch,
            ),
          );
        }
      })();

      await Promise.all([dueTask, finTask]);
      if (dueListFailed) {
        return jsonResp(503, {
          result: completed,
          pending: deferred,
          errors: errors + 1,
          unknown: 0,
        });
      }
      // If due jobs were deferred in dueOverflow (for example because finalizations
      // consumed their reserved slots), checkpoint the due-purge scan right after
      // the last attempted due job so subsequent drains advance to the unattempted
      // overflow instead of starving it behind a repeatedly-failing earlier job.
      if (dispatchedOverflow < dueOverflow.length) {
        const lastAttempted = dispatchedOverflow > 0
          ? dueOverflow[dispatchedOverflow - 1]
          : duePrimary[duePrimary.length - 1];
        if (lastAttempted && config.catalog.checkpointDuePurgeScan) {
          try {
            await config.catalog.checkpointDuePurgeScan(lastAttempted.id);
          } catch {
            errors++;
            deferred++;
          }
        }
      }
      return jsonResp(200, {
        result: completed,
        pending: deferred,
        errors,
        unknown: 0,
      });
    }

    // Admin & Moderation endpoints
    if (path === "/admin/moderate" || path === "/admin/api/moderate") {
      if (method !== "POST") return jsonResp(405, { error: "POST required" });
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const isWebhook = path === "/admin/moderate";
      const body = await readJson<{ sha256?: string; action?: string; reason?: string }>(req);
      const hash = body.sha256?.toLowerCase() ?? "";
      if (!HASH.test(hash) || !body.action) {
        return jsonResp(400, { error: "Invalid sha256 or action" });
      }
      const mapped = mapModerationAction(body.action, isWebhook);
      if (!mapped) return jsonResp(400, { error: `Unknown action: ${body.action}` });
      const row = await config.catalog.get(hash);
      if (!row) return jsonResp(404, { error: "Blob not found" });

      if (
        isUnpublished(row) &&
        (mapped === "active" || mapped === "pending")
      ) {
        return jsonResp(409, { error: "upload not published" });
      }
      if (isDetachedDeletion(row)) {
        // Moderation may revoke repost permission without replacing the
        // tombstone or interrupting an outstanding owner erasure.
        if (!row.ownerDeleted || mapped === "active" || mapped === "pending") {
          return jsonResp(409, { error: "owner removed" });
        }
        if (
          !await config.catalog.cas(hash, row.revision, {
            ...row,
            revision: row.revision + 1,
            ownerDeleted: undefined,
            deleteReason: body.reason ?? row.deleteReason,
          })
        ) return jsonResp(409, { error: "concurrent update" });
        return jsonResp(200, {
          success: true,
          sha256: hash,
          old_status: row.status,
          new_status: row.status,
        });
      }
      const oldStatus = row.status;
      const newStatus: BlobStatus = mapped === "delete" ? "deleted" : mapped;
      const needsPurge = newStatus !== "active" && newStatus !== "pending";
      const next: BlobRecord = {
        ...row,
        revision: row.revision + 1,
        status: newStatus,
        ageRestricted: newStatus === "age_restricted",
        cleanupPending: mapped === "delete",
        deleteReason: body.reason ?? row.deleteReason,
        deletedAt: mapped === "delete" ? now() : undefined,
        ownerDeleted: undefined,
      };
      if (
        !await config.catalog.cas(hash, row.revision, next, {
          purge: needsPurge
            ? { reason: `moderate_${newStatus}`, deleteB2: mapped === "delete", createdAt: now() }
            : undefined,
        })
      ) {
        return jsonResp(409, { error: "concurrent update" });
      }
      if (needsPurge && config.purger && mapped !== "delete") {
        try {
          await config.purger.purgeHash(hash);
        } catch {
          // Outbox row was enqueued atomically with the CAS update.
        }
      }
      return jsonResp(200, {
        success: true,
        sha256: hash,
        old_status: oldStatus,
        new_status: newStatus,
      });
    }

    if (path === "/admin/api/delete" && method === "POST") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const body = await readJson<{ sha256?: string; reason?: string; legal_hold?: boolean }>(req);
      const hash = body.sha256?.toLowerCase() ?? "";
      if (!HASH.test(hash)) return jsonResp(400, { error: "Invalid sha256 format" });
      const row = await config.catalog.get(hash);
      if (!row) return jsonResp(404, { error: "Blob not found" });
      const next: BlobRecord = {
        ...row,
        revision: row.revision + 1,
        status: "deleted",
        held: Boolean(body.legal_hold) || row.held,
        deleteReason: body.reason ?? row.deleteReason,
        deletedAt: now(),
        ownerDeleted: undefined,
      };
      if (
        !await config.catalog.cas(hash, row.revision, next, {
          purge: { reason: "admin_soft_delete", deleteB2: false, createdAt: now() },
        })
      ) {
        return jsonResp(409, { error: "concurrent update" });
      }
      if (config.purger) {
        try {
          await config.purger.purgeHash(hash);
        } catch {
          // Outbox row was enqueued atomically with the CAS update.
        }
      }
      return jsonResp(200, { success: true, sha256: hash, legal_hold: next.held });
    }

    if (path === "/admin/api/restore" && method === "POST") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const body = await readJson<{ sha256?: string; status?: string }>(req);
      const hash = body.sha256?.toLowerCase() ?? "";
      if (!HASH.test(hash)) return jsonResp(400, { error: "Invalid sha256 format" });
      const target = normalizeStatus(body.status ?? "active");
      if (target === "deleted" || target === "banned") {
        return jsonResp(400, { error: "Invalid restore target status" });
      }
      const row = await config.catalog.get(hash);
      if (!row) return jsonResp(404, { error: "Blob not found" });
      if (isDetachedDeletion(row) || (row.status === "deleted" && isWithdrawn(row))) {
        // Release the hold without restoring erased or unpublished media.
        if (!row.held) return jsonResp(409, { error: "owner removed" });
        if (
          !await config.catalog.cas(hash, row.revision, {
            ...row,
            revision: row.revision + 1,
            held: false,
          })
        ) {
          return jsonResp(409, { error: "concurrent update" });
        }
        return jsonResp(200, { success: true, sha256: hash, status: "deleted" });
      }
      if (isUnpublished(row)) {
        return jsonResp(409, { error: "upload not published" });
      }
      const next: BlobRecord = {
        ...row,
        revision: row.revision + 1,
        status: target,
        ageRestricted: target === "age_restricted",
        held: false,
        cleanupPending: false,
        deletedAt: undefined,
        ownerDeleted: undefined,
      };
      if (!await config.catalog.cas(hash, row.revision, next)) {
        return jsonResp(409, { error: "concurrent update" });
      }
      return jsonResp(200, { success: true, sha256: hash, status: target });
    }

    async function quarantineStatusResponse(
      hash: string,
      entries?: QuarantineHoldEntry[],
    ): Promise<Response> {
      const [row, resolvedEntries] = await Promise.all([
        config.catalog.get(hash),
        entries !== undefined
          ? Promise.resolve(entries)
          : config.catalog.getQuarantineHoldEntries
          ? config.catalog.getQuarantineHoldEntries(hash)
          : config.catalog.getQuarantineHolds(hash).then((ids) =>
            ids.map((hold_id) => ({ hold_id, version: 1, active: true }))
          ),
      ]);
      const holdIds = resolvedEntries.filter((entry) => entry.active).map((entry) => entry.hold_id);
      const quarantined = holdIds.length > 0;
      const baseStatus = row && !isUnpublished(row) ? row.status : null;
      return jsonResp(200, {
        sha256: hash,
        base_status: baseStatus,
        effective_status: quarantined ? "quarantined" : (baseStatus ?? "not_found"),
        quarantined,
        hold_ids: holdIds,
        holds: resolvedEntries,
      });
    }

    if (path === "/admin/api/quarantine" && method === "POST") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      if (!config.catalog.applyQuarantineAction) {
        return jsonResp(503, { error: "Versioned quarantine holds unavailable on this catalog" });
      }
      let rawBody: unknown;
      try {
        rawBody = await readJson<unknown>(req);
      } catch {
        return jsonResp(400, { error: "Invalid JSON" });
      }
      if (!isPlainObject(rawBody)) {
        return jsonResp(400, { error: "Invalid quarantine parameters" });
      }
      const allowedKeys = new Set(["sha256", "hold_id", "version", "action"]);
      for (const key of Object.keys(rawBody)) {
        if (!allowedKeys.has(key)) {
          return jsonResp(400, { error: `Unknown field: ${key}` });
        }
      }
      const rawHash = typeof rawBody.sha256 === "string" ? rawBody.sha256 : "";
      const hash = rawHash.toLowerCase();
      const holdId = typeof rawBody.hold_id === "string" ? rawBody.hold_id : "";
      const version = rawBody.version;
      const action = rawBody.action;
      if (!HASH.test(hash) || (action !== "hold" && action !== "release")) {
        return jsonResp(400, { error: "Invalid quarantine parameters" });
      }
      try {
        validateQuarantineHoldId(holdId);
        validateQuarantineVersion(version as number);
      } catch (err) {
        return jsonResp(400, { error: err instanceof Error ? err.message : "Invalid parameters" });
      }

      let entries: QuarantineHoldEntry[];
      try {
        entries = await config.catalog.applyQuarantineAction(
          hash,
          holdId,
          version as number,
          action as QuarantineAction,
          now(),
          { enqueuePurge: true },
        );
      } catch (err) {
        if (err instanceof QuarantineConflictError) {
          return jsonResp(409, { error: err.message });
        }
        throw err;
      }

      if (config.purger) {
        try {
          await config.purger.purgeHash(hash);
        } catch {
          // Durable outbox entry was committed atomically with the hold update.
        }
      }
      return await quarantineStatusResponse(hash, entries);
    }

    if (path.startsWith("/admin/api/quarantine/") && method === "GET") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const rawHash = path.slice("/admin/api/quarantine/".length);
      const hash = rawHash.toLowerCase();
      if (!HASH.test(hash)) return jsonResp(400, { error: "Invalid sha256" });
      return await quarantineStatusResponse(hash);
    }

    if (path === "/admin/api/bulk-approve" && method === "POST") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const body = await readJson<{ hashes?: string[] }>(req);
      const hashes = body.hashes ?? [];
      if (!Array.isArray(hashes) || hashes.length > 100) {
        return jsonResp(400, { error: "hashes array (<=100) required" });
      }
      let approved = 0;
      for (const raw of hashes) {
        const hash = String(raw).toLowerCase();
        if (!HASH.test(hash)) continue;
        const row = await config.catalog.get(hash);
        if (row && row.status === "pending" && !row.held && !row.gate) {
          if (
            await config.catalog.cas(hash, row.revision, {
              ...row,
              revision: row.revision + 1,
              status: "active",
            })
          ) {
            approved++;
          }
        }
      }
      return jsonResp(200, { approved });
    }

    if (path === "/admin/api/vanish" && method === "POST") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const body = await readJson<{ pubkey?: string; reason?: string }>(req);
      const pubkey = body.pubkey?.toLowerCase() ?? "";
      if (!HASH.test(pubkey)) return jsonResp(400, { error: "Invalid pubkey" });
      const reason = typeof body.reason === "string" ? body.reason : "Admin-initiated vanish";
      const initial = {
        pubkey,
        reason,
        vanished: false,
        fully_deleted: 0,
        unlinked: 0,
        malformed_hash_exceptions: 0,
        budget_refused: 0,
      };
      const completedHashes = new Set<string>();
      const completedUnlinkHashes = new Set<string>();
      const inlineCdnPurges = new Map<string, Promise<void>>();
      const inlineCdnRevisions = new Map<string, number>();
      const inlineCdnFailedRevisions = new Map<string, number>();
      let purgeBatchStarted = false;
      let skippedHeld = 0;
      let malformed = 0;
      const pendingCleanupHashes = new Set<string>();
      const pendingMalformedKeys = new Set<string>();
      let activeHash: string | undefined;
      const countedDeletions = new Map<string, number>();
      // A failed B2 write can leave an intent for a still-owned blob.
      // Account for it once whether scanning or verifying a skipped prefix.
      const countOwner = (row: BlobRecord) => {
        if (row.owners.length === 1) countedDeletions.set(row.hash, row.revision + 1);
      };
      const failedHashes = new Set<string>();
      const scanErrorHashes = new Set<string>();
      const failedIds: PurgeItem["id"][] = [];
      // If a later dependency fails, retain known work from earlier pages
      // and the queue without counting the failed attempt as deferred.
      const outstanding = new Set<string>();
      const settleInlineCdnPurges = async () => {
        if (inlineCdnPurges.size === 0) return;
        const entries = Array.from(inlineCdnPurges.entries());
        const settled = await Promise.allSettled(entries.map(([, p]) => p));
        for (let i = 0; i < entries.length; i++) {
          if (settled[i].status !== "rejected") continue;
          const hash = entries[i][0];
          failedHashes.add(hash);
          outstanding.delete(hash);
          const rev = inlineCdnRevisions.get(hash);
          if (rev !== undefined) inlineCdnFailedRevisions.set(hash, rev);
        }
      };
      let anotherPage = false;
      let unresolvedPrefix = false;
      let remainingOwned = 0;
      const generation = () => config.catalog.ownerGeneration?.(pubkey) ?? "sql";
      let before: string | null = null;
      let vanishLease: VanishLease | undefined;
      try {
        const explicitCursor = url.searchParams.get("cursor") || null;
        const cursorless = explicitCursor === null;
        if (
          uncoveredStorage || config.catalog.vanishImportVerified === false ||
          !config.catalog.listPendingVanishPurges || !config.catalog.countPendingVanish ||
          !config.catalog.getVanishCursor || !config.catalog.setVanishCursor
        ) {
          return jsonResp(503, { ...initial, pending: 0, errors: 1 });
        }
        // Serialize overlapping admin vanish requests per account so an older
        // in-flight scan (including Fastly KV overlay kv: checkpoints) cannot
        // recreate the account cursor after a newer request certifies 200.
        if (config.catalog.acquireVanishLease) {
          const acquired = await config.catalog.acquireVanishLease(pubkey, now());
          if (!acquired) {
            return jsonResp(202, {
              ...initial,
              pending: 1,
              errors: 0,
              erased: 0,
              skipped_held: 0,
              remaining: true,
              next_cursor: explicitCursor,
            });
          }
          vanishLease = acquired;
        }
        // Only a server checkpoint can attest that all previous pages were
        // processed without skipping an owner. Never trust a client cursor for this.
        before = await generation();
        if (before === null) {
          return jsonResp(202, {
            ...initial,
            pending: 1,
            errors: 0,
            erased: 0,
            skipped_held: 0,
            remaining: true,
            next_cursor: explicitCursor,
          });
        }
        const checkpoint = await config.catalog.getVanishCursor(pubkey);
        const prefix = `clean:${before}:`;
        const retryPrefix = "retry:";
        const retryingFinalPage = cursorless
          ? (checkpoint?.startsWith(retryPrefix) ?? false)
          : checkpoint === retryPrefix + explicitCursor;
        // Switching to an explicit continuation preserves the proof only
        // when both the cursor and ownership generation match exactly.
        const cleanPrefix = cursorless
          ? checkpoint?.startsWith(prefix) ?? false
          : checkpoint === prefix + explicitCursor;
        const startCursor = cursorless
          ? (cleanPrefix
            ? checkpoint!.slice(prefix.length)
            : retryingFinalPage
            ? checkpoint!.slice(retryPrefix.length)
            : checkpoint?.startsWith("clean:")
            ? null
            : checkpoint)
          : explicitCursor;
        // A raw checkpoint can follow earlier holds. If this scan fails,
        // that prefix remains deferred until verification accounts for it.
        unresolvedPrefix = startCursor !== null && !cleanPrefix;
        let conflicts = 0;
        let scheduledFinalPageRetry = false;
        let scanCursor: string | null = startCursor;

        // Scan owned blobs (including banned, held, gated, and legal-hold soft-deleted).
        // Explicit-cursor callers advance one page; cursorless callers (like funnelcake-janitor)
        // advance across leading empty pages within a bounded per-call budget and persist the
        // resume cursor so retries never stall on empty or held prefix pages.
        const maxSteps = cursorless ? 10 : 1;
        const maxMutations = 10;
        let attempts = 0;
        let steps = 0;
        while (steps < maxSteps) {
          const pageLimit = maxMutations - attempts;
          const page = await listForVanish(pubkey, scanCursor, pageLimit);
          if (!page) {
            if (cursorless && scanCursor !== null) {
              await config.catalog.setVanishCursor(pubkey, null, now(), vanishLease);
              scanCursor = null;
              continue;
            }
            return jsonResp(400, { error: "invalid cursor" });
          }
          steps++;
          malformed += page.malformedHashExceptions ?? 0;
          for (const h of page.pendingIndexCleanupHashes ?? []) pendingCleanupHashes.add(h);
          for (const k of page.pendingMalformedKeys ?? []) pendingMalformedKeys.add(k);
          for (const h of page.completedUnlinkHashes ?? []) completedUnlinkHashes.add(h);
          anotherPage = page.nextCursor !== null;
          let pageErrors = 0;
          for (const row of page.items) outstanding.add(row.hash);
          for (const row of page.items) {
            activeHash = row.hash;
            outstanding.delete(row.hash);
            countOwner(row);
            let holds: string[];
            try {
              holds = row.held || gateBlocksErasure(row)
                ? []
                : await config.catalog.getQuarantineHolds(row.hash);
            } catch {
              // Keep this hash's bytes protected and retryable, but let the
              // scan advance so healthy blobs later in the account still erase.
              failedHashes.add(row.hash);
              scanErrorHashes.add(row.hash);
              pageErrors++;
              attempts++;
              activeHash = undefined;
              continue;
            }
            if (row.held || gateBlocksErasure(row) || holds.length > 0) {
              skippedHeld++;
              activeHash = undefined;
              continue;
            }
            const owners = row.owners.filter((k) => k !== pubkey);
            const last = owners.length === 0;
            let ownerIndexDeferred = false;
            let casApplied: boolean;
            try {
              casApplied = await config.catalog.cas(
                row.hash,
                row.revision,
                {
                  ...row,
                  owners,
                  revision: row.revision + 1,
                  status: last ? "deleted" : row.status,
                  cleanupPending: last || row.cleanupPending,
                  deletedAt: last ? now() : row.deletedAt,
                  ownerDeleted: undefined,
                },
                {
                  requireUnquarantined: true,
                  onCommitted: last && config.purger
                    ? () => {
                      if (!inlineCdnPurges.has(row.hash)) {
                        const p = Promise.resolve().then(() => config.purger!.purgeHash(row.hash));
                        p.catch(() => {});
                        inlineCdnPurges.set(row.hash, p);
                        inlineCdnRevisions.set(row.hash, row.revision + 1);
                      }
                    }
                    : undefined,
                  onOwnerIndexDeferred: () => {
                    ownerIndexDeferred = true;
                  },
                  purge: last
                    ? {
                      reason: "admin_vanish",
                      deleteB2: true,
                      createdAt: now(),
                      vanishOwner: pubkey,
                    }
                    : undefined,
                },
              );
            } catch {
              // Keep this hash retryable without crediting deletion so an
              // ambiguous write reconciles on retry, while letting healthy
              // blobs on this and later pages continue erasing.
              failedHashes.add(row.hash);
              scanErrorHashes.add(row.hash);
              pageErrors++;
              attempts++;
              if (last) {
                await reconcileCommittedDeleteCdn(row.hash, row.revision + 1, inlineCdnPurges);
                if (inlineCdnPurges.has(row.hash) && !inlineCdnRevisions.has(row.hash)) {
                  inlineCdnRevisions.set(row.hash, row.revision + 1);
                }
              }
              activeHash = undefined;
              continue;
            }
            if (casApplied) {
              countedDeletions.delete(row.hash);
              attempts++;
              if (last) {
                outstanding.add(row.hash);
                if (config.purger && !inlineCdnPurges.has(row.hash)) {
                  const p = Promise.resolve().then(() => config.purger!.purgeHash(row.hash));
                  p.catch(() => {});
                  inlineCdnPurges.set(row.hash, p);
                  inlineCdnRevisions.set(row.hash, row.revision + 1);
                }
                if (ownerIndexDeferred) pendingCleanupHashes.add(row.hash);
              } else if (ownerIndexDeferred) pendingCleanupHashes.add(row.hash);
              else completedUnlinkHashes.add(row.hash);
            } else {
              outstanding.add(row.hash);
              conflicts++;
              attempts++;
            }
            activeHash = undefined;
          }
          scanCursor = page.nextCursor;
          if (cursorless || cleanPrefix || retryingFinalPage || checkpoint === explicitCursor) {
            if (scanCursor === null && pageErrors > 0 && startCursor !== null) {
              // Retry a failing final page once for transient outages, then wrap
              // back to the start so persistent errors never strand earlier blobs
              // whose holds have since cleared.
              if (!retryingFinalPage) scheduledFinalPageRetry = true;
              await config.catalog.setVanishCursor(
                pubkey,
                retryingFinalPage ? null : retryPrefix + startCursor,
                now(),
                vanishLease,
              );
            } else {
              const clean = (startCursor === null || cleanPrefix) && skippedHeld === 0 &&
                pendingCleanupHashes.size === 0 && pendingMalformedKeys.size === 0 &&
                scanErrorHashes.size === 0 && conflicts === 0;
              const resume = scanCursor && clean ? prefix + scanCursor : scanCursor;
              await config.catalog.setVanishCursor(pubkey, resume, now(), vanishLease);
            }
          }
          if (scanCursor === null || attempts >= maxMutations) {
            break;
          }
        }

        const cleanScan = (startCursor === null || cleanPrefix) && skippedHeld === 0 &&
          pendingCleanupHashes.size === 0 && pendingMalformedKeys.size === 0 &&
          scanErrorHashes.size === 0 && conflicts === 0;

        // Drain once, after validating the cursor, including work left by
        // earlier requests. Count distinct blobs even after an interrupted CAS.
        const queued = (await config.catalog.listPendingVanishPurges(pubkey, maxMutations)).filter(
          (item) =>
            !scanErrorHashes.has(item.hash) &&
            (item.deletionRevision === undefined ||
              countedDeletions.get(item.hash) !== item.deletionRevision),
        );
        for (const item of queued) outstanding.add(item.hash);
        purgeBatchStarted = true;
        const drainedPurges = await runPurgeBatch(queued, completedHashes, inlineCdnPurges);
        for (const { item } of drainedPurges) outstanding.delete(item.hash);
        for (const { item, outcome } of drainedPurges) {
          if (outcome === "deferred") outstanding.add(item.hash);
          if (outcome === "error") {
            failedIds.push(item.id);
            failedHashes.add(item.hash);
          }
        }
        // Ensure every newly committed deletion invalidated the CDN even if
        // older backlog jobs filled the single drain page, and account for
        // rejected inline CDN purges without losing their durable jobs.
        await settleInlineCdnPurges();
        if (config.catalog.drainOwnerIndexCleanup) {
          const savedVersionCursor = await config.catalog.getVanishVersionCursor?.(pubkey) ?? null;
          let drained: Awaited<
            ReturnType<NonNullable<typeof config.catalog.drainOwnerIndexCleanup>>
          >;
          try {
            drained = await config.catalog.drainOwnerIndexCleanup(
              pubkey,
              maxMutations,
              savedVersionCursor,
            );
          } catch (error) {
            if (savedVersionCursor !== null && String(error).includes("invalid cursor")) {
              await config.catalog.setVanishVersionCursor?.(pubkey, null, now(), vanishLease);
              drained = await config.catalog.drainOwnerIndexCleanup(pubkey, maxMutations, null);
            } else {
              throw error;
            }
          }
          await config.catalog.setVanishVersionCursor?.(
            pubkey,
            drained.nextVersionCursor,
            now(),
            vanishLease,
          );
          for (const h of drained.completedUnlinkHashes) {
            pendingCleanupHashes.delete(h);
            completedUnlinkHashes.add(h);
          }
          for (const h of drained.pendingHashes) {
            if (!countedDeletions.has(h)) pendingCleanupHashes.add(h);
          }
          for (const k of drained.pendingMalformedKeys) pendingMalformedKeys.add(k);
        }
        // Failed attempts remain durable but only deferred work counts as pending.
        const errors = failedHashes.size;
        const fullyDeleted = completedHashes.size;
        const hasMorePages = anotherPage || conflicts > 0;
        if (
          !hasMorePages &&
          skippedHeld === 0 &&
          pendingCleanupHashes.size === 0 &&
          pendingMalformedKeys.size === 0
        ) {
          // Recheck the head for new primary rows. For explicit or unverified
          // cursors also prove the skipped prefix is empty. If it exceeds the
          // budget, the next cursorless sweep can establish that incrementally.
          let verifyCursor: string | null = null;
          for (let step = 0; step < 10; step++) {
            const page = await listForVanish(pubkey, verifyCursor, 100);
            for (const h of page?.completedUnlinkHashes ?? []) {
              pendingCleanupHashes.delete(h);
              completedUnlinkHashes.add(h);
            }
            const nonFailedItems = (page?.items ?? []).filter((row) =>
              !scanErrorHashes.has(row.hash)
            );
            if (
              !page || nonFailedItems.length > 0 ||
              (page.pendingIndexCleanupHashes?.length ?? 0) > 0 ||
              (page.pendingMalformedKeys?.length ?? 0) > 0
            ) {
              for (const row of nonFailedItems) {
                countOwner(row);
                outstanding.delete(row.hash);
              }
              for (const h of page?.pendingIndexCleanupHashes ?? []) {
                pendingCleanupHashes.add(h);
              }
              for (const k of page?.pendingMalformedKeys ?? []) {
                pendingMalformedKeys.add(k);
              }
              remainingOwned = page ? nonFailedItems.length : 1;
              break;
            }
            if (cleanScan || page.nextCursor === null || page.nextCursor === startCursor) break;
            verifyCursor = page.nextCursor;
            if (step === 9) remainingOwned = 1;
          }
          unresolvedPrefix = false;
        }

        // A concurrent deletion can transfer work from the owner index to
        // the outbox. Count it after scanning, then fence B2 owner additions
        // through that count, including while another worker drains the queue.
        const pendingScan = skippedHeld + remainingOwned + pendingCleanupHashes.size +
          pendingMalformedKeys.size + conflicts + Number(anotherPage);
        let pending = await config.catalog.countPendingVanish(pubkey, {
          observedOwned: pendingScan,
          failedIds,
          failedHashes: scanErrorHashes,
          failedDeletions: inlineCdnFailedRevisions,
          countedDeletions,
          countedCleanupHashes: pendingCleanupHashes,
          countedMalformedKeys: pendingMalformedKeys,
        });
        if (pending === 0 && before !== await generation()) pending = 1;
        const vanished = pending === 0 && errors === 0;
        if (vanished) {
          // Always confirm any persisted account cursor (both live and version
          // sweep checkpoints) is removed under the active account vanish lease
          // before certifying 200.
          await config.catalog.setVanishVersionCursor?.(pubkey, null, now(), vanishLease);
          await config.catalog.setVanishCursor(pubkey, null, now(), vanishLease);
          if (vanishLease && config.catalog.releaseVanishLease) {
            const lease = vanishLease;
            vanishLease = undefined;
            await config.catalog.releaseVanishLease(pubkey, lease, true);
          }
        }
        const unlinked = completedUnlinkHashes.size;
        const hasPurgeOrCdnError = failedIds.length > 0 ||
          Array.from(inlineCdnFailedRevisions.keys()).some((h) => !scanErrorHashes.has(h));
        const status = pending > 0
          ? 202
          : errors > 0
          ? (scanErrorHashes.size > 0 && !hasPurgeOrCdnError ? 503 : 500)
          : 200;
        return jsonResp(status, {
          pubkey,
          reason,
          budget_refused: 0,
          malformed_hash_exceptions: malformed,
          vanished,
          fully_deleted: fullyDeleted,
          unlinked,
          pending,
          errors,
          erased: fullyDeleted,
          skipped_held: skippedHeld,
          remaining: hasMorePages,
          next_cursor: scheduledFinalPageRetry ? startCursor : scanCursor,
        });
      } catch {
        // A scan failure (for example a hold lookup outage on a later blob)
        // must not delay CDN invalidation for deletions already committed.
        await settleInlineCdnPurges();
        if (!purgeBatchStarted && config.purger) {
          const toPurge = new Map<string, PurgeItem[]>();
          try {
            const queued = await config.catalog.listPendingVanishPurges?.(pubkey, 10) ?? [];
            const rowByHash = new Map<string, BlobRecord | null>();
            await Promise.allSettled(
              Array.from(new Set(queued.map((item) => item.hash)), async (hash) => {
                if (inlineCdnPurges.has(hash)) return;
                rowByHash.set(hash, await config.catalog.get(hash, { backfill: false }));
              }),
            );
            for (const item of queued) {
              if (inlineCdnPurges.has(item.hash)) continue;
              const currentRow = rowByHash.get(item.hash);
              if (currentRow && currentRow.status === "deleted" && !currentRow.owners.length) {
                if (
                  item.deletionRevision !== undefined &&
                  currentRow.revision >= item.deletionRevision &&
                  currentRow.deletionRevision !== item.deletionRevision
                ) {
                  continue;
                }
                const items = toPurge.get(item.hash) ?? [];
                items.push(item);
                toPurge.set(item.hash, items);
              }
            }
          } catch {
            // Newly committed deletions already started inline above.
          }
          if (toPurge.size > 0) {
            const entries = Array.from(toPurge.entries());
            const settled = await Promise.allSettled(
              entries.map(([hash]) => Promise.resolve().then(() => config.purger!.purgeHash(hash))),
            );
            for (let i = 0; i < entries.length; i++) {
              const [hash, items] = entries[i];
              if (settled[i].status !== "rejected") {
                outstanding.add(hash);
                continue;
              }
              failedHashes.add(hash);
              outstanding.delete(hash);
              for (const item of items) {
                failedIds.push(item.id);
                if (item.deletionRevision !== undefined) {
                  inlineCdnFailedRevisions.set(hash, item.deletionRevision);
                }
              }
            }
          }
        }
        // Ownership and the outbox are independently readable. A scan
        // outage must not hide jobs detached by a previous request.
        // The marker for a failed B2 tombstone belongs to the failed
        // attempt. It remains durable for retry, but is not deferred work.
        const distinctPendingHashes = new Set<string>([
          ...pendingCleanupHashes,
          ...outstanding,
        ]);
        const observedOwned = skippedHeld + remainingOwned + pendingCleanupHashes.size +
          pendingMalformedKeys.size + Number(anotherPage);
        let pending = skippedHeld + remainingOwned + distinctPendingHashes.size +
          pendingMalformedKeys.size + Number(anotherPage);
        try {
          const counted = await config.catalog.countPendingVanish?.(pubkey, {
            observedOwned,
            failedIds,
            failedHash: activeHash,
            failedHashes: scanErrorHashes,
            failedDeletions: inlineCdnFailedRevisions,
            countedDeletions,
            countedCleanupHashes: pendingCleanupHashes,
            countedMalformedKeys: pendingMalformedKeys,
          });
          pending = Math.max(pending, counted ?? 0);
        } catch {
          // Keep the observed lower bound if both reads fail.
        }
        if (unresolvedPrefix && pending === 0) {
          if (!activeHash || await hasOtherOwnership(pubkey, activeHash).catch(() => true)) {
            pending = 1;
          }
        }
        // A concurrent B2 publication can land behind the scan even if
        // this request failed before reaching the normal completion fence.
        if (pending === 0 && before !== null) {
          try {
            if (before !== await generation()) pending = 1;
          } catch {
            // The request is already failing. Keep the observed lower bound.
          }
        }
        return jsonResp(pending ? 202 : 503, {
          ...initial,
          fully_deleted: completedHashes.size,
          unlinked: completedUnlinkHashes.size,
          malformed_hash_exceptions: malformed,
          pending,
          errors: failedHashes.size + 1,
        });
      } finally {
        if (vanishLease && config.catalog.releaseVanishLease) {
          await config.catalog.releaseVanishLease(pubkey, vanishLease, false).catch(() => {});
        }
      }
    }

    if (path === "/admin/api/stats" && method === "GET") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      return jsonResp(200, await config.catalog.stats());
    }

    if (path === "/admin/api/recent" && method === "GET") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get("limit") ?? "50")));
      const cursor = url.searchParams.get("cursor") || null;
      if (config.catalog.recentPage) {
        try {
          const page = await config.catalog.recentPage(limit, cursor);
          return jsonResp(200, {
            blobs: page.items,
            ...(page.nextCursor ? { next_cursor: page.nextCursor } : {}),
          });
        } catch (err) {
          if (String(err).includes("invalid cursor")) {
            return jsonResp(400, { error: "invalid cursor" });
          }
          throw err;
        }
      }
      const rows = await config.catalog.recent(limit);
      return jsonResp(200, { blobs: rows });
    }

    if (path === "/admin/api/users" && method === "GET") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get("limit") ?? "50")));
      return jsonResp(200, { users: await config.catalog.users(limit) });
    }

    if (path.startsWith("/admin/api/user/") && method === "GET") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const pubkey = path.slice("/admin/api/user/".length).toLowerCase();
      if (!HASH.test(pubkey)) return jsonResp(400, { error: "Invalid pubkey" });
      const cursor = url.searchParams.get("cursor");
      let page;
      try {
        page = await config.catalog.list(pubkey, 100, cursor, {
          includeRestricted: true,
          includeQuarantined: true,
        });
      } catch (err) {
        if (err instanceof Error && err.message === "invalid cursor") {
          return jsonResp(400, { error: "invalid cursor" });
        }
        throw err;
      }
      return jsonResp(200, { pubkey, blobs: page.items, next_cursor: page.nextCursor });
    }

    if (path.startsWith("/admin/api/blob/") && method === "GET") {
      if (!isAdminRequest(req, config.secrets)) {
        return jsonResp(401, { error: "Admin authentication required" });
      }
      const rest = path.slice("/admin/api/blob/".length);
      if (rest.endsWith("/content")) {
        const hash = rest.slice(0, -"/content".length).toLowerCase();
        if (!HASH.test(hash)) return jsonResp(400, { error: "Invalid sha256" });
        return await serveMedia(req, { hash, storageKey: hash, kind: "original" }, true);
      }
      const adminMedia = parseMediaRoute(`/${rest}`);
      if (adminMedia && adminMedia.kind !== "original") {
        return await serveMedia(req, adminMedia, true);
      }
      const hash = rest.toLowerCase();
      if (!HASH.test(hash)) return jsonResp(400, { error: "Invalid sha256" });
      const row = await config.catalog.get(hash);
      if (!row) return jsonResp(404, { error: "Blob not found" });
      const holds = await config.catalog.getQuarantineHolds(hash);
      return jsonResp(200, {
        sha256: row.hash,
        size: row.size,
        type: row.type,
        uploaded: new Date(row.uploaded * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
        owner: row.owners[0] ?? null,
        owners: row.owners,
        status: row.status,
        held: row.held,
        quarantine_holds: holds,
        thumbnail: row.thumbnail ?? null,
        dim: row.dim ?? null,
        transcode_status: row.transcodeStatus ?? null,
        transcode_generation: row.transcodeGeneration ?? null,
        transcript_status: row.transcriptStatus ?? null,
        transcript_generation: row.transcriptGeneration ?? null,
        cleanup_pending: row.cleanupPending,
      });
    }

    // Public & Authenticated Media Retrieval (GET / HEAD)
    if (method === "GET" || method === "HEAD") {
      const media = parseMediaRoute(path);
      if (media) {
        if (url.search && media.kind !== "vtt") {
          return jsonResp(400, { error: "unsupported query" });
        }
        return await serveMedia(req, media, false);
      }
    }

    return jsonResp(404, { error: "Not found" });
  }

  return async (req: Request): Promise<Response> => {
    let result: Response;
    try {
      result = await route(req);
    } catch (error) {
      result = jsonResp(error instanceof RangeError ? 413 : 503, {
        error: error instanceof RangeError ? "payload too large" : "dependency unavailable",
      });
    }
    const headers = corsHeaders(result.headers);
    if (!headers.has("cache-control")) {
      headers.set("cache-control", "private, no-store");
    }
    return new Response(req.method.toUpperCase() === "HEAD" ? null : result.body, {
      status: result.status,
      headers,
    });
  };
}
