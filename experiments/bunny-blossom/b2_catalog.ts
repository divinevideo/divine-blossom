// Backblaze B2 object-backed Catalog adapter for Bunny Blossom.
// Stores Blossom metadata, owner indexes, quarantine holds, subtitles, and purge outbox
// as private objects in Backblaze B2 (where Class A/B/C API calls are $0 on pay-as-you-go).

import { AwsClient } from "aws4fetch";
import { decodeRecord, encodeRecord } from "./adapters.ts";
import {
  type BlobRecord,
  type CasOptions,
  type Catalog,
  type GlobalStats,
  type ListOptions,
  type ListPage,
  type PurgeItem,
  StorageWriteRejected,
  type SubtitleJob,
  type UserSummary,
  type VanishCountOptions,
  type VanishLease,
} from "./types.ts";

const HASH = /^[0-9a-f]{64}$/;
const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder("utf-8", { ignoreBOM: true });

/** Compare S3/B2 object keys using UTF-8 byte order (matching S3 ListObjects/ListObjectVersions). */
function compareUtf8Keys(a: string, b: string): number {
  const ab = UTF8_ENCODER.encode(a);
  const bb = UTF8_ENCODER.encode(b);
  const len = Math.min(ab.length, bb.length);
  for (let i = 0; i < len; i++) {
    if (ab[i] !== bb[i]) return ab[i] - bb[i];
  }
  return ab.length - bb.length;
}
const MAX_UPLOADED_TS = 9_999_999_999;
const DEFAULT_CONCURRENCY = 8;
const DEFAULT_TIMEOUT_MS = 12_000;

export interface B2CatalogConfig {
  region: string;
  bucket: string;
  /** Optional prefix ending in "/" (e.g. "staging/"), or "" for bucket root. */
  prefix?: string;
  id: string;
  key: string;
  /** Max items per list() page to stay safely inside edge subrequest limits (default 20). */
  maxListPageSize?: number;
  /** Max concurrent B2 subrequests (default 8, safely below Bunny's 10-concurrent cap). */
  concurrency?: number;
  timeoutMs?: number;
}

interface ListObjectsResult {
  keys: string[];
  commonPrefixes: string[];
  isTruncated: boolean;
  nextContinuationToken: string | null;
}

// A failed canonical PUT can leave an intent behind. The next writer must
// reuse it for the same deletion, even across endpoints or writer leases.
// The committing writer supplies the current reason in the job payload.
async function deletionIntentId(owner: string, hash: string, revision: number) {
  const bytes = new TextEncoder().encode(JSON.stringify([owner, hash, revision]));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return "v1-" +
    Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function revTimestamp(uploaded: number): string {
  const clamped = Math.max(0, Math.min(MAX_UPLOADED_TS, Math.trunc(uploaded)));
  return String(MAX_UPLOADED_TS - clamped).padStart(10, "0");
}

function xmlUnescape(value: string): string {
  return value
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'")
    .replaceAll("&amp;", "&");
}

function parseListObjectsV2Xml(xml: string): ListObjectsResult {
  const keys: string[] = [];
  for (const m of xml.matchAll(/<Contents>[\s\S]*?<Key>([\s\S]*?)<\/Key>[\s\S]*?<\/Contents>/g)) {
    keys.push(xmlUnescape(m[1]));
  }
  const commonPrefixes: string[] = [];
  for (
    const m of xml.matchAll(
      /<CommonPrefixes>[\s\S]*?<Prefix>([\s\S]*?)<\/Prefix>[\s\S]*?<\/CommonPrefixes>/g,
    )
  ) {
    commonPrefixes.push(xmlUnescape(m[1]));
  }
  const truncMatch = xml.match(/<IsTruncated>(true|false)<\/IsTruncated>/);
  if (!truncMatch || !xml.includes("</ListBucketResult>")) {
    throw new Error("incomplete B2 listing");
  }
  const nextMatch = xml.match(/<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/);
  return {
    keys,
    commonPrefixes,
    isTruncated: truncMatch[1] === "true",
    nextContinuationToken: nextMatch ? xmlUnescape(nextMatch[1]) : null,
  };
}

interface ObjectVersionEntry {
  key: string;
  versionId: string;
  isDeleteMarker: boolean;
  isLatest: boolean;
}

interface ListVersionsResult {
  entries: ObjectVersionEntry[];
  isTruncated: boolean;
  nextKeyMarker: string | null;
  nextVersionIdMarker: string | null;
}

function parseListVersionsXml(xml: string): ListVersionsResult {
  const entries: ObjectVersionEntry[] = [];
  for (
    const m of xml.matchAll(/<(Version|DeleteMarker)>([\s\S]*?)<\/\1>/g)
  ) {
    const isDeleteMarker = m[1] === "DeleteMarker";
    const block = m[2];
    const keyMatch = block.match(/<Key>([\s\S]*?)<\/Key>/);
    const versionMatch = block.match(/<VersionId>([\s\S]*?)<\/VersionId>/);
    const latestMatch = block.match(/<IsLatest>(true|false)<\/IsLatest>/);
    if (!keyMatch || !versionMatch) {
      throw new Error("incomplete B2 version entry");
    }
    entries.push({
      key: xmlUnescape(keyMatch[1]),
      versionId: xmlUnescape(versionMatch[1]),
      isDeleteMarker,
      isLatest: latestMatch ? latestMatch[1] === "true" : false,
    });
  }
  const truncMatch = xml.match(/<IsTruncated>(true|false)<\/IsTruncated>/);
  if (!truncMatch || !xml.includes("</ListVersionsResult>")) {
    throw new Error("incomplete B2 version listing");
  }
  const nextKeyMatch = xml.match(/<NextKeyMarker>([\s\S]*?)<\/NextKeyMarker>/);
  const nextVerMatch = xml.match(/<NextVersionIdMarker>([\s\S]*?)<\/NextVersionIdMarker>/);
  return {
    entries,
    isTruncated: truncMatch[1] === "true",
    nextKeyMarker: nextKeyMatch ? xmlUnescape(nextKeyMatch[1]) : null,
    nextVersionIdMarker: nextVerMatch ? xmlUnescape(nextVerMatch[1]) : null,
  };
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const results = new Array<R>(items.length);
  const workers = Math.min(Math.max(1, limit), items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: workers }, async () => {
      while (next < items.length) {
        const idx = next++;
        results[idx] = await fn(items[idx], idx);
      }
    }),
  );
  return results;
}

function encodeSegment(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256) throw new Error("invalid key segment");
  return encodeURIComponent(trimmed);
}

/**
 * Backblaze B2 S3-compatible KV Catalog implementation.
 *
 * Key layout (under optional `prefix`):
 * - `blob/<hash>.json`                       -> canonical BlobRecord JSON
 * - `owners/<owner>/<revTs>_<hash>`          -> 0-byte reverse-chronological owner index
 * - `recent/<revTs>_<hash>`                  -> 0-byte reverse-chronological recent index
 * - `quarantine/<hash>/<encHoldId>`          -> JSON `{ hold_id, created_at }`
 * - `subtitles/by-job/<encJobId>.json`       -> SubtitleJob JSON
 * - `subtitles/by-hash/<hash>/<encLang>.json`-> SubtitleJob JSON
 * - `purge/<paddedId>.json`                  -> PurgeItem JSON
 * - `stats/summary.json`                     -> optional offline GlobalStats JSON
 */
export class B2Catalog implements Catalog {
  private readonly aws: AwsClient;
  private readonly cursorKey: () => Promise<CryptoKey>;
  private readonly reservations = new WeakMap<object, {
    hash: string;
    revision: number;
    claim: string;
    deadline: number;
    retainLease: boolean;
  }>();
  private readonly baseUrl: string;
  private readonly prefix: string;
  private readonly maxListPageSize: number;
  private readonly concurrency: number;
  private readonly timeoutMs: number;

  constructor(
    config: B2CatalogConfig,
    private readonly fetcher: typeof fetch = fetch,
  ) {
    if (
      !/^(us-east|us-west|eu-central|ca-east)-\d{3}$/.test(config.region) ||
      !/^[a-z0-9][a-z0-9-]{2,61}[a-z0-9]$/.test(config.bucket)
    ) {
      throw new Error("valid B2 KV region and bucket required");
    }
    const prefix = config.prefix ?? "";
    if (prefix !== "" && !/^[a-z0-9][a-z0-9/_-]{0,120}\/$/.test(prefix)) {
      throw new Error("invalid B2 KV prefix (must be empty or end with '/')");
    }
    this.prefix = prefix;
    this.baseUrl = `https://s3.${config.region}.backblazeb2.com/${config.bucket}`;
    const secret = config.key;
    let derived: Promise<CryptoKey> | undefined;
    this.cursorKey = () => derived ??= this.deriveCursorKey(secret);
    this.aws = new AwsClient({
      accessKeyId: config.id,
      secretAccessKey: config.key,
      service: "s3",
      region: config.region,
      retries: 0,
    });
    this.maxListPageSize = Math.max(1, Math.min(config.maxListPageSize ?? 20, 100));
    this.concurrency = Math.max(1, Math.min(config.concurrency ?? DEFAULT_CONCURRENCY, 16));
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  private fullKey(relKey: string): string {
    return `${this.prefix}${relKey}`;
  }

  private objectUrl(relKey: string): string {
    const encoded = this.fullKey(relKey)
      .split("/")
      .map((seg) => encodeURIComponent(seg))
      .join("/");
    return `${this.baseUrl}/${encoded}`;
  }

  private async getText(relKey: string, versionId?: string): Promise<string | null> {
    const url = versionId && versionId !== "null"
      ? `${this.objectUrl(relKey)}?versionId=${encodeURIComponent(versionId)}`
      : this.objectUrl(relKey);
    const signed = await this.aws.sign(url, { method: "GET" });
    const res = await this.fetcher(signed, {
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (res.status === 404) {
      await res.body?.cancel();
      return null;
    }
    if (!res.ok) {
      await res.body?.cancel();
      throw new Error(`B2 KV read failed (${res.status}) for ${relKey}`);
    }
    return await res.text();
  }

  private async getJson<T>(relKey: string, versionId?: string): Promise<T | null> {
    const text = await this.getText(relKey, versionId);
    if (text === null) return null;
    return JSON.parse(text) as T;
  }

  private async putBytes(
    relKey: string,
    body: string | Uint8Array<ArrayBuffer>,
    contentType = "application/json",
    deadline?: number,
  ): Promise<void> {
    const signed = await this.aws.sign(this.objectUrl(relKey), {
      method: "PUT",
      body,
      headers: { "content-type": contentType, "cache-control": "private, no-store" },
    });
    if (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) {
      throw new Error("catalog writer expired");
    }
    const res = await this.fetcher(signed, {
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    await res.body?.cancel();
    // A timeout, transport failure, or 5xx response can still leave an in-flight write.
    if ([400, 401, 403, 413].includes(res.status)) {
      throw new StorageWriteRejected(`B2 KV write rejected (${res.status}) for ${relKey}`);
    }
    if (!res.ok) {
      throw new Error(`B2 KV write failed (${res.status}) for ${relKey}`);
    }
  }

  private async deleteObject(relKey: string, deadline?: number): Promise<boolean> {
    const signed = await this.aws.sign(this.objectUrl(relKey), { method: "DELETE" });
    // After signing, leave a full request timeout before another writer
    // can reuse the same index key. A stale index is safer than a late DELETE.
    if (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) return false;
    const res = await this.fetcher(signed, {
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    await res.body?.cancel();
    if (!res.ok && res.status !== 404) {
      throw new Error(`B2 KV delete failed (${res.status}) for ${relKey}`);
    }
    return true;
  }

  private async deleteObjectVersion(
    relKey: string,
    versionId: string,
    deadline?: number,
  ): Promise<boolean> {
    const url = `${this.objectUrl(relKey)}?versionId=${encodeURIComponent(versionId)}`;
    const signed = await this.aws.sign(url, { method: "DELETE" });
    if (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) return false;
    const res = await this.fetcher(signed, {
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    await res.body?.cancel();
    if (!res.ok && res.status !== 404) {
      throw new Error(`B2 KV version delete failed (${res.status}) for ${relKey}`);
    }
    return true;
  }

  private async listObjectVersions(
    relPrefix: string,
    options?: { maxKeys?: number; keyMarker?: string; versionIdMarker?: string },
  ): Promise<ListVersionsResult> {
    const params = new URLSearchParams();
    params.set("versions", "");
    params.set("prefix", this.fullKey(relPrefix));
    if (options?.maxKeys) params.set("max-keys", String(options.maxKeys));
    if (options?.keyMarker) params.set("key-marker", this.fullKey(options.keyMarker));
    if (options?.versionIdMarker) params.set("version-id-marker", options.versionIdMarker);
    const url = `${this.baseUrl}?${params.toString()}`;
    const signed = await this.aws.sign(url, { method: "GET" });
    const res = await this.fetcher(signed, {
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel();
      throw new Error(`B2 KV version list failed (${res.status}) for ${relPrefix}`);
    }
    const xml = await res.text();
    const parsed = parseListVersionsXml(xml);
    const strip = (
      k: string,
    ) => (this.prefix && k.startsWith(this.prefix) ? k.slice(this.prefix.length) : k);
    // Backblaze S3 ListObjectVersions can emit <DeleteMarker> and <Version>
    // elements in separate XML groups rather than globally interleaved key order.
    // Normalize entries into UTF-8 storage traversal order (with isLatest first
    // within each key) so all pagination, boundary, and checkpoint checks agree
    // with provider traversal order.
    const entries = parsed.entries
      .map((entry) => ({ ...entry, key: strip(entry.key) }))
      .sort((a, b) => {
        const keyCmp = compareUtf8Keys(a.key, b.key);
        if (keyCmp !== 0) return keyCmp;
        if (a.isLatest !== b.isLatest) return a.isLatest ? -1 : 1;
        return 0;
      });
    return {
      entries,
      isTruncated: parsed.isTruncated,
      nextKeyMarker: parsed.nextKeyMarker ? strip(parsed.nextKeyMarker) : null,
      nextVersionIdMarker: parsed.nextVersionIdMarker,
    };
  }

  /**
   * Physically remove every version and delete marker for an exact key and
   * verify absence in version history. Returns false when bounded work or the
   * writer deadline expires before absence is confirmed.
   */
  private async purgeObjectVersions(
    relKey: string,
    deadline?: number,
    stillAllowed?: () => Promise<boolean>,
  ): Promise<boolean> {
    for (let pass = 0; pass < 5; pass++) {
      if (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) return false;
      if (stillAllowed && !await stillAllowed()) return false;
      const listed = await this.listObjectVersions(relKey, { maxKeys: 100 });
      const matching = listed.entries.filter((entry) => entry.key === relKey);
      if (matching.length === 0) {
        return !listed.isTruncated ||
          listed.entries.some((entry) => compareUtf8Keys(entry.key, relKey) > 0);
      }
      // Keep any covering latest delete marker intact while more versions of
      // this key remain on subsequent pages so an interrupted purge never
      // exposes an older hidden version as live.
      const hasMoreForKey = listed.isTruncated &&
        !listed.entries.some((entry) => compareUtf8Keys(entry.key, relKey) > 0);
      const dataVersions = matching.filter((entry) => !entry.isDeleteMarker).reverse();
      const deleteMarkers = matching.filter((entry) => entry.isDeleteMarker);
      const markersToDelete = hasMoreForKey
        ? deleteMarkers.filter((entry) => !entry.isLatest)
        : deleteMarkers;
      const ordered = [...dataVersions, ...markersToDelete];
      if (ordered.length === 0) {
        // Only a covering latest delete marker appeared on a truncated page;
        // paginate past it to erase underlying versions on later pages first.
        const nextPage = await this.listObjectVersions(relKey, {
          maxKeys: 100,
          keyMarker: listed.nextKeyMarker ?? undefined,
          versionIdMarker: listed.nextVersionIdMarker ?? undefined,
        });
        const nextMatching = nextPage.entries.filter((entry) => entry.key === relKey);
        const nextOrdered = [
          ...nextMatching.filter((entry) => !entry.isDeleteMarker).reverse(),
          ...nextMatching.filter((entry) => entry.isDeleteMarker && !entry.isLatest),
        ];
        if (nextOrdered.length === 0) {
          // If the continuation proves no further versions exist for relKey
          // (either not truncated or already moved past relKey in UTF-8 order),
          // retire the covering latest delete marker(s) now while preserving
          // deadline and stillAllowed checks.
          const keyExhausted = nextMatching.length === 0 &&
            (!nextPage.isTruncated ||
              nextPage.entries.some((entry) => compareUtf8Keys(entry.key, relKey) > 0));
          if (!keyExhausted) return false;
          for (const entry of deleteMarkers) {
            if (stillAllowed && !await stillAllowed()) return false;
            if (!await this.deleteObjectVersion(relKey, entry.versionId, deadline)) {
              return false;
            }
          }
          continue;
        }
        for (const entry of nextOrdered) {
          if (stillAllowed && !await stillAllowed()) return false;
          if (!await this.deleteObjectVersion(relKey, entry.versionId, deadline)) {
            return false;
          }
        }
        continue;
      }
      for (const entry of ordered) {
        if (stillAllowed && !await stillAllowed()) return false;
        if (!await this.deleteObjectVersion(relKey, entry.versionId, deadline)) {
          return false;
        }
      }
    }
    const finalCheck = await this.listObjectVersions(relKey, { maxKeys: 100 });
    return finalCheck.entries.every((entry) => entry.key !== relKey) &&
      (!finalCheck.isTruncated ||
        finalCheck.entries.some((entry) => compareUtf8Keys(entry.key, relKey) > 0));
  }

  private async listObjects(
    relPrefix: string,
    options?: { maxKeys?: number; startAfter?: string; delimiter?: string },
  ): Promise<ListObjectsResult> {
    const params = new URLSearchParams();
    params.set("list-type", "2");
    params.set("prefix", this.fullKey(relPrefix));
    if (options?.maxKeys) params.set("max-keys", String(options.maxKeys));
    if (options?.startAfter) params.set("start-after", this.fullKey(options.startAfter));
    if (options?.delimiter) params.set("delimiter", options.delimiter);
    const url = `${this.baseUrl}?${params.toString()}`;
    const signed = await this.aws.sign(url, { method: "GET" });
    const res = await this.fetcher(signed, {
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel();
      throw new Error(`B2 KV list failed (${res.status}) for ${relPrefix}`);
    }
    const xml = await res.text();
    const parsed = parseListObjectsV2Xml(xml);
    if (parsed.isTruncated && !options?.delimiter && !parsed.keys.length) {
      throw new Error("truncated B2 listing without a continuation key");
    }
    const strip = (
      k: string,
    ) => (this.prefix && k.startsWith(this.prefix) ? k.slice(this.prefix.length) : k);
    return {
      keys: parsed.keys.map(strip),
      commonPrefixes: parsed.commonPrefixes.map(strip),
      isTruncated: parsed.isTruncated,
      nextContinuationToken: parsed.nextContinuationToken,
    };
  }

  private blobKey(hash: string): string {
    return `blob/${hash}.json`;
  }

  private ownerKey(owner: string, uploaded: number, hash: string): string {
    return `owners/${owner}/${revTimestamp(uploaded)}_${hash}`;
  }

  private ownerCleanupKey(ownerKey: string): string {
    return `owner_cleanup/${ownerKey.slice("owners/".length)}`;
  }

  private purgeCleanupKey(owner: string, id: PurgeItem["id"]): string {
    return `purge_cleanup/${owner.toLowerCase()}/${String(id).padStart(18, "0")}`;
  }

  private async acquireClaim(
    prefix: string,
  ): Promise<{ claim: string; deadline: number; exclusive: boolean }> {
    const deadline = Date.now() + 120_000;
    const claim = `${prefix}${deadline}_${crypto.randomUUID()}`;
    await this.putBytes(claim, "", "application/octet-stream");
    const active = await this.listObjects(prefix, {
      startAfter: `${prefix}${Date.now()}_~`,
      maxKeys: 8,
    });
    // A successful reservation can lose its release reply. Ignore only
    // claims explicitly marked complete by their own writer, never a claim
    // retained after an ambiguous canonical write.
    let exclusive = !active.isTruncated && active.keys.includes(claim);
    for (const key of active.keys) {
      if (key !== claim && await this.getText(key) !== "released") {
        exclusive = false;
        break;
      }
    }
    return { claim, deadline, exclusive };
  }

  private acquireWriterClaim(
    normalizedHash: string,
  ): Promise<{ claim: string; deadline: number; exclusive: boolean }> {
    return this.acquireClaim(`writers/${normalizedHash}/`);
  }

  private async releaseWriterClaim(claim: string): Promise<void> {
    try {
      await this.deleteObject(claim);
    } catch {
      // A late DELETE of this unique key is harmless. When both requests
      // fail the lease still expires, without undoing a committed write.
      await this.putBytes(claim, "released", "text/plain").catch(() => {});
    }
  }

  private async cleanupStaleOwnerKeys(
    normalizedOwner: string,
    staleByHash: Map<string, string[]>,
  ): Promise<{
    pendingHashes: string[];
    completedUnlinkHashes: string[];
    live: BlobRecord[];
  }> {
    const pendingHashes: string[] = [];
    const completedUnlinkHashes: string[] = [];
    const live: BlobRecord[] = [];
    await mapWithConcurrency(
      Array.from(staleByHash.entries()),
      this.concurrency,
      async ([hash, keys]) => {
        const { claim, deadline, exclusive } = await this.acquireWriterClaim(hash);
        if (!exclusive) {
          await this.releaseWriterClaim(claim);
          pendingHashes.push(hash);
          return;
        }
        let retainLease = false;
        let hashPending = false;
        let hashCompletedUnlink = false;
        try {
          const latest = await this.get(hash);
          const canonicalKey = latest && latest.owners.includes(normalizedOwner)
            ? this.ownerKey(normalizedOwner, latest.uploaded, latest.hash)
            : null;
          for (const ownerKey of keys) {
            const cleanupKey = this.ownerCleanupKey(ownerKey);
            if (canonicalKey && ownerKey === canonicalKey) {
              // A newer ownership generation (or an aborted unlink) owns this exact key.
              // Preserve the owner index key and clear only any obsolete cleanup marker.
              live.push(latest!);
              try {
                if (!await this.purgeObjectVersions(cleanupKey, deadline)) {
                  retainLease = true;
                  hashPending = true;
                }
              } catch {
                retainLease = true;
                hashPending = true;
              }
              continue;
            }
            try {
              const markerKind = await this.getText(cleanupKey);
              if (markerKind === null) {
                // Keep interrupted stale-key cleanup durably discoverable by
                // account sweeps and pending counts until all versions are gone.
                await this.putBytes(cleanupKey, "stale", "text/plain", deadline);
              }
              if (
                await this.purgeObjectVersions(ownerKey, deadline) &&
                await this.purgeObjectVersions(cleanupKey, deadline)
              ) {
                if (markerKind === "unlink") hashCompletedUnlink = true;
                continue;
              }
              retainLease = true;
              hashPending = true;
            } catch {
              retainLease = true;
              hashPending = true;
            }
          }
        } catch {
          hashPending = true;
        } finally {
          if (!retainLease) {
            await this.releaseWriterClaim(claim);
          }
        }
        if (hashPending) {
          pendingHashes.push(hash);
        } else if (hashCompletedUnlink) {
          completedUnlinkHashes.push(hash);
        }
      },
    );
    return { pendingHashes, completedUnlinkHashes, live };
  }

  private recentKey(uploaded: number, hash: string): string {
    return `recent/${revTimestamp(uploaded)}_${hash}`;
  }

  private quarantinePrefix(hash: string): string {
    return `quarantine/${hash}/`;
  }

  private quarantineKey(hash: string, holdId: string): string {
    return `quarantine/${hash}/${encodeSegment(holdId)}`;
  }

  private purgeKey(id: PurgeItem["id"]): string {
    return `purge/${String(id).padStart(16, "0")}.json`;
  }

  async get(hash: string): Promise<BlobRecord | null> {
    const normalizedHash = hash.toLowerCase();
    if (!HASH.test(normalizedHash)) return null;
    const raw = await this.getText(this.blobKey(normalizedHash));
    if (raw === null) return null;
    return decodeRecord(raw, normalizedHash);
  }

  async cas(
    hash: string,
    expectedRevision: number | null,
    row: BlobRecord,
    options?: CasOptions,
  ): Promise<boolean> {
    const normalizedHash = hash.toLowerCase();
    const encoded = encodeRecord(normalizedHash, row, options);
    const decoded = decodeRecord(encoded, normalizedHash);
    if (decoded.revision !== (expectedRevision ?? 0) + 1) {
      throw new Error("invalid revision");
    }

    // Retain the sole writer's claim while an upload or mirror stores its
    // bytes. A stale creation attempt cannot obstruct the final CAS.
    const token = options?.publication;
    const reservation = token && this.reservations.get(token);
    let claim: string;
    let deadline: number;
    let exclusive: boolean;
    if (reservation && token) {
      this.reservations.delete(token);
      if (
        reservation.hash !== normalizedHash || reservation.revision !== expectedRevision ||
        (decoded.gate !== null && decoded.gate !== `withdrawn:${token.gate}`) ||
        Date.now() + this.timeoutMs >= reservation.deadline
      ) return false;
      ({ claim, deadline } = reservation);
      exclusive = true;
    } else {
      // A revision check followed by an unconditional PUT can let two writers
      // detach different owners from the same snapshot. Advertise this writer
      // under a unique key before reading the revision. Only a sole contender
      // may proceed. A crashed worker's claim ages out without a shared unlock.
      ({ claim, deadline, exclusive } = await this.acquireWriterClaim(normalizedHash));
    }
    // Release only on a known outcome. A timed-out PUT can still land,
    // so an ambiguous write retains the claim for the rest of its lease.
    const written = exclusive &&
      await this.writeRevision(decoded, encoded, expectedRevision, deadline, options);
    if (written !== false && token && decoded.gate === token.gate) {
      this.reservations.set(token, {
        hash: normalizedHash,
        revision: decoded.revision,
        claim,
        deadline,
        retainLease: written === "committed-with-lease",
      });
      return true;
    }
    // A hold can prevent publication. Keep the original claim through
    // withdrawal so a stale contender cannot strand the settled write.
    if (!written && reservation && token && decoded.gate === null) {
      this.reservations.set(token, reservation);
      return false;
    }
    // A late obsolete-key DELETE must not race another writer, even after
    // successful publication or withdrawal.
    if (reservation?.retainLease || written === "committed-with-lease") return written !== false;
    await this.releaseWriterClaim(claim);
    return written;
  }

  private async writeRevision(
    decoded: BlobRecord,
    encoded: string,
    expectedRevision: number | null,
    deadline: number,
    options?: CasOptions,
  ): Promise<boolean | "committed-with-lease"> {
    const normalizedHash = decoded.hash;
    const current = await this.get(normalizedHash);
    if (expectedRevision === null) {
      if (current !== null) return false;
    } else {
      if (current === null || current.revision !== expectedRevision) return false;
      if (
        options?.publication && decoded.gate !== options.publication.gate &&
        current.gate !== options.publication.gate
      ) return false;
    }
    if (
      options?.requireUnquarantined && (await this.getQuarantineHolds(normalizedHash)).length > 0
    ) {
      return false;
    }
    if (options?.retireSubtitles) {
      const remaining = await this.deleteSubtitleJobsStep(normalizedHash, deadline);
      if (remaining) return false;
    }

    const reserving = options?.publication?.gate === decoded.gate;
    const newRecent = this.recentKey(decoded.uploaded, normalizedHash);
    if (reserving) {
      // Seed the index before committing a gate or writing media. Readers
      // check the canonical timestamp and gate. Exhausted retries leave the
      // upload safe to retry, with no post-publication failure before a scan.
      const index = () => this.putBytes(newRecent, "", "application/octet-stream", deadline);
      try {
        await index().catch(index);
      } catch {
        return false;
      }
    }

    // Write durable purge + vanish markers BEFORE mutating blob metadata so an
    // interrupted CAS never loses pending erasure/purge accountability.
    if (options?.purge?.vanishOwner) {
      const { reason, deleteB2, createdAt, vanishOwner } = options.purge;
      await this.enqueuePurge(
        normalizedHash,
        reason,
        deleteB2,
        createdAt,
        vanishOwner,
        decoded.revision,
        deadline,
      );
    }

    // Sync owner index keys and recent index keys. Retain every active owner
    // reference (including banned, held, gated, and legal-hold soft-deleted
    // rows) so vanish accounting sees all owned media; list() filters visibility.
    const oldOwnerKeys = new Set<string>(
      current
        ? current.owners.map((owner) => this.ownerKey(owner, current.uploaded, normalizedHash))
        : [],
    );
    const newOwnerKeys = new Set<string>(
      decoded.owners.map((owner) => this.ownerKey(owner, decoded.uploaded, normalizedHash)),
    );

    // Seed new keys first. Readers cross-check the canonical owner list, so
    // a failed PUT can leave a harmless stale key, never an unindexed owner.
    const added = decoded.owners.filter((owner) =>
      !oldOwnerKeys.has(this.ownerKey(owner, decoded.uploaded, normalizedHash))
    );
    // Publish a distinct intent per writer before invalidating checkpoints.
    // Until the canonical PUT is visible no scan can certify this generation.
    // Interrupted intents expire with the writer and cannot hide newer ones.
    const publication = `${deadline}_${crypto.randomUUID()}`;
    const intent = (owner: string) => `owner_writes/${owner}/${publication}`;
    await mapWithConcurrency(added, this.concurrency, async (owner) => {
      await this.putBytes(intent(owner), "", "application/octet-stream", deadline);
      await this.putBytes(`owner_generation/${owner}`, publication, "text/plain", deadline);
      await this.putBytes(
        this.ownerKey(owner, decoded.uploaded, normalizedHash),
        "",
        "application/octet-stream",
        deadline,
      );
    });
    // Persist retryable owner-index cleanup markers BEFORE the canonical PUT so
    // an interrupted DELETE cannot leave an account-to-hash key behind invisibly.
    // Mark same-owner timestamp key rotations as "stale" so only actual owner
    // removals credit a shared unlink when drained.
    const newOwnersSet = new Set(decoded.owners);
    const removedOwnerEntries = (current?.owners ?? [])
      .map((owner) => ({ owner, key: this.ownerKey(owner, current!.uploaded, normalizedHash) }))
      .filter(({ key }) => !newOwnerKeys.has(key));
    const removedOwnerKeys = removedOwnerEntries.map(({ key }) => key);
    await mapWithConcurrency(
      removedOwnerEntries,
      this.concurrency,
      ({ owner, key }) => {
        const cleanupKind = newOwnersSet.has(owner)
          ? "stale"
          : decoded.owners.length > 0
          ? "unlink"
          : "delete";
        return this.putBytes(this.ownerCleanupKey(key), cleanupKind, "text/plain", deadline);
      },
    );
    if (
      options?.requireUnquarantined && (await this.getQuarantineHolds(normalizedHash)).length > 0
    ) {
      return false;
    }
    await this.putBytes(this.blobKey(normalizedHash), encoded, "application/json", deadline);
    // Notify callers immediately after the canonical write commits so CDN
    // invalidation can start before secondary index cleanup and claim release.
    options?.onCommitted?.();
    // The canonical PUT committed. A leftover writer-specific intent
    // delays a clean scan until expiry. It must not strand a reservation
    // or interrupt moderation dispatch for an already published video.
    const ops: (() => Promise<void>)[] = added.map((owner) => async () => {
      const cleanup = () => this.deleteObject(intent(owner));
      await cleanup().catch(cleanup).catch(() => {});
    });
    // The canonical PUT already committed the unlink. Readers validate
    // ownership and timestamp, while vanish drains any retained cleanup marker
    // after the writer lease expires so all obsolete owner versions are erased.
    let retainClaim = false;
    let ownerIndexDeferred = false;
    for (const k of removedOwnerKeys) {
      ops.push(async () => {
        try {
          if (
            await this.purgeObjectVersions(k, deadline) &&
            await this.purgeObjectVersions(this.ownerCleanupKey(k), deadline)
          ) {
            return;
          }
          ownerIndexDeferred = true;
          retainClaim = true;
        } catch {
          ownerIndexDeferred = true;
          retainClaim = true;
        }
      });
    }

    const oldRecent = current ? this.recentKey(current.uploaded, normalizedHash) : null;
    const withdrawn = decoded.gate?.startsWith("withdrawn:") ?? false;
    if (withdrawn) {
      ops.push(async () => {
        await this.deleteObject(newRecent, deadline).catch(() => {});
      });
    }
    if (oldRecent && oldRecent !== newRecent) {
      ops.push(async () => {
        try {
          await this.deleteObject(oldRecent, deadline);
        } catch (error) {
          // The reservation has committed. A stale recent entry is ignored
          // by readers and must not prevent the subsequent media write.
          if (!reserving && !withdrawn) throw error;
        }
      });
    }
    if (!options?.publication && !withdrawn && oldRecent !== newRecent) {
      ops.push(() => this.putBytes(newRecent, "", "application/octet-stream"));
    }

    if (options?.purge && !options.purge.vanishOwner) {
      const { reason, deleteB2, createdAt } = options.purge;
      ops.push(() => this.enqueuePurge(normalizedHash, reason, deleteB2, createdAt));
    }
    await mapWithConcurrency(ops, this.concurrency, (op) => op());
    if (ownerIndexDeferred) {
      options?.onOwnerIndexDeferred?.();
    }
    return retainClaim ? "committed-with-lease" : true;
  }

  // Offline upgrade only. Read canonical records, never a stale migration snapshot.
  async backfillOwnerIndex(): Promise<number> {
    let startAfter: string | undefined;
    let scanned = 0;
    for (;;) {
      const page = await this.listObjects("blob/", { maxKeys: 100, startAfter });
      await mapWithConcurrency(page.keys, this.concurrency, async (key) => {
        const hash = /^blob\/([a-f0-9]{64})\.json$/.exec(key)?.[1];
        if (!hash) throw new Error("unexpected blob key");
        const row = await this.get(hash);
        if (!row) throw new Error("missing blob during backfill");
        // A legacy upload or interrupted deletion can leave bytes behind without
        // an owner index or durable purge job. No owner scan can account for this
        // hash until it is reconciled offline.
        if (row.owners.length === 0 && (row.gate !== null || row.cleanupPending)) {
          const kind = row.gate !== null
            ? "ownerless gated blob"
            : "detached blob with cleanupPending";
          throw new Error(`${kind} ${hash}: reconcile before enabling admin vanish`);
        }
        for (const owner of row.owners) {
          // A restored key can precede a formerly clean cursor.
          await this.putBytes(`owner_generation/${owner}`, crypto.randomUUID(), "text/plain");
          await this.putBytes(
            this.ownerKey(owner, row.uploaded, hash),
            "",
            "application/octet-stream",
          );
        }
      });
      scanned += page.keys.length;
      if (!page.isTruncated) return scanned;
      const last = page.keys.at(-1);
      if (!last || (startAfter && compareUtf8Keys(last, startAfter) <= 0)) {
        throw new Error("incomplete blob listing");
      }
      startAfter = last;
    }
  }

  // Public pages can end on a hidden key. Keep that key opaque while
  // allowing a different edge instance to resume the exact same listing.
  private async deriveCursorKey(secret: string): Promise<CryptoKey> {
    const encoder = new TextEncoder();
    const material = await crypto.subtle.importKey("raw", encoder.encode(secret), "HKDF", false, [
      "deriveKey",
    ]);
    return crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: encoder.encode(this.baseUrl + "/" + this.prefix),
        info: encoder.encode("blossom/b2/public-cursor/v1"),
      },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  }

  private async publicCursor(prefix: string, suffix: string): Promise<string> {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoder = new TextEncoder();
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: encoder.encode(prefix) },
      await this.cursorKey(),
      encoder.encode(suffix),
    );
    return "p1:" + btoa(String.fromCharCode(...iv, ...new Uint8Array(ciphertext)))
      .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
  }

  private async resumePublicCursor(prefix: string, cursor: string): Promise<string> {
    try {
      if (cursor.length > 1600) throw new Error("invalid cursor");
      const bytes = Uint8Array.from(
        atob(cursor.slice(3).replaceAll("-", "+").replaceAll("_", "/")),
        (c) => c.charCodeAt(0),
      );
      const plaintext = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: bytes.slice(0, 12),
          additionalData: new TextEncoder().encode(prefix),
        },
        await this.cursorKey(),
        bytes.slice(12),
      );
      return prefix + UTF8_DECODER.decode(plaintext);
    } catch {
      throw new Error("invalid cursor");
    }
  }

  async list(
    owner: string,
    limit: number,
    cursor?: string | null,
    options?: ListOptions,
  ): Promise<ListPage> {
    const normalizedOwner = owner.toLowerCase();
    const bounded = Math.max(1, Math.min(limit, this.maxListPageSize));
    const prefix = `owners/${normalizedOwner}/`;
    let startAfter: string | undefined;
    if (cursor?.startsWith("p1:")) {
      startAfter = await this.resumePublicCursor(prefix, cursor);
    } else if (cursor?.startsWith("b2:")) {
      // Malformed legacy keys lack a timestamp/hash pair. Keep their
      // continuation strictly within this owner's prefix.
      try {
        const suffix = decodeURIComponent(cursor.slice(3));
        if (UTF8_ENCODER.encode(suffix).length > 1024) throw new Error("invalid cursor");
        startAfter = prefix + suffix;
      } catch {
        throw new Error("invalid cursor");
      }
    } else if (cursor) {
      const parts = cursor.split(":");
      if (parts.length !== 2) throw new Error("invalid cursor");
      const [tsStr, lastHash] = parts;
      const ts = Number(tsStr);
      if (!/^\d+$/.test(tsStr) || !Number.isSafeInteger(ts) || !HASH.test(lastHash)) {
        throw new Error("invalid cursor");
      }
      startAfter = this.ownerKey(normalizedOwner, ts, lastHash);
    }

    const listed = await this.listObjects(prefix, { maxKeys: bounded + 1, startAfter });
    const hasMore = listed.isTruncated || listed.keys.length > bounded;
    const pageKeys = hasMore ? listed.keys.slice(0, bounded) : listed.keys;

    let malformedHashExceptions = 0;
    const malformedKeys: string[] = [];
    const staleByHash = new Map<string, string[]>();
    const fetched = await mapWithConcurrency(pageKeys, this.concurrency, async (key) => {
      const h = key.slice(key.lastIndexOf("_") + 1).toLowerCase();
      if (!HASH.test(h)) {
        malformedHashExceptions++;
        if (options?.includeAllOwned) malformedKeys.push(key);
        return null;
      }
      const [rec, holds] = await Promise.all([
        this.get(h),
        options?.includeQuarantined ? Promise.resolve([]) : this.getQuarantineHolds(h),
      ]);
      // Failed publications or interrupted unlinks can leave stale owner keys.
      // Retain raw pagination; during vanish scans also clean stale keys safely.
      const isCanonicalOwner = rec !== null &&
        rec.owners.includes(normalizedOwner) &&
        key === this.ownerKey(normalizedOwner, rec.uploaded, rec.hash);
      if (!isCanonicalOwner) {
        if (options?.includeAllOwned) {
          const group = staleByHash.get(h);
          if (group) group.push(key);
          else staleByHash.set(h, [key]);
        }
        return null;
      }
      return { rec, holds };
    });

    const pendingMalformedKeys: string[] = [];
    if (options?.includeAllOwned && malformedKeys.length > 0) {
      await mapWithConcurrency(malformedKeys, this.concurrency, async (key) => {
        try {
          if (!await this.purgeObjectVersions(key)) {
            pendingMalformedKeys.push(key);
          }
        } catch {
          pendingMalformedKeys.push(key);
        }
      });
    }

    let pendingIndexCleanupHashes: string[] = [];
    let completedUnlinkHashes: string[] = [];
    const restoredLive: BlobRecord[] = [];
    if (options?.includeAllOwned && staleByHash.size > 0) {
      const cleaned = await this.cleanupStaleOwnerKeys(normalizedOwner, staleByHash);
      pendingIndexCleanupHashes = cleaned.pendingHashes;
      completedUnlinkHashes = cleaned.completedUnlinkHashes;
      restoredLive.push(...cleaned.live);
    }

    const items: BlobRecord[] = [];
    // B2 may truncate before max-keys. Resume from the exact last key
    // processed even if every record on the page was filtered out.
    let nextCursor: string | null = null;
    if (hasMore) {
      const last = pageKeys.at(-1);
      const match = last && /^(\d{10})_([a-f0-9]{64})$/.exec(last.slice(prefix.length));
      if (
        !last || !last.startsWith(prefix) || (startAfter && compareUtf8Keys(last, startAfter) <= 0)
      ) {
        throw new Error("invalid B2 owner continuation key");
      }
      nextCursor = !options?.includeAllOwned
        ? await this.publicCursor(prefix, last.slice(prefix.length))
        : match
        ? `${MAX_UPLOADED_TS - Number(match[1])}:${match[2]}`
        : `b2:${encodeURIComponent(last.slice(prefix.length))}`;
    }

    const seenHashes = new Set<string>();
    for (const entry of fetched) {
      if (!entry) continue;
      const { rec, holds } = entry;
      if (!options?.includeAllOwned) {
        if (rec.status === "deleted" || rec.status === "banned" || rec.held || rec.gate !== null) {
          continue;
        }
        if (!options?.includeRestricted && rec.status === "restricted") continue;
        if (!options?.includeQuarantined && holds.length > 0) continue;
      }
      seenHashes.add(rec.hash);
      items.push(rec);
    }
    for (const rec of restoredLive) {
      if (!seenHashes.has(rec.hash)) {
        seenHashes.add(rec.hash);
        items.push(rec);
      }
    }

    return {
      items,
      nextCursor,
      ...(malformedHashExceptions ? { malformedHashExceptions } : {}),
      ...(pendingIndexCleanupHashes.length ? { pendingIndexCleanupHashes } : {}),
      ...(pendingMalformedKeys.length ? { pendingMalformedKeys } : {}),
      ...(completedUnlinkHashes.length ? { completedUnlinkHashes } : {}),
    };
  }

  async recentPage(
    limit: number,
    cursor: string | null = null,
  ): Promise<{ items: BlobRecord[]; nextCursor: string | null }> {
    const bounded = Math.max(1, Math.min(limit, this.maxListPageSize));
    if (
      cursor !== null &&
      (!cursor.startsWith("recent/") || cursor.length <= "recent/".length ||
        UTF8_ENCODER.encode(cursor).length > 1024 || cursor.includes("\0"))
    ) {
      throw new Error("invalid cursor");
    }
    // Keep total storage requests strictly within Bunny Edge Scripting's
    // 50-subrequest per-request ceiling; callers resume via nextCursor.
    const MAX_FETCHES = 45;
    const prefix = "recent/";
    const items: BlobRecord[] = [];
    let fetches = 0;
    let startAfter = cursor ?? undefined;
    let nextCursor: string | null = null;

    while (items.length < bounded && fetches < MAX_FETCHES) {
      fetches++;
      const listed = await this.listObjects(prefix, { maxKeys: 100, startAfter });
      if (!listed.keys.length) {
        nextCursor = null;
        break;
      }
      let idx = 0;
      let lastScannedKey: string | undefined = startAfter;
      while (idx < listed.keys.length && items.length < bounded) {
        const remainingBudget = MAX_FETCHES - fetches;
        if (remainingBudget <= 0) break;
        const needed = bounded - items.length;
        const chunkKeys: string[] = [];
        let validGets = 0;
        while (idx < listed.keys.length && validGets < needed && validGets < remainingBudget) {
          const key = listed.keys[idx++];
          chunkKeys.push(key);
          if (/^recent\/\d{10}_([0-9a-f]{64})$/.test(key)) validGets++;
        }
        fetches += validGets;
        const records = await mapWithConcurrency(chunkKeys, this.concurrency, async (key) => {
          const hash = /^recent\/\d{10}_([0-9a-f]{64})$/.exec(key)?.[1];
          if (!hash) return null;
          const row = await this.get(hash);
          return row && !row.gate && this.recentKey(row.uploaded, hash) === key ? row : null;
        });
        for (let i = 0; i < chunkKeys.length; i++) {
          lastScannedKey = chunkKeys[i];
          const rec = records[i];
          if (rec) items.push(rec);
        }
      }
      const moreInPage = idx < listed.keys.length;
      if (moreInPage) {
        nextCursor = lastScannedKey ?? null;
        break;
      }
      if (!listed.isTruncated) {
        nextCursor = null;
        break;
      }
      const last = listed.keys.at(-1);
      if (!last || (startAfter && compareUtf8Keys(last, startAfter) <= 0)) {
        nextCursor = null;
        break;
      }
      startAfter = last;
      nextCursor = last;
    }

    return { items, nextCursor };
  }

  async recent(limit: number): Promise<BlobRecord[]> {
    return (await this.recentPage(limit, null)).items;
  }

  async stats(): Promise<GlobalStats> {
    const summary = await this.getJson<Partial<GlobalStats>>("stats/summary.json");
    if (summary && typeof summary.total_blobs === "number") {
      return {
        total_blobs: summary.total_blobs,
        total_bytes: Number(summary.total_bytes ?? 0),
        by_status: (summary.by_status ?? {}) as Record<string, number>,
        cleanup_pending: Number(summary.cleanup_pending ?? 0),
      };
    }
    const purges = await this.listObjects("purge/", { maxKeys: 100 });
    return {
      total_blobs: 0,
      total_bytes: 0,
      by_status: {},
      cleanup_pending: purges.keys.length,
    };
  }

  async users(limit: number): Promise<UserSummary[]> {
    // Stay strictly within Bunny Edge Scripting's 50-subrequest per-request ceiling:
    // 1 prefix listing + at most 39 per-owner list/get fetches = <= 40 fetches total.
    const MAX_USER_SUMMARY_FETCHES = 40;
    const maxAccounts = Math.floor((MAX_USER_SUMMARY_FETCHES - 1) / 2);
    const bounded = Math.max(1, Math.min(limit, maxAccounts));
    const listed = await this.listObjects("owners/", { delimiter: "/", maxKeys: bounded });
    const pubkeys = listed.commonPrefixes
      .map((p) => p.slice("owners/".length).replace(/\/$/, "").toLowerCase())
      .filter((p) => HASH.test(p));
    // B2 summaries are a bounded sample within the subrequest budget. Reuse
    // canonical visibility checks matching the SQL admin summary.
    let remainingBudget = MAX_USER_SUMMARY_FETCHES - 1;
    const summaries: UserSummary[] = [];
    for (let i = 0; i < pubkeys.length && remainingBudget >= 2; i++) {
      const pubkey = pubkeys[i];
      const remainingOwners = pubkeys.length - i;
      const perOwnerBudget = Math.max(2, Math.floor(remainingBudget / remainingOwners));
      const maxReads = Math.min(this.maxListPageSize, perOwnerBudget - 1);
      const ownerPrefix = `owners/${pubkey}/`;
      const ownerListed = await this.listObjects(ownerPrefix, { maxKeys: maxReads });
      remainingBudget -= 1;
      const keysToRead = ownerListed.keys.slice(0, Math.min(maxReads, remainingBudget));
      const fetched = await mapWithConcurrency(keysToRead, this.concurrency, async (key) => {
        const h = key.slice(key.lastIndexOf("_") + 1).toLowerCase();
        if (!HASH.test(h)) return null;
        remainingBudget -= 1;
        const rec = await this.get(h);
        if (
          !rec || !rec.owners.includes(pubkey) ||
          key !== this.ownerKey(pubkey, rec.uploaded, rec.hash) ||
          rec.status === "deleted" || rec.status === "banned" || rec.held || rec.gate !== null
        ) {
          return null;
        }
        return rec;
      });
      const items = fetched.filter((rec): rec is BlobRecord => rec !== null);
      if (items.length > 0) {
        summaries.push({
          pubkey,
          blob_count: items.length,
          latest_uploaded: items[0].uploaded,
        });
      }
    }
    return summaries;
  }

  async getQuarantineHolds(hash: string): Promise<string[]> {
    const normalizedHash = hash.toLowerCase();
    if (!HASH.test(normalizedHash)) return [];
    const prefix = this.quarantinePrefix(normalizedHash);
    const listed = await this.listObjects(prefix, { maxKeys: 100 });
    const holds = listed.keys
      .map((k) => {
        const raw = k.slice(prefix.length);
        try {
          return decodeURIComponent(raw);
        } catch {
          return raw;
        }
      })
      .filter((h) => h.length > 0);
    return holds.sort();
  }

  async addQuarantineHold(hash: string, holdId: string, now: number): Promise<void> {
    const normalizedHash = hash.toLowerCase();
    if (!HASH.test(normalizedHash)) throw new Error("invalid quarantine hash");
    await this.putBytes(
      this.quarantineKey(normalizedHash, holdId),
      JSON.stringify({ hash: normalizedHash, hold_id: holdId, created_at: now }),
    );
  }

  async removeQuarantineHold(hash: string, holdId: string): Promise<void> {
    const normalizedHash = hash.toLowerCase();
    if (!HASH.test(normalizedHash)) throw new Error("invalid quarantine hash");
    await this.deleteObject(this.quarantineKey(normalizedHash, holdId));
  }

  async getSubtitleJob(jobId: string): Promise<SubtitleJob | null> {
    return await this.getJson<SubtitleJob>(`subtitles/by-job/${encodeSegment(jobId)}.json`);
  }

  async getSubtitleByHash(hash: string, lang?: string): Promise<SubtitleJob | null> {
    const normalizedHash = hash.toLowerCase();
    if (!HASH.test(normalizedHash)) return null;
    if (lang) {
      return await this.getJson<SubtitleJob>(
        `subtitles/by-hash/${normalizedHash}/${encodeSegment(lang)}.json`,
      );
    }
    const listed = await this.listObjects(`subtitles/by-hash/${normalizedHash}/`, { maxKeys: 20 });
    if (listed.keys.length === 0) return null;
    const jobs = (await mapWithConcurrency(
      listed.keys,
      this.concurrency,
      (k) => this.getJson<SubtitleJob>(k),
    )).filter((j): j is SubtitleJob => j !== null);
    jobs.sort((a, b) => b.updated_at - a.updated_at);
    return jobs[0] ?? null;
  }

  async upsertSubtitleJob(
    job: SubtitleJob,
    options?: { expectedRevision?: number; requireUnquarantined?: boolean },
  ): Promise<boolean> {
    const normalizedHash = job.video_sha256.toLowerCase();
    const encoded = JSON.stringify({ ...job, video_sha256: normalizedHash });
    const { claim, deadline, exclusive } = await this.acquireWriterClaim(normalizedHash);
    if (!exclusive) {
      await this.releaseWriterClaim(claim);
      if (options?.expectedRevision !== undefined || options?.requireUnquarantined) {
        return false;
      }
      throw new Error(`catalog writer busy for subtitle job ${job.job_id}`);
    }
    if (options?.expectedRevision !== undefined || options?.requireUnquarantined) {
      const current = await this.get(normalizedHash);
      if (
        !current || current.gate !== null || current.status === "deleted" ||
        current.status === "banned" || current.held ||
        (options.expectedRevision !== undefined && current.revision !== options.expectedRevision)
      ) {
        await this.releaseWriterClaim(claim);
        return false;
      }
      if (
        options.requireUnquarantined &&
        (await this.getQuarantineHolds(normalizedHash)).length > 0
      ) {
        await this.releaseWriterClaim(claim);
        return false;
      }
    }
    // Persist sequentially under the per-hash writer claim:
    // 1. by-hash-jobs membership FIRST (so erasure always discovers partial writes)
    // 2. by-job canonical record SECOND (before publishing any by-hash lookup)
    // 3. by-hash language lookup LAST (only after by-job is confirmed)
    // Release the claim early only on definite rejections; retain it on any
    // ambiguous failure (5xx, timeout, or transport error).
    try {
      await this.putBytes(
        `subtitles/by-hash-jobs/${normalizedHash}/${encodeSegment(job.job_id)}`,
        "",
        "application/octet-stream",
        deadline,
      );
      await this.putBytes(
        `subtitles/by-job/${encodeSegment(job.job_id)}.json`,
        encoded,
        "application/json",
        deadline,
      );
      await this.putBytes(
        `subtitles/by-hash/${normalizedHash}/${encodeSegment(job.lang)}.json`,
        encoded,
        "application/json",
        deadline,
      );
    } catch (err) {
      if (err instanceof StorageWriteRejected) await this.releaseWriterClaim(claim);
      throw err;
    }
    await this.releaseWriterClaim(claim);
    return true;
  }

  /**
   * Delete a bounded slice of subtitle index entries and referenced by-job
   * objects for `normalizedHash`. Always purges `subtitles/by-job/<id>.json`
   * before deleting the hash-side discovery key/version and rechecks quarantine
   * holds before every destructive delete so a newly acknowledged hold
   * preserves remaining versions and keeps cleanup retryable. Returns `true`
   * while more entries remain, a hold is active, or the writer deadline is
   * near; `false` only after verifying absence.
   */
  private async deleteSubtitleJobsStep(
    normalizedHash: string,
    deadline?: number,
  ): Promise<boolean> {
    const MAX_WORK = 25;
    let remainingBudget = MAX_WORK;
    const stillUnquarantined = async (): Promise<boolean> =>
      (await this.getQuarantineHolds(normalizedHash)).length === 0;

    if (!await stillUnquarantined()) return true;

    // 1. Drain hash-to-job membership entries from the front of the prefix.
    const byHashJobsPrefix = `subtitles/by-hash-jobs/${normalizedHash}/`;
    const listedJobs = await this.listObjectVersions(byHashJobsPrefix, { maxKeys: 100 });
    const jobKeys: string[] = [];
    const seenJobKeys = new Set<string>();
    for (const entry of listedJobs.entries) {
      if (!entry.key.startsWith(byHashJobsPrefix) || seenJobKeys.has(entry.key)) continue;
      seenJobKeys.add(entry.key);
      jobKeys.push(entry.key);
    }
    if (jobKeys.length > 0) {
      let processedAll = true;
      for (const jobIndexKey of jobKeys) {
        if (
          remainingBudget <= 0 ||
          (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) ||
          !await stillUnquarantined()
        ) {
          processedAll = false;
          break;
        }
        remainingBudget--;
        const encodedJobId = jobIndexKey.slice(byHashJobsPrefix.length);
        if (encodedJobId.length > 0 && !encodedJobId.includes("/")) {
          const byJobKey = `subtitles/by-job/${encodedJobId}.json`;
          if (!await this.purgeObjectVersions(byJobKey, deadline, stillUnquarantined)) return true;
        }
        if (!await this.purgeObjectVersions(jobIndexKey, deadline, stillUnquarantined)) return true;
      }
      if (!processedAll || listedJobs.isTruncated) return true;
    }

    if (!await stillUnquarantined()) return true;

    // 2. Drain per-language by-hash entries/versions from the front of the prefix
    //    (covers legacy entries predating by-hash-jobs/ and cleans all versions).
    const byHashPrefix = `subtitles/by-hash/${normalizedHash}/`;
    const listedHash = await this.listObjectVersions(byHashPrefix, { maxKeys: 100 });
    const hashEntries = listedHash.entries.filter((entry) => entry.key.startsWith(byHashPrefix));
    if (hashEntries.length === 0) {
      return listedHash.isTruncated;
    }

    const byKey = new Map<string, typeof hashEntries>();
    for (const entry of hashEntries) {
      let list = byKey.get(entry.key);
      if (!list) {
        list = [];
        byKey.set(entry.key, list);
      }
      list.push(entry);
    }

    let deletedAny = false;
    let processedAll = true;
    const keys = Array.from(byKey.keys());
    const deleteEntrySlice = async (
      byHashKey: string,
      entries: typeof hashEntries,
      hasMoreForKey: boolean,
    ): Promise<boolean> => {
      const dataVersions = entries.filter((entry) => !entry.isDeleteMarker).reverse();
      const nonLatestMarkers = entries.filter((entry) => entry.isDeleteMarker && !entry.isLatest);
      const latestMarker = entries.find((entry) => entry.isDeleteMarker && entry.isLatest);

      for (const entry of dataVersions) {
        if (
          remainingBudget <= 0 ||
          (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) ||
          !await stillUnquarantined()
        ) {
          processedAll = false;
          return true;
        }
        remainingBudget--;
        const job = await this.getJson<SubtitleJob>(byHashKey, entry.versionId);
        if (typeof job?.job_id === "string" && job.job_id.length > 0) {
          const byJobKey = `subtitles/by-job/${encodeSegment(job.job_id)}.json`;
          if (!await this.purgeObjectVersions(byJobKey, deadline, stillUnquarantined)) return true;
        }
        if (!await stillUnquarantined()) return true;
        if (!await this.deleteObjectVersion(byHashKey, entry.versionId, deadline)) return true;
        deletedAny = true;
      }

      for (const entry of nonLatestMarkers) {
        if (
          remainingBudget <= 0 ||
          (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) ||
          !await stillUnquarantined()
        ) {
          processedAll = false;
          return true;
        }
        remainingBudget--;
        if (!await this.deleteObjectVersion(byHashKey, entry.versionId, deadline)) return true;
        deletedAny = true;
      }

      if (latestMarker && !hasMoreForKey) {
        if (
          remainingBudget <= 0 ||
          (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) ||
          !await stillUnquarantined()
        ) {
          processedAll = false;
          return true;
        }
        remainingBudget--;
        if (!await this.deleteObjectVersion(byHashKey, latestMarker.versionId, deadline)) {
          return true;
        }
        deletedAny = true;
      } else if (latestMarker && hasMoreForKey) {
        processedAll = false;
      }
      return false;
    };

    const isBoundaryKey = (
      key: string,
      idx: number,
      sortedKeys: readonly string[],
      page: ListVersionsResult,
    ): boolean =>
      page.isTruncated && (
        page.nextKeyMarker
          ? compareUtf8Keys(key, page.nextKeyMarker) >= 0
          : idx === sortedKeys.length - 1
      );

    for (let ki = 0; ki < keys.length; ki++) {
      const byHashKey = keys[ki];
      const hasMoreForKey = isBoundaryKey(byHashKey, ki, keys, listedHash);
      if (await deleteEntrySlice(byHashKey, byKey.get(byHashKey)!, hasMoreForKey)) {
        return true;
      }
    }

    // If a truncated page contained only a covering latest delete marker, check
    // the continuation page: if the same key continues, delete its underlying
    // versions first while keeping the marker; if a different key follows (or
    // no further entries exist), the marker's history is exhausted so retire it.
    if (!deletedAny && listedHash.isTruncated && listedHash.nextKeyMarker) {
      const nextPage = await this.listObjectVersions(byHashPrefix, {
        maxKeys: 100,
        keyMarker: listedHash.nextKeyMarker,
        versionIdMarker: listedHash.nextVersionIdMarker ?? undefined,
      });
      const nextEntries = nextPage.entries.filter((entry) => entry.key.startsWith(byHashPrefix));
      const lastKey = byKey.has(listedHash.nextKeyMarker)
        ? listedHash.nextKeyMarker
        : keys[keys.length - 1];
      const lastKeyContinues = nextEntries.some((entry) => entry.key === lastKey);
      const lastKeyExhausted = !lastKeyContinues &&
        (!nextPage.isTruncated ||
          nextEntries.some((entry) => compareUtf8Keys(entry.key, lastKey) > 0));
      if (lastKeyExhausted) {
        const marker = byKey.get(lastKey)?.find((entry) => entry.isDeleteMarker && entry.isLatest);
        if (marker) {
          if (
            remainingBudget <= 0 ||
            (deadline !== undefined && Date.now() + this.timeoutMs >= deadline) ||
            !await stillUnquarantined()
          ) {
            return true;
          }
          remainingBudget--;
          if (!await this.deleteObjectVersion(lastKey, marker.versionId, deadline)) return true;
          deletedAny = true;
        }
      }
      const nextByKey = new Map<string, typeof nextEntries>();
      for (const entry of nextEntries) {
        let list = nextByKey.get(entry.key);
        if (!list) {
          list = [];
          nextByKey.set(entry.key, list);
        }
        list.push(entry);
      }
      const nextKeys = Array.from(nextByKey.keys());
      for (let ni = 0; ni < nextKeys.length; ni++) {
        const k = nextKeys[ni];
        const hasMoreForNextKey = isBoundaryKey(k, ni, nextKeys, nextPage);
        if (await deleteEntrySlice(k, nextByKey.get(k)!, hasMoreForNextKey)) return true;
      }
      return true;
    }

    if (!processedAll || listedHash.isTruncated) return true;
    if (deletedAny) {
      const verify = await this.listObjectVersions(byHashPrefix, { maxKeys: 1 });
      if (
        verify.entries.some((entry) => entry.key.startsWith(byHashPrefix)) || verify.isTruncated
      ) {
        return true;
      }
    }
    return false;
  }

  async deleteSubtitleJobs(hash: string): Promise<{ remaining: boolean }> {
    const normalizedHash = hash.toLowerCase();
    if (!HASH.test(normalizedHash)) return { remaining: false };
    const { claim, deadline, exclusive } = await this.acquireWriterClaim(normalizedHash);
    if (!exclusive) {
      await this.releaseWriterClaim(claim);
      return { remaining: true };
    }
    const current = await this.get(normalizedHash);
    if (current !== null || (await this.getQuarantineHolds(normalizedHash)).length > 0) {
      await this.releaseWriterClaim(claim);
      return { remaining: true };
    }
    const remaining = await this.deleteSubtitleJobsStep(normalizedHash, deadline);
    await this.releaseWriterClaim(claim);
    return { remaining };
  }

  private vanishMarkerKey(owner: string, id: PurgeItem["id"]): string {
    return `vanish/${owner.toLowerCase()}/${String(id).padStart(18, "0")}`;
  }

  private vanishCursorKey(owner: string): string {
    return `vanish_cursor/${owner.toLowerCase()}.json`;
  }

  async enqueuePurge(
    hash: string,
    reason: string,
    deleteB2: boolean,
    now: number,
    vanishOwner?: string | null,
    deletionRevision?: number,
    deadline?: number,
  ): Promise<void> {
    const normalizedHash = hash.toLowerCase();
    const normalizedOwner = vanishOwner ? vanishOwner.toLowerCase() : null;
    const id = normalizedOwner && deletionRevision !== undefined
      ? await deletionIntentId(normalizedOwner, normalizedHash, deletionRevision)
      : `${Date.now()}-${crypto.randomUUID()}`;
    const item: PurgeItem = {
      id,
      hash: normalizedHash,
      reason,
      deleteB2,
      attempts: 0,
      nextRetryAt: now,
      createdAt: now,
      vanishOwner: normalizedOwner,
      deletionRevision,
    };
    if (!normalizedOwner) {
      await this.putBytes(this.purgeKey(id), JSON.stringify(item), "application/json", deadline);
      return;
    }
    // Serialize enqueue against abandoned-marker recovery and completion on the
    // same intent ID. Persist the account marker FIRST (carrying the writer
    // lease deadline) and retain the claim on uncertain writes so a failed job
    // write never leaves an undiscoverable job or races a retry of the same ID.
    const { claim, deadline: claimDeadline, exclusive } = await this.acquireClaim(
      `purge_writers/${encodeSegment(String(id))}/`,
    );
    if (!exclusive) {
      await this.releaseWriterClaim(claim);
      throw new Error("purge job locked");
    }
    const writeDeadline = deadline !== undefined
      ? Math.min(deadline, claimDeadline)
      : claimDeadline;
    let retainPurgeClaim = false;
    try {
      if (await this.getText(this.purgeCleanupKey(normalizedOwner, id)) !== null) {
        throw new Error("purge intent already finalized");
      }
      retainPurgeClaim = true;
      await this.putBytes(
        this.vanishMarkerKey(normalizedOwner, id),
        JSON.stringify({ hash: normalizedHash, deadline: writeDeadline }),
        "application/json",
        writeDeadline,
      );
      await this.putBytes(
        this.purgeKey(id),
        JSON.stringify(item),
        "application/json",
        writeDeadline,
      );
      retainPurgeClaim = false;
    } finally {
      if (!retainPurgeClaim) {
        await this.releaseWriterClaim(claim);
      }
    }
  }

  // Advance even when every job on this page is held or in backoff.
  // Global drain and inline account retries have independent scan positions.
  private async purgePage(prefix: string, limit: number): Promise<string[]> {
    const cursorKey = `purge_scan/${prefix}cursor.json`;
    const cursor = await this.getJson<{ after: string }>(cursorKey);
    const maxKeys = Math.max(1, Math.min(limit, 50));
    let page = await this.listObjects(prefix, {
      maxKeys,
      startAfter: cursor?.after,
    });
    if (page.keys.length === 0 && cursor) {
      await this.deleteObject(cursorKey);
      page = await this.listObjects(prefix, { maxKeys });
    }
    const last = page.keys.at(-1);
    if (last && page.isTruncated) {
      await this.putBytes(cursorKey, JSON.stringify({ after: last }));
    } else if (cursor) {
      await this.deleteObject(cursorKey);
    }
    return page.keys;
  }

  async checkpointDuePurgeScan(afterId: PurgeItem["id"]): Promise<void> {
    await this.putBytes(
      "purge_scan/purge/cursor.json",
      JSON.stringify({ after: this.purgeKey(afterId) }),
    );
  }

  async listDuePurges(now: number, limit: number): Promise<PurgeItem[]> {
    const keys = await this.purgePage("purge/", limit);
    const items = await mapWithConcurrency(
      keys,
      Math.min(this.concurrency, 4),
      (key) => this.getJson<PurgeItem>(key),
    );
    return items.filter((p): p is PurgeItem => p !== null && p.nextRetryAt <= now);
  }

  async nextDrainTurn(): Promise<"due" | "finalizations"> {
    const turnKey = "purge_scan/drain_turn.txt";
    const current = (await this.getText(turnKey))?.trim();
    const turn: "due" | "finalizations" = current === "finalizations" ? "finalizations" : "due";
    const next = turn === "due" ? "finalizations" : "due";
    await this.putBytes(turnKey, next, "text/plain");
    return turn;
  }

  async drainPurgeFinalizations(
    limit: number,
    excludeIds?: ReadonlySet<string>,
    maxConcurrency?: number,
  ): Promise<{ completed: number; pending: number; errors: number; attempted: number }> {
    const bounded = Math.max(1, Math.min(limit, 25));
    const prefix = "purge_cleanup/";
    const cursorKey = `purge_scan/${prefix}cursor.json`;
    let cursor = await this.getJson<{ keyMarker: string; versionIdMarker?: string }>(cursorKey);
    const listMax = Math.min(100, Math.max(bounded * 4, 20));
    let listed = await this.listObjectVersions(prefix, {
      maxKeys: listMax,
      keyMarker: cursor?.keyMarker,
      versionIdMarker: cursor?.versionIdMarker,
    });
    if (listed.entries.length === 0 && cursor) {
      await this.deleteObject(cursorKey);
      cursor = null;
      listed = await this.listObjectVersions(prefix, { maxKeys: listMax });
    }
    if (listed.entries.length === 0) {
      return { completed: 0, pending: 0, errors: 0, attempted: 0 };
    }
    const targets = new Map<string, { owner: string; id: PurgeItem["id"] }>();
    let malformed = 0;
    let overflowIndex = -1;
    let lastSelectedKey: string | null = null;
    for (let i = 0; i < listed.entries.length; i++) {
      const entry = listed.entries[i];
      if (targets.has(entry.key)) continue;
      const rest = entry.key.slice(prefix.length);
      const slash = rest.indexOf("/");
      if (slash <= 0 || slash === rest.length - 1) {
        malformed++;
        continue;
      }
      const owner = rest.slice(0, slash).toLowerCase();
      const suffix = rest.slice(slash + 1);
      const id = /^\d+$/.test(suffix) ? Number(suffix) : suffix;
      if (excludeIds?.has(String(id))) continue;
      if (targets.size >= bounded) {
        overflowIndex = i;
        break;
      }
      targets.set(entry.key, { owner, id });
      lastSelectedKey = entry.key;
    }
    // Persist the rolling scan position past attempted markers in UTF-8 storage
    // traversal order before wrapping back to earlier failed work so a
    // persistent failure never starves later accounts.
    if (overflowIndex >= 0 && lastSelectedKey) {
      await this.putBytes(
        cursorKey,
        JSON.stringify({ keyMarker: lastSelectedKey }),
      );
    } else if (listed.isTruncated && listed.nextKeyMarker) {
      await this.putBytes(
        cursorKey,
        JSON.stringify({
          keyMarker: listed.nextKeyMarker,
          ...(listed.nextVersionIdMarker ? { versionIdMarker: listed.nextVersionIdMarker } : {}),
        }),
      );
    } else if (cursor) {
      await this.deleteObject(cursorKey);
    }
    let completed = 0;
    let errors = malformed;
    const hadCursor = cursor !== null;
    let pending = malformed + (overflowIndex >= 0 || listed.isTruncated || hadCursor ? 1 : 0);
    const selected = Array.from(targets.values());
    const workerCap = maxConcurrency === undefined ? 4 : Math.max(1, Math.min(maxConcurrency, 4));
    await mapWithConcurrency(
      selected,
      Math.min(this.concurrency, Math.max(1, Math.min(bounded, workerCap))),
      async ({ owner, id }) => {
        try {
          await this.completePurge(id, owner);
          completed++;
        } catch {
          errors++;
          pending++;
        }
      },
    );
    return { completed, pending, errors, attempted: selected.length };
  }

  async listPendingVanishPurges(owner: string, limit: number): Promise<PurgeItem[]> {
    const normalizedOwner = owner.toLowerCase();
    const prefix = `vanish/${normalizedOwner}/`;
    const keys = await this.purgePage(prefix, limit);
    const items = (await mapWithConcurrency(keys, this.concurrency, async (key) => {
      const suffix = key.slice(prefix.length);
      // Keep numeric IDs and their differing marker/job padding readable.
      const id = /^\d+$/.test(suffix) ? Number(suffix) : suffix;
      const job = await this.getJson<PurgeItem>(this.purgeKey(id));
      if (job === null) {
        // Recover only an abandoned marker whose writer lease has expired and
        // for which no live purge job exists under the shared intent claim.
        await this.recoverAbandonedVanishMarker(id, normalizedOwner).catch(() => {});
        return null;
      }
      return job;
    })).filter((p): p is PurgeItem => p !== null);
    if (items.some((item) => item.vanishOwner !== normalizedOwner)) {
      throw new Error("inconsistent vanish marker");
    }
    return items;
  }

  async drainOwnerIndexCleanup(
    owner: string,
    limit: number,
    versionCursor?: string | null,
  ): Promise<{
    completedUnlinkHashes: string[];
    pendingHashes: string[];
    pendingMalformedKeys: string[];
    nextVersionCursor: string | null;
  }> {
    const normalizedOwner = owner.toLowerCase();
    const bounded = Math.max(1, Math.min(limit, 100));
    const cleanupPrefix = `owner_cleanup/${normalizedOwner}/`;
    const purgeCleanupPrefix = `purge_cleanup/${normalizedOwner}/`;
    const ownersPrefix = `owners/${normalizedOwner}/`;
    let keyMarker: string | undefined;
    let versionIdMarker: string | undefined;
    if (versionCursor !== undefined && versionCursor !== null) {
      if (!versionCursor.startsWith("v:")) {
        throw new Error("invalid cursor");
      }
      const rest = versionCursor.slice(2);
      if (rest.length > 0) {
        const sep = rest.indexOf("|");
        if (sep === -1) throw new Error("invalid cursor");
        try {
          const suffix = decodeURIComponent(rest.slice(0, sep));
          const ver = decodeURIComponent(rest.slice(sep + 1));
          if (UTF8_ENCODER.encode(suffix).length > 1024 || ver.length > 256) {
            throw new Error("invalid cursor");
          }
          keyMarker = ownersPrefix + suffix;
          versionIdMarker = ver || undefined;
        } catch {
          throw new Error("invalid cursor");
        }
      }
    }
    const [cleanupListed, purgeCleanupListed, ownersListed] = await Promise.all([
      this.listObjectVersions(cleanupPrefix, { maxKeys: bounded }),
      this.listObjectVersions(purgeCleanupPrefix, { maxKeys: bounded }),
      this.listObjectVersions(ownersPrefix, {
        maxKeys: bounded,
        keyMarker,
        versionIdMarker,
      }),
    ]);
    const staleByHash = new Map<string, Set<string>>();
    const malformedToPurge = new Set<string>();
    const purgeIdsToFinalize = new Set<PurgeItem["id"]>();
    const addStale = (hash: string, ownerKey: string) => {
      let group = staleByHash.get(hash);
      if (!group) {
        group = new Set<string>();
        staleByHash.set(hash, group);
      }
      group.add(ownerKey);
    };
    for (const entry of cleanupListed.entries) {
      const ownerKey = `owners/${entry.key.slice("owner_cleanup/".length)}`;
      const hash = ownerKey.slice(ownerKey.lastIndexOf("_") + 1).toLowerCase();
      if (!HASH.test(hash)) {
        malformedToPurge.add(entry.key);
        continue;
      }
      addStale(hash, ownerKey);
    }
    for (const entry of purgeCleanupListed.entries) {
      const suffix = entry.key.slice(purgeCleanupPrefix.length);
      const id = /^\d+$/.test(suffix) ? Number(suffix) : suffix;
      purgeIdsToFinalize.add(id);
    }
    const liveCandidates: { hash: string; key: string }[] = [];
    for (const entry of ownersListed.entries) {
      const hash = entry.key.slice(entry.key.lastIndexOf("_") + 1).toLowerCase();
      if (!HASH.test(hash)) {
        malformedToPurge.add(entry.key);
        continue;
      }
      // A delete-marked owner key is invisible to ListObjectsV2 but still retains
      // older versions in versioned B2 buckets.
      if (entry.isDeleteMarker && entry.isLatest) {
        addStale(hash, entry.key);
      } else if (!entry.isDeleteMarker && entry.isLatest) {
        liveCandidates.push({ hash, key: entry.key });
      }
    }
    if (liveCandidates.length > 0) {
      await mapWithConcurrency(liveCandidates, this.concurrency, async ({ hash, key }) => {
        if (staleByHash.get(hash)?.has(key)) return;
        const rec = await this.get(hash);
        const isCanonicalOwner = rec !== null &&
          rec.owners.includes(normalizedOwner) &&
          key === this.ownerKey(normalizedOwner, rec.uploaded, rec.hash);
        if (!isCanonicalOwner) {
          addStale(hash, key);
        }
      });
    }
    const pendingMalformedKeys: string[] = [];
    if (malformedToPurge.size > 0) {
      await mapWithConcurrency(Array.from(malformedToPurge), this.concurrency, async (key) => {
        try {
          if (!await this.purgeObjectVersions(key)) {
            pendingMalformedKeys.push(key);
          }
        } catch {
          pendingMalformedKeys.push(key);
        }
      });
    }
    let pendingPurgeFinalizations = 0;
    if (purgeIdsToFinalize.size > 0) {
      await mapWithConcurrency(Array.from(purgeIdsToFinalize), this.concurrency, async (id) => {
        try {
          await this.completePurge(id, normalizedOwner);
        } catch {
          pendingPurgeFinalizations++;
        }
      });
    }
    let pendingHashes: string[] = [];
    let completedUnlinkHashes: string[] = [];
    if (staleByHash.size > 0) {
      const grouped = new Map<string, string[]>(
        Array.from(staleByHash, ([hash, keys]) => [hash, Array.from(keys)]),
      );
      ({ pendingHashes, completedUnlinkHashes } = await this.cleanupStaleOwnerKeys(
        normalizedOwner,
        grouped,
      ));
    }
    // Never advance past this page while any entry on it failed cleanup.
    let nextVersionCursor: string | null = null;
    if (
      pendingHashes.length > 0 || pendingMalformedKeys.length > 0 ||
      pendingPurgeFinalizations > 0
    ) {
      nextVersionCursor = versionCursor ?? "v:";
    } else if (
      ownersListed.isTruncated && ownersListed.nextKeyMarker?.startsWith(ownersPrefix)
    ) {
      const suffix = ownersListed.nextKeyMarker.slice(ownersPrefix.length);
      const ver = ownersListed.nextVersionIdMarker ?? "";
      nextVersionCursor = `v:${encodeURIComponent(suffix)}|${encodeURIComponent(ver)}`;
    } else if (cleanupListed.isTruncated || purgeCleanupListed.isTruncated) {
      nextVersionCursor = "v:";
    }
    return { completedUnlinkHashes, pendingHashes, pendingMalformedKeys, nextVersionCursor };
  }

  async countPendingVanish(owner: string, options: VanishCountOptions = {}): Promise<number> {
    const {
      failedIds = [],
      failedHash,
      failedHashes,
      failedDeletions,
      observedOwned = 0,
      countedDeletions,
      countedCleanupHashes,
      countedMalformedKeys,
    } = options;
    const normalizedOwner = owner.toLowerCase();
    const prefix = `vanish/${normalizedOwner}/`;
    const cleanupPrefix = `owner_cleanup/${normalizedOwner}/`;
    const purgeCleanupPrefix = `purge_cleanup/${normalizedOwner}/`;
    const ownersPrefix = `owners/${normalizedOwner}/`;
    const excluded = new Set(failedIds.map((id) => this.vanishMarkerKey(owner, id)));
    const excludedPurgeCleanups = new Set(
      failedIds.map((id) => this.purgeCleanupKey(owner, id)),
    );
    const excludedHashes = new Set<string>();
    const alreadyCountedCleanupHashes = new Set<string>();
    if (failedHash) excludedHashes.add(failedHash.toLowerCase());
    if (failedHashes) {
      for (const hash of failedHashes) excludedHashes.add(hash.toLowerCase());
    }
    if (failedDeletions) {
      await Promise.all(Array.from(failedDeletions, async ([hash, revision]) => {
        const id = await deletionIntentId(normalizedOwner, hash, revision);
        excluded.add(this.vanishMarkerKey(owner, id));
        excludedPurgeCleanups.add(this.purgeCleanupKey(owner, id));
      }));
    }
    if (countedCleanupHashes) {
      for (const hash of countedCleanupHashes) {
        const lower = hash.toLowerCase();
        excludedHashes.add(lower);
        alreadyCountedCleanupHashes.add(lower);
      }
    }
    if (countedDeletions) {
      await Promise.all(Array.from(countedDeletions, async ([hash, revision]) => {
        excludedHashes.add(hash.toLowerCase());
        const id = await deletionIntentId(normalizedOwner, hash, revision);
        excluded.add(this.vanishMarkerKey(owner, id));
        excludedPurgeCleanups.add(this.purgeCleanupKey(owner, id));
      }));
    }
    // Read vanish/ markers BEFORE purge_cleanup/ and owner_cleanup/ so a
    // concurrent completion transitioning vanish/ -> purge_cleanup/ (or a
    // concurrent detach) can never slip unseen between the two listings.
    let startAfter: string | undefined;
    let deferredKeys: string[] = [];
    let vanishFound = false;
    for (let page = 0; page <= excluded.size; page++) {
      const listed = await this.listObjects(prefix, { maxKeys: 100, startAfter });
      deferredKeys = listed.keys.filter((key) => !excluded.has(key));
      if (deferredKeys.length || !listed.isTruncated) {
        vanishFound = true;
        break;
      }
      const last = listed.keys.at(-1);
      if (!last || (startAfter && compareUtf8Keys(last, startAfter) <= 0)) break;
      startAfter = last;
    }
    if (!vanishFound) {
      throw new Error("incomplete vanish marker listing");
    }
    const [cleanupListed, purgeCleanupListed, ownersListed] = await Promise.all([
      this.listObjectVersions(cleanupPrefix, { maxKeys: 100 }),
      this.listObjectVersions(purgeCleanupPrefix, { maxKeys: 100 }),
      this.listObjectVersions(ownersPrefix, { maxKeys: 100 }),
    ]);
    const cleanupHashes = new Set<string>();
    const invalidCleanupKeys = new Set<string>();
    const pendingPurgeCleanupKeys = new Set<string>();
    for (const entry of cleanupListed.entries) {
      const hash = entry.key.slice(entry.key.lastIndexOf("_") + 1).toLowerCase();
      if (!HASH.test(hash)) {
        if (!countedMalformedKeys?.has(entry.key)) invalidCleanupKeys.add(entry.key);
      } else if (!excludedHashes.has(hash)) {
        cleanupHashes.add(hash);
      }
    }
    for (const entry of purgeCleanupListed.entries) {
      if (!excludedPurgeCleanups.has(entry.key)) {
        pendingPurgeCleanupKeys.add(entry.key);
      }
    }
    for (const entry of ownersListed.entries) {
      const hash = entry.key.slice(entry.key.lastIndexOf("_") + 1).toLowerCase();
      if (!HASH.test(hash)) {
        if (!countedMalformedKeys?.has(entry.key)) invalidCleanupKeys.add(entry.key);
      } else if (entry.isDeleteMarker && entry.isLatest && !excludedHashes.has(hash)) {
        cleanupHashes.add(hash);
      }
    }
    let deferred = deferredKeys.length;
    if (deferred > 0 && pendingPurgeCleanupKeys.size > 0) {
      for (const key of deferredKeys) {
        const suffix = key.slice(prefix.length);
        pendingPurgeCleanupKeys.delete(`${purgeCleanupPrefix}${suffix}`);
      }
    }
    if (deferred > 0 && (cleanupHashes.size > 0 || alreadyCountedCleanupHashes.size > 0)) {
      // Do not double-count a pending owner-index cleanup whose hash is
      // already represented by an active vanish purge marker (or vice versa).
      const jobs = await mapWithConcurrency(deferredKeys, this.concurrency, (key) => {
        const suffix = key.slice(prefix.length);
        const id = /^\d+$/.test(suffix) ? Number(suffix) : suffix;
        return this.getJson<PurgeItem>(this.purgeKey(id));
      });
      let overlapWithObserved = 0;
      for (const job of jobs) {
        if (!job) continue;
        const jobHash = job.hash.toLowerCase();
        cleanupHashes.delete(jobHash);
        if (alreadyCountedCleanupHashes.has(jobHash)) overlapWithObserved++;
      }
      deferred = Math.max(0, deferred - overlapWithObserved);
    }
    const pendingCleanup = cleanupHashes.size + invalidCleanupKeys.size +
      pendingPurgeCleanupKeys.size +
      (cleanupListed.isTruncated || purgeCleanupListed.isTruncated ? 1 : 0);
    return observedOwned + pendingCleanup + deferred;
  }

  async ownerGeneration(owner: string): Promise<string | null> {
    const generation = await this.getText(`owner_generation/${owner.toLowerCase()}`);
    const prefix = `owner_writes/${owner.toLowerCase()}/`;
    const active = await this.listObjects(prefix, {
      startAfter: `${prefix}${Date.now()}_~`,
      maxKeys: 1,
    });
    return active.keys.length ? null : generation ?? "initial";
  }

  async acquireVanishLease(owner: string, _now: number): Promise<VanishLease | null> {
    const normalizedOwner = owner.toLowerCase();
    const { claim, deadline, exclusive } = await this.acquireClaim(
      `vanish_cursor_writers/${normalizedOwner}/`,
    );
    if (!exclusive) {
      await this.releaseWriterClaim(claim);
      return null;
    }
    return { token: claim, expiresAt: deadline };
  }

  async releaseVanishLease(
    _owner: string,
    lease: VanishLease,
    _clearRow: boolean,
  ): Promise<void> {
    if (!lease.retain) {
      await this.releaseWriterClaim(lease.token);
    }
  }

  async getVanishCursor(owner: string): Promise<string | null> {
    const doc = await this.getJson<{ cursor?: string; version_cursor?: string }>(
      this.vanishCursorKey(owner),
    );
    return doc && typeof doc.cursor === "string" && doc.cursor.length > 0 ? doc.cursor : null;
  }

  private async hasRemainingAccountWork(normalizedOwner: string): Promise<boolean> {
    const [ownersVer, vanish, ownerCleanup, purgeCleanup] = await Promise.all([
      this.listObjectVersions(`owners/${normalizedOwner}/`, { maxKeys: 1 }),
      this.listObjects(`vanish/${normalizedOwner}/`, { maxKeys: 1 }),
      this.listObjects(`owner_cleanup/${normalizedOwner}/`, { maxKeys: 1 }),
      this.listObjects(`purge_cleanup/${normalizedOwner}/`, { maxKeys: 1 }),
    ]);
    return ownersVer.entries.length > 0 || vanish.keys.length > 0 ||
      ownerCleanup.keys.length > 0 || purgeCleanup.keys.length > 0;
  }

  /**
   * Serialize checkpoint updates and terminal cursor cleanup per account under
   * an exclusive vanish_cursor_writers/<owner>/ claim so an overlapping older
   * request cannot recreate vanish_cursor/<owner>.json after a newer request
   * certifies terminal completion.
   */
  private async updateVanishCursor(
    owner: string,
    patch: { cursor?: string | null; versionCursor?: string | null },
    now: number,
    lease?: VanishLease,
  ): Promise<void> {
    const normalizedOwner = owner.toLowerCase();
    const key = this.vanishCursorKey(normalizedOwner);
    const clearing = patch.cursor === null || patch.versionCursor === null;
    let ownedClaim: string | null = null;
    let deadline: number;
    if (lease) {
      if (Date.now() + this.timeoutMs >= lease.expiresAt) {
        throw new Error("vanish cursor lease expired");
      }
      deadline = lease.expiresAt;
    } else {
      const acquired = await this.acquireClaim(`vanish_cursor_writers/${normalizedOwner}/`);
      if (!acquired.exclusive) {
        await this.releaseWriterClaim(acquired.claim);
        if (clearing) {
          // Terminal completion or cursor clear must fail closed while another
          // request holds the cursor write claim so an in-flight checkpoint PUT
          // cannot land after HTTP 200.
          throw new Error("vanish cursor locked");
        }
        // Best-effort intermediate checkpoint write yields to the active writer.
        return;
      }
      ownedClaim = acquired.claim;
      deadline = acquired.deadline;
    }
    let retainLease = false;
    try {
      const existing = await this.getJson<{ cursor?: string; version_cursor?: string }>(key);
      const nextCursor = patch.cursor !== undefined
        ? patch.cursor
        : (existing && typeof existing.cursor === "string" && existing.cursor.length > 0
          ? existing.cursor
          : null);
      const nextVersionCursor = patch.versionCursor !== undefined
        ? patch.versionCursor
        : (existing && typeof existing.version_cursor === "string" &&
            existing.version_cursor.length > 0
          ? existing.version_cursor
          : null);
      if (nextCursor === null && nextVersionCursor === null) {
        if (!await this.purgeObjectVersions(key, deadline)) {
          throw new Error("incomplete vanish cursor version cleanup");
        }
        // Also clear the global purge_cleanup scan cursor if its current keyMarker
        // references this vanished account so terminal 200 retains no current pubkey link.
        const globalCleanupCursorKey = "purge_scan/purge_cleanup/cursor.json";
        const globalCursor = await this.getJson<{ keyMarker?: string }>(globalCleanupCursorKey);
        if (
          typeof globalCursor?.keyMarker === "string" &&
          globalCursor.keyMarker.startsWith(`purge_cleanup/${normalizedOwner}/`)
        ) {
          if (!await this.purgeObjectVersions(globalCleanupCursorKey, deadline)) {
            throw new Error("incomplete global finalization cursor cleanup");
          }
        }
        return;
      }
      // Never recreate a primary cursor after a competing request already
      // cleared every owner, purge, and cleanup record for this account.
      const isKvOverlayCursor = nextCursor !== null && nextCursor.includes("kv:");
      if (!lease && !isKvOverlayCursor && !await this.hasRemainingAccountWork(normalizedOwner)) {
        if (!await this.purgeObjectVersions(key, deadline)) {
          throw new Error("incomplete vanish cursor version cleanup");
        }
        return;
      }
      // Retain the claim if the PUT has an uncertain outcome so a competing
      // completion cannot certify 200 while a delayed PUT is still in flight.
      retainLease = true;
      if (lease) lease.retain = true;
      await this.putBytes(
        key,
        JSON.stringify({
          ...(nextCursor !== null ? { cursor: nextCursor } : {}),
          ...(nextVersionCursor !== null ? { version_cursor: nextVersionCursor } : {}),
          updated_at: now,
        }),
        "application/json",
        deadline,
      );
      retainLease = false;
      if (lease) lease.retain = false;
    } finally {
      if (ownedClaim && !retainLease) {
        await this.releaseWriterClaim(ownedClaim);
      }
    }
  }

  async setVanishCursor(
    owner: string,
    cursor: string | null,
    now: number,
    lease?: VanishLease,
  ): Promise<void> {
    await this.updateVanishCursor(owner, { cursor }, now, lease);
  }

  async getVanishVersionCursor(owner: string): Promise<string | null> {
    const doc = await this.getJson<{ cursor?: string; version_cursor?: string }>(
      this.vanishCursorKey(owner),
    );
    return doc && typeof doc.version_cursor === "string" && doc.version_cursor.length > 0
      ? doc.version_cursor
      : null;
  }

  async setVanishVersionCursor(
    owner: string,
    cursor: string | null,
    now: number,
    lease?: VanishLease,
  ): Promise<void> {
    await this.updateVanishCursor(owner, { versionCursor: cursor }, now, lease);
  }

  private async hasActiveVanishMarkerLease(markerKey: string): Promise<boolean> {
    const raw = await this.getText(markerKey);
    if (!raw) return false;
    try {
      const parsed = JSON.parse(raw) as { deadline?: unknown };
      return typeof parsed.deadline === "number" && Date.now() <= parsed.deadline;
    } catch {
      return false;
    }
  }

  /**
   * Clean up an abandoned account vanish marker left when an earlier enqueue
   * failed after writing the marker and before writing the purge job. Unlike
   * completePurge(), this path never writes a purge_cleanup/ finalization
   * marker and stops immediately if a live purge job or active writer lease is
   * observed under the exclusive purge_writers/<id>/ claim.
   */
  private async recoverAbandonedVanishMarker(
    id: PurgeItem["id"],
    vanishOwner: string,
  ): Promise<void> {
    const owner = vanishOwner.toLowerCase();
    const key = this.purgeKey(id);
    const markerKey = this.vanishMarkerKey(owner, id);
    const { claim, deadline, exclusive } = await this.acquireClaim(
      `purge_writers/${encodeSegment(String(id))}/`,
    );
    if (!exclusive) {
      await this.releaseWriterClaim(claim);
      return;
    }
    try {
      // Never touch a live job (for example, a same-revision retry that landed
      // after the caller's initial unlocked read observed null).
      if (await this.getJson<PurgeItem>(key) !== null) return;
      if (await this.hasActiveVanishMarkerLease(markerKey)) return;
      // Purge any non-current versions of the job key first while the marker
      // stays discoverable, then remove the abandoned marker itself without
      // writing a purge_cleanup/ completion marker.
      if (!await this.purgeObjectVersions(key, deadline)) return;
      await this.purgeObjectVersions(markerKey, deadline);
    } finally {
      await this.releaseWriterClaim(claim);
    }
  }

  async completePurge(id: PurgeItem["id"], vanishOwner?: string | null): Promise<void> {
    const key = this.purgeKey(id);
    const { claim, deadline, exclusive } = await this.acquireClaim(
      `purge_writers/${encodeSegment(String(id))}/`,
    );
    if (!exclusive) {
      await this.releaseWriterClaim(claim);
      throw new Error("purge job locked");
    }
    let retainLease = false;
    try {
      const existing = await this.getJson<PurgeItem>(key);
      const owner = existing?.vanishOwner ?? (vanishOwner ? vanishOwner.toLowerCase() : null);
      if (existing === null && owner) {
        // Re-check all three namespaces under the exclusive claim so a stale
        // cleanup sweep for an already-finalized job is a pure no-op and never
        // writes a fresh purge_cleanup/ marker.
        const markerKey = this.vanishMarkerKey(owner, id);
        const cleanupKey = this.purgeCleanupKey(owner, id);
        // Check each namespace sequentially so each finalization worker keeps
        // transport fan-out strictly to one storage fetch at a time.
        const jobVers = await this.listObjectVersions(key, { maxKeys: 1 });
        const markerVers = await this.listObjectVersions(markerKey, { maxKeys: 1 });
        const cleanupVers = await this.listObjectVersions(cleanupKey, { maxKeys: 1 });
        const hasJobVer = jobVers.entries.some((e) => e.key === key);
        const hasMarkerVer = markerVers.entries.some((e) => e.key === markerKey);
        const hasCleanupVer = cleanupVers.entries.some((e) => e.key === cleanupKey);
        if (!hasJobVer && !hasMarkerVer && !hasCleanupVer) {
          return;
        }
        if (hasMarkerVer && await this.hasActiveVanishMarkerLease(markerKey)) {
          throw new Error("vanish marker writer active");
        }
        // Only residual versions/markers remain; purge them directly without
        // issuing another purge_cleanup/ marker PUT.
        if (hasMarkerVer && !await this.purgeObjectVersions(markerKey, deadline)) {
          throw new Error("incomplete vanish marker version cleanup");
        }
        if (hasJobVer && !await this.purgeObjectVersions(key, deadline)) {
          throw new Error("incomplete purge job version cleanup");
        }
        if (hasCleanupVer && !await this.purgeObjectVersions(cleanupKey, deadline)) {
          throw new Error("incomplete purge cleanup marker removal");
        }
        return;
      }
      if (owner) {
        // Live job is being completed: persist an account-discoverable
        // completion marker before removing the vanish marker so a subsequent
        // purge-job deletion failure cannot let vanish certify completion while
        // job metadata still exists. Retain the claim on an uncertain PUT so a
        // retry cannot certify 200 while a delayed marker PUT is still in flight.
        retainLease = true;
        await this.putBytes(
          this.purgeCleanupKey(owner, id),
          "",
          "application/octet-stream",
          deadline,
        );
        retainLease = false;
        if (!await this.purgeObjectVersions(this.vanishMarkerKey(owner, id), deadline)) {
          throw new Error("incomplete vanish marker version cleanup");
        }
      }
      if (!await this.purgeObjectVersions(key, deadline)) {
        throw new Error("incomplete purge job version cleanup");
      }
      if (owner) {
        if (!await this.purgeObjectVersions(this.purgeCleanupKey(owner, id), deadline)) {
          throw new Error("incomplete purge cleanup marker removal");
        }
      }
    } finally {
      if (!retainLease) {
        await this.releaseWriterClaim(claim);
      }
    }
  }

  async deferPurge(id: PurgeItem["id"], attempts: number, nextRetryAt: number): Promise<void> {
    const key = this.purgeKey(id);
    const { claim, deadline, exclusive } = await this.acquireClaim(
      `purge_writers/${encodeSegment(String(id))}/`,
    );
    if (!exclusive) {
      await this.releaseWriterClaim(claim);
      return;
    }
    let retainLease = false;
    try {
      const existing = await this.getJson<PurgeItem>(key);
      if (!existing) return;
      if (existing.vanishOwner) {
        if (await this.getText(this.purgeCleanupKey(existing.vanishOwner, id)) !== null) return;
        if (await this.getText(this.vanishMarkerKey(existing.vanishOwner, id)) === null) return;
      }
      // Retain the claim if the retry PUT has an uncertain outcome (e.g.
      // timeout) so another worker cannot complete the job while a late PUT
      // is still in flight and could resurrect it.
      retainLease = true;
      await this.putBytes(
        key,
        JSON.stringify({ ...existing, attempts, nextRetryAt }),
        "application/json",
        deadline,
      );
      retainLease = false;
    } finally {
      if (!retainLease) {
        await this.releaseWriterClaim(claim);
      }
    }
  }
}
