// Shared types and interfaces for the native Bunny Blossom edge runtime.
// Matches blossom-core/src/types.rs wire formats and access control semantics.

export type BlobStatus =
  | "active"
  | "restricted"
  | "pending"
  | "banned"
  | "deleted"
  | "age_restricted";

export type TranscodeStatus = "pending" | "processing" | "complete" | "failed";
export type TranscriptStatus = "pending" | "processing" | "complete" | "failed";

export type BlobAccess = "allowed" | "not_found" | "age_gated";

export type QuarantineAction = "hold" | "release";

export interface QuarantineHoldEntry {
  hold_id: string;
  version: number;
  active: boolean;
}

export const MAX_QUARANTINE_HOLDS = 128;
export const HOLD_VERSION_CONFLICT =
  "A quarantine hold version cannot represent conflicting actions";
export const HOLD_CAPACITY_EXCEEDED =
  "The quarantine hold record already contains 128 distinct hold IDs";

const QUARANTINE_HOLD_ID_RE = /^[a-zA-Z0-9:_-]{1,128}$/;

export class QuarantineConflictError extends Error {}

export function validateQuarantineHoldId(id: string): void {
  if (!QUARANTINE_HOLD_ID_RE.test(id)) {
    throw new Error(
      "hold_id must contain 1–128 ASCII letters, digits, colons, underscores or hyphens",
    );
  }
}

export function validateQuarantineVersion(version: number): void {
  if (typeof version !== "number" || !Number.isSafeInteger(version) || version < 1) {
    throw new Error("version must be a positive JavaScript-safe integer");
  }
}

export interface ArchiveStorage {
  bucket: string;
  file_id: string;
}

export interface ModerationResult {
  checked_at: string;
  is_safe: boolean;
  scores?: {
    adult: string;
    violence: string;
    racy: string;
  };
}

export const READ_ORIGIN_TOKEN_HEADER = "x-blossom-read-origin-token";
export const VERIFIED_B2_VERSION_HEADER = "x-blossom-verified-b2-version";
export const VERIFIED_GCS_GENERATION_HEADER = "x-blossom-verified-gcs-generation";

export function isValidB2VersionId(value: unknown): value is string {
  return typeof value === "string" &&
    value.length > 0 &&
    value.length <= 1024 &&
    value !== "null" &&
    /^[\x21-\x7E]+$/.test(value);
}

export function isValidGcsGeneration(value: unknown): value is string {
  if (typeof value !== "string" || !/^[1-9][0-9]{0,19}$/.test(value)) return false;
  try {
    const parsed = BigInt(value);
    return parsed > 0n && parsed <= 18_446_744_073_709_551_615n;
  } catch {
    return false;
  }
}

export interface BlobRecord {
  revision: number;
  hash: string;
  size: number;
  type: string;
  uploaded: number;
  owners: string[];
  status: BlobStatus;
  ageRestricted: boolean;
  held: boolean;
  gate: string | null;
  cleanupPending: boolean;
  /** Set on Fastly by the owner. Such a row stays `restricted`, see `ownerOnlyStatus`. */
  ownerPrivate?: boolean;
  /** Verified immutable B2 object version captured when Blossom verified and wrote this original. */
  verifiedB2Version?: string;
  thumbnail?: string;
  dim?: string;
  c2paManifestId?: string;
  moderation?: ModerationResult;
  archiveStorage?: ArchiveStorage;
  videoEncodingAllowed?: boolean;
  transcodeStatus?: TranscodeStatus;
  transcodeGeneration?: number;
  transcodeErrorCode?: string;
  transcodeErrorMessage?: string;
  transcodeLastAttemptAt?: string;
  transcodeAttemptCount?: number;
  transcodeTerminal?: boolean;
  transcriptStatus?: TranscriptStatus;
  transcriptGeneration?: number;
  transcriptErrorCode?: string;
  transcriptErrorMessage?: string;
  transcriptLastAttemptAt?: string;
  transcriptAttemptCount?: number;
  transcriptTerminal?: boolean;
  deleteReason?: string;
  deletedAt?: number;
  ownerDeleted?: boolean;
  /** Revision that detached the last owner, preserved through holds and moderation. */
  deletionRevision?: number;
}

export interface BlobDescriptor {
  url: string;
  sha256: string;
  size: number;
  type?: string;
  uploaded?: number;
  thumbnail?: string;
  hls?: string;
  dim?: string;
  vtt?: string;
}

export interface SubtitleJob {
  job_id: string;
  video_sha256: string;
  lang: string;
  status: "queued" | "processing" | "ready" | "failed";
  vtt_key?: string | null;
  error?: string | null;
  created_at: number;
  updated_at: number;
}

export interface PurgeItem {
  id: number | string;
  hash: string;
  reason: string;
  deleteB2: boolean;
  attempts: number;
  nextRetryAt: number;
  createdAt: number;
  vanishOwner?: string | null;
  /** B2 publishes the job before this revision. SQL publishes atomically. */
  deletionRevision?: number;
}

export interface ListPage {
  malformedHashExceptions?: number;
  pendingIndexCleanupHashes?: string[];
  pendingMalformedKeys?: string[];
  completedUnlinkHashes?: string[];
  items: BlobRecord[];
  nextCursor: string | null;
}

export interface GlobalStats {
  total_blobs: number;
  total_bytes: number;
  by_status: Record<string, number>;
  cleanup_pending: number;
}

export interface UserSummary {
  pubkey: string;
  blob_count: number;
  latest_uploaded: number;
}

export interface ListOptions {
  /** Include owner-only `restricted` rows (only for authenticated owner / admin / vanish). */
  includeRestricted?: boolean;
  /** Include quarantined rows for admin and vanish, never for public or owner listings. */
  includeQuarantined?: boolean;
  /** Include every owned row (banned, held, gated, legal-hold soft-deleted) for vanish accounting. */
  includeAllOwned?: boolean;
}

export interface CasOptions {
  /** Request-local token shared only by the reservation and publication CAS. */
  publication?: { gate: string };
  requireUnquarantined?: boolean;
  purge?: Pick<PurgeItem, "reason" | "deleteB2" | "createdAt" | "vanishOwner">;
  /** Invoked immediately after canonical metadata commits, before secondary index cleanup. */
  onCommitted?: () => void;
  /** Invoked when a committed CAS had to defer secondary owner-index cleanup. */
  onOwnerIndexDeferred?: () => void;
  /** Retire subtitle jobs for this hash atomically with cleanup completion. */
  retireSubtitles?: boolean;
}

export interface VanishCountOptions {
  /** When provided, include ownership and preserve this observed lower bound. */
  observedOwned?: number;
  failedIds?: PurgeItem["id"][];
  failedHash?: string;
  failedHashes?: ReadonlySet<string>;
  failedDeletions?: ReadonlyMap<string, number>;
  countedDeletions?: ReadonlyMap<string, number>;
  countedCleanupHashes?: ReadonlySet<string>;
  countedMalformedKeys?: ReadonlySet<string>;
}

export interface VanishLease {
  token: string;
  expiresAt: number;
  retain?: boolean;
}

export interface Catalog {
  readonly vanishImportVerified?: boolean;
  get(hash: string, options?: { backfill?: boolean }): Promise<BlobRecord | null>;
  cas(
    hash: string,
    expectedRevision: number | null,
    value: BlobRecord,
    options?: CasOptions,
  ): Promise<boolean>;
  list(
    owner: string,
    limit: number,
    cursor?: string | null,
    options?: ListOptions,
  ): Promise<ListPage>;
  recent(limit: number): Promise<BlobRecord[]>;
  recentPage?(
    limit: number,
    cursor?: string | null,
  ): Promise<{ items: BlobRecord[]; nextCursor: string | null }>;
  stats(): Promise<GlobalStats>;
  users(limit: number): Promise<UserSummary[]>;
  getQuarantineHolds(hash: string): Promise<string[]>;
  getQuarantineHoldEntries?(hash: string): Promise<QuarantineHoldEntry[]>;
  applyQuarantineAction?(
    hash: string,
    holdId: string,
    version: number,
    action: QuarantineAction,
    now: number,
    options?: { enqueuePurge?: boolean; reservedHoldIds?: readonly string[] },
  ): Promise<QuarantineHoldEntry[]>;
  addQuarantineHold(hash: string, holdId: string, now: number): Promise<void>;
  removeQuarantineHold(hash: string, holdId: string): Promise<void>;
  getSubtitleJob(jobId: string): Promise<SubtitleJob | null>;
  getSubtitleByHash(hash: string, lang?: string): Promise<SubtitleJob | null>;
  upsertSubtitleJob(
    job: SubtitleJob,
    options?: { expectedRevision?: number; requireUnquarantined?: boolean },
  ): Promise<boolean>;
  deleteSubtitleJobs?(hash: string): Promise<{ remaining: boolean }>;
  enqueuePurge(
    hash: string,
    reason: string,
    deleteB2: boolean,
    now: number,
    vanishOwner?: string | null,
  ): Promise<void>;
  listDuePurges(now: number, limit: number): Promise<PurgeItem[]>;
  listPendingVanishPurges?(owner: string, limit: number): Promise<PurgeItem[]>;
  drainOwnerIndexCleanup?(
    owner: string,
    limit: number,
    versionCursor?: string | null,
  ): Promise<{
    completedUnlinkHashes: string[];
    pendingHashes: string[];
    pendingMalformedKeys: string[];
    nextVersionCursor: string | null;
  }>;
  countPendingVanish?(owner: string, options?: VanishCountOptions): Promise<number>;
  /** Object indexes can contain empty pages before a newly added owner key. */
  ownerGeneration?(owner: string): Promise<string | null>;
  acquireVanishLease?(owner: string, now: number): Promise<VanishLease | null>;
  releaseVanishLease?(owner: string, lease: VanishLease, clearRow: boolean): Promise<void>;
  getVanishCursor?(owner: string): Promise<string | null>;
  setVanishCursor?(
    owner: string,
    cursor: string | null,
    now: number,
    lease?: VanishLease,
  ): Promise<void>;
  getVanishVersionCursor?(owner: string): Promise<string | null>;
  setVanishVersionCursor?(
    owner: string,
    cursor: string | null,
    now: number,
    lease?: VanishLease,
  ): Promise<void>;
  completePurge(id: PurgeItem["id"]): Promise<void>;
  deferPurge(id: PurgeItem["id"], attempts: number, nextRetryAt: number): Promise<void>;
  /** Discover and retry residual purge finalization markers left after partial completion. */
  drainPurgeFinalizations?(
    limit: number,
    excludeIds?: ReadonlySet<string>,
    maxConcurrency?: number,
  ): Promise<{ completed: number; pending: number; errors: number; attempted: number }>;
  /** Durable cross-instance turn selector when global drain has a single-item budget. */
  nextDrainTurn?(): Promise<"due" | "finalizations">;
  /** Checkpoint the due-purge scan after the last attempted job when overflow is deferred. */
  checkpointDuePurgeScan?(afterId: PurgeItem["id"]): Promise<void>;
}

/** The storage service explicitly refused the write. Timeouts are not rejections. */
export class StorageWriteRejected extends Error {}

export interface PinnedReadOptions {
  expectedSize: number;
  b2Version?: string;
  gcsGeneration?: string;
}

export interface PinnedReadResult {
  response: Response;
  provider: "b2" | "gcs";
  version: string;
}

export interface Blobs {
  /** A configured media store is outside deletePrefix's erasure scope. */
  readonly hasUncoveredStorage?: boolean;
  read(key: string, request: Request, options?: { expectedSize?: number }): Promise<Response>;
  /**
   * Read a verified immutable storage version directly (streaming the requested
   * byte range without full-object buffering). Returns `null` only when no
   * requested pinned version exists in configured storage; integrity or framing
   * mismatches return a 502 response instead of falling back.
   */
  readPinned?(
    key: string,
    request: Request,
    options: PinnedReadOptions,
  ): Promise<PinnedReadResult | null>;
  write(key: string, body: Uint8Array<ArrayBuffer>, type: string): Promise<string | void>;
  deletePrefix?(
    prefix: string,
    stillDeletable?: () => Promise<boolean>,
  ): Promise<{ deleted: number; remaining: boolean }>;
}

export interface CdnPurger {
  purgeHash(hash: string): Promise<void>;
}

export interface UpstreamServices {
  uploadServiceUrl?: string;
  transcoderUrl?: string;
  hetznerTranscodeAdmissionUrl?: string;
  hetznerTranscodeAdmissionEnabled?: boolean;
  moderationApiUrl?: string;
  moderationApiToken?: string;
  fallbackCdnHosts?: string[];
  fetcher?: typeof fetch;
}

export interface AuthSecrets {
  adminToken?: string;
  webhookSecret?: string;
  transcoderWebhookSecret?: string;
  archiveImportToken?: string;
  purgeDrainToken?: string;
  thumbnailServiceToken?: string;
  mediaStatusReadToken?: string;
  readOriginToken?: string;
  transcodeAdmissionSecret?: string;
}

export interface CacheConfig {
  /** Enable public CDN caching on unrestricted Active media responses. */
  publicMediaCaching?: boolean;
  /** Also cache unauthenticated, unquarantined Pending media at the CDN edge (parity with src/main.rs). */
  cachePendingPublic?: boolean;
  /** Browser max-age in seconds for public immutable media (default 300). */
  browserMaxAgeSecs?: number;
  /** CDN edge s-maxage in seconds for public media (default 86400). */
  edgeMaxAgeSecs?: number;
}

export interface Config {
  origin: string;
  /** Additional exact HTTPS hostnames accepted by this deployment (staging/legacy aliases). */
  allowedHosts?: string[];
  catalog: Catalog;
  blobs: Blobs;
  purger?: CdnPurger;
  upstreams?: UpstreamServices;
  secrets?: AuthSecrets;
  cache?: CacheConfig;
  now?: () => number;
  writesEnabled?: boolean;
  /** Optional fixture guard for isolated staging tests. Omit in production. */
  fixture?: { hash: string; owners: string[] };
  maxDirectUploadBytes?: number;
  maxUploadBytes?: number;
  /** Optional Bunny playback hostname returned by /api/bunny-playback/<parent>. */
  bunnyDeliveryHost?: string;
  /** Version banner returned by GET /version. */
  versionBanner?: string;
  /** Whether a read-through Fastly KV metadata overlay is enabled. */
  fastlyKvFallback?: boolean;
}

/**
 * Normalize legacy TitleCase status strings from earlier spike records into canonical lowercase.
 */
export function normalizeStatus(raw: string): BlobStatus {
  switch (raw.toLowerCase()) {
    case "active":
      return "active";
    case "restricted":
      return "restricted";
    case "pending":
      return "pending";
    case "banned":
      return "banned";
    case "deleted":
      return "deleted";
    case "age_restricted":
    case "agerestricted":
      return "age_restricted";
    default:
      throw new Error(`invalid blob status: ${raw}`);
  }
}

/**
 * Map media its owner made private to the owner-only `restricted` state, matching
 * blossom-core BlobMetadata::serving_status. A moderation decision never publishes it.
 */
export function ownerOnlyStatus(status: BlobStatus, ownerPrivate: boolean): BlobStatus {
  return ownerPrivate && status !== "banned" && status !== "deleted" ? "restricted" : status;
}

/**
 * Evaluate viewer access matching blossom-core BlobMetadata::access_for.
 */
export function evaluateAccess(
  record: BlobRecord,
  quarantineHolds: string[],
  viewerPubkey: string | null,
  isAdmin: boolean,
): BlobAccess {
  if (isAdmin) return "allowed";
  if (record.held || record.gate || quarantineHolds.length > 0) return "not_found";
  const isOwner = viewerPubkey !== null &&
    record.owners.some((owner) => owner.toLowerCase() === viewerPubkey.toLowerCase());

  if (record.status === "banned" || record.status === "deleted") {
    return "not_found";
  }
  if (record.status === "restricted") {
    return isOwner ? "allowed" : "not_found";
  }
  if (record.status === "age_restricted" || record.ageRestricted) {
    return viewerPubkey !== null ? "allowed" : "age_gated";
  }
  return "allowed";
}

const ORIGINAL_EXTENSIONS: ReadonlyMap<string, string> = new Map([
  ["video/mp4", "mp4"],
  ["video/quicktime", "mov"],
  ["video/webm", "webm"],
  ["audio/mpeg", "mp3"],
  ["audio/mp4", "m4a"],
  ["audio/wav", "wav"],
  ["audio/ogg", "ogg"],
  ["image/jpeg", "jpeg"],
  ["image/png", "png"],
  ["image/webp", "webp"],
  ["image/gif", "gif"],
  ["application/pdf", "pdf"],
]);

export function buildDescriptor(record: BlobRecord, origin: string): BlobDescriptor {
  const mime = record.type.split(";", 1)[0].trim().toLowerCase();
  const extension = ORIGINAL_EXTENSIONS.get(mime) ?? "bin";
  const desc: BlobDescriptor = {
    url: `${origin}/${record.hash}.${extension}`,
    sha256: record.hash,
    size: record.size,
    type: record.type,
    uploaded: record.uploaded,
  };
  if (record.thumbnail) {
    desc.thumbnail = record.thumbnail.startsWith("http")
      ? record.thumbnail
      : `${origin}/${record.thumbnail.replace(/^\/+/, "")}`;
  }
  if (record.transcodeStatus === "complete") {
    desc.hls = `${origin}/${record.hash}/hls/master.m3u8`;
  }
  if (record.dim) {
    desc.dim = record.dim;
  }
  if (record.transcriptStatus === "complete") {
    desc.vtt = `${origin}/${record.hash}.vtt`;
  }
  return desc;
}
