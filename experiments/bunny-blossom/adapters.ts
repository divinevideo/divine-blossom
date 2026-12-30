// Production-capable storage, SQL catalog, B2 erasure, and Bunny CDN purge adapters.
// Uses standard Web APIs + @libsql/client/web + aws4fetch so it runs natively on Bunny Edge Scripting.

import { createClient } from "@libsql/client/web";
import { AwsClient } from "aws4fetch";
import { fetchTransfer } from "./transfer.ts";
import {
  type BlobRecord,
  type Blobs,
  type CasOptions,
  type Catalog,
  type CdnPurger,
  type GlobalStats,
  HOLD_CAPACITY_EXCEEDED,
  HOLD_VERSION_CONFLICT,
  isValidB2VersionId,
  isValidGcsGeneration,
  type ListOptions,
  type ListPage,
  MAX_QUARANTINE_HOLDS,
  normalizeStatus,
  ownerOnlyStatus,
  type PinnedReadOptions,
  type PinnedReadResult,
  type PurgeItem,
  type QuarantineAction,
  QuarantineConflictError,
  type QuarantineHoldEntry,
  StorageWriteRejected,
  type SubtitleJob,
  type UserSummary,
  validateQuarantineHoldId,
  validateQuarantineVersion,
  type VanishCountOptions,
  type VanishLease,
} from "./types.ts";

const HASH = /^[0-9a-f]{64}$/;
const CANONICAL_KEY_RE =
  /^[0-9a-f]{64}(?:\/(?:720p\.mp4|480p\.mp4|1080p\.mp4|360p\.mp4|audio|audio\/analysis\.json|thumbnail|sound-analysis\.json|vtt\/(?:main|[a-z]{2}(?:-[a-z0-9]{2,8})?)\.vtt|hls\/(?:master\.m3u8|stream_(?:1080|720|480|360)p\.(?:m3u8|ts|mp4)|segment_\d+\.ts))|\.(?:vtt|[a-z]{2}(?:-[a-z0-9]{2,8})?\.vtt|audio\.m4a|jpg|jpeg|png|webp|mp4|webm|mov))?$/;

const SAFE_READ_HEADERS = [
  "content-type",
  "content-length",
  "content-range",
  "accept-ranges",
  "etag",
  "last-modified",
];

/**
 * Clamp oversized single byte Range requests against a known non-zero blob size
 * (parity with blossom-core::canary::normalize_cached_media_range):
 * - Closed range with `start < size && end >= size` (e.g. Bunny 5 MiB cache slice
 *   `bytes=0-5242879` against a smaller classic Vine) clamps `end` to `size - 1`.
 * - Suffix range with `suffix > size` (`bytes=-9999999`) clamps to `bytes=0-(size - 1)`.
 * Open-ended, in-bounds, `start >= size`, unknown/zero size, multi-range, and malformed
 * ranges are preserved untouched.
 */
export function normalizeCachedMediaRange(
  range: string | null,
  expectedSize?: number,
): string | null {
  if (!range) return null;
  if (typeof expectedSize !== "number" || !Number.isInteger(expectedSize) || expectedSize <= 0) {
    return range;
  }
  const trimmed = range.trim();
  if (!trimmed.toLowerCase().startsWith("bytes=") || trimmed.includes(",")) {
    return range;
  }
  const spec = trimmed.slice(6).trim();
  const dash = spec.indexOf("-");
  if (dash === -1 || spec.indexOf("-", dash + 1) !== -1) {
    return range;
  }
  const startStr = spec.slice(0, dash).trim();
  const endStr = spec.slice(dash + 1).trim();
  if (startStr === "") {
    if (/^\d+$/.test(endStr)) {
      const suffix = Number(endStr);
      if (Number.isSafeInteger(suffix) && suffix > expectedSize) {
        return `bytes=0-${expectedSize - 1}`;
      }
    }
    return range;
  }
  if (endStr === "") {
    return range;
  }
  if (/^\d+$/.test(startStr) && /^\d+$/.test(endStr)) {
    const start = Number(startStr);
    const end = Number(endStr);
    if (
      Number.isSafeInteger(start) &&
      Number.isSafeInteger(end) &&
      start <= end &&
      start < expectedSize &&
      end >= expectedSize
    ) {
      return `bytes=${start}-${expectedSize - 1}`;
    }
  }
  return range;
}

export function encodeRecord(hash: string, row: BlobRecord, options?: CasOptions): string {
  return JSON.stringify({
    ...row,
    hash,
    deletionRevision: options?.purge?.vanishOwner ? row.revision : row.deletionRevision,
  });
}

export function decodeRecord(raw: unknown, expectedHash?: string): BlobRecord {
  if (typeof raw !== "string") throw new Error("corrupt metadata row");
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  const hash = String(parsed.hash ?? parsed.sha256 ?? "").toLowerCase();
  if (!HASH.test(hash) || (expectedHash && hash !== expectedHash)) {
    throw new Error("corrupt metadata hash");
  }
  const revision = Number(parsed.revision);
  if (!Number.isInteger(revision) || revision < 1) throw new Error("corrupt revision");
  const size = Number(parsed.size);
  if (!Number.isInteger(size) || size < 0) throw new Error("corrupt size");
  const uploaded = Number(parsed.uploaded);
  if (!Number.isInteger(uploaded) || uploaded < 0) throw new Error("corrupt uploaded");
  const type = typeof parsed.type === "string" && parsed.type.length > 0
    ? parsed.type
    : "application/octet-stream";
  const rawOwners = Array.isArray(parsed.owners)
    ? parsed.owners
    : typeof parsed.owner === "string" && HASH.test(parsed.owner.toLowerCase())
    ? [parsed.owner]
    : [];
  const owners: string[] = [];
  for (const o of rawOwners) {
    if (typeof o !== "string" || !HASH.test(o.toLowerCase())) {
      throw new Error("corrupt owner");
    }
    const lower = o.toLowerCase();
    if (!owners.includes(lower)) owners.push(lower);
  }
  const ownerPrivate = parsed.ownerPrivate === true;
  const status = ownerOnlyStatus(
    normalizeStatus(String(parsed.status ?? "pending")),
    ownerPrivate,
  );
  const ageRestricted = Boolean(parsed.ageRestricted) || status === "age_restricted";
  const held = Boolean(parsed.held);
  const cleanupPending = Boolean(parsed.cleanupPending);
  const gate = parsed.gate === null || parsed.gate === undefined
    ? null
    : typeof parsed.gate === "string" && parsed.gate.length > 0
    ? parsed.gate
    : (() => {
      throw new Error("corrupt gate");
    })();

  return {
    revision,
    hash,
    size,
    type,
    uploaded,
    owners,
    status,
    ageRestricted,
    held,
    gate,
    cleanupPending,
    ownerPrivate: ownerPrivate ? true : undefined,
    verifiedB2Version: isValidB2VersionId(parsed.verifiedB2Version)
      ? parsed.verifiedB2Version
      : undefined,
    thumbnail: typeof parsed.thumbnail === "string" ? parsed.thumbnail : undefined,
    dim: typeof parsed.dim === "string" ? parsed.dim : undefined,
    c2paManifestId: typeof parsed.c2paManifestId === "string" ? parsed.c2paManifestId : undefined,
    moderation: parsed.moderation as BlobRecord["moderation"],
    archiveStorage: parsed.archiveStorage as BlobRecord["archiveStorage"],
    videoEncodingAllowed: typeof parsed.videoEncodingAllowed === "boolean"
      ? parsed.videoEncodingAllowed
      : undefined,
    transcodeStatus: parsed.transcodeStatus as BlobRecord["transcodeStatus"],
    transcodeGeneration: typeof parsed.transcodeGeneration === "number"
      ? parsed.transcodeGeneration
      : undefined,
    transcodeErrorCode: typeof parsed.transcodeErrorCode === "string"
      ? parsed.transcodeErrorCode
      : undefined,
    transcodeErrorMessage: typeof parsed.transcodeErrorMessage === "string"
      ? parsed.transcodeErrorMessage
      : undefined,
    transcodeLastAttemptAt: typeof parsed.transcodeLastAttemptAt === "string"
      ? parsed.transcodeLastAttemptAt
      : undefined,
    transcodeAttemptCount: typeof parsed.transcodeAttemptCount === "number"
      ? parsed.transcodeAttemptCount
      : undefined,
    transcodeTerminal: typeof parsed.transcodeTerminal === "boolean"
      ? parsed.transcodeTerminal
      : undefined,
    transcriptStatus: parsed.transcriptStatus as BlobRecord["transcriptStatus"],
    transcriptGeneration: typeof parsed.transcriptGeneration === "number"
      ? parsed.transcriptGeneration
      : undefined,
    transcriptErrorCode: typeof parsed.transcriptErrorCode === "string"
      ? parsed.transcriptErrorCode
      : undefined,
    transcriptErrorMessage: typeof parsed.transcriptErrorMessage === "string"
      ? parsed.transcriptErrorMessage
      : undefined,
    transcriptLastAttemptAt: typeof parsed.transcriptLastAttemptAt === "string"
      ? parsed.transcriptLastAttemptAt
      : undefined,
    transcriptAttemptCount: typeof parsed.transcriptAttemptCount === "number"
      ? parsed.transcriptAttemptCount
      : undefined,
    transcriptTerminal: typeof parsed.transcriptTerminal === "boolean"
      ? parsed.transcriptTerminal
      : undefined,
    deleteReason: typeof parsed.deleteReason === "string" ? parsed.deleteReason : undefined,
    deletedAt: typeof parsed.deletedAt === "number" ? parsed.deletedAt : undefined,
    deletionRevision: typeof parsed.deletionRevision === "number"
      ? parsed.deletionRevision
      : undefined,
    ownerDeleted: parsed.ownerDeleted === true ? true : undefined,
  };
}

function purgeInsert(
  hash: string,
  reason: string,
  deleteB2: boolean,
  now: number,
  vanishOwner?: string | null,
  deletionRevision?: number,
) {
  return {
    sql:
      `INSERT INTO purge_outbox(hash, reason, delete_b2, attempts, next_retry_at, created_at, vanish_owner, deletion_revision)
      VALUES (?, ?, ?, 0, ?, ?, ?, ?)`,
    args: [
      hash.toLowerCase(),
      reason,
      deleteB2 ? 1 : 0,
      now,
      now,
      vanishOwner ? vanishOwner.toLowerCase() : null,
      vanishOwner ? deletionRevision ?? null : null,
    ],
  };
}

export interface SqlTransaction {
  execute(query: {
    sql: string;
    args: (string | number | null)[];
  }): Promise<{ rows: Record<string, unknown>[] }>;
  commit(): Promise<void>;
  rollback(): Promise<void>;
  close?(): void;
}

export interface SqlExecutor {
  execute(query: {
    sql: string;
    args: (string | number | null)[];
  }): Promise<{ rows: Record<string, unknown>[] }>;
  transaction(mode: "write" | "read"): Promise<SqlTransaction>;
}

/**
 * Primary SQL catalog compatible with Bunny Database, Turso/libSQL, or any libSQL-over-HTTPS primary.
 * Maintains an indexed `blob_owners` join table for O(log N) cursor-paginated listings.
 */
function decodeSqlRow(body: unknown, colGate: unknown, expectedHash?: string): BlobRecord {
  const rec = decodeRecord(body, expectedHash);
  if (colGate !== null && colGate !== undefined) {
    if (typeof colGate !== "string" || colGate.length === 0) {
      throw new Error("corrupt gate");
    }
    if (!rec.gate) {
      return { ...rec, gate: colGate };
    }
  }
  return rec;
}

function decodeSqlQuarantineRow(row: Record<string, unknown>): QuarantineHoldEntry {
  const holdId = row.hold_id;
  if (typeof holdId !== "string") throw new Error("corrupt quarantine state");
  try {
    validateQuarantineHoldId(holdId);
  } catch {
    throw new Error("corrupt quarantine state");
  }
  const rawVersion = typeof row.version === "bigint" ? Number(row.version) : row.version;
  if (typeof rawVersion !== "number") throw new Error("corrupt quarantine state");
  try {
    validateQuarantineVersion(rawVersion);
  } catch {
    throw new Error("corrupt quarantine state");
  }
  const rawActive = typeof row.active === "bigint" ? Number(row.active) : row.active;
  if (rawActive !== 0 && rawActive !== 1) throw new Error("corrupt quarantine state");
  return {
    hold_id: holdId,
    version: rawVersion,
    active: rawActive === 1,
  };
}

function decodeSqlQuarantineRows(rows: Record<string, unknown>[]): QuarantineHoldEntry[] {
  if (rows.length > MAX_QUARANTINE_HOLDS) throw new Error("corrupt quarantine state");
  return rows.map(decodeSqlQuarantineRow).sort((a, b) =>
    a.hold_id < b.hold_id ? -1 : a.hold_id > b.hold_id ? 1 : 0
  );
}

function mergeQuarantineEntries(
  localEntries: QuarantineHoldEntry[],
  kvEntries: QuarantineHoldEntry[],
): QuarantineHoldEntry[] {
  const merged = new Map<string, QuarantineHoldEntry>();
  for (const entry of localEntries) merged.set(entry.hold_id, entry);
  for (const kv of kvEntries) {
    const local = merged.get(kv.hold_id);
    if (!local || kv.version > local.version) {
      merged.set(kv.hold_id, kv);
    } else if (kv.version === local.version && kv.active !== local.active) {
      throw new Error("conflicting quarantine hold version across catalogs");
    }
  }
  if (merged.size > MAX_QUARANTINE_HOLDS) throw new Error("corrupt quarantine state");
  return Array.from(merged.values()).sort((a, b) =>
    a.hold_id < b.hold_id ? -1 : a.hold_id > b.hold_id ? 1 : 0
  );
}

const SQL_UNGATED_CLAUSE =
  "b.gate IS NULL AND (json_type(b.body, '$.gate') IS NULL OR json_type(b.body, '$.gate') = 'null')";

export class SqlCatalog implements Catalog {
  private readonly client: SqlExecutor;

  constructor(url: string, authToken: string, executor?: SqlExecutor) {
    if (!url.startsWith("https://") && !url.startsWith("libsql://")) {
      throw new Error("secure primary database endpoint required");
    }
    // @libsql/client/web requires https:// (not libsql://) in edge fetch runtimes.
    const httpUrl = url.startsWith("libsql://") ? `https://${url.slice("libsql://".length)}` : url;
    this.client = executor ?? (createClient({ url: httpUrl, authToken }) as unknown as SqlExecutor);
  }

  async get(hash: string): Promise<BlobRecord | null> {
    const result = await this.client.execute({
      sql: "SELECT body, gate FROM blobs WHERE hash = ?",
      args: [hash.toLowerCase()],
    });
    return result.rows.length
      ? decodeSqlRow(result.rows[0].body, result.rows[0].gate, hash.toLowerCase())
      : null;
  }

  async cas(
    hash: string,
    expected: number | null,
    row: BlobRecord,
    options?: CasOptions,
  ): Promise<boolean> {
    const normalizedHash = hash.toLowerCase();
    const encoded = encodeRecord(normalizedHash, row, options);
    const decoded = decodeRecord(encoded, normalizedHash);
    if (decoded.revision !== (expected ?? 0) + 1) throw new Error("invalid revision");

    const primaryOwner = decoded.owners[0] ?? "";
    const quarantineGuard = options?.requireUnquarantined
      ? "AND NOT EXISTS (SELECT 1 FROM quarantine_holds WHERE hash = ? AND active = 1)"
      : "";
    const quarantineArgs = options?.requireUnquarantined ? [normalizedHash] : [];
    const casQuery = expected === null
      ? {
        sql: `INSERT INTO blobs(
            hash, revision, status, age_restricted, held, size, mime_type, uploaded, owner,
            transcode_status, transcode_generation, transcript_status, transcript_generation,
            gate, cleanup_pending, body
          ) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
          WHERE 1 = 1 ${quarantineGuard}
          ON CONFLICT(hash) DO NOTHING RETURNING revision`,
        args: [
          normalizedHash,
          decoded.revision,
          decoded.status,
          decoded.ageRestricted ? 1 : 0,
          decoded.held ? 1 : 0,
          decoded.size,
          decoded.type,
          decoded.uploaded,
          primaryOwner,
          decoded.transcodeStatus ?? null,
          decoded.transcodeGeneration ?? null,
          decoded.transcriptStatus ?? null,
          decoded.transcriptGeneration ?? null,
          decoded.gate,
          decoded.cleanupPending ? 1 : 0,
          encoded,
          ...quarantineArgs,
        ],
      }
      : {
        sql: `UPDATE blobs SET
            revision = ?, status = ?, age_restricted = ?, held = ?, size = ?, mime_type = ?,
            uploaded = ?, owner = ?, transcode_status = ?, transcode_generation = ?,
            transcript_status = ?, transcript_generation = ?, gate = ?, cleanup_pending = ?,
            body = ?
          WHERE hash = ? AND revision = ? ${quarantineGuard} RETURNING revision`,
        args: [
          decoded.revision,
          decoded.status,
          decoded.ageRestricted ? 1 : 0,
          decoded.held ? 1 : 0,
          decoded.size,
          decoded.type,
          decoded.uploaded,
          primaryOwner,
          decoded.transcodeStatus ?? null,
          decoded.transcodeGeneration ?? null,
          decoded.transcriptStatus ?? null,
          decoded.transcriptGeneration ?? null,
          decoded.gate,
          decoded.cleanupPending ? 1 : 0,
          encoded,
          normalizedHash,
          expected,
          ...quarantineArgs,
        ],
      };

    const runWithExecutor = async (
      exec: Pick<SqlExecutor, "execute">,
    ): Promise<boolean> => {
      const result = await exec.execute(casQuery);
      if (result.rows.length !== 1) return false;

      // Synchronize indexed owner join table inside the same write transaction.
      // Retain every active owner reference (including banned, held, gated, and
      // legal-hold soft-deleted rows) so vanish accounting never misses owned media.
      await exec.execute({
        sql: "DELETE FROM blob_owners WHERE hash = ?",
        args: [normalizedHash],
      });
      for (const owner of decoded.owners) {
        await exec.execute({
          sql: `INSERT OR REPLACE INTO blob_owners(owner, hash, uploaded) VALUES (?, ?, ?)`,
          args: [owner, normalizedHash, decoded.uploaded],
        });
      }
      if (options?.retireSubtitles) {
        await exec.execute({
          sql: "DELETE FROM subtitles WHERE video_sha256 = ?",
          args: [normalizedHash],
        });
      }
      if (options?.purge) {
        const { reason, deleteB2, createdAt, vanishOwner } = options.purge;
        await exec.execute(
          purgeInsert(
            normalizedHash,
            reason,
            deleteB2,
            createdAt,
            vanishOwner,
            decoded.deletionRevision,
          ),
        );
      }
      return true;
    };

    // Never publish the row without its owner index and any erasure job.
    const tx = await this.client.transaction("write");
    try {
      const applied = await runWithExecutor(tx);
      if (applied) {
        await tx.commit();
        options?.onCommitted?.();
      } else {
        await tx.rollback();
      }
      return applied;
    } catch (err) {
      await tx.rollback().catch(() => {});
      throw err;
    } finally {
      tx.close?.();
    }
  }

  async list(
    owner: string,
    limit: number,
    cursor?: string | null,
    options?: ListOptions,
  ): Promise<ListPage> {
    const bounded = Math.max(1, Math.min(limit, 100));
    const normalizedOwner = owner.toLowerCase();
    const quarantineFilter = options?.includeQuarantined
      ? ""
      : "AND NOT EXISTS (SELECT 1 FROM quarantine_holds q WHERE q.hash = b.hash AND q.active = 1)";
    const visibilityClause = options?.includeAllOwned
      ? "1 = 1"
      : options?.includeRestricted
      ? `b.status NOT IN ('deleted', 'banned')
          AND b.held = 0
          AND ${SQL_UNGATED_CLAUSE}
          ${quarantineFilter}`
      : `b.status NOT IN ('deleted', 'banned', 'restricted')
          AND b.held = 0
          AND ${SQL_UNGATED_CLAUSE}
          ${quarantineFilter}`;
    let sql: string;
    let args: (string | number | null)[];

    if (cursor) {
      const parts = cursor.split(":");
      if (parts.length !== 2) throw new Error("invalid cursor");
      const [tsStr, lastHash] = parts;
      const ts = Number(tsStr);
      if (!/^\d+$/.test(tsStr) || !Number.isSafeInteger(ts) || !HASH.test(lastHash)) {
        throw new Error("invalid cursor");
      }
      sql = `SELECT b.body, b.gate FROM blob_owners o
        INNER JOIN blobs b ON b.hash = o.hash
        WHERE o.owner = ?
          AND ${visibilityClause}
          AND (o.uploaded < ? OR (o.uploaded = ? AND o.hash > ?))
        ORDER BY o.uploaded DESC, o.hash ASC
        LIMIT ?`;
      args = [normalizedOwner, ts, ts, lastHash, bounded + 1];
    } else {
      sql = `SELECT b.body, b.gate FROM blob_owners o
        INNER JOIN blobs b ON b.hash = o.hash
        WHERE o.owner = ?
          AND ${visibilityClause}
        ORDER BY o.uploaded DESC, o.hash ASC
        LIMIT ?`;
      args = [normalizedOwner, bounded + 1];
    }

    const result = await this.client.execute({ sql, args });
    const hasMore = result.rows.length > bounded;
    const sliced = hasMore ? result.rows.slice(0, bounded) : result.rows;
    const items = sliced.map((r) => decodeSqlRow(r.body, r.gate));
    const last = items[items.length - 1];
    const nextCursor = hasMore && last ? `${last.uploaded}:${last.hash}` : null;
    return { items, nextCursor };
  }

  async recent(limit: number): Promise<BlobRecord[]> {
    const bounded = Math.max(1, Math.min(limit, 200));
    const result = await this.client.execute({
      sql: `SELECT b.body, b.gate FROM blobs b
        WHERE ${SQL_UNGATED_CLAUSE}
        ORDER BY b.uploaded DESC, b.hash ASC LIMIT ?`,
      args: [bounded],
    });
    return result.rows.map((r) => decodeSqlRow(r.body, r.gate));
  }

  async stats(): Promise<GlobalStats> {
    const totals = await this.client.execute({
      sql: `SELECT COUNT(*) AS cnt, COALESCE(SUM(size), 0) AS bytes,
        COALESCE(SUM(CASE WHEN cleanup_pending = 1 THEN 1 ELSE 0 END), 0) AS cleanup
        FROM blobs`,
      args: [],
    });
    const byStatusRows = await this.client.execute({
      sql: "SELECT status, COUNT(*) AS cnt FROM blobs GROUP BY status",
      args: [],
    });
    const by_status: Record<string, number> = {};
    for (const row of byStatusRows.rows) {
      by_status[String(row.status)] = Number(row.cnt);
    }
    const t = totals.rows[0] ?? {};
    return {
      total_blobs: Number(t.cnt ?? 0),
      total_bytes: Number(t.bytes ?? 0),
      by_status,
      cleanup_pending: Number(t.cleanup ?? 0),
    };
  }

  async users(limit: number): Promise<UserSummary[]> {
    const bounded = Math.max(1, Math.min(limit, 200));
    const result = await this.client.execute({
      sql: `SELECT o.owner AS pubkey, COUNT(*) AS blob_count, MAX(o.uploaded) AS latest_uploaded
        FROM blob_owners o
        INNER JOIN blobs b ON b.hash = o.hash
        WHERE b.status NOT IN ('deleted', 'banned')
          AND b.held = 0
          AND ${SQL_UNGATED_CLAUSE}
        GROUP BY o.owner
        ORDER BY blob_count DESC, latest_uploaded DESC
        LIMIT ?`,
      args: [bounded],
    });
    return result.rows.map((r) => ({
      pubkey: String(r.pubkey),
      blob_count: Number(r.blob_count),
      latest_uploaded: Number(r.latest_uploaded),
    }));
  }

  async getQuarantineHolds(hash: string): Promise<string[]> {
    const entries = await this.getQuarantineHoldEntries(hash);
    return entries.filter((entry) => entry.active).map((entry) => entry.hold_id);
  }

  async getQuarantineHoldEntries(hash: string): Promise<QuarantineHoldEntry[]> {
    const result = await this.client.execute({
      sql:
        "SELECT hold_id, version, active FROM quarantine_holds WHERE hash = ? ORDER BY hold_id ASC",
      args: [hash.toLowerCase()],
    });
    return decodeSqlQuarantineRows(result.rows);
  }

  async applyQuarantineAction(
    hash: string,
    holdId: string,
    version: number,
    action: QuarantineAction,
    now: number,
    options?: { enqueuePurge?: boolean; reservedHoldIds?: readonly string[] },
  ): Promise<QuarantineHoldEntry[]> {
    const normalizedHash = hash.toLowerCase();
    if (!HASH.test(normalizedHash)) throw new Error("invalid quarantine hash");
    validateQuarantineHoldId(holdId);
    validateQuarantineVersion(version);
    if (options?.reservedHoldIds) {
      for (const reserved of options.reservedHoldIds) {
        validateQuarantineHoldId(reserved);
      }
    }
    const nextActive = action === "hold";
    const activeInt = nextActive ? 1 : 0;

    const tx = await this.client.transaction("write");
    try {
      // Load and validate the full hold set before any mutation or conflict check
      // (matching blossom-core::quarantine::mutate_holds).
      const existingAllRes = await tx.execute({
        sql:
          "SELECT hold_id, version, active FROM quarantine_holds WHERE hash = ? ORDER BY hold_id ASC",
        args: [normalizedHash],
      });
      const existingEntries = decodeSqlQuarantineRows(existingAllRes.rows);
      const combined = new Set<string>(existingEntries.map((entry) => entry.hold_id));
      if (options?.reservedHoldIds) {
        for (const reserved of options.reservedHoldIds) combined.add(reserved);
      }
      if (combined.size > MAX_QUARANTINE_HOLDS) {
        throw new Error("corrupt quarantine state");
      }

      const existing = existingEntries.find((entry) => entry.hold_id === holdId);
      if (existing) {
        if (version === existing.version && nextActive !== existing.active) {
          throw new QuarantineConflictError(HOLD_VERSION_CONFLICT);
        }
        if (version > existing.version) {
          await tx.execute({
            sql:
              "UPDATE quarantine_holds SET version = ?, active = ?, created_at = ? WHERE hash = ? AND hold_id = ?",
            args: [version, activeInt, now, normalizedHash, holdId],
          });
        }
      } else {
        if (!combined.has(holdId) && combined.size >= MAX_QUARANTINE_HOLDS) {
          throw new QuarantineConflictError(HOLD_CAPACITY_EXCEEDED);
        }
        await tx.execute({
          sql:
            "INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at) VALUES (?, ?, ?, ?, ?)",
          args: [normalizedHash, holdId, version, activeInt, now],
        });
      }

      if (options?.enqueuePurge) {
        await tx.execute(
          purgeInsert(
            normalizedHash,
            nextActive ? "quarantine_hold" : "quarantine_release",
            false,
            now,
          ),
        );
      }

      const allRes = await tx.execute({
        sql:
          "SELECT hold_id, version, active FROM quarantine_holds WHERE hash = ? ORDER BY hold_id ASC",
        args: [normalizedHash],
      });
      const entries = decodeSqlQuarantineRows(allRes.rows);
      await tx.commit();
      return entries;
    } catch (err) {
      await tx.rollback().catch(() => {});
      throw err;
    } finally {
      tx.close?.();
    }
  }

  async addQuarantineHold(hash: string, holdId: string, now: number): Promise<void> {
    await this.client.execute({
      sql: `INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at)
        VALUES (?, ?, 1, 1, ?)
        ON CONFLICT(hash, hold_id) DO UPDATE SET
          version = CASE WHEN quarantine_holds.active = 0 THEN quarantine_holds.version + 1 ELSE quarantine_holds.version END,
          active = 1,
          created_at = excluded.created_at`,
      args: [hash.toLowerCase(), holdId, now],
    });
  }

  async removeQuarantineHold(hash: string, holdId: string): Promise<void> {
    await this.client.execute({
      sql:
        "UPDATE quarantine_holds SET version = version + 1, active = 0 WHERE hash = ? AND hold_id = ? AND active = 1",
      args: [hash.toLowerCase(), holdId],
    });
  }

  async getSubtitleJob(jobId: string): Promise<SubtitleJob | null> {
    const result = await this.client.execute({
      sql: `SELECT job_id, video_sha256, lang, status, vtt_key, error, created_at, updated_at
        FROM subtitles WHERE job_id = ?`,
      args: [jobId],
    });
    if (!result.rows.length) return null;
    const r = result.rows[0];
    return {
      job_id: String(r.job_id),
      video_sha256: String(r.video_sha256),
      lang: String(r.lang),
      status: String(r.status) as SubtitleJob["status"],
      vtt_key: r.vtt_key === null ? null : String(r.vtt_key),
      error: r.error === null ? null : String(r.error),
      created_at: Number(r.created_at),
      updated_at: Number(r.updated_at),
    };
  }

  async getSubtitleByHash(hash: string, lang?: string): Promise<SubtitleJob | null> {
    const result = lang
      ? await this.client.execute({
        sql: `SELECT job_id, video_sha256, lang, status, vtt_key, error, created_at, updated_at
          FROM subtitles WHERE video_sha256 = ? AND lang = ? ORDER BY updated_at DESC LIMIT 1`,
        args: [hash.toLowerCase(), lang],
      })
      : await this.client.execute({
        sql: `SELECT job_id, video_sha256, lang, status, vtt_key, error, created_at, updated_at
          FROM subtitles WHERE video_sha256 = ? ORDER BY updated_at DESC LIMIT 1`,
        args: [hash.toLowerCase()],
      });
    if (!result.rows.length) return null;
    const r = result.rows[0];
    return {
      job_id: String(r.job_id),
      video_sha256: String(r.video_sha256),
      lang: String(r.lang),
      status: String(r.status) as SubtitleJob["status"],
      vtt_key: r.vtt_key === null ? null : String(r.vtt_key),
      error: r.error === null ? null : String(r.error),
      created_at: Number(r.created_at),
      updated_at: Number(r.updated_at),
    };
  }

  async upsertSubtitleJob(
    job: SubtitleJob,
    options?: { expectedRevision?: number; requireUnquarantined?: boolean },
  ): Promise<boolean> {
    const normalizedHash = job.video_sha256.toLowerCase();
    const insertStmt = {
      sql:
        `INSERT INTO subtitles(job_id, video_sha256, lang, status, vtt_key, error, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(job_id) DO UPDATE SET
          status = excluded.status,
          vtt_key = excluded.vtt_key,
          error = excluded.error,
          updated_at = excluded.updated_at`,
      args: [
        job.job_id,
        normalizedHash,
        job.lang,
        job.status,
        job.vtt_key ?? null,
        job.error ?? null,
        job.created_at,
        job.updated_at,
      ],
    };
    if (options?.expectedRevision === undefined && !options?.requireUnquarantined) {
      await this.client.execute(insertStmt);
      return true;
    }
    const tx = await this.client.transaction("write");
    try {
      const guardArgs: (string | number)[] = [normalizedHash];
      let guardSql = `SELECT revision FROM blobs
        WHERE hash = ?
          AND status NOT IN ('deleted', 'banned')
          AND held = 0
          AND gate IS NULL`;
      if (options.expectedRevision !== undefined) {
        guardSql += " AND revision = ?";
        guardArgs.push(options.expectedRevision);
      }
      if (options.requireUnquarantined) {
        guardSql +=
          " AND NOT EXISTS (SELECT 1 FROM quarantine_holds WHERE hash = ? AND active = 1)";
        guardArgs.push(normalizedHash);
      }
      const eligible = await tx.execute({ sql: guardSql, args: guardArgs });
      if (eligible.rows.length !== 1) {
        await tx.rollback();
        return false;
      }
      await tx.execute(insertStmt);
      await tx.commit();
      return true;
    } catch (err) {
      await tx.rollback().catch(() => {});
      throw err;
    } finally {
      tx.close?.();
    }
  }

  async deleteSubtitleJobs(hash: string): Promise<{ remaining: boolean }> {
    const normalizedHash = hash.toLowerCase();
    if (!HASH.test(normalizedHash)) return { remaining: false };
    const tx = await this.client.transaction("write");
    try {
      const blobRow = await tx.execute({
        sql: "SELECT 1 AS found FROM blobs WHERE hash = ? LIMIT 1",
        args: [normalizedHash],
      });
      if (blobRow.rows.length > 0) {
        await tx.rollback();
        return { remaining: true };
      }
      const holdRow = await tx.execute({
        sql: "SELECT 1 AS found FROM quarantine_holds WHERE hash = ? AND active = 1 LIMIT 1",
        args: [normalizedHash],
      });
      if (holdRow.rows.length > 0) {
        await tx.rollback();
        return { remaining: true };
      }
      await tx.execute({
        sql: "DELETE FROM subtitles WHERE video_sha256 = ?",
        args: [normalizedHash],
      });
      await tx.commit();
      return { remaining: false };
    } catch (err) {
      await tx.rollback().catch(() => {});
      throw err;
    } finally {
      tx.close?.();
    }
  }

  async enqueuePurge(
    hash: string,
    reason: string,
    deleteB2: boolean,
    now: number,
    vanishOwner?: string | null,
  ): Promise<void> {
    await this.client.execute(purgeInsert(hash, reason, deleteB2, now, vanishOwner));
  }

  async listDuePurges(now: number, limit: number): Promise<PurgeItem[]> {
    const bounded = Math.max(1, Math.min(limit, 50));
    const result = await this.client.execute({
      sql:
        `SELECT id, hash, reason, delete_b2, attempts, next_retry_at, created_at, vanish_owner, deletion_revision
        FROM purge_outbox WHERE next_retry_at <= ? ORDER BY next_retry_at, id LIMIT ?`,
      args: [now, bounded],
    });
    return result.rows.map((r) => ({
      id: Number(r.id),
      hash: String(r.hash),
      reason: String(r.reason),
      deleteB2: Boolean(r.delete_b2),
      attempts: Number(r.attempts),
      nextRetryAt: Number(r.next_retry_at),
      createdAt: Number(r.created_at),
      deletionRevision: r.deletion_revision == null ? undefined : Number(r.deletion_revision),
      vanishOwner: r.vanish_owner === null || r.vanish_owner === undefined
        ? null
        : String(r.vanish_owner),
    }));
  }

  async listPendingVanishPurges(owner: string, limit: number): Promise<PurgeItem[]> {
    const bounded = Math.max(1, Math.min(limit, 50));
    const result = await this.client.execute({
      sql:
        `SELECT id, hash, reason, delete_b2, attempts, next_retry_at, created_at, vanish_owner, deletion_revision
        FROM purge_outbox WHERE vanish_owner = ? ORDER BY next_retry_at, id LIMIT ?`,
      args: [owner.toLowerCase(), bounded],
    });
    return result.rows.map((r) => ({
      id: Number(r.id),
      hash: String(r.hash),
      reason: String(r.reason),
      deleteB2: Boolean(r.delete_b2),
      attempts: Number(r.attempts),
      nextRetryAt: Number(r.next_retry_at),
      createdAt: Number(r.created_at),
      deletionRevision: r.deletion_revision == null ? undefined : Number(r.deletion_revision),
      vanishOwner: r.vanish_owner === null || r.vanish_owner === undefined
        ? null
        : String(r.vanish_owner),
    }));
  }

  async countPendingVanish(owner: string, options: VanishCountOptions = {}): Promise<number> {
    const {
      failedIds = [],
      failedHash = null,
      failedHashes,
      failedDeletions,
      observedOwned,
    } = options;
    const excludedHashes = Array.from(
      new Set([
        ...(failedHash ? [failedHash.toLowerCase()] : []),
        ...(failedHashes ? Array.from(failedHashes, (h) => h.toLowerCase()) : []),
      ]),
    );
    const excludedDeletionArgs: (string | number)[] = [];
    const excludedDeletionTerms: string[] = [];
    if (failedDeletions) {
      for (const [hash, revision] of failedDeletions) {
        excludedDeletionTerms.push("(hash = ? AND deletion_revision IS ?)");
        excludedDeletionArgs.push(hash.toLowerCase(), revision);
      }
    }
    const excludeIds = failedIds.length
      ? `AND id NOT IN (${failedIds.map(() => "?").join(",")})`
      : "";
    const excludeHashSql = excludedHashes.length
      ? `AND hash NOT IN (${excludedHashes.map(() => "?").join(",")})`
      : "";
    const excludeDeletionsSql = excludedDeletionTerms.length
      ? `AND NOT (${excludedDeletionTerms.join(" OR ")})`
      : "";
    // Count both sources in one snapshot, including owners added before
    // the scan cursor. A rolled-back mutation or per-hash lookup error remains
    // indexed but counts only as an error. Legacy observations may exceed the
    // primary count.
    const result = await this.client.execute({
      sql: `SELECT
        (SELECT COUNT(*) FROM (SELECT 1 FROM purge_outbox
          WHERE vanish_owner = ? ${excludeHashSql} ${excludeIds} ${excludeDeletionsSql} LIMIT 100))
        + MAX(?, (SELECT COUNT(*) FROM (SELECT 1 FROM blob_owners
          WHERE owner = ? ${excludeHashSql} LIMIT 100))) AS cnt`,
      args: [
        owner.toLowerCase(),
        ...excludedHashes,
        ...failedIds,
        ...excludedDeletionArgs,
        observedOwned ?? 0,
        observedOwned === undefined ? null : owner.toLowerCase(),
        ...excludedHashes,
      ],
    });
    return Number(result.rows[0].cnt);
  }

  private static parseLeasedCursor(raw: string): {
    expiresAt: number | null;
    token: string | null;
    cursor: string | null;
  } {
    if (raw.startsWith("lease:")) {
      const m = /^lease:(\d+):([^:]+):(.*)$/s.exec(raw);
      if (m) {
        return {
          expiresAt: Number(m[1]),
          token: m[2],
          cursor: m[3].length > 0 ? m[3] : null,
        };
      }
    }
    return { expiresAt: null, token: null, cursor: raw.length > 0 ? raw : null };
  }

  async acquireVanishLease(owner: string, now: number): Promise<VanishLease | null> {
    const normalizedOwner = owner.toLowerCase();
    const lease: VanishLease = {
      token: crypto.randomUUID(),
      expiresAt: Date.now() + 60_000,
    };
    const prefix = `lease:${lease.expiresAt}:${lease.token}:`;
    const inserted = await this.client.execute({
      sql:
        "INSERT OR IGNORE INTO vanish_cursors(owner, cursor, updated_at) VALUES (?, ?, ?) RETURNING owner",
      args: [normalizedOwner, prefix, now],
    });
    if (inserted.rows.length === 1) return lease;

    const existing = await this.client.execute({
      sql: "SELECT cursor FROM vanish_cursors WHERE owner = ?",
      args: [normalizedOwner],
    });
    if (!existing.rows.length) return null;
    const raw = String(existing.rows[0].cursor);
    const parsed = SqlCatalog.parseLeasedCursor(raw);
    if (parsed.expiresAt !== null && parsed.expiresAt > Date.now()) {
      return null;
    }
    const nextValue = `${prefix}${parsed.cursor ?? ""}`;
    const updated = await this.client.execute({
      sql: `UPDATE vanish_cursors SET cursor = ?, updated_at = ?
        WHERE owner = ? AND cursor = ? RETURNING owner`,
      args: [nextValue, now, normalizedOwner, raw],
    });
    return updated.rows.length === 1 ? lease : null;
  }

  async releaseVanishLease(owner: string, lease: VanishLease, clearRow: boolean): Promise<void> {
    const normalizedOwner = owner.toLowerCase();
    const pattern = `lease:${lease.expiresAt}:${lease.token}:%`;
    if (clearRow) {
      const del = await this.client.execute({
        sql: "DELETE FROM vanish_cursors WHERE owner = ? AND cursor LIKE ? RETURNING owner",
        args: [normalizedOwner, pattern],
      });
      if (del.rows.length !== 1) {
        throw new Error("vanish cursor lease lost");
      }
      return;
    }
    const existing = await this.client.execute({
      sql: "SELECT cursor FROM vanish_cursors WHERE owner = ? AND cursor LIKE ?",
      args: [normalizedOwner, pattern],
    });
    if (!existing.rows.length) return;
    const raw = String(existing.rows[0].cursor);
    const parsed = SqlCatalog.parseLeasedCursor(raw);
    if (parsed.cursor === null) {
      await this.client.execute({
        sql: "DELETE FROM vanish_cursors WHERE owner = ? AND cursor = ?",
        args: [normalizedOwner, raw],
      });
    } else {
      await this.client.execute({
        sql: "UPDATE vanish_cursors SET cursor = ? WHERE owner = ? AND cursor = ?",
        args: [parsed.cursor, normalizedOwner, raw],
      });
    }
  }

  async getVanishCursor(owner: string): Promise<string | null> {
    const result = await this.client.execute({
      sql: "SELECT cursor FROM vanish_cursors WHERE owner = ?",
      args: [owner.toLowerCase()],
    });
    if (!result.rows.length) return null;
    return SqlCatalog.parseLeasedCursor(String(result.rows[0].cursor)).cursor;
  }

  async setVanishCursor(
    owner: string,
    cursor: string | null,
    now: number,
    lease?: VanishLease,
  ): Promise<void> {
    const normalizedOwner = owner.toLowerCase();
    if (lease) {
      if (Date.now() >= lease.expiresAt) {
        throw new Error("vanish cursor lease expired");
      }
      const prefix = `lease:${lease.expiresAt}:${lease.token}:`;
      const pattern = `${prefix}%`;
      const updated = await this.client.execute({
        sql: `UPDATE vanish_cursors SET cursor = ?, updated_at = ?
          WHERE owner = ? AND cursor LIKE ? RETURNING owner`,
        args: [`${prefix}${cursor ?? ""}`, now, normalizedOwner, pattern],
      });
      if (updated.rows.length !== 1) {
        throw new Error("vanish cursor lease lost");
      }
      return;
    }
    if (cursor === null) {
      await this.client.execute({
        sql: "DELETE FROM vanish_cursors WHERE owner = ?",
        args: [normalizedOwner],
      });
      return;
    }
    if (!cursor.includes("kv:")) {
      // Do not recreate a primary cursor if a competing request has already
      // finished vanishing every owner and purge row for this account.
      await this.client.execute({
        sql: `INSERT INTO vanish_cursors(owner, cursor, updated_at)
        SELECT ?, ?, ?
        WHERE EXISTS (SELECT 1 FROM blob_owners WHERE owner = ?)
           OR EXISTS (SELECT 1 FROM purge_outbox WHERE vanish_owner = ?)
        ON CONFLICT(owner) DO UPDATE SET cursor = excluded.cursor, updated_at = excluded.updated_at`,
        args: [normalizedOwner, cursor, now, normalizedOwner, normalizedOwner],
      });
      return;
    }
    await this.client.execute({
      sql: `INSERT INTO vanish_cursors(owner, cursor, updated_at) VALUES (?, ?, ?)
        ON CONFLICT(owner) DO UPDATE SET cursor = excluded.cursor, updated_at = excluded.updated_at`,
      args: [normalizedOwner, cursor, now],
    });
  }

  async completePurge(id: PurgeItem["id"]): Promise<void> {
    await this.client.execute({
      sql: "DELETE FROM purge_outbox WHERE id = ?",
      args: [id],
    });
  }

  async deferPurge(id: PurgeItem["id"], attempts: number, nextRetryAt: number): Promise<void> {
    await this.client.execute({
      sql: "UPDATE purge_outbox SET attempts = ?, next_retry_at = ? WHERE id = ?",
      args: [attempts, nextRetryAt, id],
    });
  }
}

export interface FastlyKvOverlayConfig {
  storeId: string;
  apiToken: string;
  /** Check Fastly KV `quarantine:v1:<hash>` when falling back (default true). */
  readQuarantineFallback?: boolean;
  /** Copy Fastly KV fallback hits into the primary catalog on read (idempotent, revision=1). */
  backfillOnRead?: boolean;
  /** Operator verified a full legacy owner and hold import. Defaults to false. */
  vanishImportVerified?: boolean;
  /** Base Fastly API URL (default "https://api.fastly.com"). */
  apiBaseUrl?: string;
  /** Per-request timeout in ms (default 8000). */
  timeoutMs?: number;
}

function parseFastlyUnixTs(value: unknown): number {
  if (typeof value === "number" && Number.isInteger(value) && value >= 0) {
    return value;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      if (Number.isSafeInteger(n) && n >= 0) return n;
    }
    if (trimmed) {
      const ms = Date.parse(trimmed);
      if (!Number.isNaN(ms) && ms >= 0) return Math.floor(ms / 1000);
    }
  }
  return 0;
}

/**
 * Transform a Fastly KV `blob:<hash>` JSON object (plus optional tombstone flag) into a
 * normalized `BlobRecord` with `revision: 0` (overlay sentinel).
 */
export function parseFastlyKvBlob(
  hash: string,
  raw: Record<string, unknown>,
  isTombstone: boolean,
  extraOwners: Iterable<string> = [],
): BlobRecord {
  const normalizedHash = hash.toLowerCase();
  if (!HASH.test(normalizedHash)) throw new Error("corrupt metadata hash");
  if (raw.owner_private !== undefined && typeof raw.owner_private !== "boolean") {
    throw new Error("corrupt metadata owner_private");
  }
  const ownerPrivate = raw.owner_private === true;
  let status: BlobRecord["status"];
  if (isTombstone) {
    status = "deleted";
  } else {
    if (typeof raw.status !== "string" || !raw.status.trim()) {
      throw new Error("corrupt metadata status");
    }
    status = ownerOnlyStatus(normalizeStatus(raw.status.trim()), ownerPrivate);
  }
  const rawSize = Number(raw.size ?? 0);
  const size = Number.isInteger(rawSize) && rawSize >= 0 ? rawSize : 0;
  const type = typeof raw.type === "string" && raw.type.length > 0
    ? raw.type
    : "application/octet-stream";
  const uploaded = parseFastlyUnixTs(raw.uploaded);
  const owners: string[] = [];
  const addOwner = (candidate: unknown) => {
    if (typeof candidate !== "string") {
      throw new Error("corrupt metadata owner");
    }
    const lower = candidate.trim().toLowerCase();
    if (!HASH.test(lower)) {
      throw new Error("corrupt metadata owner");
    }
    if (!owners.includes(lower)) owners.push(lower);
  };
  const hasOwnerKey = Object.prototype.hasOwnProperty.call(raw, "owner");
  if (hasOwnerKey || !isTombstone) {
    if (typeof raw.owner === "string" && HASH.test(raw.owner.trim().toLowerCase())) {
      addOwner(raw.owner);
    } else {
      const emptyOnTombstone = isTombstone &&
        (raw.owner === null || raw.owner === undefined ||
          (typeof raw.owner === "string" && raw.owner.trim().length === 0));
      if (!emptyOnTombstone) {
        throw new Error("corrupt metadata owner");
      }
    }
  }
  if (raw.owners !== undefined) {
    if (!Array.isArray(raw.owners)) {
      throw new Error("corrupt metadata owners");
    }
    for (const o of raw.owners) addOwner(o);
  }
  for (const o of extraOwners) addOwner(o);

  return {
    revision: 0,
    hash: normalizedHash,
    size,
    type,
    uploaded,
    owners,
    status,
    ageRestricted: !isTombstone && status === "age_restricted",
    held: isTombstone,
    gate: null,
    cleanupPending: false,
    ownerPrivate: ownerPrivate ? true : undefined,
    thumbnail: typeof raw.thumbnail === "string" ? raw.thumbnail : undefined,
    dim: typeof raw.dim === "string" ? raw.dim : undefined,
    c2paManifestId: typeof raw.c2pa_manifest_id === "string"
      ? raw.c2pa_manifest_id
      : typeof raw.c2paManifestId === "string"
      ? raw.c2paManifestId
      : undefined,
    moderation: raw.moderation as BlobRecord["moderation"],
    archiveStorage: (raw.archive_storage ?? raw.archiveStorage) as BlobRecord["archiveStorage"],
    videoEncodingAllowed: typeof raw.video_encoding_allowed === "boolean"
      ? raw.video_encoding_allowed
      : typeof raw.videoEncodingAllowed === "boolean"
      ? raw.videoEncodingAllowed
      : undefined,
    transcodeStatus: (raw.transcode_status ?? raw.transcodeStatus) as BlobRecord["transcodeStatus"],
    transcodeGeneration: typeof raw.transcode_generation === "number"
      ? raw.transcode_generation
      : typeof raw.transcodeGeneration === "number"
      ? raw.transcodeGeneration
      : undefined,
    transcodeErrorCode: typeof raw.transcode_error_code === "string"
      ? raw.transcode_error_code
      : typeof raw.transcodeErrorCode === "string"
      ? raw.transcodeErrorCode
      : undefined,
    transcodeErrorMessage: typeof raw.transcode_error_message === "string"
      ? raw.transcode_error_message
      : typeof raw.transcodeErrorMessage === "string"
      ? raw.transcodeErrorMessage
      : undefined,
    transcodeLastAttemptAt: typeof raw.transcode_last_attempt_at === "string"
      ? raw.transcode_last_attempt_at
      : typeof raw.transcodeLastAttemptAt === "string"
      ? raw.transcodeLastAttemptAt
      : undefined,
    transcodeAttemptCount: typeof raw.transcode_attempt_count === "number"
      ? raw.transcode_attempt_count
      : typeof raw.transcodeAttemptCount === "number"
      ? raw.transcodeAttemptCount
      : undefined,
    transcodeTerminal: typeof raw.transcode_terminal === "boolean"
      ? raw.transcode_terminal
      : typeof raw.transcodeTerminal === "boolean"
      ? raw.transcodeTerminal
      : undefined,
    transcriptStatus: (raw.transcript_status ??
      raw.transcriptStatus) as BlobRecord["transcriptStatus"],
    transcriptGeneration: typeof raw.transcript_generation === "number"
      ? raw.transcript_generation
      : typeof raw.transcriptGeneration === "number"
      ? raw.transcriptGeneration
      : undefined,
    transcriptErrorCode: typeof raw.transcript_error_code === "string"
      ? raw.transcript_error_code
      : typeof raw.transcriptErrorCode === "string"
      ? raw.transcriptErrorCode
      : undefined,
    transcriptErrorMessage: typeof raw.transcript_error_message === "string"
      ? raw.transcript_error_message
      : typeof raw.transcriptErrorMessage === "string"
      ? raw.transcriptErrorMessage
      : undefined,
    transcriptLastAttemptAt: typeof raw.transcript_last_attempt_at === "string"
      ? raw.transcript_last_attempt_at
      : typeof raw.transcriptLastAttemptAt === "string"
      ? raw.transcriptLastAttemptAt
      : undefined,
    transcriptAttemptCount: typeof raw.transcript_attempt_count === "number"
      ? raw.transcript_attempt_count
      : typeof raw.transcriptAttemptCount === "number"
      ? raw.transcriptAttemptCount
      : undefined,
    transcriptTerminal: typeof raw.transcript_terminal === "boolean"
      ? raw.transcript_terminal
      : typeof raw.transcriptTerminal === "boolean"
      ? raw.transcriptTerminal
      : undefined,
  };
}

/**
 * Parse a Fastly KV `quarantine:v1:<hash>` payload into sorted versioned entries.
 * Fails closed on malformed JSON, unexpected version, or invalid hold entries
 * (matching blossom-core::quarantine).
 */
export function parseFastlyQuarantineEntries(rawText: string): QuarantineHoldEntry[] {
  const parsed = JSON.parse(rawText) as Record<string, unknown>;
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    Array.isArray(parsed) ||
    Object.keys(parsed).length !== 2 ||
    parsed.version !== 1 ||
    typeof parsed.holds !== "object" ||
    parsed.holds === null ||
    Array.isArray(parsed.holds)
  ) {
    throw new Error("corrupt quarantine state");
  }
  const out: QuarantineHoldEntry[] = [];
  const entries = Object.entries(parsed.holds as Record<string, unknown>);
  if (entries.length > MAX_QUARANTINE_HOLDS) throw new Error("corrupt quarantine state");
  for (const [holdId, entry] of entries) {
    const hold = entry as { active?: unknown; version?: number };
    if (
      !/^[a-zA-Z0-9:_-]{1,128}$/.test(holdId) ||
      typeof entry !== "object" ||
      entry === null ||
      Array.isArray(entry) ||
      Object.keys(entry).length !== 2 ||
      typeof hold.active !== "boolean" ||
      typeof hold.version !== "number" ||
      !Number.isSafeInteger(hold.version) ||
      hold.version < 1
    ) {
      throw new Error("corrupt quarantine state");
    }
    out.push({ hold_id: holdId, version: hold.version, active: hold.active });
  }
  out.sort((a, b) => (a.hold_id < b.hold_id ? -1 : a.hold_id > b.hold_id ? 1 : 0));
  return out;
}

/**
 * Parse active hold IDs from a Fastly KV `quarantine:v1:<hash>` payload.
 */
export function parseFastlyQuarantineHolds(rawText: string): string[] {
  return parseFastlyQuarantineEntries(rawText)
    .filter((entry) => entry.active)
    .map((entry) => entry.hold_id);
}

function parseFastlyBlobRefs(rawText: string): string[] {
  const parsed = JSON.parse(rawText) as unknown;
  if (!Array.isArray(parsed)) {
    throw new Error("corrupt Fastly KV blob refs");
  }
  const refs: string[] = [];
  for (const item of parsed) {
    if (typeof item !== "string" || !HASH.test(item.toLowerCase())) {
      throw new Error("corrupt Fastly KV blob refs");
    }
    const lower = item.toLowerCase();
    if (!refs.includes(lower)) refs.push(lower);
  }
  return refs;
}

/**
 * Copy-on-write catalog overlay: Bunny SQL is the authoritative write primary; read misses fall
 * through to Fastly KV (`blossom_metadata`) without bloating SQL, and the first mutation on a
 * KV-only blob (`expectedRevision === 0`) atomically promotes it into SQL as `revision = 1`.
 */
export class FastlyKvOverlayCatalog implements Catalog {
  private readonly storeId: string;
  private readonly apiToken: string;
  private readonly readQuarantineFallback: boolean;
  private readonly backfillOnRead: boolean;
  readonly vanishImportVerified: boolean;
  private readonly apiBaseUrl: string;
  private readonly timeoutMs: number;
  readonly applyQuarantineAction?: Catalog["applyQuarantineAction"];

  constructor(
    private readonly primary: Catalog,
    config: FastlyKvOverlayConfig,
    private readonly fetcher: typeof fetch = fetch,
  ) {
    if (!/^[a-zA-Z0-9_-]{8,64}$/.test(config.storeId)) {
      throw new Error("valid Fastly KV storeId required");
    }
    if (!config.apiToken.trim()) {
      throw new Error("Fastly API token required");
    }
    const base = (config.apiBaseUrl ?? "https://api.fastly.com").replace(/\/+$/, "");
    if (!base.startsWith("https://")) {
      throw new Error("HTTPS Fastly API base URL required");
    }
    this.storeId = config.storeId;
    this.apiToken = config.apiToken.trim();
    this.readQuarantineFallback = config.readQuarantineFallback !== false;
    this.backfillOnRead = config.backfillOnRead === true;
    this.vanishImportVerified = config.vanishImportVerified === true;
    this.apiBaseUrl = base;
    this.timeoutMs = config.timeoutMs ?? 8_000;
    if (this.primary.applyQuarantineAction) {
      this.applyQuarantineAction = (hash, holdId, version, action, now, options) =>
        this.applyQuarantineActionImpl(hash, holdId, version, action, now, options);
    }
  }

  private async fetchKvKey(key: string): Promise<{ found: true; text: string } | { found: false }> {
    const url = `${this.apiBaseUrl}/resources/stores/kv/${this.storeId}/keys/${
      encodeURIComponent(key)
    }`;
    const res = await this.fetcher(url, {
      method: "GET",
      headers: { "Fastly-Key": this.apiToken },
      redirect: "error",
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (res.status === 404) {
      await res.body?.cancel();
      return { found: false };
    }
    if (!res.ok) {
      await res.body?.cancel();
      throw new Error(`Fastly KV fallback unavailable (${res.status})`);
    }
    return { found: true, text: await res.text() };
  }

  private async getInternal(hash: string, allowBackfill: boolean): Promise<BlobRecord | null> {
    const normalizedHash = hash.toLowerCase();
    const local = await this.primary.get(normalizedHash);
    if (local !== null) return local;

    // Read legacy keys sequentially so bounded purge workers never exceed
    // one concurrent fetch per worker on primary-catalog misses.
    const blobRes = await this.fetchKvKey(`blob:${normalizedHash}`);
    const tombstoneRes = await this.fetchKvKey(`tombstone:${normalizedHash}`);
    const refsRes = await this.fetchKvKey(`refs:${normalizedHash}`);
    let legacy: BlobRecord | null = null;
    if (tombstoneRes.found) {
      let raw: Record<string, unknown> = {};
      if (blobRes.found) {
        try {
          const parsed = JSON.parse(blobRes.text);
          if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
            raw = parsed as Record<string, unknown>;
          }
        } catch {
          // Tombstone still wins even if stale blob JSON is unreadable.
        }
      }
      const extraOwners = refsRes.found ? parseFastlyBlobRefs(refsRes.text) : [];
      legacy = parseFastlyKvBlob(normalizedHash, raw, true, extraOwners);
    } else if (blobRes.found) {
      const parsed = JSON.parse(blobRes.text);
      // Fastly Blossom writes literal JSON `null` to `blob:<hash>` as an erasure generation fence.
      if (parsed === null) return null;
      if (typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("corrupt Fastly KV blob metadata");
      }
      const extraOwners = refsRes.found ? parseFastlyBlobRefs(refsRes.text) : [];
      legacy = parseFastlyKvBlob(
        normalizedHash,
        parsed as Record<string, unknown>,
        false,
        extraOwners,
      );
    }
    if (legacy === null || !allowBackfill) return legacy;

    // Best-effort copy-on-read into primary (e.g. B2Catalog) so future reads never hit Fastly KV.
    try {
      const promoted: BlobRecord = { ...legacy, revision: 1 };
      const inserted = await this.primary.cas(normalizedHash, null, promoted);
      if (inserted) return promoted;
      // Concurrent writer beat us to primary; return the fresher primary record.
      const raced = await this.primary.get(normalizedHash);
      return raced ?? legacy;
    } catch {
      return legacy;
    }
  }

  async get(hash: string, options?: { backfill?: boolean }): Promise<BlobRecord | null> {
    return await this.getInternal(
      hash,
      options?.backfill === undefined ? this.backfillOnRead : options.backfill,
    );
  }

  async cas(
    hash: string,
    expectedRevision: number | null,
    value: BlobRecord,
    options?: CasOptions,
  ): Promise<boolean> {
    const normalizedHash = hash.toLowerCase();
    if (options?.requireUnquarantined && this.readQuarantineFallback) {
      if (!(await this.prepareUnquarantinedWrite(normalizedHash))) return false;
    }
    if (expectedRevision === 0) {
      if (value.revision !== 1) throw new Error("invalid revision");
      return await this.primary.cas(normalizedHash, null, value, options);
    }
    return await this.primary.cas(normalizedHash, expectedRevision, value, options);
  }

  private async fetchKvQuarantineEntries(normalizedHash: string): Promise<QuarantineHoldEntry[]> {
    const kvRes = await this.fetchKvKey(`quarantine:v1:${normalizedHash}`);
    if (!kvRes.found) return [];
    return parseFastlyQuarantineEntries(kvRes.text);
  }

  private async fetchKvQuarantineHolds(normalizedHash: string): Promise<string[]> {
    const entries = await this.fetchKvQuarantineEntries(normalizedHash);
    return entries.filter((e) => e.active).map((e) => e.hold_id);
  }

  private async prepareUnquarantinedWrite(normalizedHash: string): Promise<boolean> {
    if (!this.primary.getQuarantineHoldEntries) {
      return (await this.fetchKvQuarantineHolds(normalizedHash)).length === 0;
    }
    const localEntries = await this.primary.getQuarantineHoldEntries(normalizedHash);
    const kvEntries = await this.fetchKvQuarantineEntries(normalizedHash);
    const merged = mergeQuarantineEntries(localEntries, kvEntries);
    if (merged.some((entry) => entry.active)) return false;
    if (this.primary.applyQuarantineAction) {
      const localById = new Map(localEntries.map((entry) => [entry.hold_id, entry]));
      const now = Math.floor(Date.now() / 1000);
      for (const kv of kvEntries) {
        const local = localById.get(kv.hold_id);
        if (local?.active && !kv.active && kv.version > local.version) {
          await this.primary.applyQuarantineAction(
            normalizedHash,
            kv.hold_id,
            kv.version,
            "release",
            now,
          );
        }
      }
    }
    return true;
  }

  async getQuarantineHoldEntries(hash: string): Promise<QuarantineHoldEntry[]> {
    const normalizedHash = hash.toLowerCase();
    if (!this.primary.getQuarantineHoldEntries) {
      const localHolds = await this.primary.getQuarantineHolds(normalizedHash);
      const localSet = new Set(localHolds);
      const merged = new Map<string, QuarantineHoldEntry>();
      for (const hold_id of localHolds) {
        merged.set(hold_id, { hold_id, version: 1, active: true });
      }
      if (!this.readQuarantineFallback) {
        return Array.from(merged.values()).sort((a, b) =>
          a.hold_id < b.hold_id ? -1 : a.hold_id > b.hold_id ? 1 : 0
        );
      }
      const kvEntries = await this.fetchKvQuarantineEntries(normalizedHash);
      for (const kv of kvEntries) {
        if (localSet.has(kv.hold_id)) {
          // Unversioned primary holds have unknown version: never let a KV release discount them.
          if (kv.active) merged.set(kv.hold_id, kv);
        } else {
          merged.set(kv.hold_id, kv);
        }
      }
      if (merged.size > MAX_QUARANTINE_HOLDS) throw new Error("corrupt quarantine state");
      return Array.from(merged.values()).sort((a, b) =>
        a.hold_id < b.hold_id ? -1 : a.hold_id > b.hold_id ? 1 : 0
      );
    }
    const localEntries = await this.primary.getQuarantineHoldEntries(normalizedHash);
    if (!this.readQuarantineFallback) {
      return localEntries;
    }
    const kvEntries = await this.fetchKvQuarantineEntries(normalizedHash);
    if (kvEntries.length === 0) return localEntries;
    return mergeQuarantineEntries(localEntries, kvEntries);
  }

  async getQuarantineHolds(hash: string): Promise<string[]> {
    const normalizedHash = hash.toLowerCase();
    if (!this.readQuarantineFallback) {
      return await this.primary.getQuarantineHolds(normalizedHash);
    }
    if (this.primary.getQuarantineHoldEntries) {
      const entries = await this.getQuarantineHoldEntries(normalizedHash);
      return entries.filter((entry) => entry.active).map((entry) => entry.hold_id);
    }
    // Fallback for primaries without versioned quarantine entries (e.g. B2Catalog):
    // read primary and legacy holds sequentially so bounded purge workers issue
    // at most one fetch at a time.
    const localHolds = await this.primary.getQuarantineHolds(normalizedHash);
    const kvHolds = await this.fetchKvQuarantineHolds(normalizedHash);
    if (kvHolds.length === 0) return localHolds;
    const merged = new Set([...localHolds, ...kvHolds]);
    return Array.from(merged).sort();
  }

  async list(
    owner: string,
    limit: number,
    cursor?: string | null,
    options?: ListOptions,
  ): Promise<ListPage> {
    const bounded = Math.max(1, Math.min(limit, 100));
    const normalizedOwner = owner.toLowerCase();

    let kvOffset: number | null = null;
    if (cursor && cursor.startsWith("kv:")) {
      const rawOffset = cursor.slice(3);
      if (!/^\d+$/.test(rawOffset)) throw new Error("invalid cursor");
      kvOffset = Number(rawOffset);
      if (!Number.isSafeInteger(kvOffset)) throw new Error("invalid cursor");
    }

    let localItems: BlobRecord[] = [];
    let malformedHashExceptions = 0;
    let pendingIndexCleanupHashes: string[] = [];
    let pendingMalformedKeys: string[] = [];
    let completedUnlinkHashes: string[] = [];
    if (kvOffset === null) {
      // The SQL query filters SQL holds only. Keep the additional Fastly
      // lookups bounded and preserve the cursor of the unfiltered SQL page.
      const checkKvHolds = this.readQuarantineFallback && !options?.includeQuarantined;
      const versionedPrimary = Boolean(this.primary.getQuarantineHoldEntries);
      const sqlLimit = checkKvHolds ? Math.min(bounded, 10) : bounded;
      const localPage = await this.primary.list(
        normalizedOwner,
        sqlLimit,
        cursor,
        checkKvHolds && versionedPrimary ? { ...options, includeQuarantined: true } : options,
      );
      localItems = localPage.items;
      malformedHashExceptions = localPage.malformedHashExceptions ?? 0;
      pendingIndexCleanupHashes = localPage.pendingIndexCleanupHashes ?? [];
      pendingMalformedKeys = localPage.pendingMalformedKeys ?? [];
      completedUnlinkHashes = localPage.completedUnlinkHashes ?? [];
      if (checkKvHolds) {
        const holds = await Promise.all(
          localItems.map(({ hash }) =>
            versionedPrimary ? this.getQuarantineHolds(hash) : this.fetchKvQuarantineHolds(hash)
          ),
        );
        localItems = localItems.filter((_, index) => holds[index].length === 0);
      }
      if (localPage.nextCursor !== null) {
        return { ...localPage, items: localItems };
      }
    }

    const rawHashes: unknown[] = [];
    const indexed = new Set<string>();
    for (const key of [`list:${normalizedOwner}`, `archive-list:v1:${normalizedOwner}`]) {
      const kvList = await this.fetchKvKey(key);
      if (!kvList.found) continue;
      let entries: unknown;
      try {
        entries = JSON.parse(kvList.text);
      } catch {
        throw new Error("corrupt Fastly KV user list");
      }
      if (entries === null && key.startsWith("list:")) continue;
      if (!Array.isArray(entries)) throw new Error("corrupt Fastly KV user list");
      for (const entry of entries) {
        if (typeof entry === "string") {
          const hash = entry.toLowerCase();
          if (indexed.has(hash)) continue;
          indexed.add(hash);
        }
        rawHashes.push(entry);
      }
    }
    if (rawHashes.length === 0) {
      return {
        items: localItems,
        nextCursor: null,
        ...(malformedHashExceptions ? { malformedHashExceptions } : {}),
        ...(pendingIndexCleanupHashes.length ? { pendingIndexCleanupHashes } : {}),
        ...(pendingMalformedKeys.length ? { pendingMalformedKeys } : {}),
        ...(completedUnlinkHashes.length ? { completedUnlinkHashes } : {}),
      };
    }

    const seen = new Set(localItems.map((item) => item.hash));
    const merged = [...localItems];
    // Bound legacy work per page; callers can keep advancing even when a
    // page contains no visible or actionable records.
    const maxKvFetches = Math.min(bounded, 10);
    let kvFetches = 0;
    let idx = kvOffset ?? 0;
    // Promoted, malformed, or duplicate entries must not permit an unbounded
    // scan even when they don't consume the Fastly fetch budget.
    const scanEnd = Math.min(rawHashes.length, idx + 20);

    while (idx < scanEnd && merged.length < bounded && kvFetches < maxKvFetches) {
      const candidate = rawHashes[idx];
      idx++;
      const h = typeof candidate === "string" ? candidate.toLowerCase() : "";
      if (!HASH.test(h)) {
        malformedHashExceptions++;
        continue;
      }
      if (seen.has(h)) continue;
      seen.add(h);

      // Primary already had its own pages. A promoted or deleted row must not
      // reappear from the legacy owner index on a later page.
      const rec = await this.getInternal(h, false);
      if (rec !== null && rec.revision !== 0) continue;
      kvFetches++;

      if (!rec) continue;
      if (!rec.owners.includes(normalizedOwner)) continue;
      if (!options?.includeAllOwned) {
        if (rec.status === "deleted" || rec.status === "banned" || rec.held || rec.gate !== null) {
          continue;
        }
        if (!options?.includeRestricted && rec.status === "restricted") {
          continue;
        }
        if (!options?.includeQuarantined && (await this.getQuarantineHolds(h)).length > 0) {
          continue;
        }
      }
      merged.push(rec);
    }

    merged.sort((a, b) => (b.uploaded - a.uploaded) || a.hash.localeCompare(b.hash));
    const nextCursor = idx < rawHashes.length ? `kv:${idx}` : null;
    return {
      items: merged.slice(0, bounded),
      ...(malformedHashExceptions ? { malformedHashExceptions } : {}),
      ...(pendingIndexCleanupHashes.length ? { pendingIndexCleanupHashes } : {}),
      ...(pendingMalformedKeys.length ? { pendingMalformedKeys } : {}),
      ...(completedUnlinkHashes.length ? { completedUnlinkHashes } : {}),
      nextCursor,
    };
  }

  recent(limit: number): Promise<BlobRecord[]> {
    return this.primary.recent(limit);
  }

  recentPage(
    limit: number,
    cursor?: string | null,
  ): Promise<{ items: BlobRecord[]; nextCursor: string | null }> {
    return this.primary.recentPage
      ? this.primary.recentPage(limit, cursor)
      : this.primary.recent(limit).then((items) => ({ items, nextCursor: null }));
  }

  stats(): Promise<GlobalStats> {
    return this.primary.stats();
  }

  users(limit: number): Promise<UserSummary[]> {
    return this.primary.users(limit);
  }

  private async applyQuarantineActionImpl(
    hash: string,
    holdId: string,
    version: number,
    action: QuarantineAction,
    now: number,
    options?: { enqueuePurge?: boolean; reservedHoldIds?: readonly string[] },
  ): Promise<QuarantineHoldEntry[]> {
    if (!this.primary.applyQuarantineAction) {
      throw new Error("primary catalog does not support versioned quarantine holds");
    }
    const normalizedHash = hash.toLowerCase();
    validateQuarantineHoldId(holdId);
    validateQuarantineVersion(version);
    const nextActive = action === "hold";

    if (this.readQuarantineFallback) {
      const localEntries = this.primary.getQuarantineHoldEntries
        ? await this.primary.getQuarantineHoldEntries(normalizedHash)
        : (await this.primary.getQuarantineHolds(normalizedHash)).map((id) => ({
          hold_id: id,
          version: 1,
          active: true,
        }));
      const kvEntries = await this.fetchKvQuarantineEntries(normalizedHash);
      // Merge and fail closed on cross-catalog conflicts or capacity corruption
      // before evaluating version transitions or enqueuing any purge.
      const merged = mergeQuarantineEntries(localEntries, kvEntries);
      const effective = merged.find((entry) => entry.hold_id === holdId);
      const localEntry = localEntries.find((entry) => entry.hold_id === holdId);
      const kvEntry = kvEntries.find((entry) => entry.hold_id === holdId);

      if (effective && version === effective.version && nextActive !== effective.active) {
        throw new QuarantineConflictError(HOLD_VERSION_CONFLICT);
      }
      if (effective && version < effective.version) {
        if (options?.enqueuePurge) {
          await this.primary.enqueuePurge(
            normalizedHash,
            nextActive ? "quarantine_hold" : "quarantine_release",
            false,
            now,
          );
        }
        return merged;
      }
      // On an idempotent match against the merged state, skip primary write only
      // when primary already holds this version; if primary is stale behind KV,
      // advance primary atomically so SQL stays synchronized on replay.
      if (
        effective && version === effective.version && nextActive === effective.active &&
        localEntry && localEntry.version >= version
      ) {
        if (options?.enqueuePurge) {
          await this.primary.enqueuePurge(
            normalizedHash,
            nextActive ? "quarantine_hold" : "quarantine_release",
            false,
            now,
          );
        }
        return merged;
      }
      if (!nextActive && kvEntry?.active) {
        throw new Error(
          "cannot release Fastly KV quarantine hold while BLOSSOM_FASTLY_KV_READ_QUARANTINE is enabled",
        );
      }
      const reservedHoldIds = new Set<string>(options?.reservedHoldIds ?? []);
      for (const entry of kvEntries) reservedHoldIds.add(entry.hold_id);
      const updatedLocal = await this.primary.applyQuarantineAction(
        normalizedHash,
        holdId,
        version,
        action,
        now,
        { ...options, reservedHoldIds: Array.from(reservedHoldIds) },
      );
      return mergeQuarantineEntries(updatedLocal, kvEntries);
    }

    return await this.primary.applyQuarantineAction(
      normalizedHash,
      holdId,
      version,
      action,
      now,
      options,
    );
  }

  addQuarantineHold(hash: string, holdId: string, now: number): Promise<void> {
    return this.primary.addQuarantineHold(hash, holdId, now);
  }

  async removeQuarantineHold(hash: string, holdId: string): Promise<void> {
    const normalizedHash = hash.toLowerCase();
    if (this.readQuarantineFallback) {
      const kvHolds = await this.fetchKvQuarantineHolds(normalizedHash);
      if (kvHolds.includes(holdId)) {
        throw new Error(
          "cannot release Fastly KV quarantine hold while BLOSSOM_FASTLY_KV_READ_QUARANTINE is enabled",
        );
      }
    }
    await this.primary.removeQuarantineHold(normalizedHash, holdId);
  }

  getSubtitleJob(jobId: string): Promise<SubtitleJob | null> {
    return this.primary.getSubtitleJob(jobId);
  }

  getSubtitleByHash(hash: string, lang?: string): Promise<SubtitleJob | null> {
    return this.primary.getSubtitleByHash(hash, lang);
  }

  async upsertSubtitleJob(
    job: SubtitleJob,
    options?: { expectedRevision?: number; requireUnquarantined?: boolean },
  ): Promise<boolean> {
    const normalizedHash = job.video_sha256.toLowerCase();
    if (options?.requireUnquarantined && this.readQuarantineFallback) {
      if (!(await this.prepareUnquarantinedWrite(normalizedHash))) return false;
    }
    return await this.primary.upsertSubtitleJob(job, options);
  }

  async deleteSubtitleJobs(hash: string): Promise<{ remaining: boolean }> {
    const normalizedHash = hash.toLowerCase();
    if (this.readQuarantineFallback) {
      if (!(await this.prepareUnquarantinedWrite(normalizedHash))) {
        return { remaining: true };
      }
    }
    return this.primary.deleteSubtitleJobs
      ? await this.primary.deleteSubtitleJobs(normalizedHash)
      : { remaining: false };
  }

  enqueuePurge(
    hash: string,
    reason: string,
    deleteB2: boolean,
    now: number,
    vanishOwner?: string | null,
  ): Promise<void> {
    return this.primary.enqueuePurge(hash, reason, deleteB2, now, vanishOwner);
  }

  listDuePurges(now: number, limit: number): Promise<PurgeItem[]> {
    return this.primary.listDuePurges(now, limit);
  }

  drainPurgeFinalizations(
    limit: number,
    excludeIds?: ReadonlySet<string>,
    maxConcurrency?: number,
  ): Promise<{ completed: number; pending: number; errors: number; attempted: number }> {
    return this.primary.drainPurgeFinalizations
      ? this.primary.drainPurgeFinalizations(limit, excludeIds, maxConcurrency)
      : Promise.resolve({ completed: 0, pending: 0, errors: 0, attempted: 0 });
  }

  nextDrainTurn(): Promise<"due" | "finalizations"> {
    return this.primary.nextDrainTurn ? this.primary.nextDrainTurn() : Promise.resolve("due");
  }

  checkpointDuePurgeScan(afterId: PurgeItem["id"]): Promise<void> {
    return this.primary.checkpointDuePurgeScan
      ? this.primary.checkpointDuePurgeScan(afterId)
      : Promise.resolve();
  }

  listPendingVanishPurges(owner: string, limit: number): Promise<PurgeItem[]> {
    return this.primary.listPendingVanishPurges
      ? this.primary.listPendingVanishPurges(owner, limit)
      : Promise.resolve([]);
  }

  drainOwnerIndexCleanup(
    owner: string,
    limit: number,
    versionCursor?: string | null,
  ): Promise<{
    completedUnlinkHashes: string[];
    pendingHashes: string[];
    pendingMalformedKeys: string[];
    nextVersionCursor: string | null;
  }> {
    if (!this.primary.drainOwnerIndexCleanup) {
      if (versionCursor) throw new Error("invalid cursor");
      return Promise.resolve({
        completedUnlinkHashes: [],
        pendingHashes: [],
        pendingMalformedKeys: [],
        nextVersionCursor: null,
      });
    }
    return this.primary.drainOwnerIndexCleanup(owner, limit, versionCursor);
  }

  countPendingVanish(owner: string, options?: VanishCountOptions): Promise<number> {
    return this.primary.countPendingVanish
      ? this.primary.countPendingVanish(owner, options)
      : Promise.resolve(options?.observedOwned ?? 0);
  }

  ownerGeneration(owner: string): Promise<string | null> {
    return this.primary.ownerGeneration?.(owner) ?? Promise.resolve("sql");
  }

  acquireVanishLease(owner: string, now: number): Promise<VanishLease | null> {
    return this.primary.acquireVanishLease
      ? this.primary.acquireVanishLease(owner, now)
      : Promise.resolve(null);
  }

  releaseVanishLease(owner: string, lease: VanishLease, clearRow: boolean): Promise<void> {
    return this.primary.releaseVanishLease
      ? this.primary.releaseVanishLease(owner, lease, clearRow)
      : Promise.resolve();
  }

  getVanishCursor(owner: string): Promise<string | null> {
    return this.primary.getVanishCursor
      ? this.primary.getVanishCursor(owner)
      : Promise.resolve(null);
  }

  setVanishCursor(
    owner: string,
    cursor: string | null,
    now: number,
    lease?: VanishLease,
  ): Promise<void> {
    return this.primary.setVanishCursor
      ? this.primary.setVanishCursor(owner, cursor, now, lease)
      : Promise.resolve();
  }

  getVanishVersionCursor(owner: string): Promise<string | null> {
    return this.primary.getVanishVersionCursor
      ? this.primary.getVanishVersionCursor(owner)
      : Promise.resolve(null);
  }

  setVanishVersionCursor(
    owner: string,
    cursor: string | null,
    now: number,
    lease?: VanishLease,
  ): Promise<void> {
    return this.primary.setVanishVersionCursor
      ? this.primary.setVanishVersionCursor(owner, cursor, now, lease)
      : Promise.resolve();
  }

  completePurge(id: PurgeItem["id"]): Promise<void> {
    return this.primary.completePurge(id);
  }

  deferPurge(id: PurgeItem["id"], attempts: number, nextRetryAt: number): Promise<void> {
    return this.primary.deferPurge(id, attempts, nextRetryAt);
  }
}

export interface B2BlobsConfig {
  region: string;
  bucket: string;
  /** Empty string "" for canonical production bucket root, or isolated prefix ending in "/". */
  prefix: string;
  id: string;
  key: string;
  /** Optional bucket-scoped B2 Native API eraser key (listFiles + deleteFiles). */
  eraser?: { id: string; key: string; bucketId: string };
  /** An unmigrated GCS bucket blocks erasure even without both read credentials. */
  gcsFallback?: { bucket: string; id?: string; key?: string };
  /** Allow root prefix "" (production mode). Defaults false unless explicitly enabled. */
  allowCanonicalRoot?: boolean;
}

const UNSIGNED_DECIMAL = /^\d{1,32}$/;

function parseSingleByteRange(range: string | null): { start: string; end: string } | null {
  if (!range) return null;
  const trimmed = range.trim();
  if (!/^bytes=/i.test(trimmed) || trimmed.includes(",")) return null;
  const spec = trimmed.slice(6);
  const dash = spec.indexOf("-");
  if (dash === -1 || spec.indexOf("-", dash + 1) !== -1) return null;
  const start = spec.slice(0, dash);
  const end = spec.slice(dash + 1);
  if (start === "" && end === "") return null;
  if (start !== "" && !UNSIGNED_DECIMAL.test(start)) return null;
  if (end !== "" && !UNSIGNED_DECIMAL.test(end)) return null;
  if (start !== "" && end !== "" && BigInt(start) > BigInt(end)) return null;
  return { start, end };
}

function resolveByteSpan(
  parsed: { start: string; end: string },
  size: number,
): { start: bigint; end: bigint } | null {
  if (!Number.isSafeInteger(size) || size <= 0) return null;
  const total = BigInt(size);
  if (parsed.start === "") {
    const suffix = BigInt(parsed.end);
    if (suffix === 0n) return null;
    const start = suffix >= total ? 0n : total - suffix;
    return { start, end: total - 1n };
  }
  const start = BigInt(parsed.start);
  if (start >= total) return null;
  const end = parsed.end === ""
    ? total - 1n
    : BigInt(parsed.end) >= total
    ? total - 1n
    : BigInt(parsed.end);
  return start <= end ? { start, end } : null;
}

/**
 * Private Backblaze B2 S3 SigV4 blob adapter with optional GCS fallback and B2 Native all-version erasure.
 */
export class B2Blobs implements Blobs {
  readonly hasUncoveredStorage: boolean;
  private readonly aws: AwsClient;
  private readonly gcsAws: AwsClient | null;
  private readonly bucket: string;
  private readonly endpoint: string;
  private readonly gcsEndpoint: string | null;
  private readonly prefix: string;
  private readonly eraser?: { id: string; key: string; bucketId: string };

  constructor(
    config: B2BlobsConfig,
    private readonly fetcher: typeof fetch = fetch,
  ) {
    if (
      !/^(us-east|us-west|eu-central|ca-east)-\d{3}$/.test(config.region) ||
      !/^[a-z0-9][a-z0-9-]{2,61}[a-z0-9]$/.test(config.bucket)
    ) {
      throw new Error("valid B2 region and bucket required");
    }
    if (config.prefix === "") {
      if (!config.allowCanonicalRoot) {
        throw new Error("canonical root prefix requires allowCanonicalRoot=true");
      }
    } else if (
      !/^blossom-runtime-spike\/[0-9a-f-]{36}\/$/.test(config.prefix) &&
      !(config.allowCanonicalRoot && /^[a-z0-9][a-z0-9/_-]{0,120}\/$/.test(config.prefix))
    ) {
      throw new Error("invalid B2 object prefix");
    }
    this.prefix = config.prefix;
    this.bucket = config.bucket;
    this.endpoint = `https://s3.${config.region}.backblazeb2.com/${config.bucket}/${config.prefix}`;
    this.aws = new AwsClient({
      accessKeyId: config.id,
      secretAccessKey: config.key,
      service: "s3",
      region: config.region,
      retries: 0,
    });
    this.eraser = config.eraser;
    this.hasUncoveredStorage = Boolean(config.gcsFallback);
    if (config.gcsFallback?.id && config.gcsFallback.key) {
      this.gcsEndpoint = `https://storage.googleapis.com/${config.gcsFallback.bucket}/`;
      this.gcsAws = new AwsClient({
        accessKeyId: config.gcsFallback.id,
        secretAccessKey: config.gcsFallback.key,
        service: "s3",
        region: "auto",
        retries: 0,
      });
    } else {
      this.gcsEndpoint = null;
      this.gcsAws = null;
    }
  }

  private validateKey(key: string): string {
    if (!CANONICAL_KEY_RE.test(key)) {
      throw new Error("invalid object key");
    }
    return key;
  }

  private async signedRead(
    aws: AwsClient,
    url: string,
    request: Request,
    options?: { expectedSize?: number },
  ): Promise<Response> {
    const headers = new Headers();
    const range = normalizeCachedMediaRange(request.headers.get("range"), options?.expectedSize);
    if (range) headers.set("range", range);
    const signed = await aws.sign(url, { method: request.method, headers });
    const result = await fetchTransfer(
      this.fetcher,
      signed,
      {
        redirect: "error",
        signal: request.signal,
      },
      15_000,
    );
    if (![200, 206, 403, 404, 416].includes(result.status)) {
      await result.body?.cancel();
      throw new Error(`storage unavailable (${result.status})`);
    }
    const safe = new Headers();
    for (const name of SAFE_READ_HEADERS) {
      const value = result.headers.get(name);
      if (value !== null) safe.set(name, value);
    }
    // B2 returns 403 when key lacks listFiles on a missing object; normalize to 404.
    const status = result.status === 403 ? 404 : result.status;
    if (status === 404 || status === 416) {
      await result.body?.cancel();
      safe.delete("content-length");
      safe.delete("content-type");
      safe.delete("etag");
      return new Response(null, { status, headers: safe });
    }
    return new Response(result.body, { status, headers: safe });
  }

  async read(
    key: string,
    request: Request,
    options?: { expectedSize?: number },
  ): Promise<Response> {
    const valid = this.validateKey(key);
    const primary = await this.signedRead(this.aws, this.endpoint + valid, request, options);
    if (primary.status !== 404 || !this.gcsAws || !this.gcsEndpoint) {
      return primary;
    }
    return await this.signedRead(this.gcsAws, this.gcsEndpoint + valid, request, options);
  }

  private async signedPinnedRead(
    provider: "b2" | "gcs",
    aws: AwsClient,
    url: string,
    versionHeader: "x-amz-version-id" | "x-goog-generation",
    expectedVersion: string,
    expectedSize: number,
    request: Request,
  ): Promise<PinnedReadResult | null> {
    const method = request.method.toUpperCase();
    const isHead = method === "HEAD";
    const parsedRange = isHead ? null : parseSingleByteRange(request.headers.get("range"));
    const span = parsedRange ? resolveByteSpan(parsedRange, expectedSize) : null;
    const headers = new Headers();
    if (parsedRange) {
      headers.set("range", span ? `bytes=${span.start}-${span.end}` : `bytes=${expectedSize}-`);
    }
    const signed = await aws.sign(url, { method, headers });
    const result = await fetchTransfer(
      this.fetcher,
      signed,
      {
        redirect: "error",
        signal: request.signal,
      },
      15_000,
    );
    const status = provider === "b2" && result.status === 403 ? 404 : result.status;
    // A 400 on a locally-constructed canonical key/range indicates an unusable
    // pinned version for this bucket/prefix (for example B2 InvalidVersionId);
    // return null so callers can try the next pinned store or full-hash fallback.
    if (status === 404 || status === 400) {
      await result.body?.cancel();
      return null;
    }
    if (![200, 206, 416].includes(status)) {
      await result.body?.cancel();
      throw new Error(`storage unavailable (${result.status})`);
    }
    const bad = async (): Promise<PinnedReadResult> => {
      await result.body?.cancel();
      return { response: new Response(null, { status: 502 }), provider, version: expectedVersion };
    };
    const observedVersion = result.headers.get(versionHeader);
    if (status === 416) {
      await result.body?.cancel();
      const contentRange = result.headers.get("content-range");
      const versionConflict = observedVersion !== null && observedVersion !== expectedVersion;
      const rangeMatches = parsedRange !== null && span === null &&
        (contentRange === null || contentRange.toLowerCase() === `bytes */${expectedSize}`);
      if (versionConflict || !rangeMatches) {
        return {
          response: new Response(null, { status: 502 }),
          provider,
          version: expectedVersion,
        };
      }
      return {
        response: new Response(null, {
          status: 416,
          headers: {
            "content-length": "0",
            "content-range": `bytes */${expectedSize}`,
          },
        }),
        provider,
        version: expectedVersion,
      };
    }
    if (!isHead && !result.body) return await bad();
    if (observedVersion !== expectedVersion) return await bad();
    const encoding = result.headers.get("content-encoding");
    if (encoding !== null && encoding !== "identity") return await bad();
    const length = result.headers.get("content-length");
    if (!length || !/^[1-9][0-9]*$/.test(length)) return await bad();
    const contentRange = result.headers.get("content-range");
    if (status === 200) {
      if (length !== String(expectedSize) || contentRange !== null) return await bad();
    } else {
      if (
        isHead || !span ||
        contentRange !== `bytes ${span.start}-${span.end}/${expectedSize}` ||
        length !== String(span.end - span.start + 1n)
      ) return await bad();
    }
    const safe = new Headers();
    for (const name of SAFE_READ_HEADERS) {
      const value = result.headers.get(name);
      if (value !== null) safe.set(name, value);
    }
    if (isHead) await result.body?.cancel();
    return {
      response: new Response(isHead ? null : result.body, { status, headers: safe }),
      provider,
      version: expectedVersion,
    };
  }

  async readPinned(
    key: string,
    request: Request,
    options: PinnedReadOptions,
  ): Promise<PinnedReadResult | null> {
    const valid = this.validateKey(key);
    if (!Number.isSafeInteger(options.expectedSize) || options.expectedSize < 1) {
      return null;
    }
    const hasPinnedGcs = Boolean(
      this.gcsAws && this.gcsEndpoint && isValidGcsGeneration(options.gcsGeneration),
    );
    if (isValidB2VersionId(options.b2Version)) {
      const b2Url = `${this.endpoint}${valid}?versionId=${encodeURIComponent(options.b2Version)}`;
      try {
        const b2 = await this.signedPinnedRead(
          "b2",
          this.aws,
          b2Url,
          "x-amz-version-id",
          options.b2Version,
          options.expectedSize,
          request,
        );
        if (b2) return b2;
      } catch (error) {
        // Fall through to a verified GCS generation only on B2 transport/5xx errors;
        // integrity/framing failures return a 502 response above and never fall through.
        if (!hasPinnedGcs || request.signal.aborted) throw error;
      }
    }
    if (this.gcsAws && this.gcsEndpoint && isValidGcsGeneration(options.gcsGeneration)) {
      const gcsUrl = `${this.gcsEndpoint}${valid}?generation=${
        encodeURIComponent(options.gcsGeneration)
      }`;
      return await this.signedPinnedRead(
        "gcs",
        this.gcsAws,
        gcsUrl,
        "x-goog-generation",
        options.gcsGeneration,
        options.expectedSize,
        request,
      );
    }
    return null;
  }

  async write(key: string, body: Uint8Array<ArrayBuffer>, type: string): Promise<string | void> {
    const valid = this.validateKey(key);
    const signed = await this.aws.sign(this.endpoint + valid, {
      method: "PUT",
      body,
      headers: { "content-type": type, "cache-control": "private, no-store" },
    });
    const result = await this.fetcher(signed, {
      redirect: "error",
      signal: AbortSignal.timeout(20_000),
    });
    const versionId = result.headers.get("x-amz-version-id");
    await result.body?.cancel().catch(() => {});
    // A timeout, transport failure or upstream error can still leave a live write.
    if ([400, 401, 403, 413].includes(result.status)) {
      throw new StorageWriteRejected(`storage write rejected (${result.status})`);
    }
    if (!result.ok) throw new Error(`storage write not confirmed (${result.status})`);
    return isValidB2VersionId(versionId) ? versionId : undefined;
  }

  /**
   * Enumerate and delete every B2 version under `<prefix><hash>` using B2 Native API.
   * Returns `{ deleted, remaining }` so the purge outbox can retry bounded batches.
   */
  async deletePrefix(
    hashPrefix: string,
    stillDeletable?: () => Promise<boolean>,
  ): Promise<{ deleted: number; remaining: boolean }> {
    if (!HASH.test(hashPrefix)) throw new Error("invalid erasure hash");
    if (!this.eraser) throw new Error("B2 eraser credentials not configured");

    const basic = btoa(`${this.eraser.id}:${this.eraser.key}`);
    const authRes = await this.fetcher(
      "https://api.backblazeb2.com/b2api/v4/b2_authorize_account",
      {
        headers: { authorization: `Basic ${basic}` },
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
      },
    );
    if (!authRes.ok) {
      await authRes.body?.cancel();
      throw new Error(`b2_authorize_account failed (${authRes.status})`);
    }
    const authJson = await authRes.json() as {
      authorizationToken: string;
      apiInfo: {
        storageApi: {
          apiUrl: string;
          allowed?: {
            buckets?: { id: string; name: string | null }[] | null;
            capabilities?: string[] | null;
            namePrefix?: string | null;
          };
        };
      };
    };
    const { apiUrl, allowed } = authJson.apiInfo.storageApi;
    const authToken = authJson.authorizationToken;
    const fullPrefix = `${this.prefix}${hashPrefix}`;

    const { bucketId } = this.eraser;
    const capabilities = Array.isArray(allowed?.capabilities) ? allowed.capabilities : null;
    const hasExactCapabilities = capabilities !== null &&
      capabilities.length === 2 &&
      new Set(capabilities).size === 2 &&
      capabilities.includes("listFiles") &&
      capabilities.includes("deleteFiles");
    // S3 addresses the media bucket by name, while Native lists by ID.
    // Enforce the vanish contract: a dedicated credential restricted solely to
    // the configured media bucket with exactly `listFiles` and `deleteFiles`,
    // and prefix visibility covering the entire requested hash prefix.
    if (
      !bucketId || !Array.isArray(allowed?.buckets) ||
      allowed.buckets.length !== 1 ||
      allowed.buckets[0]?.id !== bucketId ||
      allowed.buckets[0]?.name !== this.bucket ||
      !hasExactCapabilities ||
      (allowed.namePrefix != null && (typeof allowed.namePrefix !== "string" ||
        !fullPrefix.startsWith(allowed.namePrefix)))
    ) {
      throw new Error("B2 eraser scope does not verify the media bucket and prefix");
    }
    const listVersions = async () => {
      const listRes = await this.fetcher(`${apiUrl}/b2api/v4/b2_list_file_versions`, {
        method: "POST",
        headers: { authorization: authToken, "content-type": "application/json" },
        body: JSON.stringify({
          bucketId,
          prefix: fullPrefix,
          maxFileCount: 100,
        }),
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
      if (!listRes.ok) {
        await listRes.body?.cancel();
        throw new Error(`b2_list_file_versions failed (${listRes.status})`);
      }
      const listed = await listRes.json() as {
        files: { fileName: string; fileId: string }[];
        nextFileName: string | null;
      };

      // Every version under this exact bucket prefix belongs to the hash,
      // including hide markers and derivatives with nonstandard suffixes.
      // Reject a malformed page before deleting any of its versions.
      if (
        !Array.isArray(listed.files) ||
        listed.files.some((file) =>
          typeof file?.fileName !== "string" || !file.fileName.startsWith(fullPrefix) ||
          typeof file.fileId !== "string" || !file.fileId
        )
      ) throw new Error("invalid B2 version list");

      return { matching: listed.files, more: listed.nextFileName !== null };
    };
    const { matching, more } = await listVersions();

    // Check after listing, including when the prefix appears empty.
    if (stillDeletable && !await stillDeletable()) return { deleted: 0, remaining: true };

    let deleted = 0;
    const batch = matching.slice(0, 20);
    for (const file of batch) {
      // A hold or catalog change can land while the previous delete is in flight.
      if (deleted > 0 && stillDeletable && !await stillDeletable()) {
        return { deleted, remaining: true };
      }
      const delRes = await this.fetcher(`${apiUrl}/b2api/v4/b2_delete_file_version`, {
        method: "POST",
        headers: { authorization: authToken, "content-type": "application/json" },
        body: JSON.stringify({ fileName: file.fileName, fileId: file.fileId }),
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
      });
      await delRes.body?.cancel();
      if (!delRes.ok && delRes.status !== 404) {
        throw new Error(`b2_delete_file_version failed (${delRes.status})`);
      }
      deleted++;
    }

    if (matching.length > batch.length || more) return { deleted, remaining: true };
    // A successful delete addresses only the listed version IDs. Confirm the
    // prefix is empty before acknowledging completion to the janitor.
    if (!deleted) return { deleted, remaining: false };
    const verified = await listVersions();
    return { deleted, remaining: verified.more || verified.matching.length > 0 };
  }
}

/**
 * Bunny CDN targeted URL/wildcard purge client.
 * Purges `/<hash>` and `/<hash>*` across every configured custom and vendor hostname.
 */
export class BunnyPurger implements CdnPurger {
  constructor(
    private readonly apiKey: string,
    private readonly hosts: string[],
    private readonly fetcher: typeof fetch = fetch,
  ) {
    if (!apiKey.trim()) throw new Error("Bunny API key required");
    if (!hosts.length) throw new Error("at least one purge host required");
  }

  async purgeHash(hash: string): Promise<void> {
    if (!HASH.test(hash)) throw new Error("invalid purge hash");
    for (const host of this.hosts) {
      for (const target of [`https://${host}/${hash}`, `https://${host}/${hash}*`]) {
        const url = `https://api.bunny.net/purge?url=${encodeURIComponent(target)}`;
        const res = await this.fetcher(url, {
          method: "POST",
          headers: { AccessKey: this.apiKey },
          redirect: "error",
          signal: AbortSignal.timeout(10_000),
        });
        await res.body?.cancel();
        if (!res.ok) {
          throw new Error(`Bunny purge failed (${res.status}) for ${host}`);
        }
      }
    }
  }
}
