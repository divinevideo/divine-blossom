// Real SQLite + SigV4 + B2 erasure + Bunny purge adapter tests.

import { DatabaseSync } from "node:sqlite";
import { withTransferClock } from "./transfer_test_support.ts";
import { sqliteExecutor } from "./sql_test_support.ts";
import {
  B2Blobs,
  BunnyPurger,
  FastlyKvOverlayCatalog,
  normalizeCachedMediaRange,
  SqlCatalog,
} from "./adapters.ts";
import { type BlobRecord, type Catalog, evaluateAccess, QuarantineConflictError } from "./types.ts";

function equal(a: unknown, b: unknown) {
  if (JSON.stringify(a) !== JSON.stringify(b)) {
    throw new Error(`values differ:\n  got:  ${JSON.stringify(a)}\n  want: ${JSON.stringify(b)}`);
  }
}

async function rejects(fn: () => unknown) {
  let rejected = false;
  try {
    await fn();
  } catch {
    rejected = true;
  }
  equal(rejected, true);
}

const HASH = "a".repeat(64);
const HASH2 = "d".repeat(64);
const OWNER = "b".repeat(64);
const ROW: BlobRecord = {
  hash: HASH,
  revision: 1,
  size: 3,
  type: "video/mp4",
  uploaded: 1800000000,
  owners: [OWNER],
  status: "pending",
  ageRestricted: false,
  held: false,
  gate: null,
  cleanupPending: false,
};

Deno.test("SQL adapter executes atomic CAS, indexed owner pagination, quarantine, subtitles, and purge outbox", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const catalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  try {
    equal(await catalog.get(HASH), null);
    equal(await catalog.cas(HASH, null, ROW), true);
    equal(await catalog.cas(HASH, null, ROW), false);
    equal((await catalog.get(HASH))?.hash, HASH);

    const concurrent = await Promise.all(
      Array.from(
        { length: 10 },
        () => catalog.cas(HASH, 1, { ...ROW, revision: 2, status: "active" }),
      ),
    );
    equal(concurrent.filter(Boolean).length, 1);

    // Insert second blob and verify cursor pagination via blob_owners index
    equal(
      await catalog.cas(HASH2, null, {
        ...ROW,
        hash: HASH2,
        uploaded: 1800000005,
        status: "active",
      }),
      true,
    );
    const page1 = await catalog.list(OWNER, 1);
    equal(page1.items.length, 1);
    equal(page1.items[0].hash, HASH2);
    equal(page1.nextCursor !== null, true);

    const page2 = await catalog.list(OWNER, 1, page1.nextCursor);
    equal(page2.items.length, 1);
    equal(page2.items[0].hash, HASH);
    equal(page2.nextCursor, null);

    // Stats & users
    const stats = await catalog.stats();
    equal(stats.total_blobs, 2);
    equal(stats.total_bytes, 6);
    const users = await catalog.users(10);
    equal(users.length, 1);
    equal(users[0].blob_count, 2);

    // Quarantine holds
    await catalog.addQuarantineHold(HASH, "hold-1", 1800000100);
    equal(await catalog.getQuarantineHolds(HASH), ["hold-1"]);
    // Uploads must not publish if a hold arrived after the admission read.
    equal(
      await catalog.cas(HASH, 2, { ...ROW, revision: 3 }, { requireUnquarantined: true }),
      false,
    );
    const heldNewHash = "e".repeat(64);
    await catalog.addQuarantineHold(heldNewHash, "hold-2", 1800000100);
    equal(
      await catalog.cas(heldNewHash, null, { ...ROW, hash: heldNewHash }, {
        requireUnquarantined: true,
      }),
      false,
    );
    equal(await catalog.get(heldNewHash), null);
    await catalog.removeQuarantineHold(HASH, "hold-1");
    equal(await catalog.getQuarantineHolds(HASH), []);

    // Subtitles
    await catalog.upsertSubtitleJob({
      job_id: "job-1",
      video_sha256: HASH,
      lang: "en",
      status: "queued",
      vtt_key: `${HASH}.vtt`,
      error: null,
      created_at: 1800000100,
      updated_at: 1800000100,
    });
    equal((await catalog.getSubtitleJob("job-1"))?.status, "queued");
    equal((await catalog.getSubtitleByHash(HASH, "en"))?.job_id, "job-1");

    // Purge outbox
    await catalog.enqueuePurge(HASH, "owner_delete", true, 1800000100);
    const due = await catalog.listDuePurges(1800000100, 10);
    equal(due.length, 1);
    await catalog.deferPurge(due[0].id, 1, 1800000200);
    equal((await catalog.listDuePurges(1800000150, 10)).length, 0);
    equal((await catalog.listDuePurges(1800000200, 10)).length, 1);
    await catalog.completePurge(due[0].id);
    equal((await catalog.listDuePurges(1800000300, 10)).length, 0);

    // Deleting removes from blob_owners index
    equal(
      await catalog.cas(HASH, 2, { ...ROW, revision: 3, status: "deleted", cleanupPending: true }),
      true,
    );
    equal((await catalog.list(OWNER, 100)).items.length, 1);
    await rejects(() => catalog.cas(HASH, 3, { ...ROW, revision: 9 }));
    db.prepare("UPDATE blobs SET body = ? WHERE hash = ?").run('{"status":"active"}', HASH);
    await rejects(() => catalog.get(HASH));
  } finally {
    db.close();
  }
});

const B2_CONFIG = {
  region: "us-east-005",
  bucket: "synthetic-spike-bucket",
  prefix: "blossom-runtime-spike/00000000-0000-4000-8000-000000000001/",
  id: "synthetic-id",
  key: "synthetic-secret",
};

Deno.test("missing/range errors normalize 403/404 and never expose provider diagnostics", async () => {
  for (const [providerStatus, expectedStatus] of [[403, 404], [404, 404], [416, 416]]) {
    const blobs = new B2Blobs(
      B2_CONFIG,
      () =>
        Promise.resolve(
          new Response("provider diagnostics", {
            status: providerStatus,
            headers: {
              "content-length": "20",
              "content-type": "application/xml",
              "content-range": "bytes */3",
            },
          }),
        ),
    );
    const result = await blobs.read(HASH, new Request("https://spike.invalid"));
    equal(result.status, expectedStatus);
    equal(await result.text(), "");
    equal(result.headers.get("content-length"), null);
  }
});

Deno.test("S3 read signs fixed key and range, strips viewer credentials and provider headers", async () => {
  let calls = 0;
  const blobs = new B2Blobs(B2_CONFIG, (input, init) => {
    calls++;
    const req = input as Request;
    equal(
      req.url,
      `https://s3.us-east-005.backblazeb2.com/${B2_CONFIG.bucket}/${B2_CONFIG.prefix}${HASH}/hls/master.m3u8`,
    );
    equal(req.headers.get("range"), "bytes=0-2");
    equal(req.headers.get("cookie"), null);
    equal(req.headers.get("authorization")?.startsWith("AWS4-HMAC-SHA256 "), true);
    equal(init?.redirect, "error");
    return Promise.resolve(
      new Response("abc", {
        status: 206,
        headers: {
          "content-type": "application/vnd.apple.mpegurl",
          "content-range": "bytes 0-2/10",
          "content-length": "3",
          "x-bz-file-id": "must-not-reach-viewer",
          "set-cookie": "unsafe=1",
        },
      }),
    );
  });
  const result = await blobs.read(
    `${HASH}/hls/master.m3u8`,
    new Request(`https://spike.invalid/${HASH}`, {
      headers: {
        range: "bytes=0-2",
        authorization: "Nostr synthetic",
        cookie: "viewer=private",
      },
    }),
  );
  equal(result.status, 206);
  equal(result.headers.get("content-range"), "bytes 0-2/10");
  equal(result.headers.get("x-bz-file-id"), null);
  equal(result.headers.get("set-cookie"), null);
  await result.body?.cancel();
  await rejects(() => blobs.read(`../${HASH}`, new Request("https://spike.invalid")));
  equal(calls, 1);
});

function versionedB2Fixture() {
  const deletedIds: string[] = [];
  const blobs = new B2Blobs(
    {
      ...B2_CONFIG,
      prefix: "",
      allowCanonicalRoot: true,
      eraser: { id: "eraser-id", key: "eraser-key", bucketId: "bucket-1" },
    },
    (input, init) => {
      const url = typeof input === "string" ? input : (input as Request).url;
      if (url.endsWith("/b2_authorize_account")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              authorizationToken: "tok",
              apiInfo: {
                storageApi: {
                  apiUrl: "https://api005.backblazeb2.com",
                  allowed: {
                    buckets: [{ id: "bucket-1", name: B2_CONFIG.bucket }],
                    capabilities: ["listFiles", "deleteFiles"],
                    namePrefix: null,
                  },
                },
              },
            }),
          ),
        );
      }
      if (url.endsWith("/b2_list_file_versions")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              files: deletedIds.length === 3
                ? [{ fileName: `${HASH}-thumbnail.jpg`, fileId: "late", action: "hide" }]
                : deletedIds.length
                ? []
                : [
                  { fileName: HASH, fileId: "f1" },
                  { fileName: `${HASH}-thumbnail.jpg`, fileId: "f3" },
                  { fileName: `${HASH}/hls/master.m3u8`, fileId: "f2" },
                ],
              nextFileName: null,
            }),
          ),
        );
      }
      if (url.endsWith("/b2_delete_file_version")) {
        const body = JSON.parse(String(init?.body)) as { fileId: string };
        deletedIds.push(body.fileId);
        return Promise.resolve(new Response(JSON.stringify({ fileId: body.fileId })));
      }
      throw new Error(`unexpected fetch ${url}`);
    },
  );
  return { blobs, deletedIds };
}

Deno.test("B2 stops a version batch when a hold arrives after the first deletion", async () => {
  const { blobs, deletedIds } = versionedB2Fixture();
  const interrupted = await blobs.deletePrefix(
    HASH,
    () => Promise.resolve(deletedIds.length === 0),
  );
  equal(deletedIds, ["f1"]);
  equal(interrupted, { deleted: 1, remaining: true });
});

Deno.test("B2 Native deletePrefix erases all versions and BunnyPurger purges exact + wildcard URLs", async () => {
  const { blobs, deletedIds } = versionedB2Fixture();
  const withdrawn = await blobs.deletePrefix(HASH, () => Promise.resolve(false));
  equal(withdrawn, { deleted: 0, remaining: true });
  equal(deletedIds, []);

  const erased = await blobs.deletePrefix(HASH);
  equal(erased, { deleted: 3, remaining: true });
  equal(deletedIds, ["f1", "f3", "f2"]);
  equal(await blobs.deletePrefix(HASH), { deleted: 1, remaining: false });
  equal(deletedIds, ["f1", "f3", "f2", "late"]);

  const purgedUrls: string[] = [];
  const purger = new BunnyPurger("synthetic-bunny-key", ["media.divine.video"], (input) => {
    purgedUrls.push(String(input));
    return Promise.resolve(new Response(null, { status: 200 }));
  });
  await purger.purgeHash(HASH);
  equal(purgedUrls.length, 2);
  equal(purgedUrls[0].includes(encodeURIComponent(`https://media.divine.video/${HASH}`)), true);
  equal(purgedUrls[1].includes(encodeURIComponent(`https://media.divine.video/${HASH}*`)), true);
});

Deno.test("normalizeCachedMediaRange clamps oversized closed and suffix ranges and preserves safe ranges", async () => {
  // Oversized 5 MiB CDN cache slice against a smaller video clamps end to size - 1.
  equal(normalizeCachedMediaRange("bytes=0-5242879", 5_017_179), "bytes=0-5017178");
  equal(normalizeCachedMediaRange("bytes=1000-5242879", 5_017_179), "bytes=1000-5017178");
  // Oversized suffix range clamps to full object.
  equal(normalizeCachedMediaRange("bytes=-9999999", 5_017_179), "bytes=0-5017178");
  // Open-ended, in-bounds, start >= size, unknown/zero size, and multi-range stay untouched.
  equal(normalizeCachedMediaRange("bytes=1000-", 5_017_179), "bytes=1000-");
  equal(normalizeCachedMediaRange("bytes=0-1023", 5_017_179), "bytes=0-1023");
  equal(normalizeCachedMediaRange("bytes=-500", 5_017_179), "bytes=-500");
  equal(normalizeCachedMediaRange("bytes=-5017179", 5_017_179), "bytes=-5017179");
  equal(normalizeCachedMediaRange("bytes=5017179-5242879", 5_017_179), "bytes=5017179-5242879");
  equal(normalizeCachedMediaRange("bytes=0-5242879", undefined), "bytes=0-5242879");
  equal(normalizeCachedMediaRange("bytes=0-5242879", 0), "bytes=0-5242879");
  equal(normalizeCachedMediaRange("bytes=0-10, 20-30", 5_017_179), "bytes=0-10, 20-30");
  equal(normalizeCachedMediaRange(null, 5_017_179), null);

  // Verify B2Blobs.read actually signs the clamped Range header when expectedSize is passed.
  let seenRange: string | null = null;
  const blobs = new B2Blobs(B2_CONFIG, (input) => {
    const req = input as Request;
    seenRange = req.headers.get("range");
    return Promise.resolve(
      new Response(new Uint8Array(10), {
        status: 206,
        headers: { "content-range": "bytes 0-9/10", "content-type": "video/mp4" },
      }),
    );
  });
  const res = await blobs.read(
    HASH,
    new Request("https://media.invalid", { headers: { range: "bytes=0-5242879" } }),
    { expectedSize: 10 },
  );
  equal(res.status, 206);
  equal(seenRange, "bytes=0-9");
  await res.body?.cancel();
});

Deno.test("FastlyKvOverlayCatalog serves KV misses copy-on-write, enforces tombstones/quarantine, and promotes atomically on CAS", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const sqlCatalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));

  const kvHash = "1".repeat(64);
  const tombHash = "2".repeat(64);
  const quarHash = "3".repeat(64);
  const brokenHash = "4".repeat(64);
  const nullFenceHash = "5".repeat(64);
  const missingStatusHash = "6".repeat(64);
  const badQuarHash = "7".repeat(64);
  const coOwner = "c".repeat(64);
  // Also create 12 extra KV blobs to verify kv:<offset> pagination and vanish convergence past cap.
  const bulkHashes = Array.from({ length: 12 }, (_, i) => `8${String(i).padStart(63, "0")}`);
  const kvStore = new Map<string, string>([
    [
      `blob:${kvHash}`,
      JSON.stringify({
        sha256: kvHash,
        size: 4096,
        type: "video/mp4",
        uploaded: "2026-11-21T06:34:42Z",
        owner: OWNER,
        status: "active",
        dim: "720x720",
        transcode_status: "complete",
        transcode_generation: 7,
        video_encoding_allowed: false,
      }),
    ],
    [`refs:${kvHash}`, JSON.stringify([OWNER, coOwner])],
    [
      `blob:${tombHash}`,
      JSON.stringify({
        sha256: tombHash,
        size: 100,
        type: "video/mp4",
        uploaded: 1700000000,
        owner: OWNER,
        status: "active",
      }),
    ],
    [`tombstone:${tombHash}`, JSON.stringify({ deleted_at: 1700000100 })],
    [`refs:${tombHash}`, JSON.stringify([OWNER, coOwner.toUpperCase()])],
    [
      `blob:${quarHash}`,
      JSON.stringify({
        sha256: quarHash,
        size: 200,
        type: "video/mp4",
        uploaded: 1700000001,
        owner: OWNER,
        status: "active",
      }),
    ],
    [
      `quarantine:v1:${quarHash}`,
      JSON.stringify({
        version: 1,
        holds: { "review:1": { version: 1, active: true }, "old:0": { version: 1, active: false } },
      }),
    ],
    [`blob:${nullFenceHash}`, "null"],
    [
      `blob:${missingStatusHash}`,
      JSON.stringify({ sha256: missingStatusHash, size: 10, owner: OWNER }),
    ],
    [
      `blob:${"8".repeat(64)}`,
      JSON.stringify({ sha256: "8".repeat(64), size: 10, owner: [OWNER], status: "active" }),
    ],
    [`refs:${"8".repeat(64)}`, JSON.stringify([coOwner])],
    [
      `blob:${"9".repeat(64)}`,
      JSON.stringify({ sha256: "9".repeat(64), size: 10, owner: null, status: "active" }),
    ],
    [`refs:${"9".repeat(64)}`, JSON.stringify([coOwner])],
    [
      `blob:${"a".repeat(64)}`,
      JSON.stringify({ sha256: "a".repeat(64), size: 10, owner: "   ", status: "active" }),
    ],
    [`refs:${"a".repeat(64)}`, JSON.stringify([coOwner])],
    [
      `blob:${"b".repeat(64)}`,
      JSON.stringify({ sha256: "b".repeat(64), size: 10, status: "active" }),
    ],
    [`refs:${"b".repeat(64)}`, JSON.stringify([coOwner])],
    [
      `blob:${"c".repeat(64)}`,
      JSON.stringify({ sha256: "c".repeat(64), size: 10, status: "deleted" }),
    ],
    [`refs:${"c".repeat(64)}`, JSON.stringify([coOwner])],
    [`quarantine:v1:${badQuarHash}`, JSON.stringify({ version: 2, holds: {} })],
    [`list:${OWNER}`, JSON.stringify([kvHash, tombHash, quarHash, nullFenceHash])],
    [`archive-list:v1:${OWNER}`, JSON.stringify([kvHash, ...bulkHashes])],
  ]);
  for (const [i, bh] of bulkHashes.entries()) {
    kvStore.set(
      `blob:${bh}`,
      JSON.stringify({
        sha256: bh,
        size: 100 + i,
        type: "video/mp4",
        uploaded: 1700001000 + i,
        owner: OWNER,
        status: "active",
      }),
    );
  }

  let kvFetches = 0;
  const overlay = new FastlyKvOverlayCatalog(
    sqlCatalog,
    { storeId: "store12345678", apiToken: "synthetic-fastly-token" },
    (input) => {
      kvFetches++;
      const url = new URL(typeof input === "string" ? input : (input as Request).url);
      const rawKey = decodeURIComponent(url.pathname.split("/keys/")[1] ?? "");
      if (rawKey.endsWith(brokenHash)) {
        return Promise.resolve(new Response("upstream error", { status: 503 }));
      }
      const val = kvStore.get(rawKey);
      if (val === undefined) {
        return Promise.resolve(new Response(null, { status: 404 }));
      }
      return Promise.resolve(new Response(val, { status: 200 }));
    },
  );

  try {
    // 1. Read-only miss returns KV blob with revision 0 + merged refs:<hash> co-owners WITHOUT writing SQL.
    const kvRec = await overlay.get(kvHash);
    equal(kvRec?.hash, kvHash);
    equal(kvRec?.revision, 0);
    equal(kvRec?.status, "active");
    equal(kvRec?.owners, [OWNER, coOwner]);
    equal(kvRec?.dim, "720x720");
    equal(kvRec?.transcodeGeneration, 7);
    equal(kvRec?.videoEncodingAllowed, false);
    equal(await sqlCatalog.get(kvHash), null);

    // 1b. Literal JSON "null" erasure fence returns null (not 503); missing status or malformed owner fails closed.
    equal(await overlay.get(nullFenceHash), null);
    await rejects(() => overlay.get(missingStatusHash));
    await rejects(() => overlay.get("8".repeat(64)));
    await rejects(() => overlay.get("9".repeat(64)));
    await rejects(() => overlay.get("a".repeat(64)));
    await rejects(() => overlay.get("b".repeat(64)));
    await rejects(() => overlay.get("c".repeat(64)));
    await rejects(() => overlay.getQuarantineHolds(badQuarHash));

    // 2. Tombstone overrides active KV blob metadata.
    const tombRec = await overlay.get(tombHash);
    equal(tombRec?.status, "deleted");
    equal(tombRec?.held, true);
    equal(tombRec?.revision, 0);
    equal(tombRec?.owners, [OWNER, coOwner]);
    kvStore.delete(`blob:${tombHash}`);
    equal((await overlay.get(tombHash))?.owners, [OWNER, coOwner]);

    // 3. Quarantine holds are read from Fastly KV, block requireUnquarantined CAS, and reject silent release.
    equal(await overlay.getQuarantineHolds(quarHash), ["review:1"]);
    await rejects(() => overlay.removeQuarantineHold(quarHash, "review:1"));
    equal(
      await overlay.cas(
        quarHash,
        0,
        { ...(await overlay.get(quarHash))!, revision: 1, status: "active" },
        { requireUnquarantined: true },
      ),
      false,
    );

    // 4. List hides tombstoned/quarantined entries for public & owner views, includes quarantined only
    // for vanish (includeQuarantined: true), and paginates past per-call KV fetch cap via kv:<offset>.
    const ownerPage1 = await overlay.list(OWNER, 100, null, { includeRestricted: true });
    equal(ownerPage1.items.some((i) => i.hash === quarHash), false);
    equal(ownerPage1.items.some((i) => i.hash === tombHash), false);
    equal(ownerPage1.nextCursor !== null && ownerPage1.nextCursor.startsWith("kv:"), true);
    const ownerPage2 = await overlay.list(OWNER, 100, ownerPage1.nextCursor, {
      includeRestricted: true,
    });
    const allListedHashes = [...ownerPage1.items, ...ownerPage2.items].map((i) => i.hash).sort();
    equal(allListedHashes, [kvHash, ...bulkHashes].sort());
    equal(ownerPage2.nextCursor, null);
    await rejects(() => overlay.list(OWNER, 10, "kv:notanumber"));

    const vanishPage1 = await overlay.list(OWNER, 100, null, {
      includeRestricted: true,
      includeQuarantined: true,
    });
    equal(vanishPage1.items.some((i) => i.hash === quarHash), true);

    // 5. Unlinking OWNER from a shared KV blob removes it from OWNER's list (even though list:<OWNER>
    // still contains it in read-only KV) while preserving coOwner's access.
    equal(
      await overlay.cas(kvHash, 0, { ...kvRec!, revision: 1, owners: [coOwner] }),
      true,
    );
    const afterUnlink = await overlay.list(OWNER, 100, null, { includeRestricted: true });
    equal(afterUnlink.items.some((i) => i.hash === kvHash), false);

    // 6. Concurrent CAS mutations from revision 0 on a KV-only blob atomically promote ONE winner.
    const bulk0 = (await overlay.get(bulkHashes[0]))!;
    const races = await Promise.all(
      Array.from({ length: 5 }, () =>
        overlay.cas(bulkHashes[0], 0, {
          ...bulk0,
          revision: 1,
          status: "banned",
          cleanupPending: true,
        }, { purge: { reason: "moderation_ban", deleteB2: true, createdAt: 1800000500 } })),
    );
    equal(races.filter(Boolean).length, 1);

    // 7. After promotion, SQL is authoritative (Fastly KV is NOT consulted on get).
    const fetchesBefore = kvFetches;
    const promoted = await overlay.get(bulkHashes[0]);
    equal(promoted?.revision, 1);
    equal(promoted?.status, "banned");
    equal(kvFetches, fetchesBefore);
    equal((await overlay.listDuePurges(1800000500, 10)).length, 1);

    // 8. This small legacy list still drains when a caller repeats without a cursor.
    for (let round = 0; round < 5; round++) {
      const p = await overlay.list(OWNER, 100, null, {
        includeRestricted: true,
        includeQuarantined: true,
      });
      const erasable = p.items.filter((item) => item.hash !== quarHash);
      if (erasable.length === 0 && p.nextCursor === null) break;
      for (const item of erasable) {
        await overlay.cas(item.hash, item.revision, {
          ...item,
          revision: item.revision + 1,
          owners: [],
          status: "deleted",
          cleanupPending: true,
        });
      }
    }
    const finalList = await overlay.list(OWNER, 100, null, { includeRestricted: true });
    equal(finalList.items, []);
    equal(finalList.nextCursor, null);

    // A full final SQL page still has a continuation into KV. Promoted rows
    // appear on the SQL side only and respect legacy holds there too.
    const activeRec = { ...(await overlay.get(quarHash))!, revision: 1 };
    equal(await overlay.cas(quarHash, 0, activeRec), true);
    const sqlPage = await overlay.list(OWNER, 1, null, { includeQuarantined: true });
    equal(sqlPage.items.map((item) => item.hash), [quarHash]);
    equal(sqlPage.nextCursor, "kv:0");
    const kvPage = await overlay.list(OWNER, 100, sqlPage.nextCursor, {
      includeQuarantined: true,
    });
    equal(kvPage.items, []);
    equal(kvPage.nextCursor, null);
    const visible = await overlay.list(OWNER, 100);
    equal(visible.items, []);
    equal(visible.nextCursor, null);

    // 9. Fastly KV 5xx fails closed instead of pretending the blob does not exist.
    await rejects(() => overlay.get(brokenHash));
  } finally {
    db.close();
  }
});

Deno.test("media its owner made private stays owner-only through promotion and moderation", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const sqlCatalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  let blob: Record<string, unknown> = {};
  const overlay = new FastlyKvOverlayCatalog(
    sqlCatalog,
    { storeId: "store12345678", apiToken: "synthetic-fastly-token" },
    (input) => {
      const url = new URL(typeof input === "string" ? input : (input as Request).url);
      const found = decodeURIComponent(url.pathname).endsWith(`/blob:${HASH}`);
      return Promise.resolve(
        found
          ? new Response(JSON.stringify(blob), { status: 200 })
          : new Response(null, { status: 404 }),
      );
    },
  );
  const stranger = "e".repeat(64);
  try {
    for (const status of ["active", "pending", "age_restricted", "restricted"]) {
      blob = { sha256: HASH, size: 3, owner: OWNER, status, owner_private: true };
      const row = await overlay.get(HASH);
      if (!row) throw new Error("missing overlay row");
      equal(row.status, "restricted");
      equal(evaluateAccess(row, [], OWNER, false), "allowed");
      equal(evaluateAccess(row, [], stranger, false), "not_found");
      equal(evaluateAccess(row, [], null, false), "not_found");
    }
    for (const status of ["banned", "deleted"]) {
      blob = { sha256: HASH, size: 3, owner: OWNER, status, owner_private: true };
      equal((await overlay.get(HASH))?.status, status);
    }
    blob = { sha256: HASH, size: 3, owner: OWNER, status: "active", owner_private: "yes" };
    await rejects(() => overlay.get(HASH));

    // An approval promotes the row into SQL without publishing it.
    blob = { sha256: HASH, size: 3, owner: OWNER, status: "active", owner_private: true };
    const row = await overlay.get(HASH);
    if (!row) throw new Error("missing overlay row");
    equal(await overlay.cas(HASH, 0, { ...row, revision: 1, status: "active" }), true);
    const approved = await sqlCatalog.get(HASH);
    equal([approved?.status, approved?.ownerPrivate], ["restricted", true]);
    equal((await sqlCatalog.list(OWNER, 10)).items.length, 0);
    equal(
      (await sqlCatalog.list(OWNER, 10, undefined, { includeRestricted: true })).items.length,
      1,
    );
  } finally {
    db.close();
  }
});

Deno.test("FastlyKvOverlayCatalog copy-on-read rejects present JSON null refs on tombstones while allowing missing refs", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const sqlCatalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  const missingRefsTomb = "1".repeat(64);
  const nullRefsTomb = "2".repeat(64);
  const kvStore = new Map<string, string>([
    [`tombstone:${missingRefsTomb}`, JSON.stringify({ deleted_at: 1700000100 })],
    [`tombstone:${nullRefsTomb}`, JSON.stringify({ deleted_at: 1700000100 })],
    [`refs:${nullRefsTomb}`, "null"],
  ]);
  const overlay = new FastlyKvOverlayCatalog(
    sqlCatalog,
    { storeId: "store12345678", apiToken: "synthetic-fastly-token", backfillOnRead: true },
    (input) => {
      const url = new URL(typeof input === "string" ? input : (input as Request).url);
      const rawKey = decodeURIComponent(url.pathname.split("/keys/")[1] ?? "");
      const val = kvStore.get(rawKey);
      if (val === undefined) return Promise.resolve(new Response(null, { status: 404 }));
      return Promise.resolve(new Response(val, { status: 200 }));
    },
  );
  try {
    // Missing refs: key (404) legitimately supplies [] and promotes the held tombstone.
    const ok = await overlay.get(missingRefsTomb);
    equal(ok?.status, "deleted");
    equal(ok?.held, true);
    equal(ok?.owners, []);
    equal((await sqlCatalog.get(missingRefsTomb))?.revision, 1);

    // Present refs: key containing JSON null fails closed and must NOT promote into primary.
    await rejects(() => overlay.get(nullRefsTomb));
    equal(await sqlCatalog.get(nullRefsTomb), null);

    // SqlCatalog.recent(1) skips CAS-written pending and withdrawn gates AND
    // upgraded rows whose gate exists only in the JSON body (blobs.gate IS NULL).
    const pubHash = "3".repeat(64);
    const withdrawnHash = "4".repeat(64);
    const pendingHash = "5".repeat(64);
    const bodyOnlyGateHash = "6".repeat(64);
    equal(
      await sqlCatalog.cas(pubHash, null, {
        hash: pubHash,
        revision: 1,
        size: 10,
        type: "image/jpeg",
        uploaded: 1700000200,
        owners: [OWNER],
        status: "active",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
      true,
    );
    equal(
      await sqlCatalog.cas(withdrawnHash, null, {
        hash: withdrawnHash,
        revision: 1,
        size: 10,
        type: "image/jpeg",
        uploaded: 1700000300,
        owners: [OWNER],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: "withdrawn:upload:1",
        cleanupPending: false,
      }),
      true,
    );
    equal(
      await sqlCatalog.cas(pendingHash, null, {
        hash: pendingHash,
        revision: 1,
        size: 10,
        type: "image/jpeg",
        uploaded: 1700000400,
        owners: [OWNER],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: "upload:pending-1",
        cleanupPending: false,
      }),
      true,
    );
    // Simulate an upgraded catalog row where blobs.gate column is NULL but body JSON has a gate,
    // and its inverse where blobs.gate has a pending gate while body JSON gate is NULL.
    db.prepare(
      `INSERT INTO blobs (hash, revision, status, age_restricted, held, size, mime_type, uploaded, owner, gate, cleanup_pending, body)
       VALUES (?, 1, 'pending', 0, 0, 10, 'image/jpeg', 1700000500, ?, NULL, 0, ?)`,
    ).run(
      bodyOnlyGateHash,
      OWNER,
      JSON.stringify({
        hash: bodyOnlyGateHash,
        revision: 1,
        size: 10,
        type: "image/jpeg",
        uploaded: 1700000500,
        owners: [OWNER],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: "upload:legacy-body-gate",
        cleanupPending: false,
      }),
    );
    db.prepare("INSERT OR IGNORE INTO blob_owners (owner, hash, uploaded) VALUES (?, ?, ?)").run(
      OWNER,
      bodyOnlyGateHash,
      1700000500,
    );
    const colOnlyGateHash = "7".repeat(64);
    db.prepare(
      `INSERT INTO blobs (hash, revision, status, age_restricted, held, size, mime_type, uploaded, owner, gate, cleanup_pending, body)
       VALUES (?, 1, 'pending', 0, 0, 10, 'image/jpeg', 1700000600, ?, 'upload:col-only-gate', 0, ?)`,
    ).run(
      colOnlyGateHash,
      OWNER,
      JSON.stringify({
        hash: colOnlyGateHash,
        revision: 1,
        size: 10,
        type: "image/jpeg",
        uploaded: 1700000600,
        owners: [OWNER],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
    );
    db.prepare("INSERT OR IGNORE INTO blob_owners (owner, hash, uploaded) VALUES (?, ?, ?)").run(
      OWNER,
      colOnlyGateHash,
      1700000600,
    );
    // Also insert a corrupt row where both column and body gates are empty string "";
    // public visibility queries must exclude it cleanly instead of breaking the whole page.
    const emptyGateHash = "99".repeat(32);
    db.prepare(
      "INSERT INTO blobs (hash, revision, status, held, gate, cleanup_pending, uploaded, body) VALUES (?, 1, 'active', 0, '', 0, ?, ?)",
    ).run(
      emptyGateHash,
      1700000700,
      JSON.stringify({
        hash: emptyGateHash,
        revision: 1,
        size: 100,
        type: "video/mp4",
        uploaded: 1700000700,
        owner: OWNER,
        owners: [OWNER],
        status: "active",
        ageRestricted: false,
        held: false,
        gate: "",
        cleanupPending: false,
      }),
    );
    db.prepare("INSERT OR IGNORE INTO blob_owners (owner, hash, uploaded) VALUES (?, ?, ?)").run(
      OWNER,
      emptyGateHash,
      1700000700,
    );
    // Visibility queries (recent, public/owner list, users) must hide BOTH gate representations
    // and exclude empty-string gates so the listing page succeeds cleanly.
    equal((await sqlCatalog.recent(1)).map((r) => r.hash), [pubHash]);
    equal((await sqlCatalog.list(OWNER, 10)).items.map((r) => r.hash), [pubHash]);
    equal(
      (await sqlCatalog.list(OWNER, 10, null, { includeRestricted: true })).items.map((r) =>
        r.hash
      ),
      [pubHash],
    );
    equal(await sqlCatalog.users(10), [{
      pubkey: OWNER,
      blob_count: 1,
      latest_uploaded: 1700000200,
    }]);
    // Direct read of the empty-string gate row still fails closed.
    let emptyGateErr = "";
    try {
      await sqlCatalog.get(emptyGateHash);
    } catch (err) {
      emptyGateErr = String(err);
    }
    equal(emptyGateErr.includes("corrupt gate"), true);
    // Destructive/vanish reads (get + includeAllOwned list) must preserve column-only gates too.
    db.prepare("DELETE FROM blob_owners WHERE hash = ?").run(emptyGateHash);
    db.prepare("DELETE FROM blobs WHERE hash = ?").run(emptyGateHash);
    equal((await sqlCatalog.get(colOnlyGateHash))?.gate, "upload:col-only-gate");
    const allOwned = await sqlCatalog.list(OWNER, 10, null, { includeAllOwned: true });
    equal(
      allOwned.items.find((r) => r.hash === colOnlyGateHash)?.gate,
      "upload:col-only-gate",
    );
    equal(
      allOwned.items.find((r) => r.hash === bodyOnlyGateHash)?.gate,
      "upload:legacy-body-gate",
    );
  } finally {
    db.close();
  }
});

Deno.test("B2 erasure rejects unverified bucket pairs, multi-bucket keys, and non-contract capabilities before any listing or deletion", async () => {
  const target = { id: "bucket-1", name: B2_CONFIG.bucket };
  const exactCaps = ["listFiles", "deleteFiles"];
  for (
    const allowed of [
      undefined,
      { buckets: null, capabilities: exactCaps },
      { buckets: [], capabilities: exactCaps },
      { buckets: [{ ...target, name: null }], capabilities: exactCaps },
      {
        buckets: [{ ...target, name: "another-bucket" }, { ...target, id: "bucket-2" }],
        capabilities: exactCaps,
      },
      {
        buckets: [target, { id: "bucket-2", name: "another-bucket" }],
        capabilities: exactCaps,
      },
      { buckets: [target] },
      { buckets: [target], capabilities: ["listFiles"] },
      { buckets: [target], capabilities: ["deleteFiles"] },
      { buckets: [target], capabilities: ["listFiles", "listFiles"] },
      { buckets: [target], capabilities: ["listFiles", "deleteFiles", "writeFiles"] },
      {
        buckets: [target],
        capabilities: exactCaps,
        namePrefix: B2_CONFIG.prefix + HASH + "/hls/",
      },
    ]
  ) {
    let calls = 0;
    const blobs = new B2Blobs({
      ...B2_CONFIG,
      eraser: { id: "synthetic", key: "synthetic", bucketId: target.id },
    }, (input) => {
      calls++;
      if (String(input).endsWith("/b2_authorize_account")) {
        return Promise.resolve(Response.json({
          authorizationToken: "synthetic",
          apiInfo: { storageApi: { apiUrl: "https://api.invalid", allowed } },
        }));
      }
      return Promise.resolve(Response.json({ files: [], nextFileName: null }));
    });
    await rejects(() => blobs.deletePrefix(HASH));
    equal(calls, 1);
  }
});

Deno.test("B2 erasure refuses a version outside the configured hash prefix", async () => {
  const target = { id: "bucket-1", name: B2_CONFIG.bucket };
  let deletes = 0;
  const blobs = new B2Blobs({
    ...B2_CONFIG,
    eraser: { id: "synthetic", key: "synthetic", bucketId: target.id },
  }, (input) => {
    if (String(input).endsWith("/b2_authorize_account")) {
      return Promise.resolve(Response.json({
        authorizationToken: "synthetic",
        apiInfo: {
          storageApi: {
            apiUrl: "https://api.invalid",
            allowed: { buckets: [target], capabilities: ["listFiles", "deleteFiles"] },
          },
        },
      }));
    }
    if (String(input).endsWith("/b2_delete_file_version")) deletes++;
    return Promise.resolve(Response.json({
      files: [{ fileName: B2_CONFIG.prefix + HASH, fileId: "f1" }, {
        fileName: HASH,
        fileId: "wrong-prefix",
      }],
      nextFileName: null,
    }));
  });
  await rejects(() => blobs.deletePrefix(HASH));
  equal(deletes, 0);
});

Deno.test("SQL and overlay catalogs preserve versioned inactive quarantine holds and enforce atomic outbox commit", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const sql = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  try {
    // 1. Versioned release stays stored as inactive and does not block CAS or deleteSubtitleJobs.
    const entries1 = await sql.applyQuarantineAction(HASH, "review:1", 2, "release", 1800000100, {
      enqueuePurge: true,
    });
    equal(entries1, [{ hold_id: "review:1", version: 2, active: false }]);
    equal(await sql.getQuarantineHolds(HASH), []);
    equal((await sql.listDuePurges(1800000100, 10)).length, 1);

    // Delayed v1 hold cannot resurrect v2 release.
    const entries2 = await sql.applyQuarantineAction(HASH, "review:1", 1, "hold", 1800000101, {
      enqueuePurge: true,
    });
    equal(entries2, [{ hold_id: "review:1", version: 2, active: false }]);
    equal(await sql.getQuarantineHolds(HASH), []);

    // Same-version conflict rejects and rolls back without adding a purge outbox row.
    const purgesBefore = (await sql.listDuePurges(1800000200, 10)).length;
    await rejects(() =>
      sql.applyQuarantineAction(HASH, "review:1", 2, "hold", 1800000102, { enqueuePurge: true })
    );
    equal((await sql.listDuePurges(1800000200, 10)).length, purgesBefore);

    // Inactive hold must not block requireUnquarantined CAS or upsertSubtitleJob.
    equal(await sql.cas(HASH, null, ROW, { requireUnquarantined: true }), true);
    equal(
      await sql.upsertSubtitleJob({
        job_id: "sub-inactive-hold",
        video_sha256: HASH,
        lang: "en",
        status: "ready",
        vtt_key: `${HASH}.vtt`,
        error: null,
        created_at: 1800000100,
        updated_at: 1800000100,
      }, { expectedRevision: 1, requireUnquarantined: true }),
      true,
    );

    // 2. Overlay honors inactive Fastly KV release so a delayed older hold cannot reactivate it,
    // and still refuses releasing an active KV hold while readQuarantineFallback is enabled.
    const kvReleasedHash = "c".repeat(64);
    const kvActiveHash = "d".repeat(64);
    const kvConflictHash = "e".repeat(64);
    const kvMergedHash = "f".repeat(64);
    const kvStore = new Map<string, string>([
      [
        `quarantine:v1:${kvReleasedHash}`,
        JSON.stringify({ version: 1, holds: { "rev:kv": { version: 3, active: false } } }),
      ],
      [
        `quarantine:v1:${kvActiveHash}`,
        JSON.stringify({ version: 1, holds: { "rev:live": { version: 2, active: true } } }),
      ],
      [
        `quarantine:v1:${kvConflictHash}`,
        JSON.stringify({ version: 1, holds: { "rev:split": { version: 2, active: false } } }),
      ],
      [
        `quarantine:v1:${kvMergedHash}`,
        JSON.stringify({ version: 1, holds: { "rev:older": { version: 2, active: false } } }),
      ],
    ]);
    const overlay = new FastlyKvOverlayCatalog(
      sql,
      { storeId: "store123456", apiToken: "synthetic", readQuarantineFallback: true },
      (input) => {
        const key = decodeURIComponent(String(input).split("/keys/")[1] ?? "");
        const value = kvStore.get(key);
        return Promise.resolve(
          value === undefined ? new Response(null, { status: 404 }) : new Response(value),
        );
      },
    );

    const staleOverKv = await overlay.applyQuarantineAction!(
      kvReleasedHash,
      "rev:kv",
      2,
      "hold",
      1800000105,
      { enqueuePurge: true },
    );
    equal(staleOverKv, [{ hold_id: "rev:kv", version: 3, active: false }]);
    equal(await overlay.getQuarantineHolds(kvReleasedHash), []);

    // Same-version opposite action against active KV hold throws QuarantineConflictError (409),
    // stale lower-version release is a no-op (200), and only a newer release hits the KV guard.
    let conflictErr: unknown = null;
    try {
      await overlay.applyQuarantineAction!(kvActiveHash, "rev:live", 2, "release", 1800000106, {
        enqueuePurge: true,
      });
    } catch (err) {
      conflictErr = err;
    }
    equal(conflictErr instanceof QuarantineConflictError, true);

    const staleReleaseOverActive = await overlay.applyQuarantineAction!(
      kvActiveHash,
      "rev:live",
      1,
      "release",
      1800000107,
      { enqueuePurge: true },
    );
    equal(staleReleaseOverActive, [{ hold_id: "rev:live", version: 2, active: true }]);

    await rejects(() =>
      overlay.applyQuarantineAction!(kvActiveHash, "rev:live", 3, "release", 1800000108, {
        enqueuePurge: true,
      })
    );

    // Cross-catalog conflict throws BEFORE enqueuing any purge outbox row.
    await sql.applyQuarantineAction(kvConflictHash, "rev:split", 2, "hold", 1800000109);
    const outboxBeforeConflict = Number(
      (db.prepare("SELECT COUNT(*) AS cnt FROM purge_outbox WHERE hash = ?").get(
        kvConflictHash,
      ) as { cnt: number }).cnt,
    );
    await rejects(() =>
      overlay.applyQuarantineAction!(kvConflictHash, "rev:split", 1, "hold", 1800000110, {
        enqueuePurge: true,
      })
    );
    equal(
      Number(
        (db.prepare("SELECT COUNT(*) AS cnt FROM purge_outbox WHERE hash = ?").get(
          kvConflictHash,
        ) as { cnt: number }).cnt,
      ),
      outboxBeforeConflict,
    );
    await rejects(() => overlay.getQuarantineHolds(kvConflictHash));

    // Version precedence consistency: SQL v1 active + KV v2 released (and SQL v3 released +
    // KV v1 active) => unquarantined across reads, list, cas, upsertSubtitleJob, deleteSubtitleJobs.
    await sql.applyQuarantineAction(kvMergedHash, "rev:older", 1, "hold", 1800000111);
    equal(await overlay.getQuarantineHoldEntries(kvMergedHash), [
      { hold_id: "rev:older", version: 2, active: false },
    ]);
    equal(await overlay.getQuarantineHolds(kvMergedHash), []);
    equal(
      await overlay.cas(kvMergedHash, null, { ...ROW, hash: kvMergedHash }, {
        requireUnquarantined: true,
      }),
      true,
    );
    const listedMerged = await overlay.list(OWNER, 50, null, { includeRestricted: true });
    equal(listedMerged.items.some((item) => item.hash === kvMergedHash), true);
    equal(
      await overlay.upsertSubtitleJob({
        job_id: "sub-kv-newer",
        video_sha256: kvMergedHash,
        lang: "en",
        status: "ready",
        vtt_key: `${kvMergedHash}.vtt`,
        error: null,
        created_at: 1800000112,
        updated_at: 1800000112,
      }, { expectedRevision: 1, requireUnquarantined: true }),
      true,
    );

    const subOnlyKvNewer = "1".repeat(64);
    await sql.applyQuarantineAction(subOnlyKvNewer, "rev:sub", 1, "hold", 1800000112);
    kvStore.set(
      `quarantine:v1:${subOnlyKvNewer}`,
      JSON.stringify({ version: 1, holds: { "rev:sub": { version: 2, active: false } } }),
    );
    await sql.upsertSubtitleJob({
      job_id: "sub-only-kv-newer",
      video_sha256: subOnlyKvNewer,
      lang: "en",
      status: "ready",
      vtt_key: `${subOnlyKvNewer}.vtt`,
      error: null,
      created_at: 1800000112,
      updated_at: 1800000112,
    });
    equal(await overlay.deleteSubtitleJobs(subOnlyKvNewer), { remaining: false });

    const sqlNewerHash = "2".repeat(64);
    await sql.applyQuarantineAction(sqlNewerHash, "rev:sql", 3, "release", 1800000113);
    kvStore.set(
      `quarantine:v1:${sqlNewerHash}`,
      JSON.stringify({ version: 1, holds: { "rev:sql": { version: 1, active: true } } }),
    );
    equal(await overlay.getQuarantineHolds(sqlNewerHash), []);
    equal(
      await overlay.cas(sqlNewerHash, null, { ...ROW, hash: sqlNewerHash }, {
        requireUnquarantined: true,
      }),
      true,
    );
    const listedSqlNewer = await overlay.list(OWNER, 50, null, { includeRestricted: true });
    equal(listedSqlNewer.items.some((item) => item.hash === sqlNewerHash), true);

    // Overlay wrapping a primary without applyQuarantineAction must not expose applyQuarantineAction,
    // and KV releases at v1 or v2 must never override or conflict with an unversioned primary hold.
    const noVersionPrimary = Object.create(sql, {
      applyQuarantineAction: { value: undefined },
      getQuarantineHoldEntries: { value: undefined },
      getQuarantineHolds: { value: () => Promise.resolve(["r"]) },
    }) as Catalog;
    const noVersionOverlay = new FastlyKvOverlayCatalog(
      noVersionPrimary,
      { storeId: "store123456", apiToken: "synthetic", readQuarantineFallback: false },
    );
    equal(noVersionOverlay.applyQuarantineAction, undefined);

    const unversionedV2Hash = "3".repeat(64);
    const unversionedV1Hash = "4".repeat(64);
    kvStore.set(
      `quarantine:v1:${unversionedV2Hash}`,
      JSON.stringify({ version: 1, holds: { r: { version: 2, active: false } } }),
    );
    kvStore.set(
      `quarantine:v1:${unversionedV1Hash}`,
      JSON.stringify({ version: 1, holds: { r: { version: 1, active: false } } }),
    );
    const unversionedFallbackOverlay = new FastlyKvOverlayCatalog(
      noVersionPrimary,
      { storeId: "store123456", apiToken: "synthetic", readQuarantineFallback: true },
      (input) => {
        const key = decodeURIComponent(String(input).split("/keys/")[1] ?? "");
        const value = kvStore.get(key);
        return Promise.resolve(
          value === undefined ? new Response(null, { status: 404 }) : new Response(value),
        );
      },
    );
    equal(await unversionedFallbackOverlay.getQuarantineHolds(unversionedV2Hash), ["r"]);
    equal(await unversionedFallbackOverlay.getQuarantineHoldEntries(unversionedV2Hash), [
      { hold_id: "r", version: 1, active: true },
    ]);
    equal(await unversionedFallbackOverlay.getQuarantineHolds(unversionedV1Hash), ["r"]);
    equal(await unversionedFallbackOverlay.getQuarantineHoldEntries(unversionedV1Hash), [
      { hold_id: "r", version: 1, active: true },
    ]);

    // Idempotent replay of a KV-newer release advances stale SQL atomically.
    const replayHealHash = "5".repeat(64);
    await sql.applyQuarantineAction(replayHealHash, "rev:heal", 1, "hold", 1800000114);
    kvStore.set(
      `quarantine:v1:${replayHealHash}`,
      JSON.stringify({ version: 1, holds: { "rev:heal": { version: 2, active: false } } }),
    );
    equal(
      await overlay.applyQuarantineAction!(replayHealHash, "rev:heal", 2, "release", 1800000115, {
        enqueuePurge: true,
      }),
      [{ hold_id: "rev:heal", version: 2, active: false }],
    );
    equal(await sql.getQuarantineHoldEntries(replayHealHash), [
      { hold_id: "rev:heal", version: 2, active: false },
    ]);

    // Cross-catalog 128-hold capacity is enforced atomically inside SQL's write lock under
    // concurrent distinct-ID writes (63 SQL + 64 disjoint KV = 127 -> only 1 of 2 new IDs wins).
    const capHash = "6".repeat(64);
    const kvCapHolds: Record<string, { version: number; active: boolean }> = {};
    for (let i = 0; i < 64; i++) {
      kvCapHolds[`kv_${String(i).padStart(2, "0")}`] = { version: 1, active: false };
    }
    kvStore.set(`quarantine:v1:${capHash}`, JSON.stringify({ version: 1, holds: kvCapHolds }));
    for (let i = 0; i < 63; i++) {
      await sql.applyQuarantineAction(
        capHash,
        `sql_${String(i).padStart(2, "0")}`,
        1,
        "release",
        1,
      );
    }
    const racedCap = await Promise.allSettled([
      overlay.applyQuarantineAction!(capHash, "new_1", 1, "hold", 1800000120, {
        enqueuePurge: true,
      }),
      overlay.applyQuarantineAction!(capHash, "new_2", 1, "hold", 1800000120, {
        enqueuePurge: true,
      }),
    ]);
    equal(racedCap.filter((r) => r.status === "fulfilled").length, 1);
    const rejectedCap = racedCap.find((r) => r.status === "rejected");
    equal(
      rejectedCap?.status === "rejected" && rejectedCap.reason instanceof QuarantineConflictError,
      true,
    );
    equal((await overlay.getQuarantineHoldEntries(capHash)).length, 128);
    // Only the winning request committed a purge_outbox entry.
    equal(
      Number(
        (db.prepare("SELECT COUNT(*) AS cnt FROM purge_outbox WHERE hash = ?").get(
          capHash,
        ) as { cnt: number }).cnt,
      ),
      1,
    );
    // Updating an existing KV-only hold ID still succeeds at the 128-ID cap.
    const updateExistingKvAtCap = await overlay.applyQuarantineAction!(
      capHash,
      "kv_00",
      2,
      "hold",
      1800000121,
      { enqueuePurge: true },
    );
    equal(updateExistingKvAtCap.length, 128);
    equal(updateExistingKvAtCap.find((e) => e.hold_id === "kv_00"), {
      hold_id: "kv_00",
      version: 2,
      active: true,
    });

    // SqlCatalog.applyQuarantineAction rejects invalid reservedHoldIds and fails closed when
    // SQL ∪ reservedHoldIds already exceeds 128 (even if holdId is in reservedHoldIds).
    await rejects(() =>
      sql.applyQuarantineAction(capHash, "kv_01", 2, "hold", 1800000122, {
        reservedHoldIds: ["bad/id"],
      })
    );
    const overflowHash = "7".repeat(64);
    for (let i = 0; i < 65; i++) {
      await sql.applyQuarantineAction(
        overflowHash,
        `s_${String(i).padStart(2, "0")}`,
        1,
        "release",
        1,
      );
    }
    const disjointReserved = Array.from(
      { length: 64 },
      (_, i) => `k_${String(i).padStart(2, "0")}`,
    );
    await rejects(() =>
      sql.applyQuarantineAction(overflowHash, "k_00", 2, "hold", 1800000123, {
        enqueuePurge: true,
        reservedHoldIds: disjointReserved,
      })
    );
    // Updating an already-existing SQL hold ID also fails closed on overflow without mutating SQL or outbox.
    await rejects(() =>
      sql.applyQuarantineAction(overflowHash, "s_00", 2, "hold", 1800000124, {
        enqueuePurge: true,
        reservedHoldIds: disjointReserved,
      })
    );
    const overflowEntries = await sql.getQuarantineHoldEntries(overflowHash);
    equal(overflowEntries.length, 65);
    equal(overflowEntries.find((e) => e.hold_id === "s_00"), {
      hold_id: "s_00",
      version: 1,
      active: false,
    });
    equal(
      Number(
        (db.prepare("SELECT COUNT(*) AS cnt FROM purge_outbox WHERE hash = ?").get(
          overflowHash,
        ) as { cnt: number }).cnt,
      ),
      0,
    );

    // SqlCatalog fails closed on corrupt persisted quarantine rows (e.g. active = 2).
    const corruptDb = new DatabaseSync(":memory:");
    try {
      corruptDb.exec(`CREATE TABLE quarantine_holds (
        hash TEXT NOT NULL, hold_id TEXT NOT NULL, version INTEGER NOT NULL,
        active INTEGER NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (hash, hold_id)
      )`);
      corruptDb.prepare(
        "INSERT INTO quarantine_holds(hash, hold_id, version, active, created_at) VALUES (?, ?, ?, ?, ?)",
      ).run(HASH, "bad:active", 1, 2, 1800000100);
      const corruptSql = new SqlCatalog(
        "https://primary.invalid",
        "synthetic",
        sqliteExecutor(corruptDb),
      );
      await rejects(() => corruptSql.getQuarantineHoldEntries(HASH));
      await rejects(() => corruptSql.getQuarantineHolds(HASH));
    } finally {
      corruptDb.close();
    }
  } finally {
    db.close();
  }
});

Deno.test("transfer: B2 range reads survive progress and downstream backpressure", async () => {
  await withTransferClock(async (tick) => {
    let signal: AbortSignal;
    let chunks = 3;
    const blobs = new B2Blobs(B2_CONFIG, (_, init) => {
      signal = init!.signal!;
      return Promise.resolve(
        new Response(
          new ReadableStream({
            pull(controller) {
              tick(10_000);
              signal.throwIfAborted();
              controller.enqueue(Uint8Array.of(65));
              if (--chunks === 0) controller.close();
            },
          }, { highWaterMark: 0 }),
          { status: 206 },
        ),
      );
    });
    const result = await blobs.read(HASH, new Request("https://spike.invalid"));
    equal(result.status, 206);
    tick(20_000); // consumer has not demanded bytes yet
    equal(await result.text(), "AAA");
    tick(20_000);
    equal(signal!.aborted, false);
  });
});

Deno.test("transfer: B2 header and stalled body waits abort within 15 seconds", async () => {
  await withTransferClock(async (tick) => {
    const req = new Request("https://spike.invalid");
    const slowHeaders = new B2Blobs(B2_CONFIG, (_, init) => {
      tick(15_001);
      init!.signal!.throwIfAborted();
      return Promise.resolve(new Response(null));
    });
    await rejects(() => slowHeaders.read(HASH, req));
    let cancelled = false;
    let signal: AbortSignal;
    const stalled = new B2Blobs(B2_CONFIG, (_, init) => {
      signal = init!.signal!;
      return Promise.resolve(
        new Response(
          new ReadableStream({
            cancel() {
              cancelled = true;
            },
          }),
        ),
      );
    });
    const result = await stalled.read(HASH, req);
    const read = result.body!.getReader().read();
    tick(15_001);
    equal(signal!.aborted, true);
    equal(cancelled, true);
    await rejects(() => read);
  });
});

Deno.test("transfer: cancelling a B2 read or aborting request signal stops provider and deadline", async () => {
  await withTransferClock(async (tick) => {
    let cancelled = false;
    let signal: AbortSignal;
    const blobs = new B2Blobs(B2_CONFIG, (_, init) => {
      signal = init!.signal!;
      return Promise.resolve(
        new Response(
          new ReadableStream({
            cancel() {
              cancelled = true;
            },
          }),
        ),
      );
    });
    const reader = (await blobs.read(HASH, new Request("https://spike.invalid"))).body!.getReader();
    const pending = reader.read();
    await reader.cancel();
    equal((await pending).done, true);
    equal(cancelled, true);
    tick(30_000);
    equal(signal!.aborted, false);

    // Client request abort also cancels an in-flight body read immediately.
    let clientCancelled = false;
    const clientAbort = new AbortController();
    const abortBlobs = new B2Blobs(B2_CONFIG, () =>
      Promise.resolve(
        new Response(
          new ReadableStream({
            cancel() {
              clientCancelled = true;
            },
          }),
        ),
      ));
    const abortedResp = await abortBlobs.read(
      HASH,
      new Request("https://spike.invalid", { signal: clientAbort.signal }),
    );
    const abortedRead = abortedResp.body!.getReader().read();
    clientAbort.abort(new DOMException("client disconnected", "AbortError"));
    equal(clientCancelled, true);
    await rejects(() => abortedRead);
  });
});

Deno.test("B2Blobs.write returns validated x-amz-version-id and readPinned enforces version, range, and framing", async () => {
  const seenUrls: string[] = [];
  const seenRanges: (string | null)[] = [];
  const blobs = new B2Blobs(
    {
      ...B2_CONFIG,
      gcsFallback: { bucket: "gcs-fallback-test", id: "gcs-id", key: "gcs-key" },
    },
    (input) => {
      const req = input as Request;
      const url = new URL(req.url);
      seenUrls.push(req.url);
      seenRanges.push(req.headers.get("range"));
      if (req.method === "PUT") {
        return Promise.resolve(
          new Response(null, { status: 200, headers: { "x-amz-version-id": "4_zPutVer+1" } }),
        );
      }
      if (url.hostname.includes("backblazeb2.com")) {
        const ver = url.searchParams.get("versionId");
        if (ver === "4_zMissing") {
          return Promise.resolve(new Response(null, { status: 404 }));
        }
        if (ver === "4_zBadArg") {
          return Promise.resolve(new Response(null, { status: 400 }));
        }
        if (ver === "4_zOutage") {
          return Promise.resolve(new Response(null, { status: 503 }));
        }
        if (ver === "4_zNoBody") {
          return Promise.resolve(
            new Response(null, {
              status: 206,
              headers: {
                "x-amz-version-id": "4_zNoBody",
                "content-range": "bytes 1-2/10",
                "content-length": "2",
              },
            }),
          );
        }
        if (ver === "4_zWrongHeader") {
          return Promise.resolve(
            new Response("bc", {
              status: 206,
              headers: {
                "x-amz-version-id": "4_zDifferent",
                "content-range": "bytes 1-2/10",
                "content-length": "2",
              },
            }),
          );
        }
        if (ver === "4_zEncoded") {
          return Promise.resolve(
            new Response("bc", {
              status: 206,
              headers: {
                "x-amz-version-id": "4_zEncoded",
                "content-encoding": "gzip",
                "content-range": "bytes 1-2/10",
                "content-length": "2",
              },
            }),
          );
        }
        if (req.method === "HEAD") {
          return Promise.resolve(
            new Response(null, {
              status: 200,
              headers: { "x-amz-version-id": ver ?? "", "content-length": "10" },
            }),
          );
        }
        if (req.headers.get("range") === "bytes=10-") {
          return Promise.resolve(
            new Response(null, { status: 416, headers: { "content-range": "bytes */10" } }),
          );
        }
        return Promise.resolve(
          new Response("bc", {
            status: 206,
            headers: {
              "x-amz-version-id": ver ?? "",
              "content-range": "bytes 1-2/10",
              "content-length": "2",
            },
          }),
        );
      }
      // GCS fallback
      const gen = url.searchParams.get("generation");
      return Promise.resolve(
        new Response("bc", {
          status: 206,
          headers: {
            "x-goog-generation": gen ?? "",
            "content-range": "bytes 1-2/10",
            "content-length": "2",
          },
        }),
      );
    },
  );

  const written = await blobs.write(HASH, new Uint8Array([1, 2, 3]), "video/mp4");
  equal(written, "4_zPutVer+1");

  // Pinned B2 range read normalizes oversized ranges and strips x-amz-version-id from output.
  const b2Hit = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zVer+1" },
  );
  equal(b2Hit?.provider, "b2");
  equal(b2Hit?.version, "4_zVer+1");
  equal(b2Hit?.response.status, 206);
  equal(b2Hit?.response.headers.get("x-amz-version-id"), null);
  equal(await b2Hit?.response.text(), "bc");
  equal(seenUrls.at(-1)?.includes("versionId=4_zVer%2B1"), true);
  equal(seenRanges.at(-1), "bytes=1-2");

  // Missing B2 version falls back to pinned GCS generation.
  const gcsHit = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zMissing", gcsGeneration: "777" },
  );
  equal(gcsHit?.provider, "gcs");
  equal(gcsHit?.version, "777");
  equal(gcsHit?.response.status, 206);
  equal(gcsHit?.response.headers.get("x-goog-generation"), null);
  equal(await gcsHit?.response.text(), "bc");
  equal(seenUrls.at(-1)?.includes("generation=777"), true);

  // Unsatisfiable range past EOF normalizes to bytes=size- and validates 416.
  const oob = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, {
      headers: { range: "bytes=18446744073709551615-" },
    }),
    { expectedSize: 10, b2Version: "4_zVer+1" },
  );
  equal(oob?.response.status, 416);
  equal(oob?.response.headers.get("content-range"), "bytes */10");
  equal(seenRanges.at(-1), "bytes=10-");

  // HEAD never forwards a client Range header.
  const head = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, {
      method: "HEAD",
      headers: { range: "bytes=0-1" },
    }),
    { expectedSize: 10, b2Version: "4_zVer+1" },
  );
  equal(head?.response.status, 200);
  equal(head?.response.headers.get("content-length"), "10");
  equal(seenRanges.at(-1), null);

  // Version header mismatch and unexpected Content-Encoding fail closed with 502.
  const badVer = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zWrongHeader" },
  );
  equal(badVer?.response.status, 502);
  const badEnc = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zEncoded" },
  );
  equal(badEnc?.response.status, 502);

  // When only B2 version is supplied and missing, return null so caller can fall back.
  const miss = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zMissing" },
  );
  equal(miss, null);

  // B2 400 InvalidVersionId and transient B2 503 fall through to pinned GCS generation,
  // while B2 502 version mismatch never falls through.
  const badArgGcs = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zBadArg", gcsGeneration: "777" },
  );
  equal(badArgGcs?.provider, "gcs");
  equal(await badArgGcs?.response.text(), "bc");

  const outageGcs = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zOutage", gcsGeneration: "777" },
  );
  equal(outageGcs?.provider, "gcs");
  equal(await outageGcs?.response.text(), "bc");

  const badArgOnly = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zBadArg" },
  );
  equal(badArgOnly, null);

  const wrongVerNoFallback = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zWrongHeader", gcsGeneration: "777" },
  );
  equal(wrongVerNoFallback?.provider, "b2");
  equal(wrongVerNoFallback?.response.status, 502);

  // Bodyless 206 fails closed with 502.
  const noBody = await blobs.readPinned(
    HASH,
    new Request("https://media.invalid/" + HASH, { headers: { range: "bytes=1-2" } }),
    { expectedSize: 10, b2Version: "4_zNoBody" },
  );
  equal(noBody?.response.status, 502);
});
