// Unit tests for B2Catalog (S3-compatible Backblaze B2 KV store) and FastlyKvOverlayCatalog composition.

import { FastlyKvOverlayCatalog } from "./adapters.ts";
import { createApp, hex, withdrawSettledWrite } from "./app.ts";
import { finalizeEvent, generateSecretKey } from "nostr-tools/pure";
import { B2Catalog } from "./b2_catalog.ts";
import type { BlobRecord } from "./types.ts";

function equal(a: unknown, b: unknown) {
  if (JSON.stringify(a) !== JSON.stringify(b)) {
    throw new Error(`values differ:\n  got:  ${JSON.stringify(a)}\n  want: ${JSON.stringify(b)}`);
  }
}

const TEST_UTF8 = new TextEncoder();
function compareUtf8(a: string, b: string): number {
  const ab = TEST_UTF8.encode(a);
  const bb = TEST_UTF8.encode(b);
  const len = Math.min(ab.length, bb.length);
  for (let i = 0; i < len; i++) {
    if (ab[i] !== bb[i]) return ab[i] - bb[i];
  }
  return ab.length - bb.length;
}

function xmlEscape(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

interface FakeS3Version {
  versionId: string;
  body?: string;
  deleteMarker: boolean;
}

function createFakeS3Fetcher(bucket: string, options?: { versioned?: boolean }): {
  fetcher: typeof fetch;
  objects: Map<string, string>;
  versions: Map<string, FakeS3Version[]>;
} {
  const versioned = options?.versioned ?? false;
  const objects = new Map<string, string>();
  const versions = new Map<string, FakeS3Version[]>();
  const bucketPrefix = `/${bucket}/`;
  let seq = 0;

  const ensureVersionedView = () => {
    for (const [k, v] of objects) {
      const list = versions.get(k);
      if (!list || list.length === 0) {
        versions.set(k, [{ versionId: "null", body: v, deleteMarker: false }]);
      }
    }
    if (!versioned) {
      for (const k of Array.from(versions.keys())) {
        if (!objects.has(k)) versions.delete(k);
      }
    }
  };

  const fetcher: typeof fetch = async (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const url = new URL(req.url);
    const method = req.method.toUpperCase();

    if (
      method === "GET" && url.pathname === `/${bucket}` && url.searchParams.has("versions")
    ) {
      ensureVersionedView();
      const prefix = url.searchParams.get("prefix") ?? "";
      const keyMarker = url.searchParams.get("key-marker") ?? "";
      const versionIdMarker = url.searchParams.get("version-id-marker") ?? "";
      const maxKeys = Number(url.searchParams.get("max-keys") ?? "1000");
      const matchingKeys = Array.from(versions.keys())
        .filter((k) => k.startsWith(prefix))
        .sort(compareUtf8);
      const allEntries: { key: string; ver: FakeS3Version; isLatest: boolean }[] = [];
      for (const k of matchingKeys) {
        const list = versions.get(k) ?? [];
        for (let i = 0; i < list.length; i++) {
          allEntries.push({ key: k, ver: list[i], isLatest: i === 0 });
        }
      }
      let startIdx = 0;
      if (keyMarker) {
        if (!versionIdMarker) {
          startIdx = allEntries.findIndex(({ key }) => compareUtf8(key, keyMarker) > 0);
          if (startIdx === -1) startIdx = allEntries.length;
        } else {
          startIdx = allEntries.findIndex(({ key, ver }) =>
            compareUtf8(key, keyMarker) > 0 ||
            (key === keyMarker && ver.versionId === versionIdMarker)
          );
          if (startIdx === -1) {
            startIdx = allEntries.length;
          } else if (
            allEntries[startIdx].key === keyMarker &&
            allEntries[startIdx].ver.versionId === versionIdMarker
          ) {
            startIdx++;
          }
        }
      }
      const remainingEntries = allEntries.slice(startIdx);
      const truncated = remainingEntries.length > maxKeys;
      const sliced = remainingEntries.slice(0, maxKeys);
      const last = sliced.at(-1);
      const xml = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        "<ListVersionsResult>",
        `<IsTruncated>${truncated ? "true" : "false"}</IsTruncated>`,
        ...(truncated && last
          ? [
            `<NextKeyMarker>${xmlEscape(last.key)}</NextKeyMarker>`,
            `<NextVersionIdMarker>${xmlEscape(last.ver.versionId)}</NextVersionIdMarker>`,
          ]
          : []),
        ...sliced.map(({ key, ver, isLatest }) =>
          ver.deleteMarker
            ? `<DeleteMarker><Key>${xmlEscape(key)}</Key><VersionId>${
              xmlEscape(ver.versionId)
            }</VersionId><IsLatest>${isLatest ? "true" : "false"}</IsLatest></DeleteMarker>`
            : `<Version><Key>${xmlEscape(key)}</Key><VersionId>${
              xmlEscape(ver.versionId)
            }</VersionId><IsLatest>${isLatest ? "true" : "false"}</IsLatest></Version>`
        ),
        "</ListVersionsResult>",
      ].join("");
      return new Response(xml, { status: 200, headers: { "content-type": "application/xml" } });
    }

    if (
      method === "GET" && url.pathname === `/${bucket}` && url.searchParams.get("list-type") === "2"
    ) {
      const prefix = url.searchParams.get("prefix") ?? "";
      const startAfter = url.searchParams.get("start-after") ?? "";
      const delimiter = url.searchParams.get("delimiter") ?? "";
      const maxKeys = Number(url.searchParams.get("max-keys") ?? "1000");

      const allSorted = Array.from(objects.keys())
        .filter((k) => k.startsWith(prefix) && (!startAfter || compareUtf8(k, startAfter) > 0))
        .sort(compareUtf8);

      const contents: string[] = [];
      const commonPrefixes = new Set<string>();
      for (const k of allSorted) {
        if (delimiter) {
          const rest = k.slice(prefix.length);
          const idx = rest.indexOf(delimiter);
          if (idx !== -1) {
            commonPrefixes.add(prefix + rest.slice(0, idx + delimiter.length));
            continue;
          }
        }
        contents.push(k);
      }
      const total = contents.length + commonPrefixes.size;
      const truncated = total > maxKeys;
      const slicedKeys = contents.slice(0, maxKeys);
      const slicedPrefixes = Array.from(commonPrefixes).sort(compareUtf8).slice(0, maxKeys);
      const xml = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        "<ListBucketResult>",
        `<IsTruncated>${truncated ? "true" : "false"}</IsTruncated>`,
        ...slicedKeys.map((k) => `<Contents><Key>${xmlEscape(k)}</Key></Contents>`),
        ...slicedPrefixes.map((p) =>
          `<CommonPrefixes><Prefix>${xmlEscape(p)}</Prefix></CommonPrefixes>`
        ),
        "</ListBucketResult>",
      ].join("");
      return new Response(xml, { status: 200, headers: { "content-type": "application/xml" } });
    }

    if (!url.pathname.startsWith(bucketPrefix)) {
      return new Response("not found", { status: 404 });
    }
    const key = url.pathname
      .slice(bucketPrefix.length)
      .split("/")
      .map((s) => decodeURIComponent(s))
      .join("/");

    if (method === "GET") {
      const versionId = url.searchParams.get("versionId");
      if (versionId !== null) {
        ensureVersionedView();
        const found = (versions.get(key) ?? []).find((entry) => entry.versionId === versionId);
        if (!found || found.deleteMarker) return new Response("NoSuchVersion", { status: 404 });
        return new Response(found.body ?? "", {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      const val = objects.get(key);
      if (val === undefined) return new Response("NoSuchKey", { status: 404 });
      return new Response(val, { status: 200, headers: { "content-type": "application/json" } });
    }
    if (method === "PUT") {
      const body = await req.text();
      ensureVersionedView();
      objects.set(key, body);
      const nextVer: FakeS3Version = {
        versionId: versioned ? `v${++seq}` : "null",
        body,
        deleteMarker: false,
      };
      if (versioned) {
        const list = versions.get(key) ?? [];
        list.unshift(nextVer);
        versions.set(key, list);
      } else {
        versions.set(key, [nextVer]);
      }
      return new Response(null, { status: 200 });
    }
    if (method === "DELETE") {
      ensureVersionedView();
      const versionId = url.searchParams.get("versionId");
      if (versionId !== null) {
        const list = versions.get(key);
        if (list) {
          const remaining = list.filter((entry) => entry.versionId !== versionId);
          if (remaining.length === 0) {
            versions.delete(key);
            objects.delete(key);
          } else {
            versions.set(key, remaining);
            const head = remaining[0];
            if (head.deleteMarker) objects.delete(key);
            else objects.set(key, head.body ?? "");
          }
        }
        return new Response(null, { status: 204 });
      }
      if (versioned) {
        const list = versions.get(key) ?? [];
        list.unshift({ versionId: `dm${++seq}`, deleteMarker: true });
        versions.set(key, list);
        objects.delete(key);
      } else {
        versions.delete(key);
        objects.delete(key);
      }
      return new Response(null, { status: 204 });
    }
    return new Response("method not allowed", { status: 405 });
  };

  return { fetcher, objects, versions };
}

const HASH = "a".repeat(64);
const HASH2 = "d".repeat(64);
const OWNER = "b".repeat(64);
const ROW: BlobRecord = {
  hash: HASH,
  revision: 1,
  size: 1234,
  type: "video/mp4",
  uploaded: 1800000000,
  owners: [OWNER],
  status: "pending",
  ageRestricted: false,
  held: false,
  gate: null,
  cleanupPending: false,
};

Deno.test("B2Catalog supports blobs, owner pagination, quarantine holds, subtitles, purge outbox, and recent/users", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog(
    {
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      prefix: "test/",
      id: "key-id",
      key: "secret-key",
      maxListPageSize: 10,
    },
    fetcher,
  );

  // Initial miss + insert + duplicate guard + revision update
  equal(await catalog.get(HASH), null);
  equal(await catalog.cas(HASH, null, ROW), true);
  equal(await catalog.cas(HASH, null, ROW), false);
  equal((await catalog.get(HASH))?.hash, HASH);
  equal(objects.has(`test/blob/${HASH}.json`), true);

  equal(await catalog.cas(HASH, 1, { ...ROW, revision: 2, status: "active" }), true);
  equal(await catalog.cas(HASH, 1, { ...ROW, revision: 2, status: "banned" }), false);

  // Second newer blob should paginate ahead of older blob (uploaded DESC, hash ASC)
  equal(
    await catalog.cas(HASH2, null, {
      ...ROW,
      hash: HASH2,
      uploaded: 1800000010,
      status: "active",
    }),
    true,
  );
  const page1 = await catalog.list(OWNER, 1);
  equal(page1.items.length, 1);
  equal(page1.items[0].hash, HASH2);
  equal(Boolean(page1.nextCursor), true);
  equal((await catalog.list(OWNER, 1, `1800000010:${HASH2}`)).items[0].hash, HASH);

  const page2 = await catalog.list(OWNER, 1, page1.nextCursor);
  equal(page2.items.length, 1);
  equal(page2.items[0].hash, HASH);
  equal(page2.nextCursor, null);

  // Recent & users
  const recent = await catalog.recent(5);
  equal(recent.map((r) => r.hash), [HASH2, HASH]);
  const users = await catalog.users(10);
  equal(users.length, 1);
  equal(users[0].pubkey, OWNER);
  equal(users[0].blob_count, 2);
  equal(users[0].latest_uploaded, 1800000010);

  // Quarantine holds block requireUnquarantined and hide from default list()
  await catalog.addQuarantineHold(HASH, "legal/hold:1", 1800000100);
  equal(await catalog.getQuarantineHolds(HASH), ["legal/hold:1"]);
  equal(
    await catalog.cas(HASH, 2, { ...ROW, revision: 3, status: "active" }, {
      requireUnquarantined: true,
    }),
    false,
  );
  const publicList = await catalog.list(OWNER, 10);
  equal(publicList.items.map((r) => r.hash), [HASH2]);
  const adminList = await catalog.list(OWNER, 10, null, { includeQuarantined: true });
  equal(adminList.items.map((r) => r.hash), [HASH2, HASH]);
  await catalog.removeQuarantineHold(HASH, "legal/hold:1");
  equal(await catalog.getQuarantineHolds(HASH), []);

  // Subtitles
  await catalog.upsertSubtitleJob({
    job_id: "sub-1",
    video_sha256: HASH,
    lang: "en",
    status: "queued",
    vtt_key: null,
    error: null,
    created_at: 1800000200,
    updated_at: 1800000200,
  });
  equal((await catalog.getSubtitleJob("sub-1"))?.status, "queued");
  await catalog.upsertSubtitleJob({
    job_id: "sub-1",
    video_sha256: HASH,
    lang: "en",
    status: "ready",
    vtt_key: `${HASH}.en.vtt`,
    error: null,
    created_at: 1800000200,
    updated_at: 1800000250,
  });
  equal((await catalog.getSubtitleByHash(HASH, "en"))?.vtt_key, `${HASH}.en.vtt`);
  equal((await catalog.getSubtitleByHash(HASH))?.job_id, "sub-1");

  // Purge outbox (including atomic enqueue from cas options.purge)
  equal(
    await catalog.cas(
      HASH,
      2,
      { ...ROW, revision: 3, status: "deleted", owners: [], cleanupPending: true },
      { purge: { reason: "owner_delete", deleteB2: true, createdAt: 1800000300 } },
    ),
    true,
  );
  const due = await catalog.listDuePurges(1800000300, 10);
  equal(due.length, 1);
  equal(due[0].hash, HASH);
  equal(due[0].deleteB2, true);
  await catalog.deferPurge(due[0].id, 1, 1800000400);
  equal((await catalog.listDuePurges(1800000350, 10)).length, 0);
  equal((await catalog.listDuePurges(1800000450, 10)).length, 1);
  await catalog.completePurge(due[0].id);
  equal((await catalog.listDuePurges(1800000500, 10)).length, 0);

  // Deleted blob removed from owner index
  const afterDelete = await catalog.list(OWNER, 10);
  equal(afterDelete.items.map((r) => r.hash), [HASH2]);
});

Deno.test("FastlyKvOverlayCatalog composes cleanly over B2Catalog for copy-on-write migration", async () => {
  const { fetcher: s3Fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const primary = new B2Catalog(
    {
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "key-id",
      key: "secret-key",
    },
    s3Fetcher,
  );

  const legacyHash = "c".repeat(64);
  const kvFetcher: typeof fetch = (input) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.endsWith(encodeURIComponent(`blob:${legacyHash}`))) {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            sha256: legacyHash,
            size: 456,
            type: "video/mp4",
            uploaded: 1790000000,
            owner: OWNER,
            status: "active",
          }),
          { status: 200 },
        ),
      );
    }
    return Promise.resolve(new Response("not found", { status: 404 }));
  };

  const overlay = new FastlyKvOverlayCatalog(
    primary,
    { storeId: "store12345678", apiToken: "tok", readQuarantineFallback: true },
    kvFetcher,
  );

  const readLegacy = await overlay.get(legacyHash);
  equal(readLegacy?.revision, 0);
  equal(readLegacy?.hash, legacyHash);

  // Promoting via cas(expectedRevision=0 -> revision=1) writes to B2Catalog.
  equal(
    await overlay.cas(legacyHash, 0, { ...readLegacy!, revision: 1, status: "banned" }),
    true,
  );
  equal((await primary.get(legacyHash))?.status, "banned");
  equal((await overlay.get(legacyHash))?.status, "banned");
});

Deno.test("FastlyKvOverlayCatalog backfillOnRead auto-copies Fastly KV hits into B2Catalog so second read skips Fastly", async () => {
  const { fetcher: s3Fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const primary = new B2Catalog(
    {
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "key-id",
      key: "secret-key",
    },
    s3Fetcher,
  );

  const legacyHash = "e".repeat(64);
  let kvCalls = 0;
  const kvFetcher: typeof fetch = (input) => {
    const url = input instanceof Request ? input.url : String(input);
    kvCalls++;
    if (url.endsWith(encodeURIComponent(`blob:${legacyHash}`))) {
      return Promise.resolve(
        new Response(
          JSON.stringify({
            sha256: legacyHash,
            size: 987,
            type: "video/mp4",
            uploaded: 1790000100,
            owner: OWNER,
            status: "active",
          }),
          { status: 200 },
        ),
      );
    }
    if (url.endsWith(encodeURIComponent(`list:${OWNER}`))) {
      return Promise.resolve(new Response(JSON.stringify([legacyHash]), { status: 200 }));
    }
    return Promise.resolve(new Response("not found", { status: 404 }));
  };

  const overlay = new FastlyKvOverlayCatalog(
    primary,
    {
      storeId: "store12345678",
      apiToken: "tok",
      readQuarantineFallback: false,
      backfillOnRead: true,
    },
    kvFetcher,
  );

  // First read hits Fastly KV and automatically writes revision=1 into B2Catalog.
  const first = await overlay.get(legacyHash);
  equal(first?.revision, 1);
  equal(first?.hash, legacyHash);
  equal((await primary.get(legacyHash))?.revision, 1);
  const callsAfterFirst = kvCalls;

  // Second read hits B2Catalog directly with zero Fastly KV calls.
  const second = await overlay.get(legacyHash);
  equal(second?.revision, 1);
  equal(kvCalls, callsAfterFirst);
});

Deno.test("B2Catalog indexes all owned rows for includeAllOwned, vanish markers, and vanish cursors", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog(
    {
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "key-id",
      key: "secret-key",
    },
    fetcher,
  );

  const hBanned = "1".repeat(64);
  const hHeld = "2".repeat(64);
  const hGated = "3".repeat(64);

  const baseBlob = (hash: string, uploaded: number): BlobRecord => ({
    revision: 1,
    hash,
    size: 123,
    type: "video/mp4",
    uploaded,
    owners: [OWNER],
    status: "active",
    ageRestricted: false,
    held: false,
    gate: null,
    cleanupPending: false,
  });

  equal(
    await catalog.cas(hBanned, null, {
      ...baseBlob(hBanned, 1790000010),
      status: "banned",
    }),
    true,
  );
  equal(
    await catalog.cas(hHeld, null, {
      ...baseBlob(hHeld, 1790000020),
      status: "deleted",
      held: true,
    }),
    true,
  );
  equal(
    await catalog.cas(hGated, null, {
      ...baseBlob(hGated, 1790000030),
      status: "pending",
      gate: "copying",
    }),
    true,
  );

  // Recreate a pre-upgrade bucket with missing owner keys for hidden rows.
  for (const key of [...objects.keys()]) {
    if (key.startsWith("owners/")) objects.delete(key);
  }
  equal(await catalog.backfillOwnerIndex(), 3);
  equal(await catalog.backfillOwnerIndex(), 3);

  // Public list hides banned, held, and gated blobs.
  equal((await catalog.list(OWNER, 10)).items.length, 0);

  equal(await catalog.users(10), []);
  // An owner key can outlive an interrupted metadata write. Neither a
  // missing record nor a canonical record for another owner counts.
  const other = "e".repeat(64);
  objects.set(`owners/${other}/8100000000_${HASH}`, "");
  objects.set(`owners/${other}/8100000001_${hBanned}`, "");
  equal(await catalog.users(10), []);

  // Vanish includeAllOwned sees all three owned records.
  const allOwned = await catalog.list(OWNER, 10, null, {
    includeRestricted: true,
    includeQuarantined: true,
    includeAllOwned: true,
  });
  equal(allOwned.items.map((r) => r.hash).sort(), [hBanned, hHeld, hGated]);

  // Vanish outbox markers track pending erasure until completePurge clears them.
  equal(
    await catalog.cas(
      hBanned,
      1,
      {
        ...baseBlob(hBanned, 1790000010),
        revision: 2,
        owners: [],
        status: "deleted",
        cleanupPending: true,
      },
      {
        purge: {
          reason: "admin_vanish",
          deleteB2: true,
          createdAt: 1790000050,
          vanishOwner: OWNER,
        },
      },
    ),
    true,
  );
  equal(await catalog.countPendingVanish(OWNER), 1);
  const pendingItems = await catalog.listPendingVanishPurges(OWNER, 10);
  equal(pendingItems.length, 1);
  equal(pendingItems[0].hash, hBanned);
  equal(pendingItems[0].vanishOwner, OWNER);

  await catalog.completePurge(pendingItems[0].id);
  equal(await catalog.countPendingVanish(OWNER), 0);
  equal((await catalog.listPendingVanishPurges(OWNER, 10)).length, 0);

  // Vanish cursor persists and clears cleanly.
  equal(await catalog.getVanishCursor(OWNER), null);
  await catalog.setVanishCursor(OWNER, "kv:40", 1790000060);
  equal(await catalog.getVanishCursor(OWNER), "kv:40");
  await catalog.setVanishCursor(OWNER, null, 1790000070);
  equal(await catalog.getVanishCursor(OWNER), null);
});

Deno.test("interrupted vanish marker cleanup keeps the purge retryable", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  let interrupt = true;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    if (
      interrupt && input instanceof Request && input.method === "DELETE" &&
      input.url.includes("/vanish/")
    ) {
      interrupt = false;
      return Promise.resolve(new Response(null, { status: 503 }));
    }
    return fetcher(input, init);
  });
  await catalog.enqueuePurge(HASH, "admin_vanish", true, 1800000000, OWNER);
  const [item] = await catalog.listPendingVanishPurges(OWNER, 1);
  await catalog.completePurge(item.id).catch(() => {});
  equal(interrupt, false);
  equal((await catalog.listPendingVanishPurges(OWNER, 1)).length, 1);
  await catalog.completePurge(item.id);
  equal(await catalog.countPendingVanish(OWNER), 0);
});

Deno.test("concurrent B2 owner removals cannot lose both owner keys", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const paused = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const left = new B2Catalog(config, async (input, init) => {
    if (input instanceof Request && input.method === "PUT" && input.url.includes("/blob/")) {
      paused.resolve();
      await resume.promise;
    }
    return fetcher(input, init);
  });
  const right = new B2Catalog(config, fetcher);
  const other = "c".repeat(64);
  await right.cas(HASH, null, { ...ROW, owners: [OWNER, other] });
  const first = left.cas(HASH, 1, { ...ROW, revision: 2, owners: [other] });
  await paused.promise;
  const second = await right.cas(HASH, 1, { ...ROW, revision: 2, owners: [OWNER] });
  resume.resolve();
  equal(await first, true);
  equal(second, false);
  const row = await left.get(HASH);
  for (const owner of row!.owners) {
    equal((await right.list(owner, 10, null, { includeAllOwned: true })).items.length, 1);
  }
  // A losing caller can retry from the surviving owner index.
  equal(
    await right.cas(HASH, row!.revision, {
      ...row!,
      revision: row!.revision + 1,
      owners: row!.owners.slice(1),
    }),
    true,
  );
});

Deno.test("independent B2 writers and a full deferred page cannot hide a later erasure", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const first = new B2Catalog(config, fetcher);
  const second = new B2Catalog(config, fetcher);
  const now = 1900000000;
  const random = Math.random;
  try {
    Math.random = () => 0;
    await first.enqueuePurge(HASH, "admin_vanish", true, now, OWNER);
    await second.enqueuePurge(HASH2, "admin_vanish", true, now, OWNER);
  } finally {
    Math.random = random;
  }
  equal(await first.countPendingVanish(OWNER), 2);
  for (let id = 1; id <= 100; id++) {
    objects.set(
      `purge/${String(id).padStart(16, "0")}.json`,
      JSON.stringify({
        id,
        hash: id.toString(16).padStart(64, "0"),
        reason: "admin_vanish",
        deleteB2: true,
        attempts: 1,
        nextRetryAt: now + 60,
        createdAt: now - 1,
        vanishOwner: OWNER,
      }),
    );
    objects.set(`vanish/${OWNER}/${String(id).padStart(18, "0")}`, "");
  }
  for (let i = 0; i < 5; i++) {
    equal((await first.listDuePurges(now, 20)).length, 0);
    equal((await first.listPendingVanishPurges(OWNER, 20)).length, 20);
  }
  equal((await second.listDuePurges(now, 20)).map((x) => x.hash).sort(), [HASH, HASH2]);
  equal((await second.listPendingVanishPurges(OWNER, 20)).map((x) => x.hash).sort(), [HASH, HASH2]);
});

Deno.test("new ownership invalidates a clean checkpoint behind stale B2 owner keys", async () => {
  const { objects, fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
    maxListPageSize: 1,
  }, fetcher);
  const other = "c".repeat(64);
  await catalog.cas(HASH, null, { ...ROW, owners: [other] });
  for (let i = 0; i < 11; i++) {
    objects.set(
      `owners/${OWNER}/${String(8199999998 + i).padStart(10, "0")}_${
        i.toString(16).padStart(64, "0")
      }`,
      "",
    );
  }
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
    },
    secrets: { adminToken: "synthetic-admin-token-1234567890" },
    writesEnabled: true,
  });
  const post = () =>
    app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: "Bearer synthetic-admin-token-1234567890" },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
  equal((await post()).status, 202);
  await catalog.cas(HASH, 1, { ...ROW, revision: 2, owners: [OWNER, other] });
  const response = await post();
  if (response.status === 200) equal((await catalog.get(HASH))?.owners, [other]);
  for (let i = 0; i < 3 && (await catalog.get(HASH))?.owners.includes(OWNER); i++) await post();
  equal((await catalog.get(HASH))?.owners, [other]);
});

Deno.test("a partially published B2 owner cannot create a clean checkpoint", async () => {
  const { objects, fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const paused = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const catalog = new B2Catalog(config, fetcher);
  const writer = new B2Catalog(config, async (input, init) => {
    if (input instanceof Request && input.method === "PUT" && input.url.includes("/blob/")) {
      paused.resolve();
      await resume.promise;
    }
    if (
      input instanceof Request && input.method === "DELETE" && input.url.includes("/owner_writes/")
    ) {
      return new Response(null, { status: 503 });
    }
    return await fetcher(input, init);
  });
  const before = await catalog.ownerGeneration(OWNER);
  const publish = writer.cas(HASH, null, ROW);
  await paused.promise;
  const inFlight = await catalog.ownerGeneration(OWNER);
  resume.resolve();
  await publish.catch(() => {});
  equal(inFlight, null);
  equal((await catalog.get(HASH))?.owners, [OWNER]);
  equal(await catalog.ownerGeneration(OWNER), null);
  // Model the interrupted writer's claim expiring.
  for (const key of [...objects.keys()]) {
    if (key.startsWith("owner_writes/")) {
      objects.delete(key);
      objects.set(`owner_writes/${OWNER}/1000000000000_expired`, "");
    }
  }
  const after = await catalog.ownerGeneration(OWNER);
  equal(after !== null && after !== before, true);
});

Deno.test("B2 vanish waits for a detached hold to clear and the CDN purge to succeed", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);
  await catalog.cas(HASH, null, ROW);
  const adminToken = "synthetic-admin-token-1234567890";
  let failPurge = true;
  let deletes = 0;
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: ++deletes === 1 ? 1 : 0, remaining: false }),
    },
    purger: {
      purgeHash: () =>
        failPurge ? Promise.reject(new Error("purge interrupted")) : Promise.resolve(),
    },
  });
  const post = (path: string, body: object) =>
    app(
      new Request("https://media.invalid/admin/api/" + path, {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify(body),
      }),
    );
  const vanish = () => post("vanish", { pubkey: OWNER });
  const failed = await vanish();
  equal(failed.status, 500);
  const failure = await failed.json();
  equal(failure.pending, 0);
  equal(failure.errors, 1);
  equal(await catalog.countPendingVanish(OWNER), 1);
  equal((await post("delete", { sha256: HASH, legal_hold: true })).status, 200);
  failPurge = false;
  equal((await vanish()).status, 202);
  equal(deletes, 1);
  equal((await post("restore", { sha256: HASH })).status, 200);
  equal((await catalog.get(HASH))?.status, "deleted");
  const done = await vanish();
  equal(done.status, 200);
  equal((await done.json()).fully_deleted, 1);
  equal(await catalog.countPendingVanish(OWNER), 0);
  equal((await catalog.get(HASH))?.cleanupPending, false);
});

Deno.test("B2 user summaries share the configured read concurrency", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  let inflight = 0, peak = 0;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
    concurrency: 2,
  }, async (input, init) => {
    if (!(input instanceof Request && input.method === "GET" && input.url.includes("/blob/"))) {
      return fetcher(input, init);
    }
    peak = Math.max(peak, ++inflight);
    await new Promise((r) => setTimeout(r, 10));
    inflight--;
    return fetcher(input, init);
  });
  const owners = [OWNER, "f".repeat(64)];
  for (const hash of [HASH, HASH2]) await catalog.cas(hash, null, { ...ROW, hash, owners });
  peak = 0;
  equal((await catalog.users(2)).length, 2);
  equal(peak <= 2, true);
});

function requestAdminVanish(catalog: B2Catalog | FastlyKvOverlayCatalog) {
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
    },
  });
  return app(
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ pubkey: OWNER }),
    }),
  );
}

Deno.test("B2 completion checks generation after a concurrent drain clears the final job", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);
  await catalog.enqueuePurge(HASH, "admin_vanish", true, ROW.uploaded, OWNER);
  const [job] = await catalog.listPendingVanishPurges(OWNER, 1);
  catalog.listPendingVanishPurges = () => Promise.resolve([]);
  const count = catalog.countPendingVanish.bind(catalog);
  catalog.countPendingVanish = async (owner) => {
    equal(await catalog.cas(HASH2, null, { ...ROW, hash: HASH2, held: true }), true);
    await catalog.completePurge(job.id);
    return count(owner);
  };
  const response = await requestAdminVanish(catalog);
  equal(response.status, 202);
  equal((await response.json()).vanished, false);
});

Deno.test("B2 completion follows a short truncated owner page to a held record", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.searchParams.get("prefix") === `owners/${OWNER}/`) {
      url.searchParams.set("max-keys", "1");
      return fetcher(url, init);
    }
    return fetcher(input, init);
  });
  objects.set(`owners/${OWNER}/8199999998_${HASH}`, "");
  equal(await catalog.cas(HASH2, null, { ...ROW, hash: HASH2, held: true }), true);
  const response = await requestAdminVanish(catalog);
  equal(response.status, 202);
  equal((await response.json()).skipped_held, 1);
});

Deno.test("a lost B2 write reply retains the claim while a late PUT settles", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  let delayed!: Request;
  const writer = new B2Catalog(config, (input, init) => {
    if (input instanceof Request && input.method === "PUT" && input.url.includes("/blob/")) {
      delayed = input;
      return Promise.reject(new Error("ambiguous write"));
    }
    return fetcher(input, init);
  });
  const other = "c".repeat(64);
  const catalog = new B2Catalog(config, fetcher);
  await catalog.cas(HASH, null, { ...ROW, owners: [OWNER, other] });
  const first = writer.cas(HASH, 1, { ...ROW, revision: 2, owners: [other] });
  equal(await first.catch((e) => e.message), "ambiguous write");
  const second = await catalog.cas(HASH, 1, { ...ROW, revision: 2, owners: [OWNER] });
  await fetcher(delayed);
  equal(second, false);
  equal((await catalog.list(other, 1)).items.length, 1);
  for (const key of objects.keys()) {
    if (key.startsWith("writers/")) objects.delete(key);
  }
  equal(await catalog.cas(HASH, 1, { ...ROW, revision: 2, owners: [OWNER] }), false);
  equal(await catalog.cas(HASH, 2, { ...ROW, revision: 3, owners: [] }), true);
});

Deno.test("an interrupted B2 vanish retires after owner deletion and a gated repost", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const catalog = new B2Catalog(config, fetcher);
  await catalog.cas(HASH, null, ROW);
  const failed = new B2Catalog(config, (input, init) => {
    if (input instanceof Request && input.method === "PUT" && input.url.includes("/blob/")) {
      return Promise.reject(new Error("tombstone failed"));
    }
    return fetcher(input, init);
  });
  const deletion: BlobRecord = {
    ...ROW,
    revision: 2,
    owners: [],
    status: "deleted",
    cleanupPending: true,
  };
  const purge = {
    reason: "admin_vanish",
    deleteB2: true,
    createdAt: ROW.uploaded,
    vanishOwner: OWNER,
  };
  equal(await failed.cas(HASH, 1, deletion, { purge }).catch((e) => e.message), "tombstone failed");
  const [interrupted] = await catalog.listPendingVanishPurges(OWNER, 1);
  await catalog.deferPurge(interrupted.id, 1, ROW.uploaded + 60);
  // The failed writer's lease expires before the owner tries DELETE.
  for (const key of objects.keys()) {
    if (key.startsWith("writers/")) objects.delete(key);
  }
  equal(
    await catalog.cas(HASH, 1, { ...deletion, ownerDeleted: true }, {
      purge: { ...purge, reason: "owner_delete" },
    }),
    true,
  );
  const [retried] = await catalog.listPendingVanishPurges(OWNER, 1);
  equal(retried.id, interrupted.id);
  equal(retried.reason, "owner_delete");
  let bytes = "original";
  let purges = 0;
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => ROW.uploaded,
    blobs: {
      read: () => Promise.resolve(new Response(bytes)),
      write: () => Promise.resolve(),
      deletePrefix: () => {
        bytes = "";
        return Promise.resolve({ deleted: 1, remaining: false });
      },
    },
    purger: {
      purgeHash: () => {
        purges++;
        return Promise.resolve();
      },
    },
  });
  const post = (path: string) =>
    app(
      new Request("https://media.invalid/admin/api/" + path, {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
  equal((await (await post("b2-cdn-purge/drain")).json()).result, 1);
  equal(bytes, "");
  equal(purges, 1);
  equal(await catalog.countPendingVanish(OWNER), 0);
  equal(await catalog.cas(HASH, 3, { ...ROW, revision: 4, owners: [], gate: "unpublished" }), true);
  bytes = "repost";
  const result = await post("vanish");
  equal(result.status, 200);
  equal((await result.json()).fully_deleted, 0);
  equal(await catalog.countPendingVanish(OWNER), 0);
  equal(bytes, "repost");
  equal(purges, 1);
});

Deno.test("a lost acknowledgement cannot transfer cleanup to a later deletion", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);
  const other = "c".repeat(64);
  const detach = (owner: string, revision: number) =>
    catalog.cas(HASH, revision - 1, {
      ...ROW,
      revision,
      owners: [],
      status: "deleted",
      ownerDeleted: true,
      cleanupPending: true,
    }, {
      purge: {
        reason: "owner_delete",
        vanishOwner: owner,
        deleteB2: true,
        createdAt: ROW.uploaded,
      },
    });
  await catalog.cas(HASH, null, ROW);
  equal(await detach(OWNER, 2), true);
  const first = (await catalog.get(HASH))!;
  // The cleanup CAS succeeded but its job acknowledgement failed.
  equal(await catalog.cas(HASH, 2, { ...first, revision: 3, cleanupPending: false }), true);
  equal(await catalog.cas(HASH, 3, { ...ROW, revision: 4, owners: [other] }), true);
  equal(await detach(other, 5), true);
  const second = (await catalog.get(HASH))!;
  equal(await catalog.cas(HASH, 5, { ...second, revision: 6, held: true }), true);
  const result = await requestAdminVanish(catalog);
  equal(result.status, 200);
  equal((await result.json()).fully_deleted, 0);
  equal(await catalog.countPendingVanish(OWNER), 0);
  equal(await catalog.countPendingVanish(other), 1);
  equal((await catalog.get(HASH))?.cleanupPending, true);
});

Deno.test("a stale timestamped B2 owner key cannot duplicate a retried upload", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const failed = new B2Catalog(config, (input, init) => {
    if (input instanceof Request && input.method === "PUT" && input.url.includes("/blob/")) {
      return Promise.reject(new Error("canonical PUT failed"));
    }
    return fetcher(input, init);
  });
  equal(await failed.cas(HASH, null, ROW).catch((e) => e.message), "canonical PUT failed");
  for (const key of objects.keys()) {
    if (key.startsWith("writers/") || key.startsWith("owner_writes/")) objects.delete(key);
  }
  const catalog = new B2Catalog(config, fetcher);
  equal(await catalog.cas(HASH, null, { ...ROW, uploaded: ROW.uploaded + 1 }), true);
  equal((await catalog.list(OWNER, 10)).items.length, 1);
  equal((await catalog.users(10))[0].blob_count, 1);
  const first = await catalog.list(OWNER, 1);
  equal(first.items.length, 1);
  equal(Boolean(first.nextCursor), true);
  const stale = await catalog.list(OWNER, 1, first.nextCursor, { includeAllOwned: true });
  equal(stale.items, []);
  equal(stale.nextCursor, null);
});

Deno.test("a confirmed B2 unlink is credited only after physical versioned owner-index removal completes", async () => {
  for (const versioned of [false, true]) {
    for (const path of ["/owners/", "/owner_cleanup/", "/writers/"]) {
      const { fetcher, objects, versions } = createFakeS3Fetcher("divine-blossom-kv", {
        versioned,
      });
      let interrupt = false;
      const catalog = new B2Catalog({
        region: "us-east-005",
        bucket: "divine-blossom-kv",
        id: "synthetic",
        key: "synthetic",
      }, (input, init) => {
        if (
          interrupt && input instanceof Request && input.method === "DELETE" &&
          input.url.includes(path)
        ) {
          return Promise.reject(new Error("interrupted secondary cleanup"));
        }
        return fetcher(input, init);
      });
      const other = "c".repeat(64);
      equal(await catalog.cas(HASH, null, { ...ROW, owners: [OWNER, other] }), true);
      const ownerKeys = () =>
        Array.from(objects.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`));
      const cleanupKeys = () =>
        Array.from(objects.keys()).filter((k) => k.startsWith(`owner_cleanup/${OWNER}/`));
      const ownerVersionKeys = () =>
        Array.from(versions.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`));
      const cleanupVersionKeys = () =>
        Array.from(versions.keys()).filter((k) => k.startsWith(`owner_cleanup/${OWNER}/`));
      equal(ownerKeys().length, 1);

      interrupt = true;
      const first = await requestAdminVanish(catalog);
      const firstBody = await first.json();
      equal((await catalog.get(HASH))?.owners, [other]);

      if (path === "/writers/") {
        equal(first.status, 200);
        equal(firstBody.vanished, true);
        equal(firstBody.unlinked, 1);
        equal(firstBody.pending, 0);
        equal(ownerKeys(), []);
        equal(cleanupKeys(), []);
        equal(ownerVersionKeys(), []);
        equal(cleanupVersionKeys(), []);
        const retry = await requestAdminVanish(catalog);
        const retryBody = await retry.json();
        equal(retry.status, 200);
        equal(retryBody.unlinked, 0);
        continue;
      }

      // While index cleanup failed and its writer lease is retained, vanish must not
      // certify 200, must not credit unlinked yet, and must deduplicate pending to 1.
      equal(first.status, 202);
      equal(firstBody.vanished, false);
      equal(firstBody.unlinked, 0);
      equal(firstBody.pending, 1);
      equal(cleanupKeys().length, 1);
      if (path === "/owners/") equal(ownerKeys().length, 1);

      // Storage recovers, but the retained lease still fences stale deletes until expiry.
      interrupt = false;
      const beforeExpiry = await requestAdminVanish(catalog);
      const beforeExpiryBody = await beforeExpiry.json();
      equal(beforeExpiry.status, 202);
      equal(beforeExpiryBody.vanished, false);
      equal(beforeExpiryBody.unlinked, 0);
      equal(beforeExpiryBody.pending, 1);
      if (path === "/owners/") equal(ownerKeys().length, 1);

      // Once the lease expires, retry erases all versions/markers, credits unlinked=1, and completes.
      const clock = Date.now;
      try {
        Date.now = () => clock() + 121_000;
        const recovered = await requestAdminVanish(catalog);
        const recoveredBody = await recovered.json();
        equal(recovered.status, 200);
        equal(recoveredBody.vanished, true);
        equal(recoveredBody.unlinked, 1);
        equal(recoveredBody.pending, 0);
        equal(ownerKeys(), []);
        equal(cleanupKeys(), []);
        equal(ownerVersionKeys(), []);
        equal(cleanupVersionKeys(), []);
        const afterDone = await requestAdminVanish(catalog);
        const afterDoneBody = await afterDone.json();
        equal(afterDone.status, 200);
        equal(afterDoneBody.unlinked, 0);
        equal(afterDoneBody.pending, 0);
      } finally {
        Date.now = clock;
      }
    }
  }
});

Deno.test("B2 stale owner-index cleanup preserves a restored newer ownership generation", async () => {
  const { fetcher, objects, versions } = createFakeS3Fetcher("divine-blossom-kv", {
    versioned: true,
  });
  let interruptOwnersDelete = false;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    if (
      interruptOwnersDelete && input instanceof Request && input.method === "DELETE" &&
      input.url.includes("/owners/")
    ) {
      return Promise.reject(new Error("interrupted owner key delete"));
    }
    return fetcher(input, init);
  });
  const other = "c".repeat(64);
  equal(await catalog.cas(HASH, null, { ...ROW, owners: [OWNER, other] }), true);
  interruptOwnersDelete = true;
  const first = await requestAdminVanish(catalog);
  equal(first.status, 202);
  equal(
    Array.from(objects.keys()).filter((k) => k.startsWith(`owner_cleanup/${OWNER}/`)).length,
    1,
  );
  interruptOwnersDelete = false;

  const clock = Date.now;
  try {
    Date.now = () => clock() + 121_000;
    // OWNER re-claims the same hash at the same uploaded timestamp before cleanup drains.
    const current = (await catalog.get(HASH))!;
    equal(
      await catalog.cas(HASH, current.revision, {
        ...current,
        revision: current.revision + 1,
        owners: [other, OWNER],
      }),
      true,
    );
    // Draining the old cleanup marker must clear the obsolete marker versions without deleting the live key.
    equal(await catalog.drainOwnerIndexCleanup(OWNER, 10), {
      completedUnlinkHashes: [],
      pendingHashes: [],
      pendingMalformedKeys: [],
      nextVersionCursor: null,
    });
    equal(await catalog.countPendingVanish(OWNER), 0);
    equal(
      Array.from(versions.keys()).filter((k) => k.startsWith(`owner_cleanup/${OWNER}/`)),
      [],
    );
    equal(
      Array.from(objects.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`)).length,
      1,
    );
    equal((await catalog.list(OWNER, 10)).items.map((r) => r.hash), [HASH]);
  } finally {
    Date.now = clock;
  }
});

Deno.test("B2 vanish physically removes malformed owner keys across cursorless pages", async () => {
  const { fetcher, objects, versions } = createFakeS3Fetcher("divine-blossom-kv", {
    versioned: true,
  });
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
    maxListPageSize: 10,
  }, fetcher);
  for (let i = 0; i < 31; i++) {
    const k = `owners/${OWNER}/${String(8199999900 + i).padStart(10, "0")}_bad_${i}`;
    objects.set(k, "");
    versions.set(k, [{ versionId: `v${i + 1}`, body: "", deleteMarker: false }]);
  }
  const res = await requestAdminVanish(catalog);
  const body = await res.json();
  equal(res.status, 200);
  equal(body.vanished, true);
  equal(body.pending, 0);
  equal(body.errors, 0);
  equal(body.malformed_hash_exceptions, 31);
  equal(
    Array.from(objects.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`)),
    [],
  );
  equal(
    Array.from(versions.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`)),
    [],
  );
});

Deno.test("B2 vanish purges version history for owner indexes, purge jobs, vanish markers, and cursors", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);
  for (let i = 0; i < 11; i++) {
    const hash = i.toString(16).padStart(64, "0");
    equal(
      await catalog.cas(hash, null, { ...ROW, hash, uploaded: ROW.uploaded + i }),
      true,
    );
  }
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });
  const post = () =>
    app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
  const first = await post();
  equal(first.status, 202);
  const second = await post();
  const secondBody = await second.json();
  equal(second.status, 200);
  equal(secondBody.vanished, true);
  equal(secondBody.pending, 0);
  for (
    const prefix of [
      `owners/${OWNER}/`,
      `owner_cleanup/${OWNER}/`,
      `vanish/${OWNER}/`,
      "purge/",
      `vanish_cursor/${OWNER}`,
    ]
  ) {
    equal(
      Array.from(versions.keys()).filter((k) => k.startsWith(prefix)),
      [],
    );
  }
});

Deno.test("DELETE /vanish defers unlink credit and keeps remaining=true until B2 owner-index versions are purged", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  let interruptOwnersDelete = false;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    if (
      interruptOwnersDelete && input instanceof Request && input.method === "DELETE" &&
      input.url.includes("/owners/")
    ) {
      return Promise.reject(new Error("interrupted owner delete"));
    }
    return fetcher(input, init);
  });
  const sk = generateSecretKey();
  const authEvent = finalizeEvent({
    kind: 24242,
    created_at: ROW.uploaded,
    tags: [["t", "vanish"], ["expiration", String(ROW.uploaded + 300)]],
    content: "vanish",
  }, sk);
  const userOwner = authEvent.pubkey;
  const other = "c".repeat(64);
  equal(await catalog.cas(HASH, null, { ...ROW, owners: [userOwner, other] }), true);
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    now: () => ROW.uploaded,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
    },
  });
  const authHeader = "Nostr " + btoa(JSON.stringify(authEvent));
  const callDeleteVanish = () =>
    app(
      new Request("https://media.invalid/vanish", {
        method: "DELETE",
        headers: { authorization: authHeader },
      }),
    );

  interruptOwnersDelete = true;
  const first = await callDeleteVanish();
  const firstBody = await first.json();
  equal(first.status, 202);
  equal(firstBody.unlinked, 0);
  equal(firstBody.remaining, true);
  equal(firstBody.next_cursor, "v:");
  equal((await catalog.get(HASH))?.owners, [other]);

  interruptOwnersDelete = false;
  const clock = Date.now;
  try {
    Date.now = () => clock() + 121_000;
    const retry = await app(
      new Request(
        "https://media.invalid/vanish?cursor=" + encodeURIComponent(firstBody.next_cursor),
        {
          method: "DELETE",
          headers: { authorization: authHeader },
        },
      ),
    );
    const retryBody = await retry.json();
    equal(retry.status, 202);
    equal(retryBody.unlinked, 1);
    equal(retryBody.remaining, false);
    equal(retryBody.next_cursor, null);
    equal(
      Array.from(versions.keys()).filter((k) =>
        k.startsWith(`owners/${userOwner}/`) || k.startsWith(`owner_cleanup/${userOwner}/`)
      ),
      [],
    );
  } finally {
    Date.now = clock;
  }
});

Deno.test("B2 pending accounting deduplicates failed sole-owner index cleanup and undeletable malformed keys", async () => {
  // 1. Failed sole-owner index deletion with a deferred purge must report pending=1 (not 2).
  {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, (input, init) => {
      if (input instanceof Request && input.method === "DELETE" && input.url.includes("/owners/")) {
        return Promise.reject(new Error("owner delete unavailable"));
      }
      return fetcher(input, init);
    });
    equal(await catalog.cas(HASH, null, ROW), true);
    const adminToken = "synthetic-admin-token-1234567890";
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken },
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 1, remaining: true }),
      },
      purger: { purgeHash: () => Promise.resolve() },
    });
    const post = () =>
      app(
        new Request("https://media.invalid/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ pubkey: OWNER }),
        }),
      );
    const first = await post();
    const firstBody = await first.json();
    equal(first.status, 202);
    equal(firstBody.pending, 1);
    equal(firstBody.errors, 0);
    const second = await post();
    const secondBody = await second.json();
    equal(second.status, 202);
    equal(secondBody.pending, 1);
    equal(secondBody.errors, 0);
  }

  // 2. One undeletable malformed owner key must report pending=1 (not 2).
  {
    const { fetcher, objects, versions } = createFakeS3Fetcher("divine-blossom-kv", {
      versioned: true,
    });
    const badKey = `owners/${OWNER}/8199999999_bad`;
    objects.set(badKey, "");
    versions.set(badKey, [{ versionId: "v1", body: "", deleteMarker: false }]);
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, (input, init) => {
      if (input instanceof Request && input.method === "DELETE" && input.url.includes("/owners/")) {
        return Promise.reject(new Error("malformed delete unavailable"));
      }
      return fetcher(input, init);
    });
    const res = await requestAdminVanish(catalog);
    const body = await res.json();
    equal(res.status, 202);
    equal(body.vanished, false);
    equal(body.pending, 1);
    equal(body.malformed_hash_exceptions, 1);
  }

  // 3. Failed owner-index delete on h1 + fatal scan cursor failure must report pending=1, errors=1 (not pending=2).
  {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    const h1 = "1".repeat(64);
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, (input, init) => {
      if (input instanceof Request && input.method === "DELETE" && input.url.includes("/owners/")) {
        return Promise.reject(new Error("owner delete unavailable"));
      }
      return fetcher(input, init);
    });
    equal(await catalog.cas(h1, null, { ...ROW, hash: h1, uploaded: ROW.uploaded + 1 }), true);
    catalog.setVanishCursor = () => Promise.reject(new Error("catalog cursor write failed"));
    const res = await requestAdminVanish(catalog);
    const body = await res.json();
    equal(res.status, 202);
    equal(body.vanished, false);
    equal(body.pending, 1);
    equal(body.errors, 1);
  }
});

Deno.test("B2 purge job version failure keeps vanish pending until purged and fences concurrent deferrals", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  let failPurgeDelete = true;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    if (
      failPurgeDelete && input instanceof Request && input.method === "DELETE" &&
      input.url.includes("/purge/")
    ) {
      return Promise.reject(new Error("purge job delete unavailable"));
    }
    return fetcher(input, init);
  });
  equal(await catalog.cas(HASH, null, ROW), true);
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });
  const post = () =>
    app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );

  // First attempt fails purge job deletion -> 500 with purge_cleanup marker retained.
  const first = await post();
  const firstBody = await first.json();
  equal(first.status, 500);
  equal(firstBody.vanished, false);
  equal(firstBody.errors, 1);
  equal(
    Array.from(versions.keys()).filter((k) => k.startsWith("purge/")).length,
    1,
  );

  // Second attempt while purge job delete still fails must NOT certify 200.
  const stillFailing = await post();
  const stillBody = await stillFailing.json();
  equal(stillFailing.status, 202);
  equal(stillBody.vanished, false);
  equal(stillBody.pending, 1);

  // Once purge job deletion recovers, retry purges all versions and completes.
  failPurgeDelete = false;
  const done = await post();
  const doneBody = await done.json();
  equal(done.status, 200);
  equal(doneBody.vanished, true);
  equal(doneBody.pending, 0);
  for (const prefix of ["purge/", `vanish/${OWNER}/`, `purge_cleanup/${OWNER}/`]) {
    equal(Array.from(versions.keys()).filter((k) => k.startsWith(prefix)), []);
  }

  // A stalled concurrent deferPurge cannot resurrect a completed purge job.
  const paused = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const primary = new B2Catalog(config, fetcher);
  const stalled = new B2Catalog(config, async (input, init) => {
    if (input instanceof Request && input.method === "GET" && input.url.includes("/vanish/")) {
      paused.resolve();
      await resume.promise;
    }
    return fetcher(input, init);
  });
  await primary.enqueuePurge(HASH2, "admin_vanish", true, ROW.uploaded, OWNER);
  const [job] = await primary.listPendingVanishPurges(OWNER, 1);
  const deferPromise = stalled.deferPurge(job.id, 1, ROW.uploaded + 10);
  await paused.promise;
  // While stalled holds the claim, completePurge refuses to race it.
  let locked = false;
  await primary.completePurge(job.id).catch(() => {
    locked = true;
  });
  equal(locked, true);
  // After stalled's lease expires, completePurge succeeds and stalled cannot resurrect the job.
  const clock = Date.now;
  try {
    Date.now = () => clock() + 121_000;
    await primary.completePurge(job.id);
    resume.resolve();
    await deferPromise.catch(() => {});
  } finally {
    Date.now = clock;
  }
  equal(Array.from(versions.keys()).filter((k) => k.startsWith("purge/")), []);
  equal(Array.from(versions.keys()).filter((k) => k.startsWith(`vanish/${OWNER}/`)), []);
  equal(Array.from(versions.keys()).filter((k) => k.startsWith(`purge_cleanup/${OWNER}/`)), []);
});

Deno.test("DELETE /vanish terminates cleanly across held rows regardless of ordering or default page size", async () => {
  for (
    const scenario of [
      { name: "actionable-after-20-held", heldCount: 20, actionableBefore: false, pageSize: 10 },
      { name: "actionable-before-20-held", heldCount: 20, actionableBefore: true, pageSize: 10 },
      { name: "40-held-default-page-size", heldCount: 40, actionableBefore: false, pageSize: 20 },
    ]
  ) {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
      maxListPageSize: scenario.pageSize,
    }, fetcher);
    const sk = generateSecretKey();
    const authEvent = finalizeEvent({
      kind: 24242,
      created_at: ROW.uploaded,
      tags: [["t", "vanish"], ["expiration", String(ROW.uploaded + 300)]],
      content: "vanish",
    }, sk);
    const userOwner = authEvent.pubkey;
    for (let i = 0; i < scenario.heldCount; i++) {
      const h = `a${i.toString(16).padStart(63, "0")}`;
      equal(
        await catalog.cas(h, null, {
          ...ROW,
          hash: h,
          owners: [userOwner],
          uploaded: ROW.uploaded + 100 + i,
          held: true,
        }),
        true,
      );
    }
    const actionable = "f".repeat(64);
    const hasActionable = scenario.heldCount === 20;
    if (hasActionable) {
      equal(
        await catalog.cas(actionable, null, {
          ...ROW,
          hash: actionable,
          owners: [userOwner],
          uploaded: scenario.actionableBefore ? ROW.uploaded + 500 : ROW.uploaded,
          held: false,
        }),
        true,
      );
    }
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      now: () => ROW.uploaded,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
      },
    });
    const authHeader = "Nostr " + btoa(JSON.stringify(authEvent));
    let cursor: string | null = null;
    let totalErased = 0;
    let finished = false;
    for (let step = 0; step < 10; step++) {
      const url = new URL("https://media.invalid/vanish");
      if (cursor) url.searchParams.set("cursor", cursor);
      const res = await app(
        new Request(url, { method: "DELETE", headers: { authorization: authHeader } }),
      );
      equal(res.status, 202);
      const body = await res.json();
      totalErased += body.erased;
      cursor = body.next_cursor;
      if (!body.remaining) {
        equal(cursor, null);
        finished = true;
        break;
      }
    }
    equal([scenario.name, finished], [scenario.name, true]);
    equal(totalErased, hasActionable ? 1 : 0);
    if (hasActionable) {
      equal((await catalog.get(actionable))?.status, "deleted");
      equal((await catalog.get(actionable))?.owners, []);
    }
  }
});

Deno.test("DELETE /vanish sweeps hidden multi-version owner keys without skipping failed entries", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  let failFirstDeleteOnce = true;
  const firstHash = `e${(0).toString(16).padStart(63, "0")}`;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
    maxListPageSize: 10,
  }, (input, init) => {
    if (
      failFirstDeleteOnce && input instanceof Request && input.method === "DELETE" &&
      input.url.includes(firstHash)
    ) {
      failFirstDeleteOnce = false;
      return Promise.reject(new Error("transient version delete failure"));
    }
    return fetcher(input, init);
  });
  const sk = generateSecretKey();
  const authEvent = finalizeEvent({
    kind: 24242,
    created_at: ROW.uploaded,
    tags: [["t", "vanish"], ["expiration", String(ROW.uploaded + 300)]],
    content: "vanish",
  }, sk);
  const userOwner = authEvent.pubkey;
  // Seed 6 hidden delete-marked owner keys with 2 version entries each (12 > maxKeys=10).
  for (let i = 0; i < 6; i++) {
    const h = `e${i.toString(16).padStart(63, "0")}`;
    const k = `owners/${userOwner}/${String(8199999900 + i).padStart(10, "0")}_${h}`;
    versions.set(k, [
      { versionId: `dm${i}`, deleteMarker: true },
      { versionId: `v${i}`, body: "", deleteMarker: false },
    ]);
  }
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    now: () => ROW.uploaded,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
    },
  });
  const authHeader = "Nostr " + btoa(JSON.stringify(authEvent));
  let cursor: string | null = null;
  let remaining = true;
  const clock = Date.now;
  try {
    for (let step = 0; step < 5 && remaining; step++) {
      if (step >= 1) Date.now = () => clock() + 121_000;
      const url = new URL("https://media.invalid/vanish");
      if (cursor) url.searchParams.set("cursor", cursor);
      const res = await app(
        new Request(url, { method: "DELETE", headers: { authorization: authHeader } }),
      );
      equal(res.status, 202);
      const body = await res.json();
      remaining = body.remaining;
      cursor = body.next_cursor;
    }
  } finally {
    Date.now = clock;
  }
  equal(remaining, false);
  equal(cursor, null);
  equal(
    Array.from(versions.keys()).filter((k) => k.startsWith(`owners/${userOwner}/`)),
    [],
  );
});

Deno.test("B2 countPendingVanish sees concurrent vanish-to-purge_cleanup transition and deferPurge retains claim on uncertain PUT", async () => {
  // 1. Transition vanish/ -> purge_cleanup/ (with failing purge/ delete) between countPendingVanish reads.
  {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    let failPurgeDelete = false;
    let triggerTransition = false;
    const baseConfig = {
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    };
    const completer = new B2Catalog(baseConfig, (input, init) => {
      if (
        failPurgeDelete && input instanceof Request && input.method === "DELETE" &&
        input.url.includes("/purge/")
      ) {
        return Promise.reject(new Error("purge delete unavailable"));
      }
      return fetcher(input, init);
    });
    await completer.enqueuePurge(HASH, "admin_vanish", true, ROW.uploaded, OWNER);
    const [job] = await completer.listPendingVanishPurges(OWNER, 1);

    const counter = new B2Catalog(baseConfig, async (input, init) => {
      if (
        triggerTransition && input instanceof Request && input.method === "GET" &&
        new URL(input.url).searchParams.get("prefix") === `vanish/${OWNER}/`
      ) {
        triggerTransition = false;
        failPurgeDelete = true;
        await completer.completePurge(job.id).catch(() => {});
      }
      return fetcher(input, init);
    });
    triggerTransition = true;
    equal(await counter.countPendingVanish(OWNER), 1);
  }

  // 2. Ambiguous PUT failure in deferPurge retains its claim so another worker cannot complete during the lease.
  {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    const baseConfig = {
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    };
    const primary = new B2Catalog(baseConfig, fetcher);
    const uncertain = new B2Catalog(baseConfig, (input, init) => {
      if (input instanceof Request && input.method === "PUT" && input.url.includes("/purge/")) {
        return Promise.reject(new Error("ambiguous timeout"));
      }
      return fetcher(input, init);
    });
    await primary.enqueuePurge(HASH, "admin_vanish", true, ROW.uploaded, OWNER);
    const [job] = await primary.listPendingVanishPurges(OWNER, 1);
    let failed = false;
    await uncertain.deferPurge(job.id, 1, ROW.uploaded + 10).catch(() => {
      failed = true;
    });
    equal(failed, true);
    let locked = false;
    await primary.completePurge(job.id).catch(() => {
      locked = true;
    });
    equal(locked, true);
    const clock = Date.now;
    try {
      Date.now = () => clock() + 121_000;
      await primary.completePurge(job.id);
    } finally {
      Date.now = clock;
    }
    equal(await primary.countPendingVanish(OWNER), 0);
  }
});

Deno.test("CDN purge starts immediately after canonical tombstone commit before secondary B2 cleanup on admin and user delete routes", async () => {
  for (const route of ["admin_vanish", "user_delete", "user_vanish"] as const) {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    const secondaryStarted = Promise.withResolvers<void>();
    const releaseSecondary = Promise.withResolvers<void>();
    const cdnPurged = Promise.withResolvers<void>();
    let blockSecondary = false;
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, async (input, init) => {
      if (
        blockSecondary && input instanceof Request && input.method === "DELETE" &&
        input.url.includes("/owners/")
      ) {
        blockSecondary = false;
        secondaryStarted.resolve();
        await releaseSecondary.promise;
      }
      return fetcher(input, init);
    });
    const sk = generateSecretKey();
    const deleteEvent = finalizeEvent({
      kind: 24242,
      created_at: ROW.uploaded,
      tags: [["t", "delete"], ["x", HASH], ["expiration", String(ROW.uploaded + 300)]],
      content: "delete",
    }, sk);
    const vanishEvent = finalizeEvent({
      kind: 24242,
      created_at: ROW.uploaded,
      tags: [["t", "vanish"], ["expiration", String(ROW.uploaded + 300)]],
      content: "vanish",
    }, sk);
    const userOwner = deleteEvent.pubkey;
    equal(await catalog.cas(HASH, null, { ...ROW, owners: [userOwner] }), true);
    const purged: string[] = [];
    const adminToken = "synthetic-admin-token-1234567890";
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      now: () => ROW.uploaded,
      secrets: { adminToken },
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
      },
      purger: {
        purgeHash: (h) => {
          purged.push(h);
          cdnPurged.resolve();
          return Promise.resolve();
        },
      },
    });

    blockSecondary = true;
    const reqPromise = route === "admin_vanish"
      ? app(
        new Request("https://media.invalid/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ pubkey: userOwner }),
        }),
      )
      : route === "user_delete"
      ? app(
        new Request(`https://media.invalid/${HASH}`, {
          method: "DELETE",
          headers: { authorization: "Nostr " + btoa(JSON.stringify(deleteEvent)) },
        }),
      )
      : app(
        new Request("https://media.invalid/vanish", {
          method: "DELETE",
          headers: { authorization: "Nostr " + btoa(JSON.stringify(vanishEvent)) },
        }),
      );

    await secondaryStarted.promise;
    // CDN invalidation must fire while B2 secondary owner-index cleanup is still blocked.
    await cdnPurged.promise;
    equal(purged, [HASH]);
    releaseSecondary.resolve();
    const res = await reqPromise;
    equal(res.status, route === "admin_vanish" ? 200 : 202);
    equal(purged, [HASH]);
  }
});

Deno.test("interrupted version deletion, stale live keys, and overlapping admin sweeps never leave owner keys behind", async () => {
  // 1. Failing the underlying version deletion of a hidden key keeps it discoverable until purged.
  {
    const { fetcher, versions } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    let failUnderlyingOnce = true;
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
      maxListPageSize: 10,
    }, (input, init) => {
      if (
        failUnderlyingOnce && input instanceof Request && input.method === "DELETE" &&
        input.url.includes("versionId=v0")
      ) {
        failUnderlyingOnce = false;
        return Promise.reject(new Error("underlying version delete failed"));
      }
      return fetcher(input, init);
    });
    const sk = generateSecretKey();
    const authEvent = finalizeEvent({
      kind: 24242,
      created_at: ROW.uploaded,
      tags: [["t", "vanish"], ["expiration", String(ROW.uploaded + 300)]],
      content: "vanish",
    }, sk);
    const userOwner = authEvent.pubkey;
    for (let i = 0; i < 6; i++) {
      const h = `e${i.toString(16).padStart(63, "0")}`;
      const k = `owners/${userOwner}/${String(8199999900 + i).padStart(10, "0")}_${h}`;
      versions.set(k, [
        { versionId: `dm${i}`, deleteMarker: true },
        { versionId: `v${i}`, body: "", deleteMarker: false },
      ]);
    }
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      now: () => ROW.uploaded,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
      },
    });
    const authHeader = "Nostr " + btoa(JSON.stringify(authEvent));
    let cursor: string | null = null;
    let remaining = true;
    const clock = Date.now;
    try {
      for (let step = 0; step < 5 && remaining; step++) {
        if (step >= 1) Date.now = () => clock() + 121_000;
        const url = new URL("https://media.invalid/vanish");
        if (cursor) url.searchParams.set("cursor", cursor);
        const res = await app(
          new Request(url, { method: "DELETE", headers: { authorization: authHeader } }),
        );
        equal(res.status, 202);
        const body = await res.json();
        remaining = body.remaining;
        cursor = body.next_cursor;
      }
    } finally {
      Date.now = clock;
    }
    equal(remaining, false);
    equal(Array.from(versions.keys()).filter((k) => k.startsWith(`owners/${userOwner}/`)), []);
    equal(
      Array.from(versions.keys()).filter((k) => k.startsWith(`owner_cleanup/${userOwner}/`)),
      [],
    );
  }

  // 2. A stale live owner key whose Phase 1 deletion fails is still purged on "v:" continuation.
  {
    const { fetcher, objects, versions } = createFakeS3Fetcher("divine-blossom-kv", {
      versioned: true,
    });
    let failStaleDelete = true;
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, (input, init) => {
      if (
        failStaleDelete && input instanceof Request && input.method === "DELETE" &&
        input.url.includes("/owners/")
      ) {
        return Promise.reject(new Error("stale owner delete failed"));
      }
      return fetcher(input, init);
    });
    const sk = generateSecretKey();
    const authEvent = finalizeEvent({
      kind: 24242,
      created_at: ROW.uploaded,
      tags: [["t", "vanish"], ["expiration", String(ROW.uploaded + 300)]],
      content: "vanish",
    }, sk);
    const userOwner = authEvent.pubkey;
    const staleKey = `owners/${userOwner}/8199999999_${HASH}`;
    objects.set(staleKey, "");
    versions.set(staleKey, [{ versionId: "v1", body: "", deleteMarker: false }]);
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      now: () => ROW.uploaded,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
      },
    });
    const authHeader = "Nostr " + btoa(JSON.stringify(authEvent));
    const first = await app(
      new Request("https://media.invalid/vanish", {
        method: "DELETE",
        headers: { authorization: authHeader },
      }),
    );
    const firstBody = await first.json();
    equal(firstBody.remaining, true);
    equal(firstBody.next_cursor, "v:");
    failStaleDelete = false;
    const clock = Date.now;
    try {
      Date.now = () => clock() + 121_000;
      const second = await app(
        new Request(
          "https://media.invalid/vanish?cursor=" + encodeURIComponent(firstBody.next_cursor),
          { method: "DELETE", headers: { authorization: authHeader } },
        ),
      );
      const secondBody = await second.json();
      equal(secondBody.remaining, false);
      equal(secondBody.next_cursor, null);
    } finally {
      Date.now = clock;
    }
    equal(Array.from(versions.keys()).filter((k) => k.startsWith(`owners/${userOwner}/`)), []);
    equal(
      Array.from(versions.keys()).filter((k) => k.startsWith(`owner_cleanup/${userOwner}/`)),
      [],
    );
  }

  // 3. Overlapping admin sweep mid-purge cannot let another admin request return 200 vanished=true.
  {
    const { fetcher, versions } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    const hiddenKey = `owners/${OWNER}/8199999999_${HASH}`;
    versions.set(hiddenKey, [
      { versionId: "dm1", deleteMarker: true },
      { versionId: "v1", body: "", deleteMarker: false },
    ]);
    const pauseSecond = Promise.withResolvers<void>();
    const releaseSecond = Promise.withResolvers<void>();
    const baseConfig = {
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    };
    const sweeper = new B2Catalog(baseConfig, async (input, init) => {
      if (
        input instanceof Request && input.method === "DELETE" && input.url.includes("versionId=v1")
      ) {
        pauseSecond.resolve();
        await releaseSecond.promise;
        return Promise.reject(new Error("interrupted underlying delete"));
      }
      return fetcher(input, init);
    });
    const observer = new B2Catalog(baseConfig, fetcher);
    const sweepPromise = sweeper.drainOwnerIndexCleanup(OWNER, 10, null);
    await pauseSecond.promise;
    const midSweep = await requestAdminVanish(observer);
    const midBody = await midSweep.json();
    equal(midSweep.status, 202);
    equal(midBody.vanished, false);
    equal(midBody.pending, 1);
    releaseSecond.resolve();
    await sweepPromise;
    const afterFailure = await requestAdminVanish(observer);
    equal(afterFailure.status, 202);
    const clock = Date.now;
    try {
      Date.now = () => clock() + 121_000;
      const done = await requestAdminVanish(observer);
      const doneBody = await done.json();
      equal(done.status, 200);
      equal(doneBody.vanished, true);
      equal(Array.from(versions.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`)), []);
      equal(
        Array.from(versions.keys()).filter((k) => k.startsWith(`owner_cleanup/${OWNER}/`)),
        [],
      );
    } finally {
      Date.now = clock;
    }
  }
});

Deno.test("an expired B2 writer cannot recreate an owner index after a newer generation unlinks it", async () => {
  const { fetcher, objects, versions } = createFakeS3Fetcher("divine-blossom-kv", {
    versioned: true,
  });
  const baseConfig = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const primary = new B2Catalog(baseConfig, fetcher);
  const other = "c".repeat(64);
  equal(await primary.cas(HASH, null, { ...ROW, owners: [other] }), true);

  const paused = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const expiredWriter = new B2Catalog(baseConfig, async (input, init) => {
    const res = await fetcher(input, init);
    if (
      input instanceof Request && input.method === "PUT" &&
      input.url.includes(`/owner_generation/${OWNER}`)
    ) {
      paused.resolve();
      await resume.promise;
    }
    return res;
  });

  const slowWrite = expiredWriter.cas(HASH, 1, {
    ...ROW,
    revision: 2,
    owners: [other, OWNER],
  });
  await paused.promise;

  const clock = Date.now;
  try {
    Date.now = () => clock() + 121_000;
    // A newer writer adds OWNER and completes a full vanish unlink.
    equal(await primary.cas(HASH, 1, { ...ROW, revision: 2, owners: [other, OWNER] }), true);
    const vanished = await requestAdminVanish(primary);
    const vanishedBody = await vanished.json();
    equal(vanished.status, 200);
    equal(vanishedBody.vanished, true);
    equal(vanishedBody.unlinked, 1);
    equal(Array.from(objects.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`)), []);

    // Resuming the expired writer must fail before writing owners/${OWNER}/...
    resume.resolve();
    let expiredErr = "";
    await slowWrite.catch((err) => {
      expiredErr = err instanceof Error ? err.message : String(err);
    });
    equal(expiredErr, "catalog writer expired");
    equal(Array.from(objects.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`)), []);
    equal(Array.from(versions.keys()).filter((k) => k.startsWith(`owners/${OWNER}/`)), []);
  } finally {
    Date.now = clock;
  }
});

Deno.test("B2 backfill invalidates a clean cursor beyond a restored hold", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
    maxListPageSize: 1,
  }, fetcher);
  objects.set(`blob/${HASH}.json`, JSON.stringify({ ...ROW, held: true }));
  objects.set(`owners/${OWNER}/8199999998_${HASH2}`, "");
  const before = await catalog.ownerGeneration(OWNER);
  await catalog.setVanishCursor(OWNER, `clean:${before}:1700000000:${HASH}`, ROW.uploaded);
  equal(await catalog.backfillOwnerIndex(), 1);
  const response = await requestAdminVanish(catalog);
  equal(response.status, 202);
  equal((await response.json()).skipped_held, 1);
  equal(await catalog.ownerGeneration(OWNER) !== before, true);
});

async function checkB2Publication(action: "upload" | "mirror", lateHold = false) {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  let lost = false;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    if (
      !lost && input instanceof Request && input.method === "DELETE" &&
      input.url.includes("/writers/")
    ) {
      lost = true;
      return Promise.reject(new Error("lost reservation release"));
    }
    return fetcher(input, init);
  });
  const body = new Uint8Array([5, 6, 7]);
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", body)));
  const event = finalizeEvent({
    kind: 24242,
    created_at: ROW.uploaded,
    content: action,
    tags: [["t", action], ["expiration", String(ROW.uploaded + 60)], ["x", hash]],
  }, generateSecretKey());
  const paused = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  const contender = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, async (input, init) => {
    if (
      input instanceof Request && input.method === "GET" &&
      new URL(input.url).searchParams.get("prefix")?.startsWith("writers/")
    ) {
      paused.resolve();
      await resume.promise;
    }
    return fetcher(input, init);
  });
  let stale!: Promise<boolean>;
  let writes = 0;
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: {},
    upstreams: {
      fetcher: () =>
        Promise.resolve(new Response(body, { headers: { "content-type": "image/jpeg" } })),
    },
    now: () => ROW.uploaded,
    blobs: {
      read: () => Promise.resolve(new Response(body)),
      write: async () => {
        if (++writes > 1) return;
        equal(lost, false);
        const pending = await catalog.list(event.pubkey, 1, null, { includeAllOwned: true });
        equal(pending.items[0]?.hash, hash);
        equal((await catalog.list(event.pubkey, 1)).items, []);
        stale = contender.cas(hash, null, { ...ROW, hash });
        await paused.promise;
        if (lateHold) await catalog.addQuarantineHold(hash, "late", ROW.uploaded);
      },
    },
  });
  const post = () =>
    app(
      new Request("https://media.invalid/" + action, {
        method: "PUT",
        body: action === "mirror"
          ? JSON.stringify({ url: "https://cdn.example.com/pic.jpg" })
          : body,
        headers: {
          authorization: `Nostr ${btoa(JSON.stringify(event))}`,
          "content-type": action === "mirror" ? "application/json" : "image/jpeg",
        },
      }),
    );
  const first = await post();
  resume.resolve();
  equal(await stale, false);
  equal(lost, true);
  const success = action === "mirror" ? 200 : 201;
  if (lateHold) {
    equal(first.status, action === "mirror" ? 409 : 503);
    equal((await catalog.get(hash))?.gate?.startsWith(`withdrawn:${action}:`), true);
    equal((await post()).status, 403);
    await catalog.removeQuarantineHold(hash, "late");
    equal((await post()).status, success);
  } else {
    equal(first.status, success);
  }
  equal((await catalog.get(hash))?.gate, null);
  equal((await post()).status, 200);
  equal(writes, lateHold ? 2 : 1);
}

for (const action of ["upload", "mirror"] as const) {
  Deno.test(`B2 ${action} publication survives a competing stale claim and a lost release`, () =>
    checkB2Publication(action));
  Deno.test(`B2 ${action} withdraws under its original claim when a hold races a stale writer`, () =>
    checkB2Publication(action, true));
}

Deno.test("malformed B2 owner entries inside and at the page boundary do not hide holds", async () => {
  const { objects, fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
    maxListPageSize: 2,
  }, fetcher);
  await catalog.cas(HASH, null, { ...ROW, held: true });
  objects.set(`owners/${OWNER}/8199999997_invalid`, "");
  objects.set(`owners/${OWNER}/8199999998_invalid`, "");
  const result = await requestAdminVanish(catalog);
  equal(result.status, 202);
  const body = await result.json();
  equal(body.malformed_hash_exceptions, 2);
  equal(body.skipped_held, 1);
});

Deno.test("a verified overlay combines malformed primary and legacy entries across pages", async () => {
  const { objects, fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const primary = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
    maxListPageSize: 1,
  }, fetcher);
  objects.set(`owners/${OWNER}/8199999997_invalid`, "");
  objects.set(`owners/${OWNER}/8199999998_invalid`, "");
  const overlay = new FastlyKvOverlayCatalog(primary, {
    storeId: "synthetic-store",
    apiToken: "synthetic",
    vanishImportVerified: true,
  }, () => Promise.resolve(Response.json(["invalid"])));
  const result = await requestAdminVanish(overlay);
  equal(result.status, 200);
  equal((await result.json()).malformed_hash_exceptions, 3);
});

Deno.test("short marker pages do not turn failed attempts into deferred jobs", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (
      url.searchParams.get("prefix") === `vanish/${OWNER}/` &&
      url.searchParams.get("max-keys") === "100"
    ) {
      url.searchParams.set("max-keys", "1");
      return fetcher(url, init);
    }
    return fetcher(input, init);
  });
  for (const hash of [HASH, HASH2]) equal(await catalog.cas(hash, null, { ...ROW, hash }), true);
  // No physical eraser is configured, so both attempted jobs fail.
  const result = await requestAdminVanish(catalog);
  equal(result.status, 500);
  const body = await result.json();
  equal(body.pending, 0);
  equal(body.errors, 2);
  const jobs = await catalog.listPendingVanishPurges(OWNER, 10);
  equal(jobs.length, 2);
  equal(await catalog.countPendingVanish(OWNER, { failedIds: [jobs[0].id] }), 1);
});

Deno.test("ownership added behind a stale key during a failed purge keeps B2 pending", async () => {
  const { objects, fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
    maxListPageSize: 1,
  }, fetcher);
  equal(await catalog.cas(HASH, null, ROW), true);
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: {
      purgeHash: async () => {
        objects.set(`owners/${OWNER}/8199999998_${HASH}`, "");
        await catalog.cas(HASH2, null, { ...ROW, hash: HASH2, held: true });
        throw new Error("CDN unavailable");
      },
    },
  });
  const response = await app(
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ pubkey: OWNER }),
    }),
  );
  equal((await catalog.get(HASH2))?.held, true);
  equal(response.status, 202);
  const result = await response.json();
  equal(result.errors, 1);
  equal(result.pending, 1);
});

Deno.test("user and admin retries share one B2 intent and one version batch per request", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);
  await catalog.cas(HASH, null, ROW);
  // A user attempt persisted its intent but lost its metadata PUT before the admin retry.
  await catalog.enqueuePurge(HASH, "user_vanish", true, ROW.uploaded, OWNER, 2);
  let batches = 0;
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () =>
        Promise.resolve(
          ++batches === 1 ? { deleted: 20, remaining: true } : { deleted: 1, remaining: false },
        ),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });
  const post = () =>
    app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
  const first = await post();
  equal(first.status, 202);
  const deferred = await first.json();
  equal(deferred.fully_deleted, 0);
  equal(deferred.pending, 1);
  equal(await catalog.countPendingVanish(OWNER), 1);
  equal(batches, 1);
  const done = await post();
  equal(done.status, 200);
  const completed = await done.json();
  equal(completed.fully_deleted, 1);
  equal(completed.pending, 0);
  equal(batches, 2);
  equal(await catalog.countPendingVanish(OWNER), 0);
});

Deno.test("failed tombstone PUTs count as errors only and remain retryable with or without holds", async () => {
  for (const held of [false, true]) {
    const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
    let fail = false;
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, (input, init) => {
      if (
        fail && input instanceof Request && input.method === "PUT" && input.url.includes("/blob/")
      ) {
        return Promise.reject(new Error("canonical PUT failed"));
      }
      return fetcher(input, init);
    });
    await catalog.cas(HASH, null, ROW);
    if (held) {
      await catalog.cas(HASH2, null, {
        ...ROW,
        hash: HASH2,
        uploaded: ROW.uploaded + 1,
        held: true,
      });
    }
    const adminToken = "synthetic-admin-token-1234567890";
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken },
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
      },
      purger: { purgeHash: () => Promise.resolve() },
    });
    const post = (query = "") =>
      app(
        new Request("https://media.invalid/admin/api/vanish" + query, {
          method: "POST",
          headers: { authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ pubkey: OWNER }),
        }),
      );
    fail = true;
    for (let i = 0; i < 2; i++) {
      const attempt = await post();
      equal(attempt.status, held ? 202 : 503);
      const body = await attempt.json();
      equal(body.errors, 1);
      equal(body.pending, held ? 1 : 0);
      equal(await catalog.countPendingVanish(OWNER), 1);
      // The uncertain writer still holds the lease. Its marker and
      // the skipped owner mutation refer to one deferred deletion.
      const immediate = await post();
      equal(immediate.status, 202);
      const waiting = await immediate.json();
      equal(waiting.pending, held ? 2 : 1);
      equal(waiting.errors, 0);
      equal(waiting.fully_deleted, 0);
      for (const key of objects.keys()) if (key.startsWith("writers/")) objects.delete(key);
    }
    const lookup = catalog.getQuarantineHolds.bind(catalog);
    catalog.getQuarantineHolds = () => Promise.reject(new Error("hold lookup failed"));
    for (const query of ["", "?cursor=", `?cursor=${ROW.uploaded + 1}:${HASH2}`]) {
      const unavailable = await post(query);
      const failure = await unavailable.json();
      equal(failure.errors, 1);
      equal(failure.pending, held ? 1 : 0);
      equal(unavailable.status, held ? 202 : 503);
      equal(await catalog.countPendingVanish(OWNER), 1);
    }
    catalog.getQuarantineHolds = lookup;
    // A hold added between retries defers the same deletion as the
    // interrupted marker. It must not add a second pending entry.
    await catalog.addQuarantineHold(HASH, "review", ROW.uploaded);
    const blocked = await post();
    equal(blocked.status, 202);
    equal((await blocked.json()).pending, held ? 2 : 1);
    const after = `${ROW.uploaded}:${HASH}`;
    for (const explicit of [true, false]) {
      if (!explicit) await catalog.setVanishCursor(OWNER, after, ROW.uploaded);
      const resumed = await post(explicit ? "?cursor=" + after : "");
      equal(resumed.status, 202);
      equal((await resumed.json()).pending, held ? 2 : 1);
    }
    await catalog.removeQuarantineHold(HASH, "review");
    fail = false;
    const retry = await post();
    equal(retry.status, held ? 202 : 200);
    equal((await retry.json()).fully_deleted, 1);
    equal(await catalog.countPendingVanish(OWNER), 0);
  }
});

Deno.test("public B2 pagination resumes past a hidden page without returning its raw key", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const catalog = new B2Catalog(config, fetcher);
  await catalog.cas(HASH, null, { ...ROW, status: "active" });
  await catalog.cas(HASH2, null, { ...ROW, hash: HASH2, uploaded: ROW.uploaded + 1, held: true });
  const list = (owner: string, cursor = "") =>
    createApp({
      catalog: new B2Catalog(config, fetcher),
      origin: "https://media.invalid",
      writesEnabled: false,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
      },
      secrets: {},
    })(
      new Request(
        `https://media.invalid/list/${owner}?limit=1&cursor=${encodeURIComponent(cursor)}`,
      ),
    );
  const hidden = await list(OWNER);
  equal(await hidden.json(), []);
  const exposed = (hidden.headers.get("access-control-expose-headers") ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase());
  equal(exposed.includes("x-next-cursor"), true);
  const cursor = hidden.headers.get("x-next-cursor")!;
  equal(Boolean(cursor), true);
  equal(cursor.includes(HASH2), false);
  equal(cursor.includes(String(ROW.uploaded + 1)), false);
  const visible = await list(OWNER, cursor);
  equal((await visible.json())[0].sha256, HASH);
  equal(visible.headers.get("x-next-cursor"), null);
  equal((await list("c".repeat(64), cursor)).status, 400);
  equal((await list(OWNER, cursor + "xyz")).status, 400);
});

Deno.test("a new B2 hold during a failed owner mutation keeps the account pending", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);
  await catalog.cas(HASH, null, ROW);
  catalog.getQuarantineHolds = async () => {
    await catalog.cas(HASH2, null, { ...ROW, hash: HASH2, held: true, uploaded: ROW.uploaded + 1 });
    throw new Error("hold lookup unavailable");
  };
  const retry = await requestAdminVanish(catalog);
  equal(retry.status, 202);
  const body = await retry.json();
  equal(body.pending, 1);
  equal(body.errors, 1);
  equal(body.vanished, false);
});

for (const failure of ["owner_writes", "recent"]) {
  Deno.test(`B2 mirror publication survives an interrupted ${failure} update`, async () => {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
    let failed = false;
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, (input, init) => {
      if (
        !failed && input instanceof Request &&
        input.method === (failure === "recent" ? "PUT" : "DELETE") &&
        input.url.includes("/" + failure + "/")
      ) {
        failed = true;
        return Promise.resolve(new Response(null, { status: 503 }));
      }
      return fetcher(input, init);
    });
    const bytes = new Uint8Array([9, 8, 7]);
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
    const event = finalizeEvent({
      kind: 24242,
      created_at: ROW.uploaded,
      content: "mirror",
      tags: [["t", "mirror"], ["expiration", String(ROW.uploaded + 60)]],
    }, generateSecretKey());
    let writes = 0;
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      now: () => ROW.uploaded,
      upstreams: { fetcher: () => Promise.resolve(new Response(bytes)) },
      blobs: {
        read: () => Promise.resolve(new Response(bytes)),
        write: () => {
          writes++;
          return Promise.resolve();
        },
      },
    });
    const result = await app(
      new Request("https://media.invalid/mirror", {
        method: "PUT",
        headers: {
          authorization: `Nostr ${btoa(JSON.stringify(event))}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ url: "https://cdn.example.com/pic.jpg" }),
      }),
    );
    equal(failed, true);
    equal(result.status, 200);
    equal(writes, 1);
    equal((await catalog.ownerGeneration(event.pubkey)) !== null, true);
    equal((await catalog.get(hash))?.gate, null);
    equal((await catalog.recent(1))[0]?.hash, hash);
    equal((await catalog.list(event.pubkey, 1)).items[0]?.hash, hash);
  });
}

Deno.test("an expired B2 unlink cannot delete an owner index restored by a newer writer", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const current = new B2Catalog(config, fetcher);
  const shared = { ...ROW, owners: [OWNER, "c".repeat(64)] };
  equal(await current.cas(HASH, null, shared), true);
  const clock = Date.now;
  let advanced = false;
  let lateDelete = false;
  const slow = new B2Catalog(config, async (input, init) => {
    const response = await fetcher(input, init);
    if (input instanceof Request && input.method === "PUT" && input.url.includes("/blob/")) {
      // The canonical unlink is visible. Pause the original writer until a
      // new lease can restore this owner's key with the same upload timestamp.
      Date.now = () => clock() + 121_000;
      advanced = await current.cas(HASH, 2, { ...shared, revision: 3, held: true });
    }
    if (input instanceof Request && input.method === "DELETE" && input.url.includes("/owners/")) {
      lateDelete = true;
    }
    return response;
  });
  try {
    equal(await slow.cas(HASH, 1, { ...shared, revision: 2, owners: [shared.owners[1]] }), true);
    equal(advanced, true);
    equal(lateDelete, false);
    equal((await current.list(OWNER, 1, null, { includeAllOwned: true })).items[0]?.hash, HASH);
    equal((await requestAdminVanish(current)).status, 202);
  } finally {
    Date.now = clock;
  }
});

Deno.test("an expired B2 writer cannot recreate a completed vanish marker", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const config = {
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  };
  const current = new B2Catalog(config, fetcher);
  equal(await current.cas(HASH, null, ROW), true);
  const detached: BlobRecord = {
    ...ROW,
    revision: 2,
    owners: [],
    status: "deleted",
    cleanupPending: true,
  };
  const options = {
    purge: { reason: "admin_vanish", deleteB2: true, createdAt: ROW.uploaded, vanishOwner: OWNER },
  };
  const clock = Date.now;
  const slow = new B2Catalog(config, async (input, init) => {
    const response = await fetcher(input, init);
    if (input instanceof Request && input.method === "PUT" && input.url.includes("/purge/")) {
      Date.now = () => clock() + 121_000;
      equal(await current.cas(HASH, 1, detached, options), true);
      const [job] = await current.listPendingVanishPurges(OWNER, 1);
      equal(await current.cas(HASH, 2, { ...detached, revision: 3, cleanupPending: false }), true);
      await current.completePurge(job.id);
      equal(await current.countPendingVanish(OWNER), 0);
    }
    return response;
  });
  try {
    equal(
      await slow.cas(HASH, 1, detached, options).catch((error) => error.message),
      "catalog writer expired",
    );
    equal((await current.get(HASH))?.revision, 3);
    equal(await current.countPendingVanish(OWNER), 0);
    equal((await requestAdminVanish(current)).status, 200);
  } finally {
    Date.now = clock;
  }
});

Deno.test("a failed old recent index deletion cannot strand a B2 repost reservation", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  let failed = false;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    if (input instanceof Request && input.method === "DELETE" && input.url.includes("/recent/")) {
      failed = true;
      return Promise.resolve(new Response(null, { status: 503 }));
    }
    return fetcher(input, init);
  });
  equal(
    await catalog.cas(HASH, null, { ...ROW, status: "deleted", owners: [], ownerDeleted: true }),
    true,
  );
  const publication = { gate: crypto.randomUUID() };
  const repost = {
    ...ROW,
    uploaded: ROW.uploaded + 5,
    revision: 2,
    owners: [],
    gate: publication.gate,
  };
  equal(await catalog.cas(HASH, 1, repost, { publication }), true);
  equal(await catalog.recent(10), []);
  equal(failed, true);
  equal(
    await catalog.cas(HASH, 2, { ...repost, revision: 3, gate: null, owners: [OWNER] }, {
      publication,
    }),
    true,
  );
  equal((await catalog.get(HASH))?.gate, null);
  equal((await catalog.recent(10)).map((row) => row.hash), [HASH]);
});

for (const failure of ["owner_writes", "recent"]) {
  Deno.test(`B2 direct video keeps moderation consistent when ${failure} retries fail`, async () => {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
    let failures = 0;
    const catalog = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, (input, init) => {
      if (
        failures < 2 && input instanceof Request &&
        input.method === (failure === "recent" ? "PUT" : "DELETE") &&
        input.url.includes("/" + failure + "/")
      ) {
        failures++;
        return Promise.resolve(new Response(null, { status: 503 }));
      }
      return fetcher(input, init);
    });
    const bytes = new Uint8Array([3, 4, 5]);
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
    const event = finalizeEvent({
      kind: 24242,
      created_at: ROW.uploaded,
      content: "upload",
      tags: [["t", "upload"], ["expiration", String(ROW.uploaded + 60)], ["x", hash]],
    }, generateSecretKey());
    let writes = 0;
    const scans: string[] = [];
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      now: () => ROW.uploaded,
      upstreams: {
        moderationApiUrl: "https://moderation.invalid",
        moderationApiToken: "synthetic",
        fetcher: async (input, init) => {
          const req = new Request(input, init);
          if (req.url.endsWith("/api/v1/scan")) scans.push((await req.json()).sha256);
          return new Response(null, { status: 202 });
        },
      },
      blobs: {
        read: () => Promise.resolve(new Response(bytes)),
        write: () => {
          writes++;
          return Promise.resolve();
        },
      },
    });
    const upload = () =>
      app(
        new Request("https://media.invalid/upload", {
          method: "PUT",
          headers: {
            authorization: `Nostr ${btoa(JSON.stringify(event))}`,
            "content-type": "video/mp4",
          },
          body: bytes,
        }),
      );
    if (failure === "recent") {
      equal((await upload()).status, 503);
      equal(await catalog.get(hash), null);
      equal(writes, 0);
      equal(scans, []);
    }
    equal((await upload()).status, 201);
    equal(failures, 2);
    equal((await catalog.get(hash))?.gate, null);
    equal((await catalog.list(event.pubkey, 1)).items[0]?.hash, hash);
    equal((await catalog.recent(1))[0]?.hash, hash);
    equal(scans, [hash]);
    equal((await upload()).status, 200);
    equal(writes, 1);
    equal(scans, [hash]);
  });
}

Deno.test("withdrawal releases only the matching B2 claim and never publishes the upload", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);
  const publication = { gate: `upload:${crypto.randomUUID()}` };
  equal(await catalog.cas(HASH, null, { ...ROW, gate: publication.gate }, { publication }), true);
  equal(await withdrawSettledWrite(catalog, HASH, publication), true);
  equal((await catalog.list(OWNER, 1)).items, []);
  equal(await catalog.recent(1), []);
  const withdrawn = (await catalog.get(HASH))!;
  equal(withdrawn.gate, "withdrawn:" + publication.gate);
  equal(await withdrawSettledWrite(catalog, HASH, publication), false);
  equal(
    await catalog.cas(HASH, withdrawn.revision, {
      ...withdrawn,
      revision: withdrawn.revision + 1,
      status: "deleted",
      owners: [],
      cleanupPending: true,
    }, {
      purge: {
        reason: "admin_vanish",
        deleteB2: true,
        createdAt: ROW.uploaded,
        vanishOwner: OWNER,
      },
    }),
    true,
  );
  equal(await catalog.countPendingVanish(OWNER), 1);
});

for (const held of [false, true]) {
  const outcome = held ? "withdraws" : "publishes";
  Deno.test(`B2 retry ${outcome} under its retained lease after obsolete owner deletion fails`, async () => {
    const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
    const config = {
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    };
    let failed = false;
    const catalog = new B2Catalog(config, (input, init) => {
      if (input instanceof Request && input.method === "DELETE" && input.url.includes("/owners/")) {
        failed = true;
        return Promise.resolve(new Response(null, { status: 503 }));
      }
      return fetcher(input, init);
    });
    const old = { ...ROW, gate: `withdrawn:upload:${crypto.randomUUID()}` };
    equal(await catalog.cas(HASH, null, old), true);
    const publication = { gate: `upload:${crypto.randomUUID()}` };
    const retry = { ...ROW, revision: 2, uploaded: ROW.uploaded + 1, gate: publication.gate };
    equal(await catalog.cas(HASH, 1, retry, { publication, requireUnquarantined: true }), true);
    equal(failed, true);

    if (held) await catalog.addQuarantineHold(HASH, "during-write", retry.uploaded);
    const ready = { ...retry, revision: 3, gate: null };
    equal(await catalog.cas(HASH, 2, ready, { publication, requireUnquarantined: true }), !held);
    if (held) equal(await withdrawSettledWrite(catalog, HASH, publication), true);
    const settled = (await catalog.get(HASH))!;
    equal(settled.gate, held ? "withdrawn:" + publication.gate : null);
    equal(settled.revision, 3);
    // No other writer may reuse the old key while a late DELETE could still land.
    const other = new B2Catalog(config, fetcher);
    const next = { ...settled, revision: 4, held: true };
    equal(await other.cas(HASH, 3, next), false);
    const clock = Date.now;
    try {
      Date.now = () => clock() + 121_000;
      equal(await other.cas(HASH, 3, next), true);
    } finally {
      Date.now = clock;
    }
  });
}

Deno.test("B2 backfill refuses ownerless gated uploads and detached cleanupPending rows", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("divine-blossom-kv");
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);
  const hash3 = "f".repeat(64);
  // A stale singular owner must not override an explicitly empty owner list.
  const interrupted = JSON.stringify({
    ...ROW,
    gate: crypto.randomUUID(),
    owners: [],
    owner: OWNER,
  });
  const pendingCleanup = JSON.stringify({
    ...ROW,
    hash: hash3,
    owners: [],
    status: "deleted",
    gate: null,
    cleanupPending: true,
  });
  objects.set(`blob/${HASH}.json`, interrupted);
  objects.set(
    `blob/${HASH2}.json`,
    JSON.stringify({ ...ROW, hash: HASH2, owners: [], status: "deleted", cleanupPending: false }),
  );
  let failure = "";
  try {
    await catalog.backfillOwnerIndex();
  } catch (error) {
    failure = String(error);
  }
  equal(failure.includes("ownerless gated blob"), true);
  equal(failure.includes(HASH), true);
  equal(objects.get(`blob/${HASH}.json`), interrupted);
  // Model the offline transition only after independently verified erasure.
  const row = (await catalog.get(HASH))!;
  equal(row.owners, []);
  equal(row.gate, JSON.parse(interrupted).gate);
  equal(
    await catalog.cas(HASH, row.revision, {
      ...row,
      revision: row.revision + 1,
      status: "deleted",
      deletedAt: 1800000010,
      cleanupPending: false,
      gate: null,
    }, { requireUnquarantined: true }),
    true,
  );
  // Next, backfill must refuse an ungated detached row that still has cleanupPending: true.
  objects.set(`blob/${hash3}.json`, pendingCleanup);
  failure = "";
  try {
    await catalog.backfillOwnerIndex();
  } catch (error) {
    failure = String(error);
  }
  equal(failure.includes("detached blob with cleanupPending"), true);
  equal(failure.includes(hash3), true);
  equal(objects.get(`blob/${hash3}.json`), pendingCleanup);
  const pendingRow = (await catalog.get(hash3))!;
  equal(
    await catalog.cas(hash3, pendingRow.revision, {
      ...pendingRow,
      revision: pendingRow.revision + 1,
      status: "deleted",
      deletedAt: 1800000011,
      cleanupPending: false,
      gate: null,
    }, { requireUnquarantined: true }),
    true,
  );
  equal(await catalog.backfillOwnerIndex(), 3);
  equal((await catalog.get(HASH))?.status, "deleted");
  equal((await catalog.get(hash3))?.cleanupPending, false);
  equal((await catalog.list(OWNER, 10, null)).items, []);
});

Deno.test("B2 vanish persists account marker before job and fences marker-only recovery while writer lease is active", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  let failVanishMarkerPut = false;
  let failPurgeJobPut = false;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    if (req.method === "PUT") {
      if (failVanishMarkerPut && req.url.includes(`/vanish/${OWNER}/`)) {
        failVanishMarkerPut = false;
        return Promise.resolve(new Response(null, { status: 503 }));
      }
      if (failPurgeJobPut && req.url.includes("/purge/")) {
        failPurgeJobPut = false;
        return Promise.resolve(new Response(null, { status: 503 }));
      }
    }
    return fetcher(input, init);
  });

  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  equal(await catalog.cas(HASH, null, { ...ROW, owners: [OWNER] }), true);

  // Part A: Failing the vanish/ marker PUT must not leave an orphaned purge/ job.
  failVanishMarkerPut = true;
  const resMarkerFail = await app(
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ pubkey: OWNER }),
    }),
  );
  equal(resMarkerFail.status, 503);
  equal(
    Array.from(versions.keys()).filter((k) => k.startsWith("purge/")),
    [],
  );

  // Advance past the failed writer's 120s lease, then fail the purge/ job PUT
  // after the vanish/ marker succeeds.
  const realNow = Date.now;
  let offsetMs = 125_000;
  Date.now = () => realNow() + offsetMs;
  try {
    failPurgeJobPut = true;
    const resJobFail = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
    equal(resJobFail.status, 503);
    const markerKeys = Array.from(versions.keys()).filter((k) => k.startsWith(`vanish/${OWNER}/`));
    equal(markerKeys.length, 1);
    const failedJobId = markerKeys[0].slice(`vanish/${OWNER}/`.length);

    // While the writer lease is still active, marker-only recovery must keep the
    // marker intact and completePurge must reject under the retained purge claim.
    equal(await catalog.listPendingVanishPurges(OWNER, 10), []);
    equal(
      Array.from(versions.keys()).filter((k) => k.startsWith(`vanish/${OWNER}/`)).length,
      1,
    );
    let directError = "";
    try {
      await catalog.completePurge(failedJobId, OWNER);
    } catch (error) {
      directError = String(error);
    }
    equal(directError.includes("purge job locked"), true);
    equal((await catalog.countPendingVanish(OWNER)) >= 1, true);

    // Advance past lease expiry, mutate the still-owned row (simulating an admin
    // approve so the next vanish gets a new revision/job ID), then retry vanish.
    offsetMs += 125_000;
    const current = (await catalog.get(HASH))!;
    equal(
      await catalog.cas(HASH, current.revision, {
        ...current,
        revision: current.revision + 1,
        status: "active",
      }),
      true,
    );

    const resComplete = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
    equal(resComplete.status, 200);
    const body = await resComplete.json();
    equal(body.vanished, true);
    equal(body.fully_deleted, 1);
    equal(body.pending, 0);
    equal(body.errors, 0);
    // Both the superseded marker-only attempt and the completed job must be gone.
    for (const prefix of ["purge/", `vanish/${OWNER}/`, `purge_cleanup/${OWNER}/`]) {
      equal(Array.from(versions.keys()).filter((k) => k.startsWith(prefix)), []);
    }
  } finally {
    Date.now = realNow;
  }
});

Deno.test("B2 timestamp key rotation marks old owner key stale and never credits a shared unlink", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  let failOldOwnerDelete = false;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    if (
      failOldOwnerDelete && req.method === "DELETE" &&
      req.url.includes(`/owners/${OWNER}/`)
    ) {
      failOldOwnerDelete = false;
      return Promise.resolve(new Response(null, { status: 503 }));
    }
    return fetcher(input, init);
  });

  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  // Initial sole-owner record at T1, then rotate its timestamp to T2 (same owner)
  // while the old owner-index key DELETE fails.
  equal(await catalog.cas(HASH, null, { ...ROW, owners: [OWNER], uploaded: 1700000001 }), true);
  failOldOwnerDelete = true;
  equal(
    await catalog.cas(HASH, 1, {
      ...ROW,
      revision: 2,
      owners: [OWNER],
      uploaded: 1700000002,
    }),
    true,
  );
  equal(failOldOwnerDelete, false);

  const realNow = Date.now;
  Date.now = () => realNow() + 125_000;
  try {
    const res = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
    equal(res.status, 200);
    const body = await res.json();
    equal(body.vanished, true);
    equal(body.unlinked, 0);
    equal(body.fully_deleted, 1);
    equal(body.pending, 0);
    equal(body.errors, 0);
    for (const prefix of [`owners/${OWNER}/`, `owner_cleanup/${OWNER}/`]) {
      equal(Array.from(versions.keys()).filter((k) => k.startsWith(prefix)), []);
    }
  } finally {
    Date.now = realNow;
  }
});

Deno.test("B2 admin user summary stays within the 50-subrequest ceiling across three 20-blob accounts", async () => {
  const { fetcher } = createFakeS3Fetcher("divine-blossom-kv");
  let requestCount = 0;
  let enforceBudget = false;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    if (enforceBudget) {
      requestCount++;
      if (requestCount > 50) {
        return Promise.resolve(new Response("subrequest limit exceeded", { status: 503 }));
      }
    }
    return fetcher(input, init);
  });

  const owners = ["1".repeat(64), "2".repeat(64), "3".repeat(64)];
  for (let o = 0; o < owners.length; o++) {
    for (let i = 0; i < 20; i++) {
      const h = `${o + 1}${i.toString(16).padStart(63, "0")}`;
      equal(
        await catalog.cas(h, null, {
          ...ROW,
          hash: h,
          owners: [owners[o]],
          uploaded: 1700000000 + o * 100 + i,
        }),
        true,
      );
    }
  }

  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
    },
  });

  enforceBudget = true;
  requestCount = 0;
  const res = await app(
    new Request("https://media.invalid/admin/api/users?limit=50", {
      method: "GET",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(res.status, 200);
  const body = await res.json();
  equal(body.users.length, 3);
  equal(requestCount <= 40, true);
});

Deno.test("B2 version purge preserves the covering delete marker across truncated 100-version pages", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  const staleOwnerKey = `owners/${OWNER}/${
    String(9999999999 - ROW.uploaded).padStart(10, "0")
  }_${HASH}`;
  // 1 latest covering delete marker + 100 underlying versions = 101 total entries,
  // forcing v1 onto page 2 of a 100-entry ListObjectVersions response.
  const seeded: FakeS3Version[] = [{ versionId: "dm-latest", deleteMarker: true }];
  for (let i = 100; i >= 1; i--) {
    seeded.push({ versionId: `v${i}`, body: "", deleteMarker: false });
  }
  versions.set(staleOwnerKey, seeded);

  let failOldestVersionOnce = true;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const url = new URL(req.url);
    if (
      failOldestVersionOnce && req.method === "DELETE" &&
      url.searchParams.get("versionId") === "v1"
    ) {
      failOldestVersionOnce = false;
      return Promise.resolve(new Response(null, { status: 503 }));
    }
    return fetcher(input, init);
  });

  // First sweep fails while deleting v1 on page 2. The covering delete marker
  // must remain latest so v1 is never exposed as live.
  const first = await catalog.drainOwnerIndexCleanup(OWNER, 10);
  equal(failOldestVersionOnce, false);
  equal(first.pendingHashes, [HASH]);
  const remainingAfterFail = versions.get(staleOwnerKey) ?? [];
  equal(remainingAfterFail[0]?.deleteMarker, true);
  equal(remainingAfterFail[0]?.versionId, "dm-latest");
  equal(remainingAfterFail.some((v) => v.versionId === "v1"), true);

  // Retry after lease expiry and storage recovery: both v1 and the covering
  // delete marker are removed.
  const realNow = Date.now;
  Date.now = () => realNow() + 125_000;
  try {
    const second = await catalog.drainOwnerIndexCleanup(OWNER, 10);
    equal(second.pendingHashes, []);
    equal(versions.has(staleOwnerKey), false);
  } finally {
    Date.now = realNow;
  }
});

Deno.test("B2 interrupted abandoned-marker recovery never finalizes a same-revision retry before erasure completes", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  let failPurgeJobPutOnce = false;
  let failVanishMarkerDeleteOnce = false;
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    if (failPurgeJobPutOnce && req.method === "PUT" && req.url.includes("/purge/")) {
      failPurgeJobPutOnce = false;
      return Promise.resolve(new Response(null, { status: 503 }));
    }
    if (
      failVanishMarkerDeleteOnce && req.method === "DELETE" &&
      req.url.includes(`/vanish/${OWNER}/`)
    ) {
      failVanishMarkerDeleteOnce = false;
      return Promise.resolve(new Response(null, { status: 503 }));
    }
    return fetcher(input, init);
  });

  let b2Remaining = true;
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: b2Remaining }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  equal(await catalog.cas(HASH, null, { ...ROW, owners: [OWNER] }), true);

  // 1. Fail purge/ job PUT after vanish/ marker succeeds.
  failPurgeJobPutOnce = true;
  const res1 = await app(
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ pubkey: OWNER }),
    }),
  );
  equal(res1.status, 503);
  equal(failPurgeJobPutOnce, false);

  const realNow = Date.now;
  Date.now = () => realNow() + 125_000;
  try {
    // 2. Expire the lease, add a quarantine hold, and fail vanish/ marker removal
    // during abandoned-marker recovery (without advancing the blob's revision).
    await catalog.addQuarantineHold(HASH, "hold-1", 1800000001);
    failVanishMarkerDeleteOnce = true;
    const res2 = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
    equal(res2.status, 202);
    equal(failVanishMarkerDeleteOnce, false);
    // Abandoned-marker recovery must NOT have written a purge_cleanup/ marker.
    equal(
      Array.from(versions.keys()).filter((k) => k.startsWith(`purge_cleanup/${OWNER}/`)),
      [],
    );

    // 3. Release the hold and retry the SAME revision while B2 returns remaining=true.
    await catalog.removeQuarantineHold(HASH, "hold-1");
    b2Remaining = true;
    const res3 = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
    equal(res3.status, 202);
    const body3 = await res3.json();
    equal(body3.vanished, false);
    equal(body3.pending, 1);
    equal(body3.errors, 0);
    const rowAfter3 = (await catalog.get(HASH))!;
    equal(rowAfter3.status, "deleted");
    equal(rowAfter3.cleanupPending, true);
    equal((await catalog.listPendingVanishPurges(OWNER, 10)).length, 1);

    // 4. Subsequent retry finishes B2 erasure and completes cleanly.
    b2Remaining = false;
    const res4 = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
    equal(res4.status, 200);
    const body4 = await res4.json();
    equal(body4.vanished, true);
    equal(body4.pending, 0);
    equal(body4.errors, 0);
    equal((await catalog.get(HASH))?.cleanupPending, false);
    for (const prefix of ["purge/", `vanish/${OWNER}/`, `purge_cleanup/${OWNER}/`]) {
      equal(Array.from(versions.keys()).filter((k) => k.startsWith(prefix)), []);
    }
  } finally {
    Date.now = realNow;
  }
});

Deno.test("B2 paused abandoned-marker recovery cannot delete a live job from a same-revision retry", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  let failPurgeJobPutOnce = false;
  let pauseNextRecoveryClaim = false;
  const recoveryPaused = Promise.withResolvers<void>();
  const resumeRecovery = Promise.withResolvers<void>();

  const makeCatalog = (interceptPause: boolean) =>
    new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (failPurgeJobPutOnce && req.method === "PUT" && req.url.includes("/purge/")) {
        failPurgeJobPutOnce = false;
        return new Response(null, { status: 503 });
      }
      if (
        interceptPause && pauseNextRecoveryClaim &&
        req.method === "PUT" && req.url.includes("/purge_writers/")
      ) {
        pauseNextRecoveryClaim = false;
        recoveryPaused.resolve();
        await resumeRecovery.promise;
      }
      return await fetcher(input, init);
    });

  const recoveryCatalog = makeCatalog(true);
  const workerCatalog = makeCatalog(false);

  let b2Remaining = true;
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog: workerCatalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: b2Remaining }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  equal(await workerCatalog.cas(HASH, null, { ...ROW, owners: [OWNER] }), true);

  // 1. Fail purge/ job PUT after vanish/ marker succeeds.
  failPurgeJobPutOnce = true;
  const res1 = await app(
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ pubkey: OWNER }),
    }),
  );
  equal(res1.status, 503);

  const realNow = Date.now;
  Date.now = () => realNow() + 125_000;
  try {
    // 2. Start abandoned-marker recovery on recoveryCatalog and pause right before
    // acquiring purge_writers/<id>/.
    pauseNextRecoveryClaim = true;
    const pausedRecovery = recoveryCatalog.listPendingVanishPurges(OWNER, 10);
    await recoveryPaused.promise;

    // 3. While recovery is paused, another request retries the SAME revision with
    // B2 returning remaining=true, creating a live job under the same intent ID.
    b2Remaining = true;
    const resRetry = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
    equal(resRetry.status, 202);
    equal((await resRetry.json()).pending, 1);

    // 4. Resume the paused abandoned-marker recovery. It must observe the live
    // job under the exclusive claim and preserve both the job and its marker.
    resumeRecovery.resolve();
    await pausedRecovery;

    equal(await workerCatalog.countPendingVanish(OWNER), 1);
    equal((await workerCatalog.listPendingVanishPurges(OWNER, 10)).length, 1);
    equal((await workerCatalog.get(HASH))?.cleanupPending, true);

    // 5. Complete erasure on retry and verify clean removal of all versions.
    b2Remaining = false;
    const resFinal = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );
    equal(resFinal.status, 200);
    const finalBody = await resFinal.json();
    equal(finalBody.vanished, true);
    equal(finalBody.pending, 0);
    equal(finalBody.errors, 0);
    for (const prefix of ["purge/", `vanish/${OWNER}/`, `purge_cleanup/${OWNER}/`]) {
      equal(Array.from(versions.keys()).filter((k) => k.startsWith(prefix)), []);
    }
  } finally {
    Date.now = realNow;
  }
});

Deno.test("B2 admin vanish persists and resumes version-cleanup cursor past ten held live owner keys", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, fetcher);

  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  // Seed 10 held live owner keys (newer timestamps -> sort first in owners/<OWNER>/).
  const heldHashes: string[] = [];
  for (let i = 0; i < 10; i++) {
    const h = `a${i.toString(16).padStart(63, "0")}`;
    heldHashes.push(h);
    equal(
      await catalog.cas(h, null, {
        ...ROW,
        hash: h,
        uploaded: 1800000100 - i,
        owners: [OWNER],
        held: true,
      }),
      true,
    );
  }

  // Seed an 11th unrelated, delete-marked stale owner key sorting AFTER the 10 held keys.
  const staleHash = `b${"0".repeat(63)}`;
  const staleKey = `owners/${OWNER}/${
    String(9999999999 - 1700000000).padStart(10, "0")
  }_${staleHash}`;
  versions.set(staleKey, [
    { versionId: "dm-stale", deleteMarker: true },
    { versionId: "v1-stale", body: "", deleteMarker: false },
  ]);

  const postVanish = () =>
    app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );

  // Call 1 scans the first 10 owner version entries (all held live keys) and
  // persists the version-cleanup cursor while keeping pending=11.
  const res1 = await postVanish();
  equal(res1.status, 202);
  const body1 = await res1.json();
  equal(body1.vanished, false);
  equal(body1.pending, 11);
  equal(typeof await catalog.getVanishVersionCursor(OWNER), "string");

  // Call 2 resumes the version-cleanup cursor past the 10 held keys, removes
  // both versions of staleKey, preserves all 10 held live keys, and clears the
  // version cursor.
  const res2 = await postVanish();
  equal(res2.status, 202);
  const body2 = await res2.json();
  equal(body2.vanished, false);
  equal(body2.pending, 10);
  equal(versions.has(staleKey), false);
  equal(await catalog.getVanishVersionCursor(OWNER), null);
  for (const h of heldHashes) {
    equal((await catalog.get(h))?.owners, [OWNER]);
  }

  // Release all 10 holds and finish vanish: vanish_cursor/ must also be purged.
  for (const h of heldHashes) {
    const row = (await catalog.get(h))!;
    equal(
      await catalog.cas(h, row.revision, { ...row, revision: row.revision + 1, held: false }),
      true,
    );
  }
  const res3 = await postVanish();
  equal(res3.status, 200);
  const body3 = await res3.json();
  equal([body3.vanished, body3.fully_deleted, body3.pending, body3.errors], [true, 10, 0, 0]);
  for (const prefix of [`owners/${OWNER}/`, `vanish_cursor/${OWNER}`]) {
    equal(Array.from(versions.keys()).filter((k) => k.startsWith(prefix)), []);
  }
});

Deno.test("B2 overlapping admin vanish requests cannot recreate vanish_cursor after terminal completion", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  const other = "c".repeat(64);
  const pauseAtCursorPut = Promise.withResolvers<void>();
  const releaseCursorPut = Promise.withResolvers<void>();
  let interceptPause = false;

  const makeCatalog = (shouldPause: boolean) =>
    new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (
        shouldPause && interceptPause && req.method === "PUT" &&
        req.url.includes(`/vanish_cursor/${OWNER}.json`)
      ) {
        interceptPause = false;
        pauseAtCursorPut.resolve();
        await releaseCursorPut.promise;
      }
      return await fetcher(input, init);
    });

  const catalogA = makeCatalog(true);
  const catalogB = makeCatalog(false);
  const adminToken = "synthetic-admin-token-1234567890";
  const makeApp = (catalog: B2Catalog) =>
    createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken },
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
      },
      purger: { purgeHash: () => Promise.resolve() },
    });

  const appA = makeApp(catalogA);
  const appB = makeApp(catalogB);

  // Seed 11 shared blobs owned by [OWNER, other] so Request A unlinks 10 and
  // writes a checkpoint while Request B unlinks the 11th and attempts completion.
  for (let i = 0; i < 11; i++) {
    const h = `d${i.toString(16).padStart(63, "0")}`;
    equal(
      await catalogB.cas(h, null, {
        ...ROW,
        hash: h,
        uploaded: 1800000100 - i,
        owners: [OWNER, other],
      }),
      true,
    );
  }

  const req = () =>
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ pubkey: OWNER }),
    });

  // Start Request A and pause it at its vanish_cursor PUT (holding vanish_cursor_writers/).
  interceptPause = true;
  const pendingA = appA(req());
  await pauseAtCursorPut.promise;

  // Request B unlinks the 11th blob and attempts terminal finalization. Because
  // Request A holds the cursor write claim, Request B must fail closed instead
  // of returning HTTP 200 vanished: true while Request A's PUT is still in flight.
  const resB = await appB(req());
  equal(resB.status !== 200, true);
  const bodyB = await resB.json();
  equal(bodyB.vanished, false);

  // Release Request A so its in-flight PUT settles and releases its claim.
  releaseCursorPut.resolve();
  const resA = await pendingA;
  equal(resA.status === 200 || resA.status === 202, true);

  // If Request A did not already finish with 200, one retry completes cleanly.
  const bodyA = await resA.json();
  if (!bodyA.vanished) {
    const resC = await appB(req());
    equal(resC.status, 200);
    const bodyC = await resC.json();
    equal([bodyC.vanished, bodyC.pending, bodyC.errors], [true, 0, 0]);
  }

  // Every vanish_cursor and owner-index version/delete-marker must be absent.
  for (const prefix of [`owners/${OWNER}/`, `vanish_cursor/${OWNER}`]) {
    equal(Array.from(versions.keys()).filter((k) => k.startsWith(prefix)), []);
  }
});

Deno.test("B2 Fastly KV overlay overlapping admin vanish paused before checkpoint write cannot recreate vanish_cursor", async () => {
  for (const expireLease of [false, true]) {
    const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
    const other = "c".repeat(64);
    const primary = new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, fetcher);

    const hashes = Array.from({ length: 10 }, (_, i) => `e${i.toString(16).padStart(63, "0")}`);
    for (let i = 0; i < hashes.length; i++) {
      const h = hashes[i];
      equal(
        await primary.cas(h, null, {
          ...ROW,
          hash: h,
          uploaded: 1800000100 - i,
          owners: [OWNER, other],
        }),
        true,
      );
    }

    const kvFetcher: typeof fetch = (input) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (decodeURIComponent(url.pathname).endsWith(`/list:${OWNER}`)) {
        return Promise.resolve(Response.json(hashes));
      }
      return Promise.resolve(new Response(null, { status: 404 }));
    };
    const overlay = new FastlyKvOverlayCatalog(
      primary,
      { storeId: "kv-store", apiToken: "kv-token", vanishImportVerified: true },
      kvFetcher,
    );

    const pausedBeforeCursor = Promise.withResolvers<void>();
    const resumeBeforeCursor = Promise.withResolvers<void>();
    let pauseOnce = true;
    const origSetCursor = overlay.setVanishCursor.bind(overlay);
    overlay.setVanishCursor = async (pk, cursor, ts, lease) => {
      if (pauseOnce && cursor !== null && cursor.includes("kv:")) {
        pauseOnce = false;
        pausedBeforeCursor.resolve();
        await resumeBeforeCursor.promise;
      }
      return await origSetCursor(pk, cursor, ts, lease);
    };

    const adminToken = "synthetic-admin-token-1234567890";
    const app = createApp({
      origin: "https://media.invalid",
      catalog: overlay,
      writesEnabled: true,
      secrets: { adminToken },
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
      },
      purger: { purgeHash: () => Promise.resolve() },
    });
    const post = () =>
      app(
        new Request("https://media.invalid/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${adminToken}` },
          body: JSON.stringify({ pubkey: OWNER }),
        }),
      );

    const pendingA = post();
    await pausedBeforeCursor.promise;

    const realNow = Date.now;
    try {
      if (expireLease) {
        Date.now = () => realNow() + 125_000;
        const resB = await post();
        equal(resB.status, 200);
        equal((await resB.json()).vanished, true);

        resumeBeforeCursor.resolve();
        const resA = await pendingA;
        equal(resA.status !== 200, true);
        equal(
          Array.from(versions.keys()).filter((k) => k.startsWith(`vanish_cursor/${OWNER}`)),
          [],
        );
      } else {
        const resB = await post();
        equal(resB.status, 202);
        equal((await resB.json()).vanished, false);

        resumeBeforeCursor.resolve();
        const resA = await pendingA;
        equal(resA.status, 202);

        const resC = await post();
        equal(resC.status, 200);
        equal((await resC.json()).vanished, true);
        equal(
          Array.from(versions.keys()).filter((k) => k.startsWith(`vanish_cursor/${OWNER}`)),
          [],
        );
      }
    } finally {
      Date.now = realNow;
    }
  }
});

Deno.test("B2 completePurge retains writer claim on uncertain purge_cleanup marker PUT so delayed write cannot restore pending work after 200", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  let delayedMarkerPut: (() => Promise<Response>) | null = null;
  let timeoutMarkerPutOnce = true;

  const catalog = new B2Catalog({
    region: "us-east-005",
    bucket: "divine-blossom-kv",
    id: "synthetic",
    key: "synthetic",
  }, (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    if (
      timeoutMarkerPutOnce && req.method === "PUT" &&
      req.url.includes(`/purge_cleanup/${OWNER}/`)
    ) {
      timeoutMarkerPutOnce = false;
      const cloned = req.clone();
      delayedMarkerPut = () => fetcher(cloned, init);
      return Promise.reject(new DOMException("The operation timed out", "TimeoutError"));
    }
    return fetcher(input, init);
  });

  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  equal(await catalog.cas(HASH, null, { ...ROW, owners: [OWNER] }), true);

  const post = () =>
    app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER }),
      }),
    );

  // 1. First request erases B2 and clears cleanupPending, then times out on
  // PUT purge_cleanup/<OWNER>/<id>, retaining purge_writers/<id>/.
  const res1 = await post();
  equal(res1.status, 500);
  equal((await res1.json()).vanished, false);
  equal(delayedMarkerPut !== null, true);

  // 2. Immediate retry while the uncertain PUT's lease is still active must
  // NOT certify 200 (purge_writers/<id>/ is still held).
  const res2 = await post();
  equal(res2.status !== 200, true);
  equal((await res2.json()).vanished, false);

  // 3. Deliver the delayed purge_cleanup/ PUT within the original lease, then
  // expire the lease so the next retry removes every marker and job version.
  const putRes = await delayedMarkerPut!();
  equal(putRes.ok, true);

  const realNow = Date.now;
  Date.now = () => realNow() + 125_000;
  try {
    const res3 = await post();
    equal(res3.status, 200);
    const body3 = await res3.json();
    equal([body3.vanished, body3.pending, body3.errors], [true, 0, 0]);
    equal(await catalog.countPendingVanish(OWNER), 0);
    for (const prefix of ["purge/", `vanish/${OWNER}/`, `purge_cleanup/${OWNER}/`]) {
      equal(Array.from(versions.keys()).filter((k) => k.startsWith(prefix)), []);
    }
  } finally {
    Date.now = realNow;
  }
});

Deno.test("B2 stale cleanup sweep cannot recreate purge_cleanup marker after competing vanish completes", async () => {
  const { versions, fetcher } = createFakeS3Fetcher("divine-blossom-kv", { versioned: true });
  const pausedBeforeClaim = Promise.withResolvers<void>();
  const resumeBeforeClaim = Promise.withResolvers<void>();
  let pauseSweepClaim = false;
  let markerPutsAfterComplete = 0;
  let completed = false;

  const makeCatalog = (interceptSweep: boolean) =>
    new B2Catalog({
      region: "us-east-005",
      bucket: "divine-blossom-kv",
      id: "synthetic",
      key: "synthetic",
    }, async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (
        interceptSweep && pauseSweepClaim && req.method === "PUT" &&
        req.url.includes("/purge_writers/")
      ) {
        pauseSweepClaim = false;
        pausedBeforeClaim.resolve();
        await resumeBeforeClaim.promise;
      }
      if (
        completed && req.method === "PUT" && req.url.includes(`/purge_cleanup/${OWNER}/`)
      ) {
        markerPutsAfterComplete++;
      }
      return await fetcher(input, init);
    });

  const sweepCatalog = makeCatalog(true);
  const adminCatalog = makeCatalog(false);

  // Seed a residual purge_cleanup/<OWNER>/<id> marker (as left by an earlier
  // interrupted completePurge after purge/ and vanish/ were already removed).
  const residualId = "residual-job-00000001";
  const residualKey = `purge_cleanup/${OWNER}/${residualId}`;
  versions.set(residualKey, [{ versionId: "v1", body: "", deleteMarker: false }]);

  // 1. Start a cleanup sweep (as DELETE /vanish does) and pause after listing
  // the marker but BEFORE completePurge acquires purge_writers/<id>/.
  pauseSweepClaim = true;
  const pausedSweep = sweepCatalog.drainOwnerIndexCleanup(OWNER, 10);
  await pausedBeforeClaim.promise;

  // 2. Competing admin vanish removes the residual marker and returns 200.
  const adminToken = "synthetic-admin-token-1234567890";
  const app = createApp({
    origin: "https://media.invalid",
    catalog: adminCatalog,
    writesEnabled: true,
    secrets: { adminToken },
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });
  const adminRes = await app(
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ pubkey: OWNER }),
    }),
  );
  equal(adminRes.status, 200);
  const adminBody = await adminRes.json();
  equal([adminBody.vanished, adminBody.pending, adminBody.errors], [true, 0, 0]);
  equal(versions.has(residualKey), false);
  completed = true;

  // 3. Resume the stale cleanup sweep: it must observe the already-finalized
  // ID as a no-op and issue ZERO PUTs to purge_cleanup/.
  resumeBeforeClaim.resolve();
  await pausedSweep;

  equal(markerPutsAfterComplete, 0);
  equal(await adminCatalog.countPendingVanish(OWNER), 0);
  equal(
    Array.from(versions.keys()).filter((k) => k.startsWith(`purge_cleanup/${OWNER}/`)),
    [],
  );
});

Deno.test("B2Catalog durable last-owner erasure retires versioned subtitle indexes with retry while shared unlinks preserve them", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  let failByJobDeleteOnce = "";
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (
        failByJobDeleteOnce && req.method === "DELETE" &&
        req.url.includes(`/subtitles/by-job/${encodeURIComponent(failByJobDeleteOnce)}.json`)
      ) {
        failByJobDeleteOnce = "";
        return new Response("injected subtitle by-job delete failure", { status: 500 });
      }
      return await fetcher(input, init);
    },
  );

  const blobStore = new Map<string, Uint8Array<ArrayBuffer>>();
  const adminToken = "synthetic-b2-subtitle-admin-token-123456";
  let clock = Math.floor(Date.now() / 1000);
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: (key) => {
        const body = blobStore.get(key);
        return Promise.resolve(
          body ? new Response(body, { status: 200 }) : new Response(null, { status: 404 }),
        );
      },
      write: (key, body) => {
        blobStore.set(key, body);
        return Promise.resolve();
      },
      deletePrefix: (prefix) => {
        let deleted = 0;
        for (const k of Array.from(blobStore.keys())) {
          if (k.startsWith(prefix)) {
            blobStore.delete(k);
            deleted++;
          }
        }
        return Promise.resolve({ deleted, remaining: false });
      },
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  const signAuth = (sk: Uint8Array, verb: string, hash?: string) => {
    const tags: string[][] = [
      ["t", verb],
      ["expiration", String(clock + 300)],
    ];
    if (hash) tags.push(["x", hash]);
    const ev = finalizeEvent({ kind: 24242, created_at: clock, tags, content: verb }, sk);
    return "Nostr " + btoa(JSON.stringify(ev));
  };
  const sha256 = async (bytes: Uint8Array<ArrayBuffer>) =>
    hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

  const sk1 = generateSecretKey();
  const sk2 = generateSecretKey();
  const bytes1 = new TextEncoder().encode("b2-versioned-subtitle-erasure-repost");
  const hash1 = await sha256(bytes1);

  // 1. Sole-owner upload, create job1, force-replace with ready job2 (two versions in by-hash).
  const up1 = await app(
    new Request("https://media.invalid/upload", {
      method: "PUT",
      headers: {
        "content-type": "video/mp4",
        authorization: signAuth(sk1, "upload", hash1),
      },
      body: bytes1,
    }),
  );
  equal(up1.status, 201);
  blobStore.set(`${hash1}.vtt`, new TextEncoder().encode("WEBVTT\n"));

  const sub1Res = await app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: signAuth(sk1, "upload", hash1),
      },
      body: JSON.stringify({ video_sha256: hash1, lang: "en" }),
    }),
  );
  equal(sub1Res.status, 202);
  const job1 = await sub1Res.json();

  const sub2Res = await app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: signAuth(sk1, "upload", hash1),
      },
      body: JSON.stringify({ video_sha256: hash1, lang: "en", force: true }),
    }),
  );
  equal(sub2Res.status, 202);
  const job2 = await sub2Res.json();
  await catalog.upsertSubtitleJob({ ...job2, status: "ready", updated_at: job2.updated_at + 1 });

  // Delete as sole owner, then fail the by-job purge once: by-hash and cleanupPending must stay intact.
  const del1 = await app(
    new Request(`https://media.invalid/${hash1}`, {
      method: "DELETE",
      headers: { authorization: signAuth(sk1, "delete", hash1) },
    }),
  );
  equal(del1.status, 202);

  failByJobDeleteOnce = job2.job_id;
  const drainFail = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(drainFail.status, 200);
  const failBody = await drainFail.json();
  equal(failBody.errors, 1);
  equal((await catalog.get(hash1))?.cleanupPending, true);
  equal(versions.has(`subtitles/by-hash/${hash1}/en.json`), true);

  // Retry after backoff and writer lease expiry: both job1 and job2 by-job keys,
  // by-hash-jobs entries, and all by-hash versions must be purged.
  const realNow = Date.now;
  try {
    Date.now = () => realNow() + 125_000;
    clock += 130;
    const drainOk = await app(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
      }),
    );
    equal(drainOk.status, 200);
    equal(await drainOk.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal((await catalog.get(hash1))?.cleanupPending, false);
    equal(blobStore.has(`${hash1}.vtt`), false);
    equal(versions.has(`subtitles/by-hash/${hash1}/en.json`), false);
    equal(versions.has(`subtitles/by-hash-jobs/${hash1}/${job1.job_id}`), false);
    equal(versions.has(`subtitles/by-hash-jobs/${hash1}/${job2.job_id}`), false);
    equal(versions.has(`subtitles/by-job/${job1.job_id}.json`), false);
    equal(versions.has(`subtitles/by-job/${job2.job_id}.json`), false);
    equal(
      (await app(new Request(`https://media.invalid/v1/subtitles/by-hash/${hash1}`))).status,
      404,
    );
    equal(
      (await app(new Request(`https://media.invalid/v1/subtitles/jobs/${job2.job_id}`))).status,
      404,
    );

    // Reposting the same bytes must queue a brand-new subtitle job instead of returning stale job2.
    const repost = await app(
      new Request("https://media.invalid/upload", {
        method: "PUT",
        headers: {
          "content-type": "video/mp4",
          authorization: signAuth(sk1, "upload", hash1),
        },
        body: bytes1,
      }),
    );
    equal(repost.status, 201);
    const subAfterRepost = await app(
      new Request("https://media.invalid/v1/subtitles/jobs", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: signAuth(sk1, "upload", hash1),
        },
        body: JSON.stringify({ video_sha256: hash1, lang: "en" }),
      }),
    );
    equal(subAfterRepost.status, 202);
    const job3 = await subAfterRepost.json();
    equal(job3.status, "queued");
    equal(job3.job_id !== job1.job_id && job3.job_id !== job2.job_id, true);
  } finally {
    Date.now = realNow;
  }

  // 2. Shared-owner unlink must preserve B2 subtitle indexes.
  const bytes2 = new TextEncoder().encode("b2-versioned-subtitle-shared-unlink");
  const hash2 = await sha256(bytes2);
  for (const [idx, sk] of [sk1, sk2].entries()) {
    const up = await app(
      new Request("https://media.invalid/upload", {
        method: "PUT",
        headers: {
          "content-type": "video/mp4",
          authorization: signAuth(sk, "upload", hash2),
        },
        body: bytes2,
      }),
    );
    equal(up.status, idx === 0 ? 201 : 200);
  }
  const sharedSubRes = await app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: signAuth(sk2, "upload", hash2),
      },
      body: JSON.stringify({ video_sha256: hash2, lang: "en" }),
    }),
  );
  equal(sharedSubRes.status, 202);
  const sharedJob = await sharedSubRes.json();
  await catalog.upsertSubtitleJob({
    ...sharedJob,
    status: "ready",
    updated_at: sharedJob.updated_at + 1,
  });

  const unlink1 = await app(
    new Request(`https://media.invalid/${hash2}`, {
      method: "DELETE",
      headers: { authorization: signAuth(sk1, "delete", hash2) },
    }),
  );
  equal(unlink1.status, 202);
  const drainShared = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(drainShared.status, 200);
  equal(versions.has(`subtitles/by-hash/${hash2}/en.json`), true);
  equal(versions.has(`subtitles/by-job/${sharedJob.job_id}.json`), true);
  const sharedSubAfter = await app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: signAuth(sk2, "upload", hash2),
      },
      body: JSON.stringify({ video_sha256: hash2, lang: "en" }),
    }),
  );
  equal(sharedSubAfter.status, 200);
  equal((await sharedSubAfter.json()).job_id, sharedJob.job_id);
});

Deno.test("B2Catalog single-version erasure retires forced-replacement and partially-written subtitle jobs", async () => {
  const { fetcher, objects, versions } = createFakeS3Fetcher("kv-bucket", { versioned: false });
  let failByHashLang = "";
  let failByJobId = "";
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, init);
      if (
        failByHashLang && req.method === "PUT" &&
        req.url.includes(`/subtitles/by-hash/`) &&
        req.url.endsWith(`/${failByHashLang}.json`)
      ) {
        failByHashLang = "";
        return new Response("injected definite by-hash write rejection", { status: 403 });
      }
      if (
        failByJobId && req.method === "PUT" &&
        req.url.includes(`/subtitles/by-job/${encodeURIComponent(failByJobId)}.json`)
      ) {
        failByJobId = "";
        return new Response("injected definite by-job write rejection", { status: 403 });
      }
      return await fetcher(input, init);
    },
  );

  const blobStore = new Map<string, Uint8Array<ArrayBuffer>>();
  const adminToken = "synthetic-single-ver-sub-admin-123456";
  const clock = Math.floor(Date.now() / 1000);
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: (key) => {
        const body = blobStore.get(key);
        return Promise.resolve(
          body ? new Response(body, { status: 200 }) : new Response(null, { status: 404 }),
        );
      },
      write: (key, body) => {
        blobStore.set(key, body);
        return Promise.resolve();
      },
      deletePrefix: (prefix) => {
        let deleted = 0;
        for (const k of Array.from(blobStore.keys())) {
          if (k.startsWith(prefix)) {
            blobStore.delete(k);
            deleted++;
          }
        }
        return Promise.resolve({ deleted, remaining: false });
      },
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  const signAuth = (sk: Uint8Array, verb: string, hash?: string) => {
    const tags: string[][] = [
      ["t", verb],
      ["expiration", String(clock + 300)],
    ];
    if (hash) tags.push(["x", hash]);
    const ev = finalizeEvent({ kind: 24242, created_at: clock, tags, content: verb }, sk);
    return "Nostr " + btoa(JSON.stringify(ev));
  };

  const sk = generateSecretKey();
  const bytes = new TextEncoder().encode("b2-single-version-forced-and-partial-subtitles");
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

  equal(
    (await app(
      new Request("https://media.invalid/upload", {
        method: "PUT",
        headers: { "content-type": "video/mp4", authorization: signAuth(sk, "upload", hash) },
        body: bytes,
      }),
    )).status,
    201,
  );

  // Forced replacement on single-version storage overwrites by-hash/en.json while job1's by-job survives.
  const job1 = await (await app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: signAuth(sk, "upload", hash) },
      body: JSON.stringify({ video_sha256: hash, lang: "en" }),
    }),
  )).json();
  const job2 = await (await app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: signAuth(sk, "upload", hash) },
      body: JSON.stringify({ video_sha256: hash, lang: "en", force: true }),
    }),
  )).json();
  equal(JSON.parse(objects.get(`subtitles/by-hash/${hash}/en.json`)!).job_id, job2.job_id);
  equal(objects.has(`subtitles/by-job/${job1.job_id}.json`), true);
  equal(objects.has(`subtitles/by-job/${job2.job_id}.json`), true);

  // Partial write ordering 1: by-hash-jobs and by-job succeed for job3 while by-hash/es.json fails.
  const partialJobId1 = "partial-sub-job-0001";
  failByHashLang = "es";
  let threw1 = false;
  try {
    await catalog.upsertSubtitleJob({
      job_id: partialJobId1,
      video_sha256: hash,
      lang: "es",
      status: "queued",
      vtt_key: `${hash}.es.vtt`,
      error: null,
      created_at: clock,
      updated_at: clock,
    });
  } catch {
    threw1 = true;
  }
  equal(threw1, true);
  equal(objects.has(`subtitles/by-job/${partialJobId1}.json`), true);
  equal(objects.has(`subtitles/by-hash/${hash}/es.json`), false);
  equal(objects.has(`subtitles/by-hash-jobs/${hash}/${partialJobId1}`), true);

  // Partial write ordering 2: by-hash-jobs succeeds while by-job is rejected -> by-hash is NEVER published.
  const partialJobId2 = "partial-sub-job-0002";
  failByJobId = partialJobId2;
  let threw2 = false;
  try {
    await catalog.upsertSubtitleJob({
      job_id: partialJobId2,
      video_sha256: hash,
      lang: "fr",
      status: "queued",
      vtt_key: `${hash}.fr.vtt`,
      error: null,
      created_at: clock,
      updated_at: clock,
    });
  } catch {
    threw2 = true;
  }
  equal(threw2, true);
  equal(objects.has(`subtitles/by-job/${partialJobId2}.json`), false);
  equal(objects.has(`subtitles/by-hash/${hash}/fr.json`), false);
  equal(objects.has(`subtitles/by-hash-jobs/${hash}/${partialJobId2}`), true);

  // Ordinary POST retry for fr creates a valid retrievable job (never 200 with a 404 ID).
  const frRetry = await app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: signAuth(sk, "upload", hash) },
      body: JSON.stringify({ video_sha256: hash, lang: "fr" }),
    }),
  );
  equal(frRetry.status, 202);
  const frJob = await frRetry.json();
  equal(
    (await app(new Request(`https://media.invalid/v1/subtitles/jobs/${frJob.job_id}`))).status,
    200,
  );

  // Pre-existing dangling by-hash record (missing by-job) is also recovered on ordinary POST retry.
  const danglingId = "dangling-de-job-0001";
  objects.set(
    `subtitles/by-hash/${hash}/de.json`,
    JSON.stringify({
      job_id: danglingId,
      video_sha256: hash,
      lang: "de",
      status: "queued",
      vtt_key: `${hash}.de.vtt`,
      error: null,
      created_at: clock,
      updated_at: clock,
    }),
  );
  const deRecover = await app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: signAuth(sk, "upload", hash) },
      body: JSON.stringify({ video_sha256: hash, lang: "de" }),
    }),
  );
  equal(deRecover.status, 202);
  const deJob = await deRecover.json();
  equal(deJob.job_id !== danglingId, true);
  equal(
    (await app(new Request(`https://media.invalid/v1/subtitles/jobs/${deJob.job_id}`))).status,
    200,
  );

  // Delete and drain: job1, job2, frJob, deJob, and both partially-written jobs must all be erased.
  equal(
    (await app(
      new Request(`https://media.invalid/${hash}`, {
        method: "DELETE",
        headers: { authorization: signAuth(sk, "delete", hash) },
      }),
    )).status,
    202,
  );
  const drain = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(drain.status, 200);
  equal(await drain.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
  equal((await catalog.get(hash))?.cleanupPending, false);
  for (
    const key of [
      `subtitles/by-job/${job1.job_id}.json`,
      `subtitles/by-job/${job2.job_id}.json`,
      `subtitles/by-job/${frJob.job_id}.json`,
      `subtitles/by-job/${deJob.job_id}.json`,
      `subtitles/by-job/${partialJobId1}.json`,
      `subtitles/by-job/${partialJobId2}.json`,
      `subtitles/by-hash/${hash}/en.json`,
      `subtitles/by-hash/${hash}/es.json`,
      `subtitles/by-hash/${hash}/fr.json`,
      `subtitles/by-hash/${hash}/de.json`,
      `subtitles/by-hash-jobs/${hash}/${job1.job_id}`,
      `subtitles/by-hash-jobs/${hash}/${job2.job_id}`,
      `subtitles/by-hash-jobs/${hash}/${frJob.job_id}`,
      `subtitles/by-hash-jobs/${hash}/${deJob.job_id}`,
      `subtitles/by-hash-jobs/${hash}/${partialJobId1}`,
      `subtitles/by-hash-jobs/${hash}/${partialJobId2}`,
    ]
  ) {
    equal(objects.has(key), false);
    equal(versions.has(key), false);
  }
});

Deno.test("B2Catalog durable erasure drains more than 20 pages of subtitle history across repeated drains", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );

  const blobStore = new Map<string, Uint8Array<ArrayBuffer>>();
  const adminToken = "synthetic-large-sub-history-admin-1234";
  let clock = Math.floor(Date.now() / 1000);
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: (key) => {
        const body = blobStore.get(key);
        return Promise.resolve(
          body ? new Response(body, { status: 200 }) : new Response(null, { status: 404 }),
        );
      },
      write: (key, body) => {
        blobStore.set(key, body);
        return Promise.resolve();
      },
      deletePrefix: (prefix) => {
        let deleted = 0;
        for (const k of Array.from(blobStore.keys())) {
          if (k.startsWith(prefix)) {
            blobStore.delete(k);
            deleted++;
          }
        }
        return Promise.resolve({ deleted, remaining: false });
      },
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  const signAuth = (sk: Uint8Array, verb: string, hash?: string) => {
    const tags: string[][] = [
      ["t", verb],
      ["expiration", String(clock + 300)],
    ];
    if (hash) tags.push(["x", hash]);
    const ev = finalizeEvent({ kind: 24242, created_at: clock, tags, content: verb }, sk);
    return "Nostr " + btoa(JSON.stringify(ev));
  };

  const sk = generateSecretKey();
  const bytes = new TextEncoder().encode("b2-over-20-pages-subtitle-history");
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

  equal(
    (await app(
      new Request("https://media.invalid/upload", {
        method: "PUT",
        headers: { "content-type": "video/mp4", authorization: signAuth(sk, "upload", hash) },
        body: bytes,
      }),
    )).status,
    201,
  );

  // Seed 2,050 by-hash-jobs entries (> 20 pages of 100) plus 120 versions on by-hash/en.json (> 1 page).
  for (let i = 0; i < 2050; i++) {
    const jobId = `bulk-job-${String(i).padStart(4, "0")}`;
    versions.set(`subtitles/by-hash-jobs/${hash}/${jobId}`, [{
      versionId: `vj-${i}`,
      body: "",
      deleteMarker: false,
    }]);
    versions.set(`subtitles/by-job/${jobId}.json`, [{
      versionId: `vb-${i}`,
      body: JSON.stringify({
        job_id: jobId,
        video_sha256: hash,
        lang: "en",
        status: "ready",
        vtt_key: `${hash}.vtt`,
        error: null,
        created_at: clock,
        updated_at: clock,
      }),
      deleteMarker: false,
    }]);
  }
  const enVersions = [];
  for (let i = 0; i < 120; i++) {
    const jobId = `legacy-ver-${String(i).padStart(3, "0")}`;
    const encoded = JSON.stringify({
      job_id: jobId,
      video_sha256: hash,
      lang: "en",
      status: "ready",
      vtt_key: `${hash}.vtt`,
      error: null,
      created_at: clock,
      updated_at: clock + i,
    });
    enVersions.unshift({ versionId: `ve-${i}`, body: encoded, deleteMarker: false });
    versions.set(`subtitles/by-job/${jobId}.json`, [{
      versionId: `vl-${i}`,
      body: encoded,
      deleteMarker: false,
    }]);
  }
  versions.set(`subtitles/by-hash/${hash}/en.json`, enVersions);

  equal(
    (await app(
      new Request(`https://media.invalid/${hash}`, {
        method: "DELETE",
        headers: { authorization: signAuth(sk, "delete", hash) },
      }),
    )).status,
    202,
  );

  const countRemaining = () =>
    Array.from(versions.entries()).reduce(
      (sum, [k, list]) => (k.startsWith("subtitles/") ? sum + list.length : sum),
      0,
    );

  let prevRemaining = countRemaining();
  let completed = false;
  let drains = 0;
  for (let attempt = 0; attempt < 120; attempt++) {
    drains++;
    const res = await app(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
      }),
    );
    equal(res.status, 200);
    const body = await res.json();
    equal(body.errors, 0);
    const nextRemaining = countRemaining();
    equal(nextRemaining < prevRemaining, true);
    prevRemaining = nextRemaining;
    if (body.result === 1 && body.pending === 0) {
      completed = true;
      break;
    }
    equal(body.pending, 1);
    clock += 10;
  }

  equal(completed, true);
  equal(drains > 20, true);
  equal(prevRemaining, 0);
  equal((await catalog.get(hash))?.cleanupPending, false);
});

Deno.test("B2Catalog subtitle creation admitted before deletion cannot write after erasure completes", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );

  const blobStore = new Map<string, Uint8Array<ArrayBuffer>>();
  const adminToken = "synthetic-b2-sub-create-race-123456";
  const clock = Math.floor(Date.now() / 1000);
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: (key) => {
        const body = blobStore.get(key);
        return Promise.resolve(
          body ? new Response(body, { status: 200 }) : new Response(null, { status: 404 }),
        );
      },
      write: (key, body) => {
        blobStore.set(key, body);
        return Promise.resolve();
      },
      deletePrefix: (prefix) => {
        let deleted = 0;
        for (const k of Array.from(blobStore.keys())) {
          if (k.startsWith(prefix)) {
            blobStore.delete(k);
            deleted++;
          }
        }
        return Promise.resolve({ deleted, remaining: false });
      },
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  const signAuth = (sk: Uint8Array, verb: string, hash?: string) => {
    const tags: string[][] = [
      ["t", verb],
      ["expiration", String(clock + 300)],
    ];
    if (hash) tags.push(["x", hash]);
    const ev = finalizeEvent({ kind: 24242, created_at: clock, tags, content: verb }, sk);
    return "Nostr " + btoa(JSON.stringify(ev));
  };

  const sk = generateSecretKey();
  const bytes = new TextEncoder().encode("b2-subtitle-create-vs-erasure-race");
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

  equal(
    (await app(
      new Request("https://media.invalid/upload", {
        method: "PUT",
        headers: { "content-type": "video/mp4", authorization: signAuth(sk, "upload", hash) },
        body: bytes,
      }),
    )).status,
    201,
  );

  const pausedCreate = Promise.withResolvers<void>();
  const resumeCreate = Promise.withResolvers<void>();
  let pauseOnce = true;
  const origUpsert = catalog.upsertSubtitleJob.bind(catalog);
  catalog.upsertSubtitleJob = async (job, options) => {
    if (pauseOnce) {
      pauseOnce = false;
      pausedCreate.resolve();
      await resumeCreate.promise;
    }
    return await origUpsert(job, options);
  };

  const pendingSub = app(
    new Request("https://media.invalid/v1/subtitles/jobs", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: signAuth(sk, "upload", hash) },
      body: JSON.stringify({ video_sha256: hash, lang: "en" }),
    }),
  );
  await pausedCreate.promise;

  // Delete and drain to completion while the admitted subtitle request is paused.
  equal(
    (await app(
      new Request(`https://media.invalid/${hash}`, {
        method: "DELETE",
        headers: { authorization: signAuth(sk, "delete", hash) },
      }),
    )).status,
    202,
  );
  const drain = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(drain.status, 200);
  equal(await drain.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });

  resumeCreate.resolve();
  const subRes = await pendingSub;
  equal(subRes.status, 404);
  equal(Array.from(versions.keys()).filter((k) => k.startsWith("subtitles/")), []);
});

Deno.test("B2Catalog quarantine hold acknowledged mid-subtitle-sweep preserves remaining versions and keeps purge retryable", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  let injectHoldAfterFirstDelete = false;
  let holdTargetHash = "";
  let clock = Math.floor(Date.now() / 1000);
  let catalogRef: B2Catalog | null = null;
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, init);
      const res = await fetcher(input, init);
      if (
        injectHoldAfterFirstDelete && req.method === "DELETE" &&
        req.url.includes("/subtitles/by-job/")
      ) {
        injectHoldAfterFirstDelete = false;
        await catalogRef!.addQuarantineHold(holdTargetHash, "mid-sweep-hold", clock);
      }
      return res;
    },
  );
  catalogRef = catalog;

  const blobStore = new Map<string, Uint8Array<ArrayBuffer>>();
  const adminToken = "synthetic-b2-mid-sweep-hold-123456";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: (key) => {
        const body = blobStore.get(key);
        return Promise.resolve(
          body ? new Response(body, { status: 200 }) : new Response(null, { status: 404 }),
        );
      },
      write: (key, body) => {
        blobStore.set(key, body);
        return Promise.resolve();
      },
      deletePrefix: (prefix) => {
        let deleted = 0;
        for (const k of Array.from(blobStore.keys())) {
          if (k.startsWith(prefix)) {
            blobStore.delete(k);
            deleted++;
          }
        }
        return Promise.resolve({ deleted, remaining: false });
      },
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  const signAuth = (sk: Uint8Array, verb: string, hash?: string) => {
    const tags: string[][] = [
      ["t", verb],
      ["expiration", String(clock + 300)],
    ];
    if (hash) tags.push(["x", hash]);
    const ev = finalizeEvent({ kind: 24242, created_at: clock, tags, content: verb }, sk);
    return "Nostr " + btoa(JSON.stringify(ev));
  };

  const sk = generateSecretKey();
  const bytes = new TextEncoder().encode("b2-mid-sweep-quarantine-hold-subtitles");
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
  holdTargetHash = hash;

  equal(
    (await app(
      new Request("https://media.invalid/upload", {
        method: "PUT",
        headers: { "content-type": "video/mp4", authorization: signAuth(sk, "upload", hash) },
        body: bytes,
      }),
    )).status,
    201,
  );

  // Create three distinct subtitle jobs so the sweep issues multiple destructive deletes.
  const jobs: { job_id: string; lang: string }[] = [];
  for (const lang of ["en", "es", "fr"]) {
    const res = await app(
      new Request("https://media.invalid/v1/subtitles/jobs", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: signAuth(sk, "upload", hash),
        },
        body: JSON.stringify({ video_sha256: hash, lang }),
      }),
    );
    equal(res.status, 202);
    jobs.push(await res.json());
  }

  equal(
    (await app(
      new Request(`https://media.invalid/${hash}`, {
        method: "DELETE",
        headers: { authorization: signAuth(sk, "delete", hash) },
      }),
    )).status,
    202,
  );

  // Place a quarantine hold immediately after the first subtitle DELETE completes.
  injectHoldAfterFirstDelete = true;
  const drainHeld = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(drainHeld.status, 200);
  equal(await drainHeld.json(), { result: 0, pending: 1, errors: 0, unknown: 0 });
  equal((await catalog.get(hash))?.cleanupPending, true);

  // Remaining subtitle records must survive once the hold is acknowledged.
  const survivingByJob = jobs.filter((j) => versions.has(`subtitles/by-job/${j.job_id}.json`));
  const survivingByHash = ["en", "es", "fr"].filter((lang) =>
    versions.has(`subtitles/by-hash/${hash}/${lang}.json`)
  );
  equal(survivingByJob.length >= 2, true);
  equal(survivingByHash.length, 3);

  // Releasing the hold lets the retry finish cleanup completely.
  await catalog.removeQuarantineHold(hash, "mid-sweep-hold");
  clock += 10;
  const drainOk = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(drainOk.status, 200);
  equal(await drainOk.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
  equal((await catalog.get(hash))?.cleanupPending, false);
  equal(Array.from(versions.keys()).filter((k) => k.startsWith("subtitles/")), []);
});

Deno.test("B2Catalog retains writer claim on ambiguous 504 during subtitle creation until lease expiry", async () => {
  for (const failStage of ["membership", "by-job", "by-hash"] as const) {
    const { fetcher, objects, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    let inject504 = false;
    let clock = Math.floor(Date.now() / 1000);
    const catalog = new B2Catalog(
      {
        bucket: "kv-bucket",
        region: "us-west-004",
        id: "synthetic",
        key: "synthetic",
      },
      async (input, init) => {
        const req = input instanceof Request ? input : new Request(input, init);
        if (inject504 && req.method === "PUT") {
          const match = failStage === "membership"
            ? req.url.includes("/subtitles/by-hash-jobs/")
            : failStage === "by-job"
            ? req.url.includes("/subtitles/by-job/")
            : req.url.includes("/subtitles/by-hash/");
          if (match) {
            inject504 = false;
            return new Response("Gateway Timeout", { status: 504 });
          }
        }
        return await fetcher(input, init);
      },
    );

    const sk = generateSecretKey();
    const bytes = new TextEncoder().encode(`b2-ambiguous-504-${failStage}`);
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
    const adminToken = "synthetic-504-claim-admin-123456";
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken },
      now: () => clock,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
      },
      purger: { purgeHash: () => Promise.resolve() },
    });
    const signAuth = (verb: string, h?: string) => {
      const tags: string[][] = [
        ["t", verb],
        ["expiration", String(clock + 300)],
      ];
      if (h) tags.push(["x", h]);
      const ev = finalizeEvent({ kind: 24242, created_at: clock, tags, content: verb }, sk);
      return "Nostr " + btoa(JSON.stringify(ev));
    };

    equal(
      (await app(
        new Request("https://media.invalid/upload", {
          method: "PUT",
          headers: { "content-type": "video/mp4", authorization: signAuth("upload", hash) },
          body: bytes,
        }),
      )).status,
      201,
    );

    inject504 = true;
    let threw = false;
    try {
      await catalog.upsertSubtitleJob(
        {
          job_id: `ambiguous-${failStage}`,
          video_sha256: hash,
          lang: "en",
          status: "queued",
          vtt_key: `${hash}.vtt`,
          error: null,
          created_at: clock,
          updated_at: clock,
        },
        { expectedRevision: 2, requireUnquarantined: true },
      );
    } catch {
      threw = true;
    }
    equal(threw, true);

    // The active writer claim MUST remain live after HTTP 504 (not released early).
    const activeClaims = Array.from(objects.keys()).filter((k) => k.startsWith(`writers/${hash}/`));
    equal(activeClaims.length, 1);
    if (failStage === "by-job") {
      // by-hash MUST NOT be written when by-job did not confirm.
      equal(objects.has(`subtitles/by-hash/${hash}/en.json`), false);
    } else if (failStage === "by-hash") {
      equal(objects.has(`subtitles/by-job/ambiguous-by-hash.json`), true);
    }

    // While the claim is active, a competing delete cannot mutate the blob.
    equal(
      (await app(
        new Request(`https://media.invalid/${hash}`, {
          method: "DELETE",
          headers: { authorization: signAuth("delete", hash) },
        }),
      )).status,
      409,
    );

    // After the 120s writer lease expires, deletion and drain succeed and purge all subtitle state.
    const realNow = Date.now;
    try {
      Date.now = () => realNow() + 125_000;
      clock += 130;
      equal(
        (await app(
          new Request(`https://media.invalid/${hash}`, {
            method: "DELETE",
            headers: { authorization: signAuth("delete", hash) },
          }),
        )).status,
        202,
      );
      const drain = await app(
        new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
          method: "POST",
          headers: { authorization: `Bearer ${adminToken}` },
        }),
      );
      equal(drain.status, 200);
      equal(await drain.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
      equal(Array.from(versions.keys()).filter((k) => k.startsWith("subtitles/")), []);
    } finally {
      Date.now = realNow;
    }
  }
});

Deno.test("B2Catalog subtitle cleanup retires adjacent delete markers on 1-entry pages while preserving covering markers over older versions", async () => {
  const { fetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const deletedOrder: string[] = [];
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    async (input, init) => {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      if (
        req.method === "GET" && url.searchParams.has("versions") &&
        (url.searchParams.get("prefix") ?? "").startsWith("subtitles/by-hash/")
      ) {
        // Force 1-entry pages to exercise cross-page delete-marker boundaries.
        url.searchParams.set("max-keys", "1");
        return await fetcher(new Request(url.toString(), { method: "GET" }));
      }
      if (req.method === "DELETE" && url.pathname.includes("/subtitles/by-hash/")) {
        const key = url.pathname.slice("/kv-bucket/".length);
        deletedOrder.push(`${key}@${url.searchParams.get("versionId")}`);
      }
      return await fetcher(input, init);
    },
  );

  let clock = Math.floor(Date.now() / 1000);
  const adminToken = "synthetic-1entry-marker-admin-123456";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 1, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  const sk = generateSecretKey();
  const bytes = new TextEncoder().encode("b2-1entry-delete-markers-subtitles");
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
  const signAuth = (verb: string, h?: string) => {
    const tags: string[][] = [
      ["t", verb],
      ["expiration", String(clock + 300)],
    ];
    if (h) tags.push(["x", h]);
    const ev = finalizeEvent({ kind: 24242, created_at: clock, tags, content: verb }, sk);
    return "Nostr " + btoa(JSON.stringify(ev));
  };

  equal(
    (await app(
      new Request("https://media.invalid/upload", {
        method: "PUT",
        headers: { "content-type": "video/mp4", authorization: signAuth("upload", hash) },
        body: bytes,
      }),
    )).status,
    201,
  );

  // Seed standalone delete markers for de & fr plus a covering delete marker over an older version for en.
  const enJob = {
    job_id: "hidden-en-job-1",
    video_sha256: hash,
    lang: "en",
    status: "ready",
    vtt_key: `${hash}.vtt`,
    error: null,
    created_at: clock,
    updated_at: clock,
  };
  versions.set(`subtitles/by-hash/${hash}/de.json`, [
    { versionId: "dm-de", deleteMarker: true },
  ]);
  versions.set(`subtitles/by-hash/${hash}/en.json`, [
    { versionId: "dm-en", deleteMarker: true },
    { versionId: "v1-en", body: JSON.stringify(enJob), deleteMarker: false },
  ]);
  versions.set(`subtitles/by-hash/${hash}/fr.json`, [
    { versionId: "dm-fr", deleteMarker: true },
  ]);
  versions.set(`subtitles/by-job/${enJob.job_id}.json`, [
    { versionId: "vb-en", body: JSON.stringify(enJob), deleteMarker: false },
  ]);

  equal(
    (await app(
      new Request(`https://media.invalid/${hash}`, {
        method: "DELETE",
        headers: { authorization: signAuth("delete", hash) },
      }),
    )).status,
    202,
  );

  let finished = false;
  for (let i = 0; i < 10; i++) {
    const res = await app(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
      }),
    );
    equal(res.status, 200);
    const body = await res.json();
    equal(body.errors, 0);
    if (body.result === 1 && body.pending === 0) {
      finished = true;
      break;
    }
    clock += 10;
  }

  equal(finished, true);
  equal((await catalog.get(hash))?.cleanupPending, false);
  equal(Array.from(versions.keys()).filter((k) => k.startsWith("subtitles/")), []);
  // Older data version of en.json MUST be deleted before its covering delete marker.
  const v1Idx = deletedOrder.indexOf(`subtitles/by-hash/${hash}/en.json@v1-en`);
  const dmIdx = deletedOrder.indexOf(`subtitles/by-hash/${hash}/en.json@dm-en`);
  equal(v1Idx >= 0 && dmIdx > v1Idx, true);
});

Deno.test("purge drain with Fastly copy-on-read overlay and B2 primary stays within transport fetch concurrency bound", async () => {
  const { fetcher: rawS3Fetcher, objects } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  let inFlightB2 = 0;
  let peakB2 = 0;
  let inFlightTotal = 0;
  let peakTotal = 0;

  const track = <T>(isB2: boolean, fn: () => Promise<T>): Promise<T> => {
    inFlightTotal++;
    if (inFlightTotal > peakTotal) peakTotal = inFlightTotal;
    if (isB2) {
      inFlightB2++;
      if (inFlightB2 > peakB2) peakB2 = inFlightB2;
    }
    return fn().finally(() => {
      inFlightTotal--;
      if (isB2) inFlightB2--;
    });
  };

  const b2Primary = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    (input, init) =>
      track(true, async () => {
        await new Promise((r) => setTimeout(r, 2));
        return await rawS3Fetcher(input, init);
      }),
  );

  const hashes = Array.from({ length: 4 }, (_, i) => (i + 1).toString(16).padStart(64, "9"));
  const coOwners = Array.from({ length: 8 }, (_, i) => (i + 1).toString(16).padStart(64, "a"));
  const kv = new Map<string, string>();
  const clock = Math.floor(Date.now() / 1000);
  for (const h of hashes) {
    kv.set(
      `blob:${h}`,
      JSON.stringify({
        sha256: h,
        size: 64,
        type: "video/mp4",
        uploaded: clock,
        owner: coOwners[0],
        status: "active",
      }),
    );
    kv.set(`refs:${h}`, JSON.stringify(coOwners));
    await b2Primary.enqueuePurge(h, "moderation_purge", false, clock);
  }

  const overlay = new FastlyKvOverlayCatalog(
    b2Primary,
    {
      apiToken: "synthetic",
      storeId: "synthetic",
      backfillOnRead: true,
    },
    (input) =>
      track(false, async () => {
        await new Promise((r) => setTimeout(r, 2));
        const url = new URL(input instanceof Request ? input.url : String(input));
        const key = decodeURIComponent(url.pathname.split("/keys/")[1] ?? "");
        const val = kv.get(key);
        return val !== undefined
          ? new Response(val, { status: 200 })
          : new Response("", { status: 404 });
      }),
  );

  // Reset peak counters right before executing the purge drain.
  peakB2 = 0;
  peakTotal = 0;

  const adminToken = "synthetic-overlay-drain-concurrency-token";
  const purged: string[] = [];
  const app = createApp({
    origin: "https://media.invalid",
    catalog: overlay,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 0, remaining: false }),
    },
    purger: {
      purgeHash: (h) =>
        track(false, async () => {
          await new Promise((r) => setTimeout(r, 2));
          purged.push(h);
        }),
    },
  });

  const res = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(res.status, 200);
  equal(await res.json(), { result: 4, pending: 0, errors: 0, unknown: 0 });
  equal(purged.length, 4);
  // 4 fast workers with backfill disabled on purge reads: strictly <= 4 simultaneous B2 and total fetches.
  equal(peakB2 <= 4, true);
  equal(peakTotal <= 4, true);
  // Copy-on-read must NOT have promoted any legacy blob into B2 during the purge drain.
  for (const h of hashes) {
    equal(objects.has(`blob/${h}.json`), false);
  }
});

Deno.test("B2 admin vanish accounts for failed off-page inline CDN purges without losing durable jobs", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );
  const clock = 1_700_000_000;
  const freshSet = new Set<string>();
  const blobs = new Map<string, Uint8Array>();

  // 10 older held backlog jobs fill the drain page.
  for (let i = 0; i < 10; i++) {
    const h = `a${i.toString(16).padStart(63, "0")}`;
    blobs.set(h, new Uint8Array([1]));
    equal(
      await catalog.cas(
        h,
        null,
        {
          hash: h,
          revision: 1,
          size: 1,
          type: "image/jpeg",
          uploaded: clock - 100 + i,
          owners: [],
          status: "deleted",
          ageRestricted: false,
          held: true,
          gate: null,
          cleanupPending: true,
          deletedAt: clock - 100,
        },
        {
          purge: {
            reason: "admin_vanish",
            deleteB2: true,
            createdAt: clock - 100 + i,
            vanishOwner: OWNER,
          },
        },
      ),
      true,
    );
  }

  // 10 fresh active sole-owner blobs whose inline CDN purges reject.
  for (let i = 0; i < 10; i++) {
    const h = `b${i.toString(16).padStart(63, "0")}`;
    freshSet.add(h);
    blobs.set(h, new Uint8Array([2]));
    equal(
      await catalog.cas(h, null, {
        hash: h,
        revision: 1,
        size: 1,
        type: "image/jpeg",
        uploaded: clock + i,
        owners: [OWNER],
        status: "active",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
      true,
    );
  }

  const adminToken = "synthetic-b2-offpage-cdn-token";
  let failFreshCdn = true;
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: (prefix) => {
        blobs.delete(prefix);
        return Promise.resolve({ deleted: 1, remaining: false });
      },
    },
    purger: {
      purgeHash: (h) =>
        failFreshCdn && freshSet.has(h)
          ? Promise.reject(new Error("cdn unavailable"))
          : Promise.resolve(),
    },
  });

  const first = await app(
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ pubkey: OWNER, reason: "gdpr" }),
    }),
  );
  const firstBody = await first.json();
  equal(first.status, 202);
  equal(firstBody.vanished, false);
  equal(firstBody.fully_deleted, 0);
  equal(firstBody.errors, 10);
  equal(firstBody.pending, 10);
  const countVanishMarkers = () =>
    Array.from(objects.keys()).filter((k) => k.startsWith(`vanish/${OWNER}/`)).length;
  equal(countVanishMarkers(), 20);
  equal(await catalog.countPendingVanish(OWNER), 20);

  // Once CDN recovers, retrying drains and erases the 10 retained B2 jobs
  // (B2's rolling purge_scan cursor advances across the 10 held backlog jobs).
  failFreshCdn = false;
  let totalErased = 0;
  for (let attempt = 0; attempt < 2 && totalErased < 10; attempt++) {
    const retry = await app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER, reason: "gdpr" }),
      }),
    );
    const retryBody = await retry.json();
    equal(retry.status, 202);
    equal(retryBody.vanished, false);
    equal(retryBody.errors, 0);
    totalErased += retryBody.fully_deleted;
  }
  equal(totalErased, 10);
  equal(countVanishMarkers(), 10);
  equal(await catalog.countPendingVanish(OWNER), 10);
});

Deno.test("B2 admin vanish accounts for failed pre-drain fallback CDN purges, retains jobs, and completes on retry", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );
  const clock = 1_700_000_000;
  const h1 = "1".repeat(64);
  const h2 = "2".repeat(64);
  const blobs = new Map<string, Uint8Array>();

  for (const [idx, h] of [h1, h2].entries()) {
    blobs.set(h, new Uint8Array([1, 2, 3]));
    equal(
      await catalog.cas(
        h,
        null,
        {
          hash: h,
          revision: 1,
          size: 3,
          type: "image/jpeg",
          uploaded: clock + idx,
          owners: [],
          status: "deleted",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: true,
          deletedAt: clock,
        },
        {
          purge: {
            reason: "admin_vanish",
            deleteB2: true,
            createdAt: clock + idx,
            vanishOwner: OWNER,
          },
        },
      ),
      true,
    );
  }

  const origSetCursor = catalog.setVanishCursor.bind(catalog);
  let failCursor = true;
  catalog.setVanishCursor = (pk, cursor, ts, lease) =>
    failCursor
      ? Promise.reject(new Error("b2 cursor write unavailable"))
      : origSetCursor(pk, cursor, ts, lease);

  let failCdn: (h: string) => boolean = () => true;
  const purged: string[] = [];
  const adminToken = "synthetic-b2-fallback-cdn-token";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: (prefix) => {
        blobs.delete(prefix);
        return Promise.resolve({ deleted: 1, remaining: false });
      },
    },
    purger: {
      purgeHash: (h) => {
        if (failCdn(h)) return Promise.reject(new Error("cdn unavailable"));
        purged.push(h);
        return Promise.resolve();
      },
    },
  });

  const postVanish = () =>
    app(
      new Request("https://media.invalid/admin/api/vanish", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ pubkey: OWNER, reason: "gdpr" }),
      }),
    );

  // Cursor persistence fails before drain and both fallback CDN purges reject ->
  // 503, vanished: false, errors: 3, pending: 0, both durable B2 jobs retained.
  const failed = await postVanish();
  const failedBody = await failed.json();
  equal(failed.status, 503);
  equal(
    [failedBody.vanished, failedBody.fully_deleted, failedBody.pending, failedBody.errors],
    [false, 0, 0, 3],
  );
  const countVanishMarkers = () =>
    Array.from(objects.keys()).filter((k) => k.startsWith(`vanish/${OWNER}/`)).length;
  equal(countVanishMarkers(), 2);
  equal(await catalog.countPendingVanish(OWNER), 2);

  // Combined outage: cursor write fails, h1 CDN rejects, h2 CDN succeeds, and
  // countPendingVanish also fails -> h2's verified pending erasure still yields
  // 202, pending: 1, errors: 2 while both B2 jobs remain durable.
  const origCount = catalog.countPendingVanish.bind(catalog);
  catalog.countPendingVanish = () => Promise.reject(new Error("count unavailable"));
  failCdn = (h) => h === h1;
  const combined = await postVanish();
  const combinedBody = await combined.json();
  equal(combined.status, 202);
  equal(
    [combinedBody.vanished, combinedBody.fully_deleted, combinedBody.pending, combinedBody.errors],
    [false, 0, 1, 2],
  );
  equal(countVanishMarkers(), 2);
  catalog.countPendingVanish = origCount;
  equal(await catalog.countPendingVanish(OWNER), 2);

  // Once cursor writes and CDN recover, retry erases both blobs and completes vanish.
  purged.length = 0;
  failCursor = false;
  failCdn = () => false;
  const done = await postVanish();
  const doneBody = await done.json();
  equal(done.status, 200);
  equal(
    [doneBody.vanished, doneBody.fully_deleted, doneBody.pending, doneBody.errors],
    [true, 2, 0, 0],
  );
  equal(countVanishMarkers(), 0);
  equal(await catalog.countPendingVanish(OWNER), 0);
  equal(blobs.size, 0);
  equal(purged.sort(), [h1, h2]);
});

Deno.test("B2 global purge drain discovers and finalizes residual purge_cleanup markers left after job deletion", async () => {
  const { fetcher: rawFetcher, objects } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  let failCleanupDelete = true;
  const fetcher: typeof fetch = (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const url = new URL(req.url);
    if (
      failCleanupDelete &&
      req.method === "DELETE" &&
      url.pathname.includes("/purge_cleanup/")
    ) {
      return Promise.resolve(new Response("transient delete failure", { status: 503 }));
    }
    return rawFetcher(input, init);
  };
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );
  const clock = 1_700_000_000;
  const h = "7".repeat(64);
  const blobs = new Map<string, Uint8Array>([[h, new Uint8Array([1, 2, 3])]]);

  equal(
    await catalog.cas(
      h,
      null,
      {
        hash: h,
        revision: 1,
        size: 3,
        type: "image/jpeg",
        uploaded: clock,
        owners: [],
        status: "deleted",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: true,
        deletedAt: clock,
      },
      {
        purge: {
          reason: "owner_delete",
          deleteB2: true,
          createdAt: clock,
          vanishOwner: OWNER,
        },
      },
    ),
    true,
  );

  const adminToken = "synthetic-global-drain-finalization-token";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: (prefix) => {
        blobs.delete(prefix);
        return Promise.resolve({ deleted: 1, remaining: false });
      },
    },
    purger: { purgeHash: () => Promise.resolve() },
  });

  const drain = () =>
    app(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
      }),
    );

  // First drain erases B2 bytes, deletes vanish/ and purge/, then fails deleting purge_cleanup/.
  const first = await drain();
  equal(first.status, 200);
  equal(await first.json(), { result: 0, pending: 1, errors: 1, unknown: 0 });
  equal(blobs.size, 0);
  equal(Array.from(objects.keys()).some((k) => k.startsWith("purge/")), false);
  equal(Array.from(objects.keys()).some((k) => k.startsWith("vanish/")), false);
  equal(Array.from(objects.keys()).some((k) => k.startsWith(`purge_cleanup/${OWNER}/`)), true);
  equal(await catalog.countPendingVanish(OWNER), 1);

  // Second global drain (after transient failure clears) discovers and removes purge_cleanup/.
  failCleanupDelete = false;
  const second = await drain();
  equal(second.status, 200);
  equal(await second.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
  equal(Array.from(objects.keys()).some((k) => k.startsWith(`purge_cleanup/${OWNER}/`)), false);
  equal(await catalog.countPendingVanish(OWNER), 0);
});

Deno.test("B2 recent listing skips newer pending and withdrawn reservations to return older published media", async () => {
  const { fetcher } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );
  const clock = 1_700_000_000;
  const publishedHash = "1".repeat(64);
  const reservedHash = "2".repeat(64);

  // 1. Publish an older blob.
  equal(
    await catalog.cas(publishedHash, null, {
      hash: publishedHash,
      revision: 1,
      size: 10,
      type: "image/jpeg",
      uploaded: clock,
      owners: [OWNER],
      status: "active",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    }),
    true,
  );

  // 2. Reserve a newer upload (seeds recent/ while gated).
  const gate = "upload:00000000-0000-4000-8000-000000000099";
  const publication = { gate };
  equal(
    await catalog.cas(
      reservedHash,
      null,
      {
        hash: reservedHash,
        revision: 1,
        size: 10,
        type: "image/jpeg",
        uploaded: clock + 10,
        owners: [OWNER],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate,
        cleanupPending: false,
      },
      { publication },
    ),
    true,
  );

  const adminToken = "synthetic-recent-token";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock + 10,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 0, remaining: false }),
    },
  });

  // Pending reservation must not hide the older published blob from recent(1) or /admin/api/recent?limit=1.
  equal((await catalog.recent(1)).map((r) => r.hash), [publishedHash]);
  const pendingResp = await app(
    new Request("https://media.invalid/admin/api/recent?limit=1", {
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(pendingResp.status, 200);
  equal(
    ((await pendingResp.json()) as { blobs: { hash: string }[] }).blobs.map((b) => b.hash),
    [publishedHash],
  );

  // Withdraw the reservation; recent(1) and /admin/api/recent?limit=1 must still return the published blob.
  equal(
    await catalog.cas(
      reservedHash,
      1,
      {
        hash: reservedHash,
        revision: 2,
        size: 10,
        type: "image/jpeg",
        uploaded: clock + 10,
        owners: [OWNER],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: `withdrawn:${gate}`,
        cleanupPending: false,
      },
      { publication },
    ),
    true,
  );
  equal((await catalog.recent(1)).map((r) => r.hash), [publishedHash]);
  const withdrawnResp = await app(
    new Request("https://media.invalid/admin/api/recent?limit=1", {
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  equal(withdrawnResp.status, 200);
  equal(
    ((await withdrawnResp.json()) as { blobs: { hash: string }[] }).blobs.map((b) => b.hash),
    [publishedHash],
  );
});

Deno.test("B2 global drain shares max budget across due jobs and finalizations and rolls past failing markers", async () => {
  const { fetcher: rawFetcher, objects } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const failingOwner = "a".repeat(64);
  const healthyOwner = "b".repeat(64);
  let blockFailingOwner = true;
  const fetcher: typeof fetch = (input, init) => {
    const req = input instanceof Request ? input : new Request(input, init);
    const url = new URL(req.url);
    if (
      blockFailingOwner &&
      req.method === "DELETE" &&
      url.pathname.includes(`/purge_cleanup/${failingOwner}/`)
    ) {
      return Promise.resolve(new Response("transient delete failure", { status: 503 }));
    }
    return rawFetcher(input, init);
  };
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );
  const clock = 1_700_000_000;
  const seedMarker = async (key: string) => {
    const res = await rawFetcher(
      new Request(`https://s3.us-west-004.backblazeb2.com/kv-bucket/${key}`, {
        method: "PUT",
        body: "",
      }),
    );
    equal(res.status, 200);
  };
  // Seed 5 persistently failing finalization markers sorting ahead of 1 healthy marker.
  for (let i = 1; i <= 5; i++) {
    await seedMarker(`purge_cleanup/${failingOwner}/${String(i).padStart(18, "0")}`);
  }
  await seedMarker(`purge_cleanup/${healthyOwner}/${"6".padStart(18, "0")}`);

  // Pass 1 with limit=5 attempts the 5 failing markers and advances the rolling cursor.
  const first = await catalog.drainPurgeFinalizations(5);
  equal(first.completed, 0);
  equal(first.errors, 5);
  equal(first.attempted, 5);
  equal(first.pending >= 5, true);
  equal(objects.has(`purge_cleanup/${healthyOwner}/${"6".padStart(18, "0")}`), true);

  // Pass 2 reaches and completes the 6th healthy marker while the 5 failing markers stay active.
  const second = await catalog.drainPurgeFinalizations(5);
  equal(second.completed, 1);
  equal(second.errors, 0);
  equal(second.attempted, 1);
  equal(objects.has(`purge_cleanup/${healthyOwner}/${"6".padStart(18, "0")}`), false);

  // Pass 3: even if account-specific vanish finishes failingOwner while
  // purge_scan/purge_cleanup/cursor.json still points at failingOwner, terminal
  // vanish clears the global cursor so no current pubkey reference survives.
  blockFailingOwner = false;
  await seedMarker(`purge_cleanup/${failingOwner}/${"1".padStart(18, "0")}`);
  await seedMarker(`purge_cleanup/${healthyOwner}/${"6".padStart(18, "0")}`);
  // Advance global cursor onto failingOwner again.
  await catalog.drainPurgeFinalizations(1);
  const vanishApp = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken: "synthetic-global-cursor-vanish-token" },
    now: () => clock,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 0, remaining: false }),
    },
    purger: { purgeHash: () => Promise.resolve() },
  });
  const vanishFailing = await vanishApp(
    new Request("https://media.invalid/admin/api/vanish", {
      method: "POST",
      headers: { authorization: "Bearer synthetic-global-cursor-vanish-token" },
      body: JSON.stringify({ pubkey: failingOwner, reason: "gdpr" }),
    }),
  );
  equal(vanishFailing.status, 200);
  equal((await vanishFailing.json()).vanished, true);
  // Global cursor must not retain failingOwner's pubkey after terminal 200.
  const globalCursorBody = objects.get("purge_scan/purge_cleanup/cursor.json");
  equal(globalCursorBody?.includes(failingOwner) ?? false, false);
  // Clear the remaining healthy marker before mixed-queue tests.
  await catalog.drainPurgeFinalizations(10);
  equal(Array.from(objects.keys()).some((k) => k.startsWith("purge_cleanup/")), false);

  // Mixed-queue shared max=1 budget across FRESH cold handler instances:
  // 1 due job + 1 residual finalization must never exceed max=1 and must still
  // give finalization a turn even when a fresh createApp handles each request.
  const dueHash = "9".repeat(64);
  await catalog.enqueuePurge(dueHash, "moderation_purge", false, clock);
  await seedMarker(`purge_cleanup/${healthyOwner}/${"7".padStart(18, "0")}`);
  const adminToken = "synthetic-shared-budget-token";
  const purgedHashes: string[] = [];
  const makeFreshDrainApp = () =>
    createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken },
      now: () => clock,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 0, remaining: false }),
      },
      purger: {
        purgeHash: (h) => {
          purgedHashes.push(h);
          return Promise.resolve();
        },
      },
    });
  const drainOneCold = () =>
    makeFreshDrainApp()(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain?max=1", {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
      }),
    );
  const r1 = await drainOneCold();
  equal(r1.status, 200);
  const b1 = await r1.json();
  equal(b1.result, 1);
  equal(b1.errors, 0);

  // Even when a fresh handler runs and a new due job arrives continuously,
  // durable cross-instance turn priority gives finalization its turn under max=1.
  const dueHash2 = "8".repeat(64);
  await catalog.enqueuePurge(dueHash2, "moderation_purge", false, clock);
  const r2 = await drainOneCold();
  equal(r2.status, 200);
  const b2 = await r2.json();
  equal(b2.result, 1);
  equal(b2.errors, 0);
  equal(objects.has(`purge_cleanup/${healthyOwner}/${"7".padStart(18, "0")}`), false);

  // Concurrent dispatch on max=2: pausing residual finalization must NOT delay
  // CDN invalidation for an available due job slot.
  await seedMarker(`purge_cleanup/${healthyOwner}/${"8".padStart(18, "0")}`);
  let releaseFinalization!: () => void;
  const finalizationGate = new Promise<void>((resolve) => {
    releaseFinalization = resolve;
  });
  let finalizationStarted!: () => void;
  const finalizationStartedPromise = new Promise<void>((resolve) => {
    finalizationStarted = resolve;
  });
  const origDrainFin = catalog.drainPurgeFinalizations.bind(catalog);
  catalog.drainPurgeFinalizations = async (limit, excludeIds) => {
    finalizationStarted();
    await finalizationGate;
    return await origDrainFin(limit, excludeIds);
  };
  purgedHashes.length = 0;
  const max2Promise = makeFreshDrainApp()(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain?max=2", {
      method: "POST",
      headers: { authorization: `Bearer ${adminToken}` },
    }),
  );
  await finalizationStartedPromise;
  // Wait briefly for the due job's CDN purge to execute while finalization is still paused.
  for (let i = 0; i < 20 && !purgedHashes.includes(dueHash2); i++) {
    await new Promise((r) => setTimeout(r, 5));
  }
  equal(purgedHashes.includes(dueHash2), true);
  releaseFinalization();
  const max2Res = await max2Promise;
  equal(max2Res.status, 200);
  equal(await max2Res.json(), { result: 2, pending: 0, errors: 0, unknown: 0 });
  catalog.drainPurgeFinalizations = origDrainFin;
});

Deno.test("B2 recent listing respects edge fetch budget across pending reservations and cleans withdrawn recent keys", async () => {
  const { fetcher: rawFetcher } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  let fetches = 0;
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    (input, init) => {
      fetches++;
      return rawFetcher(input, init);
    },
  );
  const clock = 1_700_000_000;

  // 1. 20 older published blobs + 21 newer pending reservations -> recent(20) stays <= 45 fetches.
  const published: string[] = [];
  for (let i = 0; i < 20; i++) {
    const h = `1${i.toString(16).padStart(63, "0")}`;
    published.push(h);
    equal(
      await catalog.cas(h, null, {
        hash: h,
        revision: 1,
        size: 10,
        type: "image/jpeg",
        uploaded: clock + i,
        owners: [OWNER],
        status: "active",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
      true,
    );
  }
  const pendingPubs: {
    hash: string;
    gate: string;
    publication: { gate: string };
    uploaded: number;
  }[] = [];
  for (let i = 0; i < 21; i++) {
    const h = `2${i.toString(16).padStart(63, "0")}`;
    const gate = `upload:00000000-0000-4000-8000-${i.toString(16).padStart(12, "0")}`;
    const publication = { gate };
    const uploaded = clock + 100 + i;
    pendingPubs.push({ hash: h, gate, publication, uploaded });
    equal(
      await catalog.cas(
        h,
        null,
        {
          hash: h,
          revision: 1,
          size: 10,
          type: "image/jpeg",
          uploaded,
          owners: [OWNER],
          status: "pending",
          ageRestricted: false,
          held: false,
          gate,
          cleanupPending: false,
        },
        { publication },
      ),
      true,
    );
  }

  fetches = 0;
  const page20 = await catalog.recent(20);
  equal(page20.length, 20);
  equal(fetches <= 45, true);

  // 2. Withdrawing those reservations removes their recent/ entries so recent(20) takes 21 fetches.
  for (const p of pendingPubs) {
    equal(
      await catalog.cas(
        p.hash,
        1,
        {
          hash: p.hash,
          revision: 2,
          size: 10,
          type: "image/jpeg",
          uploaded: p.uploaded,
          owners: [OWNER],
          status: "pending",
          ageRestricted: false,
          held: false,
          gate: `withdrawn:${p.gate}`,
          cleanupPending: false,
        },
        { publication: p.publication },
      ),
      true,
    );
  }
  fetches = 0;
  equal((await catalog.recent(20)).length, 20);
  equal(fetches, 21);

  // 3. Even with 200 newer STILL-PENDING reservations ahead of published rows,
  //    GET /admin/api/recent?limit=1 stays <= 45 fetches per call and reaches published via next_cursor.
  for (let i = 0; i < 200; i++) {
    const h = `3${i.toString(16).padStart(63, "0")}`;
    const gate = `upload:00000000-0000-4000-9000-${i.toString(16).padStart(12, "0")}`;
    equal(
      await catalog.cas(
        h,
        null,
        {
          hash: h,
          revision: 1,
          size: 10,
          type: "image/jpeg",
          uploaded: clock + 500 + i,
          owners: [OWNER],
          status: "pending",
          ageRestricted: false,
          held: false,
          gate,
          cleanupPending: false,
        },
        { publication: { gate } },
      ),
      true,
    );
  }

  const adminToken = "synthetic-recent-cursor-token";
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken },
    now: () => clock + 1000,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: () => Promise.resolve({ deleted: 0, remaining: false }),
    },
  });

  let cursor: string | null = null;
  let foundHash: string | null = null;
  for (let step = 0; step < 10; step++) {
    fetches = 0;
    const qs = cursor ? `?limit=1&cursor=${encodeURIComponent(cursor)}` : "?limit=1";
    const res = await app(
      new Request(`https://media.invalid/admin/api/recent${qs}`, {
        headers: { authorization: `Bearer ${adminToken}` },
      }),
    );
    equal(res.status, 200);
    equal(fetches <= 45, true);
    const body = await res.json() as { blobs: { hash: string }[]; next_cursor?: string };
    if (body.blobs.length > 0) {
      foundHash = body.blobs[0].hash;
      break;
    }
    cursor = body.next_cursor ?? null;
    equal(cursor !== null, true);
  }
  equal(foundHash, published[published.length - 1]);

  // 4. Noncanonical keys under recent/ (including >512-byte keys up to S3's 1024-byte limit)
  // right at a 100-key page boundary must emit resumable next_cursor values that round-trip cleanly.
  for (let i = 0; i < 43; i++) {
    const missingHash = `7${i.toString(16).padStart(63, "0")}`;
    const put = await rawFetcher(
      new Request(
        `https://s3.us-west-004.backblazeb2.com/kv-bucket/recent/0000000000_${missingHash}`,
        { method: "PUT", body: "" },
      ),
    );
    equal(put.status, 200);
  }
  const longPad = "x".repeat(520);
  for (let i = 0; i < 57; i++) {
    const put = await rawFetcher(
      new Request(
        `https://s3.us-west-004.backblazeb2.com/kv-bucket/recent/0000000001_${longPad}-${
          String(i).padStart(3, "0")
        }`,
        { method: "PUT", body: "" },
      ),
    );
    equal(put.status, 200);
  }
  cursor = null;
  let sawLongCursor = false;
  let reachedPublishedAfterNoncanonical = false;
  for (let step = 0; step < 12; step++) {
    fetches = 0;
    const qs = cursor ? `?limit=1&cursor=${encodeURIComponent(cursor)}` : "?limit=1";
    const res = await app(
      new Request(`https://media.invalid/admin/api/recent${qs}`, {
        headers: { authorization: `Bearer ${adminToken}` },
      }),
    );
    equal(res.status, 200);
    equal(fetches <= 45, true);
    const body = await res.json() as { blobs: { hash: string }[]; next_cursor?: string };
    if (body.blobs.length > 0) {
      equal(body.blobs[0].hash, published[published.length - 1]);
      reachedPublishedAfterNoncanonical = true;
      break;
    }
    cursor = body.next_cursor ?? null;
    equal(cursor !== null, true);
    if (cursor && cursor.length > 512) sawLongCursor = true;
  }
  equal(sawLongCursor, true);
  equal(reachedPublishedAfterNoncanonical, true);
});

Deno.test("B2 mixed drain immediately assigns unused finalization slots, avoids duplicate attempts, bounds active concurrency and storage fan-out, and surfaces max=1 turn failures", async () => {
  // 1. Default max=5 with finalization-capable B2Catalog and empty finalization queue:
  // all 5 CDN purges complete immediately while B2 erasures for hashes 0..3 are paused.
  {
    const { fetcher } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const catalog = new B2Catalog(
      {
        bucket: "kv-bucket",
        region: "us-west-004",
        id: "synthetic",
        key: "synthetic",
      },
      fetcher,
    );
    const now = 1800000000;
    const hashes = Array.from({ length: 5 }, (_, i) => `1${i.toString(16).padStart(63, "0")}`);
    for (let i = 0; i < hashes.length; i++) {
      equal(
        await catalog.cas(
          hashes[i],
          null,
          {
            hash: hashes[i],
            revision: 1,
            size: 10,
            type: "video/mp4",
            uploaded: now + i,
            owners: [],
            status: "deleted",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: true,
            deletedAt: now,
          },
          { purge: { reason: "moderation_delete", deleteB2: true, createdAt: now } },
        ),
        true,
      );
    }
    const blocked = new Set(hashes.slice(0, 4));
    const releaseB2 = Promise.withResolvers<void>();
    const allFivePurged = Promise.withResolvers<void>();
    const purged: string[] = [];
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken: "tok" },
      now: () => now + 10,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: async (p) => {
          if (blocked.has(p)) await releaseB2.promise;
          return { deleted: 1, remaining: false };
        },
      },
      purger: {
        purgeHash: (h) => {
          purged.push(h);
          if (purged.length === 5) allFivePurged.resolve();
          return Promise.resolve();
        },
      },
    });
    const pending = app(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain", {
        method: "POST",
        headers: { authorization: "Bearer tok" },
      }),
    );
    let watchdog: ReturnType<typeof setTimeout> | undefined;
    let timedOut: boolean;
    try {
      timedOut = await Promise.race([
        allFivePurged.promise.then(() => false),
        new Promise<boolean>((r) => {
          watchdog = setTimeout(() => r(true), 2000);
        }),
      ]);
    } finally {
      if (watchdog !== undefined) clearTimeout(watchdog);
    }
    equal(timedOut, false);
    equal(purged.length, 5);
    releaseB2.resolve();
    const res = await pending;
    equal(res.status, 200);
    equal(await res.json(), { result: 5, pending: 0, errors: 0, unknown: 0 });
  }

  // 2. max=2 with one deferred job and advancing clock must never attempt that job twice.
  {
    const { fetcher } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const catalog = new B2Catalog(
      {
        bucket: "kv-bucket",
        region: "us-west-004",
        id: "synthetic",
        key: "synthetic",
      },
      fetcher,
    );
    let clock = 1800001000;
    const h = "2".repeat(64);
    equal(
      await catalog.cas(
        h,
        null,
        {
          hash: h,
          revision: 1,
          size: 10,
          type: "video/mp4",
          uploaded: clock,
          owners: [],
          status: "deleted",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: true,
          deletedAt: clock,
        },
        { purge: { reason: "moderation_delete", deleteB2: true, createdAt: clock } },
      ),
      true,
    );
    let deleteCalls = 0;
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken: "tok" },
      now: () => clock,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => {
          deleteCalls++;
          clock += 6;
          return Promise.resolve({ deleted: 1, remaining: deleteCalls === 1 });
        },
      },
      purger: { purgeHash: () => Promise.resolve() },
    });
    const res = await app(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain?max=2", {
        method: "POST",
        headers: { authorization: "Bearer tok" },
      }),
    );
    equal(res.status, 200);
    equal(await res.json(), { result: 0, pending: 1, errors: 0, unknown: 0 });
    equal(deleteCalls, 1);
  }

  // 3. Mixed max=6 enforces <= 4 active items across B2 + CDN + finalizations, and
  // solo 4-marker B2Catalog.drainPurgeFinalizations enforces <= 4 simultaneous storage fetches.
  {
    const { fetcher: rawFetcher } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    let inflightStorage = 0;
    let peakStorage = 0;
    const trackingFetcher: typeof fetch = async (input, init) => {
      inflightStorage++;
      if (inflightStorage > peakStorage) peakStorage = inflightStorage;
      try {
        await new Promise((r) => setTimeout(r, 2));
        return await rawFetcher(input, init);
      } finally {
        inflightStorage--;
      }
    };
    const catalog = new B2Catalog(
      {
        bucket: "kv-bucket",
        region: "us-west-004",
        id: "synthetic",
        key: "synthetic",
      },
      trackingFetcher,
    );
    const owner = "a".repeat(64);
    for (let i = 1; i <= 4; i++) {
      const id = String(i).padStart(18, "0");
      equal(
        (await rawFetcher(
          new Request(
            `https://s3.us-west-004.backblazeb2.com/kv-bucket/purge_cleanup/${owner}/${id}`,
            { method: "PUT", body: "" },
          ),
        )).status,
        200,
      );
    }
    peakStorage = 0;
    const solo = await catalog.drainPurgeFinalizations(4);
    equal(solo.completed, 4);
    equal(peakStorage <= 4, true);

    // Mixed max=6 active item bound check (2 paused B2 + 2 paused CDN + 2 paused finalizations).
    const now = 1800002000;
    const hashes = Array.from({ length: 4 }, (_, i) => `3${i.toString(16).padStart(63, "0")}`);
    for (let i = 0; i < hashes.length; i++) {
      equal(
        await catalog.cas(
          hashes[i],
          null,
          {
            hash: hashes[i],
            revision: 1,
            size: 10,
            type: "video/mp4",
            uploaded: now + i,
            owners: [],
            status: "deleted",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: true,
            deletedAt: now,
          },
          { purge: { reason: "moderation_delete", deleteB2: true, createdAt: now } },
        ),
        true,
      );
    }
    let activeItems = 0;
    let peakActiveItems = 0;
    const enter = () => {
      activeItems++;
      if (activeItems > peakActiveItems) peakActiveItems = activeItems;
    };
    const leave = () => {
      activeItems--;
    };
    const origDrainFin = catalog.drainPurgeFinalizations.bind(catalog);
    catalog.drainPurgeFinalizations = async (limit, _excludeIds, maxConcurrency) => {
      equal(maxConcurrency, 1);
      const count = Math.min(limit, 2);
      for (let i = 0; i < count; i++) {
        enter();
        await new Promise((r) => setTimeout(r, 15));
        leave();
      }
      return { completed: count, pending: 0, errors: 0, attempted: count };
    };
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken: "tok" },
      now: () => now + 10,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: async () => {
          enter();
          await new Promise((r) => setTimeout(r, 15));
          leave();
          return { deleted: 1, remaining: false };
        },
      },
      purger: {
        purgeHash: async () => {
          enter();
          await new Promise((r) => setTimeout(r, 15));
          leave();
        },
      },
    });
    const res = await app(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain?max=6", {
        method: "POST",
        headers: { authorization: "Bearer tok" },
      }),
    );
    equal(res.status, 200);
    equal(await res.json(), { result: 6, pending: 0, errors: 0, unknown: 0 });
    equal(peakActiveItems <= 4, true);
    catalog.drainPurgeFinalizations = origDrainFin;
  }

  // 4. max=1 surfaces HTTP 503 when purge_scan/drain_turn.txt PUT fails instead of
  // silently succeeding and starving finalizations across cold instances.
  {
    const { fetcher: rawFetcher } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const failingTurnFetcher: typeof fetch = (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      if (req.method === "PUT" && req.url.includes("purge_scan/drain_turn.txt")) {
        return Promise.resolve(new Response("Service Unavailable", { status: 503 }));
      }
      return rawFetcher(input, init);
    };
    const catalog = new B2Catalog(
      {
        bucket: "kv-bucket",
        region: "us-west-004",
        id: "synthetic",
        key: "synthetic",
      },
      failingTurnFetcher,
    );
    const app = createApp({
      origin: "https://media.invalid",
      catalog,
      writesEnabled: true,
      secrets: { adminToken: "tok" },
      now: () => 1800003000,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 0, remaining: false }),
      },
      purger: { purgeHash: () => Promise.resolve() },
    });
    const res = await app(
      new Request("https://media.invalid/admin/api/b2-cdn-purge/drain?max=1", {
        method: "POST",
        headers: { authorization: "Bearer tok" },
      }),
    );
    equal(res.status, 503);
    equal(await res.json(), { result: 0, pending: 0, errors: 1, unknown: 0 });
  }
});

Deno.test("B2 mixed drain advances past persistently failing due job and finalization to reach deferred overflow due job", async () => {
  const { fetcher: rawFetcher } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const failingFinOwner = "f".repeat(64);
  const failingFinId = "99".padStart(18, "0");
  // Block deletion of the residual finalization marker so it always consumes the finalization slot.
  const fetcher: typeof fetch = (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    if (
      req.method === "DELETE" &&
      req.url.includes(`purge_cleanup/${failingFinOwner}/${failingFinId}`)
    ) {
      return Promise.resolve(new Response("Service Unavailable", { status: 503 }));
    }
    return rawFetcher(input, init);
  };
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );
  // Seed one persistently failing residual finalization marker.
  equal(
    (await rawFetcher(
      new Request(
        `https://s3.us-west-004.backblazeb2.com/kv-bucket/purge_cleanup/${failingFinOwner}/${failingFinId}`,
        { method: "PUT", body: "" },
      ),
    )).status,
    200,
  );
  let clock = 1800004000;
  const h1 = "a".repeat(64);
  const h2 = "b".repeat(64);
  for (const [idx, h] of [h1, h2].entries()) {
    if (idx > 0) await new Promise((r) => setTimeout(r, 2));
    equal(
      await catalog.cas(
        h,
        null,
        {
          hash: h,
          revision: 1,
          size: 10,
          type: "video/mp4",
          uploaded: clock + idx,
          owners: [],
          status: "deleted",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: true,
          deletedAt: clock,
        },
        { purge: { reason: "moderation_delete", deleteB2: true, createdAt: clock } },
      ),
      true,
    );
  }
  const purged: string[] = [];
  const erased: string[] = [];
  const app = createApp({
    origin: "https://media.invalid",
    catalog,
    writesEnabled: true,
    secrets: { adminToken: "tok" },
    now: () => clock,
    blobs: {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
      write: () => Promise.resolve(),
      deletePrefix: (p) => {
        if (p === h1) return Promise.reject(new Error("persistent B2 failure for job 1"));
        erased.push(p);
        return Promise.resolve({ deleted: 1, remaining: false });
      },
    },
    purger: {
      purgeHash: (h) => {
        purged.push(h);
        if (h === h1) return Promise.reject(new Error("persistent CDN failure for job 1"));
        return Promise.resolve();
      },
    },
  });

  // Drain 1 at max=2: job 1 fails, residual finalization consumes slot 2 and fails,
  // job 2 sits in dueOverflow -> scan checkpoints right after job 1.
  const r1 = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain?max=2", {
      method: "POST",
      headers: { authorization: "Bearer tok" },
    }),
  );
  equal(r1.status, 200);
  equal(purged, [h1]);
  equal(erased, []);

  // Drain 2 301s later (job 1 is due again, finalization still fails):
  // must advance past job 1 and complete healthy job 2!
  clock += 301;
  const r2 = await app(
    new Request("https://media.invalid/admin/api/b2-cdn-purge/drain?max=2", {
      method: "POST",
      headers: { authorization: "Bearer tok" },
    }),
  );
  equal(r2.status, 200);
  const b2 = await r2.json();
  equal(b2.result, 1);
  equal(purged.includes(h2), true);
  equal(erased, [h2]);
  equal((await catalog.get(h2))?.cleanupPending, false);
});

Deno.test("B2 recentPage and owner list compare pagination progress using S3 UTF-8 byte order across U+E000/U+10000 boundary", async () => {
  const { fetcher, objects } = createFakeS3Fetcher("kv-bucket", { versioned: true });
  const catalog = new B2Catalog(
    {
      bucket: "kv-bucket",
      region: "us-west-004",
      id: "synthetic",
      key: "synthetic",
    },
    fetcher,
  );
  const owner = "c".repeat(64);
  const pubHash = "d".repeat(64);
  const uploaded = 1700000500;
  equal(
    await catalog.cas(pubHash, null, {
      hash: pubHash,
      revision: 1,
      size: 16,
      type: "video/mp4",
      uploaded,
      owners: [owner],
      status: "active",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    }),
    true,
  );

  // 1. recentPage across >512-byte cursor ending in U+E000 -> truncated 100-key page
  // ending in U+10000 (which sorts AFTER U+E000 in UTF-8 bytes, BEFORE U+E000 in JS UTF-16)
  // followed by a published canonical record sorting after U+10000.
  const longPrefix = "recent/" + "0".repeat(520);
  const startCursor = `${longPrefix}\uE000`;
  for (let i = 0; i < 100; i++) {
    objects.set(`${longPrefix}\u{10000}-${String(i).padStart(3, "0")}`, "");
  }
  const page1 = await catalog.recentPage(1, startCursor);
  equal(page1.items.map((r) => r.hash), [pubHash]);

  // 2. Owner list across U+E000 -> U+10000 boundary on truncated pages.
  const ownerPrefix = `owners/${owner}/`;
  objects.set(`${ownerPrefix}0000000000_\uE000`, "");
  objects.set(`${ownerPrefix}0000000000_\u{10000}`, "");
  const allOwnedPage1 = await catalog.list(
    owner,
    1,
    `b2:${encodeURIComponent("0000000000_\uE000")}`,
    { includeAllOwned: true },
  );
  equal(allOwnedPage1.nextCursor !== null, true);
  const allOwnedPage2 = await catalog.list(owner, 1, allOwnedPage1.nextCursor, {
    includeAllOwned: true,
  });
  equal(allOwnedPage2.items.map((r) => r.hash), [pubHash]);
});

Deno.test("B2 pagination retires prefix-sharing delete markers on 1-entry pages, round-trips exact owner-prefix version cursors, and preserves U+FEFF in public cursors", async () => {
  // 1. Exact-key purgeObjectVersions with 1-entry version pages and sibling key sharing prefix
  // (`legacy` latest delete marker + `legacy2` data version): retires `legacy` cleanly.
  {
    const { fetcher: rawFetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const owner = "a".repeat(64);
    const key1 = `owners/${owner}/legacy`;
    const key2 = `owners/${owner}/legacy2`;
    versions.set(key1, [{ versionId: "v-dm-1", deleteMarker: true }]);
    versions.set(key2, [{ versionId: "v-data-2", body: "", deleteMarker: false }]);
    const oneEntryFetcher: typeof fetch = (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const url = new URL(req.url);
      if (req.method === "GET" && url.searchParams.has("versions")) {
        url.searchParams.set("max-keys", "1");
        return rawFetcher(new Request(url.toString(), req));
      }
      return rawFetcher(input, init);
    };
    const catalog = new B2Catalog(
      {
        bucket: "kv-bucket",
        region: "us-west-004",
        id: "synthetic",
        key: "synthetic",
      },
      oneEntryFetcher,
    );
    const cleaned = await catalog.drainOwnerIndexCleanup(owner, 1);
    equal(cleaned.pendingMalformedKeys, []);
    equal(versions.has(key1), false);
    // Sibling key2 still gets cleaned on the next pass (or same pass if listed); ensure key1 is gone.
    const cleaned2 = await catalog.drainOwnerIndexCleanup(owner, 10);
    equal(cleaned2.pendingMalformedKeys, []);
    equal(versions.has(key2), false);
  }

  // 2. drainOwnerIndexCleanup with truncated page ending on exact owner prefix `owners/<owner>/`:
  // emits `v:|<version-id>` and accepts it back without throwing `invalid cursor`.
  {
    const { fetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const owner = "b".repeat(64);
    const exactPrefixKey = `owners/${owner}/`;
    const laterKey = `owners/${owner}/later`;
    // 10 hidden versions at the exact owner prefix + 1 later key, paginated with limit=2.
    versions.set(
      exactPrefixKey,
      Array.from({ length: 10 }, (_, i) => ({
        versionId: `v-${String(i).padStart(2, "0")}`,
        deleteMarker: true,
      })),
    );
    versions.set(laterKey, [{ versionId: "v-later", body: "", deleteMarker: false }]);
    const catalog = new B2Catalog(
      {
        bucket: "kv-bucket",
        region: "us-west-004",
        id: "synthetic",
        key: "synthetic",
      },
      fetcher,
    );
    const p1 = await catalog.drainOwnerIndexCleanup(owner, 2);
    equal(p1.pendingMalformedKeys, []);
    equal(p1.nextVersionCursor !== null && p1.nextVersionCursor.startsWith("v:|"), true);
    // Passing the exact returned continuation back must succeed (not throw `invalid cursor`).
    const p2 = await catalog.drainOwnerIndexCleanup(owner, 10, p1.nextVersionCursor);
    equal(p2.pendingMalformedKeys, []);
    equal(p2.nextVersionCursor, null);
    equal(versions.has(exactPrefixKey), false);
    equal(versions.has(laterKey), false);
  }

  // 3. Public owner listing preserves leading U+FEFF in encrypted `p1:` cursors and terminates.
  {
    const { fetcher, objects } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const owner = "c".repeat(64);
    objects.set(`owners/${owner}/\uFEFFa`, "");
    objects.set(`owners/${owner}/\uFEFFb`, "");
    const catalog = new B2Catalog(
      {
        bucket: "kv-bucket",
        region: "us-west-004",
        id: "synthetic",
        key: "synthetic",
      },
      fetcher,
    );
    const page1 = await catalog.list(owner, 1);
    equal(page1.items, []);
    equal(page1.nextCursor !== null && page1.nextCursor.startsWith("p1:"), true);
    const page2 = await catalog.list(owner, 1, page1.nextCursor);
    equal(page2.items, []);
    equal(page2.nextCursor, null);
  }
});

Deno.test("B2 subtitle cleanup and global finalization handle Backblaze XML grouping of DeleteMarker before Version", async () => {
  // 1. Subtitle cleanup: mixed XML where <DeleteMarker> for later key `z.json` precedes
  // <Version> for earlier key `a.json` on BOTH initial and continuation truncated pages
  // must preserve the boundary key's covering delete marker until its older version is gone.
  {
    const { fetcher: rawFetcher } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const hash = "e".repeat(64);
    const byHashPrefix = `subtitles/by-hash/${hash}/`;
    const deleted: string[] = [];
    let phase = 0;
    const mixedXmlFetcher: typeof fetch = (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const url = new URL(req.url);
      if (req.method === "GET" && url.searchParams.has("versions")) {
        const prefix = url.searchParams.get("prefix") ?? "";
        const keyMarker = url.searchParams.get("key-marker") ?? "";
        if (prefix === byHashPrefix && phase === 0) {
          // Initial truncated page: DeleteMarker for later key `z.json` emitted BEFORE Version for `a.json`.
          // NextKeyMarker is `z.json`, proving `z.json` may still have older versions on the next page.
          return Promise.resolve(
            new Response(
              `<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult>` +
                `<IsTruncated>true</IsTruncated>` +
                `<NextKeyMarker>${byHashPrefix}z.json</NextKeyMarker>` +
                `<NextVersionIdMarker>dm-z</NextVersionIdMarker>` +
                `<DeleteMarker><Key>${byHashPrefix}z.json</Key><VersionId>dm-z</VersionId><IsLatest>true</IsLatest></DeleteMarker>` +
                `<Version><Key>${byHashPrefix}a.json</Key><VersionId>v-a</VersionId><IsLatest>true</IsLatest></Version>` +
                `</ListVersionsResult>`,
              { status: 200, headers: { "content-type": "application/xml" } },
            ),
          );
        }
        if (prefix === byHashPrefix && phase === 1 && !keyMarker) {
          // Initial truncated page with ONLY covering delete marker for `b.json` so we enter
          // the continuation branch.
          return Promise.resolve(
            new Response(
              `<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult>` +
                `<IsTruncated>true</IsTruncated>` +
                `<NextKeyMarker>${byHashPrefix}b.json</NextKeyMarker>` +
                `<NextVersionIdMarker>dm-b</NextVersionIdMarker>` +
                `<DeleteMarker><Key>${byHashPrefix}b.json</Key><VersionId>dm-b</VersionId><IsLatest>true</IsLatest></DeleteMarker>` +
                `</ListVersionsResult>`,
              { status: 200, headers: { "content-type": "application/xml" } },
            ),
          );
        }
        if (prefix === byHashPrefix && phase === 1 && keyMarker === `${byHashPrefix}b.json`) {
          // Continuation truncated page with Backblaze XML order: DeleteMarker for later key `z.json`
          // BEFORE Version for `b.json` (older version of `b.json`). Must delete `v-b` and preserve
          // BOTH `dm-b` and `dm-z`!
          return Promise.resolve(
            new Response(
              `<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult>` +
                `<IsTruncated>true</IsTruncated>` +
                `<NextKeyMarker>${byHashPrefix}z.json</NextKeyMarker>` +
                `<NextVersionIdMarker>dm-z</NextVersionIdMarker>` +
                `<DeleteMarker><Key>${byHashPrefix}z.json</Key><VersionId>dm-z</VersionId><IsLatest>true</IsLatest></DeleteMarker>` +
                `<Version><Key>${byHashPrefix}b.json</Key><VersionId>v-b</VersionId><IsLatest>false</IsLatest></Version>` +
                `</ListVersionsResult>`,
              { status: 200, headers: { "content-type": "application/xml" } },
            ),
          );
        }
      }
      if (req.method === "DELETE" && url.pathname.startsWith(`/kv-bucket/${byHashPrefix}`)) {
        deleted.push(`${url.pathname}?${url.searchParams.get("versionId") ?? ""}`);
        return Promise.resolve(new Response(null, { status: 204 }));
      }
      return rawFetcher(input, init);
    };
    const catalog = new B2Catalog(
      { bucket: "kv-bucket", region: "us-west-004", id: "synthetic", key: "synthetic" },
      mixedXmlFetcher,
    );
    const res0 = await catalog.deleteSubtitleJobs(hash);
    equal(res0.remaining, true);
    equal(deleted, [`/kv-bucket/${byHashPrefix}a.json?v-a`]);

    deleted.length = 0;
    phase = 1;
    const res1 = await catalog.deleteSubtitleJobs(hash);
    equal(res1.remaining, true);
    equal(deleted, [`/kv-bucket/${byHashPrefix}b.json?v-b`]);
  }

  // 2. Global finalization drain: Backblaze XML emitting DeleteMarker for later failing key `B`
  // BEFORE Version for earlier healthy key `A` (and vice versa) with limit=1 must select and
  // checkpoint in UTF-8 traversal order so the healthy job runs and completes while the failing
  // job continues failing.
  {
    const { fetcher: rawFetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const ownerA = "a".repeat(64);
    const ownerB = "b".repeat(64);
    const idA = "1".padStart(18, "0");
    const idB = "2".padStart(18, "0");
    const keyA = `purge_cleanup/${ownerA}/${idA}`;
    const keyB = `purge_cleanup/${ownerB}/${idB}`;
    // keyA (earlier, failing): Version; keyB (later, healthy): DeleteMarker emitted FIRST in XML!
    versions.set(keyA, [{ versionId: "v-a", body: "", deleteMarker: false }]);
    versions.set(keyB, [{ versionId: "dm-b", deleteMarker: true }]);

    const groupedXmlFetcher: typeof fetch = async (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const url = new URL(req.url);
      if (req.method === "DELETE" && url.pathname.includes(keyA)) {
        return new Response("Service Unavailable", { status: 503 });
      }
      const res = await rawFetcher(input, init);
      if (
        req.method === "GET" &&
        url.searchParams.has("versions") &&
        (url.searchParams.get("prefix") ?? "") === "purge_cleanup/"
      ) {
        // Reorder XML to put all <DeleteMarker> elements before <Version> elements (Backblaze style).
        const xml = await res.text();
        const markers = Array.from(xml.matchAll(/<DeleteMarker>[\s\S]*?<\/DeleteMarker>/g)).map((
          m,
        ) => m[0]);
        const vers = Array.from(xml.matchAll(/<Version>[\s\S]*?<\/Version>/g)).map((m) => m[0]);
        const stripped = xml
          .replace(/<DeleteMarker>[\s\S]*?<\/DeleteMarker>/g, "")
          .replace(/<Version>[\s\S]*?<\/Version>/g, "");
        const reordered = stripped.replace(
          "</ListVersionsResult>",
          `${markers.join("")}${vers.join("")}</ListVersionsResult>`,
        );
        return new Response(reordered, {
          status: res.status,
          headers: { "content-type": "application/xml" },
        });
      }
      return res;
    };
    const catalog = new B2Catalog(
      { bucket: "kv-bucket", region: "us-west-004", id: "synthetic", key: "synthetic" },
      groupedXmlFetcher,
    );

    // Drain 1 (limit=1): attempts earlier keyA (fails) and checkpoints after keyA.
    const d1 = await catalog.drainPurgeFinalizations(1);
    equal(d1.completed, 0);
    equal(d1.errors, 1);
    equal(versions.has(keyB), true);

    // Drain 2 (limit=1): advances past keyA to keyB and completes healthy keyB!
    const d2 = await catalog.drainPurgeFinalizations(1);
    equal(d2.completed, 1);
    equal(d2.errors, 0);
    equal(versions.has(keyB), false);
    equal(versions.has(keyA), true);
  }

  // 3. Same Backblaze XML grouping where the later DeleteMarker (keyB) is failing and
  // the earlier Version (keyA) is healthy: UTF-8 traversal selects and completes keyA
  // instead of looping forever on keyB.
  {
    const { fetcher: rawFetcher, versions } = createFakeS3Fetcher("kv-bucket", { versioned: true });
    const ownerA = "a".repeat(64);
    const ownerB = "b".repeat(64);
    const idA = "1".padStart(18, "0");
    const idB = "2".padStart(18, "0");
    const keyA = `purge_cleanup/${ownerA}/${idA}`;
    const keyB = `purge_cleanup/${ownerB}/${idB}`;
    versions.set(keyA, [{ versionId: "v-a", body: "", deleteMarker: false }]);
    versions.set(keyB, [{ versionId: "dm-b", deleteMarker: true }]);
    const groupedXmlFetcher: typeof fetch = async (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const url = new URL(req.url);
      if (req.method === "DELETE" && url.pathname.includes(keyB)) {
        return new Response("Service Unavailable", { status: 503 });
      }
      const res = await rawFetcher(input, init);
      if (
        req.method === "GET" &&
        url.searchParams.has("versions") &&
        (url.searchParams.get("prefix") ?? "") === "purge_cleanup/"
      ) {
        const xml = await res.text();
        const markers = Array.from(xml.matchAll(/<DeleteMarker>[\s\S]*?<\/DeleteMarker>/g)).map((
          m,
        ) => m[0]);
        const vers = Array.from(xml.matchAll(/<Version>[\s\S]*?<\/Version>/g)).map((m) => m[0]);
        const stripped = xml
          .replace(/<DeleteMarker>[\s\S]*?<\/DeleteMarker>/g, "")
          .replace(/<Version>[\s\S]*?<\/Version>/g, "");
        return new Response(
          stripped.replace(
            "</ListVersionsResult>",
            `${markers.join("")}${vers.join("")}</ListVersionsResult>`,
          ),
          { status: res.status, headers: { "content-type": "application/xml" } },
        );
      }
      return res;
    };
    const catalog = new B2Catalog(
      { bucket: "kv-bucket", region: "us-west-004", id: "synthetic", key: "synthetic" },
      groupedXmlFetcher,
    );
    const d1 = await catalog.drainPurgeFinalizations(1);
    equal(d1.completed, 1);
    equal(d1.errors, 0);
    equal(versions.has(keyA), false);
    equal(versions.has(keyB), true);
  }
});
