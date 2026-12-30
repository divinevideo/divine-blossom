// Comprehensive unit & integration tests for native Bunny Blossom route parity.

import { Buffer } from "node:buffer";
import { DatabaseSync } from "node:sqlite";
import { withTransferClock } from "./transfer_test_support.ts";
import { sqliteExecutor } from "./sql_test_support.ts";
import { finalizeEvent, generateSecretKey, getPublicKey } from "nostr-tools/pure";
import { B2Blobs, FastlyKvOverlayCatalog, SqlCatalog } from "./adapters.ts";
import { createApp, hex, withdrawSettledWrite } from "./app.ts";
import type { Blobs, CdnPurger } from "./types.ts";

function equal(a: unknown, b: unknown) {
  if (JSON.stringify(a) !== JSON.stringify(b)) {
    throw new Error(`values differ:\n  got:  ${JSON.stringify(a)}\n  want: ${JSON.stringify(b)}`);
  }
}

async function rejects(fn: () => Promise<unknown>): Promise<unknown> {
  try {
    await fn();
  } catch (err) {
    return err;
  }
  throw new Error("expected rejection");
}

class FakeBlobs implements Blobs {
  store = new Map<string, { body: Uint8Array; type: string }>();
  deletedPrefixes: string[] = [];

  read(key: string, req: Request): Promise<Response> {
    const entry = this.store.get(key);
    if (!entry) return Promise.resolve(new Response(null, { status: 404 }));
    const range = req.headers.get("range");
    if (range) {
      const m = /^bytes=(\d+)-(\d+)$/.exec(range);
      if (m) {
        const start = Number(m[1]);
        const end = Number(m[2]);
        const slice = entry.body.slice(start, end + 1);
        return Promise.resolve(
          new Response(slice, {
            status: 206,
            headers: {
              "content-type": entry.type,
              "content-length": String(slice.length),
              "content-range": `bytes ${start}-${end}/${entry.body.length}`,
              "accept-ranges": "bytes",
            },
          }),
        );
      }
    }
    return Promise.resolve(
      new Response(entry.body.slice(), {
        status: 200,
        headers: {
          "content-type": entry.type,
          "content-length": String(entry.body.length),
          "accept-ranges": "bytes",
        },
      }),
    );
  }

  write(key: string, body: Uint8Array<ArrayBuffer>, type: string): Promise<string | void> {
    this.store.set(key, { body: body.slice(), type });
    return Promise.resolve();
  }

  deletePrefix(prefix: string): Promise<{ deleted: number; remaining: boolean }> {
    this.deletedPrefixes.push(prefix);
    let deleted = 0;
    for (const k of [...this.store.keys()]) {
      if (k === prefix || k.startsWith(`${prefix}/`) || k.startsWith(`${prefix}.`)) {
        this.store.delete(k);
        deleted++;
      }
    }
    return Promise.resolve({ deleted, remaining: false });
  }
}

class FakePurger implements CdnPurger {
  purged: string[] = [];
  purgeHash(hash: string): Promise<void> {
    this.purged.push(hash);
    return Promise.resolve();
  }
}

function blossomAuth(
  sk: Uint8Array,
  action: string,
  now: number,
  hash?: string,
  omitExpiration = false,
): string {
  const tags: string[][] = [["t", action]];
  if (!omitExpiration) tags.push(["expiration", String(now + 60)]);
  if (hash) tags.push(["x", hash]);
  const ev = finalizeEvent({ kind: 24242, created_at: now, tags, content: action }, sk);
  return `Nostr ${btoa(JSON.stringify(ev))}`;
}

function nip98Auth(sk: Uint8Array, url: string, method: string, now: number): string {
  const ev = finalizeEvent(
    { kind: 27235, created_at: now, tags: [["u", url], ["method", method]], content: "" },
    sk,
  );
  return `Nostr ${btoa(JSON.stringify(ev))}`;
}

async function setup() {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const catalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  const blobs = new FakeBlobs();
  const purger = new FakePurger();
  const now = 1800000000;
  const origin = "https://media.divine.video";
  const adminToken = "synthetic-admin-token-1234567890";
  const webhookSecret = "synthetic-webhook-secret-1234567890";
  const archiveToken = "synthetic-archive-token-1234567890";
  const drainToken = "synthetic-drain-token-1234567890";

  const app = createApp({
    origin,
    catalog,
    blobs,
    purger,
    secrets: {
      adminToken,
      webhookSecret,
      transcoderWebhookSecret: webhookSecret,
      archiveImportToken: archiveToken,
      purgeDrainToken: drainToken,
    },
    cache: { publicMediaCaching: true, browserMaxAgeSecs: 300, edgeMaxAgeSecs: 86400 },
    writesEnabled: true,
    bunnyDeliveryHost: "media-bunny.divine.video",
    now: () => now,
  });

  return {
    db,
    catalog,
    blobs,
    purger,
    app,
    origin,
    now,
    adminToken,
    webhookSecret,
    archiveToken,
    drainToken,
  };
}

Deno.test("full media lifecycle: upload, transcode webhook, HLS/MP4/VTT/Range caching, age-gate, quarantine, delete & purge drain", async () => {
  const ctx = await setup();
  try {
    const ownerSk = generateSecretKey();
    const ownerPub = getPublicKey(ownerSk);
    const viewerSk = generateSecretKey();
    const payload = new TextEncoder().encode("synthetic-mp4-video-bytes-0123456789");
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", payload)));

    // Landing, version, health, BUD-06 HEAD /upload
    equal((await ctx.app(new Request(`${ctx.origin}/`))).status, 200);
    equal((await ctx.app(new Request(`${ctx.origin}/version`))).status, 200);
    equal((await ctx.app(new Request(`${ctx.origin}/health`))).status, 200);
    const headUpload = await ctx.app(new Request(`${ctx.origin}/upload`, { method: "HEAD" }));
    equal(headUpload.status, 200);
    // Without uploadServiceUrl configured, resumable-sessions is not advertised.
    equal(headUpload.headers.get("x-divine-upload-extensions"), null);

    // PUT /upload
    const up = await ctx.app(
      new Request(`${ctx.origin}/upload`, {
        method: "PUT",
        body: payload,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(ownerSk, "upload", ctx.now, hash),
        },
      }),
    );
    equal(up.status, 201);
    const desc = await up.json() as { sha256: string; url: string; uploaded: number };
    equal(desc.sha256, hash);
    equal(desc.url, `${ctx.origin}/${hash}.mp4`);
    equal(desc.uploaded, ctx.now);

    // Pending blob serves privately (never publicly cached before approval),
    // and missing video poster /{hash}.jpg returns 404 (never raw MP4 bytes).
    const pendingGet = await ctx.app(new Request(`${ctx.origin}/${hash}`));
    equal(pendingGet.status, 200);
    equal(pendingGet.headers.get("cache-control"), "private, no-store");
    equal((await ctx.app(new Request(`${ctx.origin}/${hash}.jpg`))).status, 404);

    // Transcode + transcript webhooks (including stale generation rejection)
    const tc1 = await ctx.app(
      new Request(`${ctx.origin}/admin/transcode-status`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.webhookSecret}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: hash, status: "complete", generation: 10, dim: "720x1280" }),
      }),
    );
    equal(tc1.status, 200);

    const tcStale = await ctx.app(
      new Request(`${ctx.origin}/admin/transcode-status`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.webhookSecret}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: hash, status: "failed", generation: 5 }),
      }),
    );
    equal((await tcStale.json() as { ignored: boolean }).ignored, true);

    // Seed derived HLS + 720p + VTT + audio in fake B2
    await ctx.blobs.write(
      `${hash}/hls/master.m3u8`,
      new TextEncoder().encode("#EXTM3U\n"),
      "application/vnd.apple.mpegurl",
    );
    await ctx.blobs.write(`${hash}/hls/stream_720p.mp4`, payload, "video/mp4");
    await ctx.blobs.write(`${hash}.vtt`, new TextEncoder().encode("WEBVTT\n\n"), "text/vtt");
    await ctx.blobs.write(`${hash}.audio.m4a`, new Uint8Array([1, 2, 3]), "audio/mp4");

    // Approve blob -> becomes publicly cacheable at Bunny edge
    const approve = await ctx.app(
      new Request(`${ctx.origin}/admin/api/moderate`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: hash, action: "APPROVE" }),
      }),
    );
    equal(approve.status, 200);

    const activeGet = await ctx.app(new Request(`${ctx.origin}/${hash}.mp4`));
    equal(activeGet.status, 200);
    equal(activeGet.headers.get("cache-control"), "public, max-age=300, s-maxage=86400");

    // Range 206, .hls, /720p, .vtt, .audio.m4a, /provenance, /api/bunny-playback
    const ranged = await ctx.app(
      new Request(`${ctx.origin}/${hash}`, { headers: { range: "bytes=0-3" } }),
    );
    equal(ranged.status, 206);
    equal(await ranged.text(), "synt");
    equal((await ctx.app(new Request(`${ctx.origin}/${hash}.hls`))).status, 200);
    equal((await ctx.app(new Request(`${ctx.origin}/${hash}/720p`))).status, 200);
    equal((await ctx.app(new Request(`${ctx.origin}/${hash}.vtt`))).status, 200);
    equal((await ctx.app(new Request(`${ctx.origin}/${hash}.audio.m4a`))).status, 200);
    equal((await ctx.app(new Request(`${ctx.origin}/${hash}/provenance`))).status, 200);

    const playback = await ctx.app(new Request(`${ctx.origin}/api/bunny-playback/${hash}`));
    equal(playback.status, 200);
    const pbJson = await playback.json() as { host: string; paths: string[] };
    equal(pbJson.host, "media-bunny.divine.video");
    equal(pbJson.paths.includes(`/${hash}/hls/master.m3u8`), true);

    // Subtitle jobs API requires auth (rejects anonymous with 401)
    const subAnon = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ video_sha256: hash, lang: "en" }),
      }),
    );
    equal(subAnon.status, 401);

    const subCreate = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(ownerSk, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash, lang: "en" }),
      }),
    );
    equal(subCreate.status, 202);
    const job = await subCreate.json() as { job_id: string };
    equal(
      (await ctx.app(new Request(`${ctx.origin}/v1/subtitles/jobs/${job.job_id}`))).status,
      200,
    );
    equal((await ctx.app(new Request(`${ctx.origin}/v1/subtitles/by-hash/${hash}`))).status, 200);

    // Age restriction -> 401 anonymous, 200 private with NIP-98 or legacy optional-expiry Blossom GET
    await ctx.app(
      new Request(`${ctx.origin}/admin/api/moderate`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: hash, action: "AGE_RESTRICTED" }),
      }),
    );
    equal(ctx.purger.purged.includes(hash), true);
    const anonAge = await ctx.app(new Request(`${ctx.origin}/${hash}`));
    equal(anonAge.status, 401);
    equal((await anonAge.json() as { error: string }).error, "age_restricted");

    const nip98Res = await ctx.app(
      new Request(`${ctx.origin}/${hash}`, {
        headers: { authorization: nip98Auth(viewerSk, `${ctx.origin}/${hash}`, "GET", ctx.now) },
      }),
    );
    equal(nip98Res.status, 200);
    equal(nip98Res.headers.get("cache-control"), "private, no-store");

    const legacyBlossomRes = await ctx.app(
      new Request(`${ctx.origin}/${hash}`, {
        headers: { authorization: blossomAuth(viewerSk, "get", ctx.now, hash, true) },
      }),
    );
    equal(legacyBlossomRes.status, 200);

    // Quarantine hold blocks even authenticated viewers (404), but admin bypass still works
    const holdRes = await ctx.app(
      new Request(`${ctx.origin}/admin/api/quarantine`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: hash, hold_id: "review-1", version: 1, action: "hold" }),
      }),
    );
    equal(holdRes.status, 200);
    const holdJson = await holdRes.json();
    equal(holdJson.quarantined, true);
    equal(holdJson.effective_status, "quarantined");
    equal(holdJson.hold_ids, ["review-1"]);
    equal(holdJson.holds, [{ hold_id: "review-1", version: 1, active: true }]);
    equal(
      (await ctx.app(
        new Request(`${ctx.origin}/${hash}`, {
          headers: { authorization: nip98Auth(viewerSk, `${ctx.origin}/${hash}`, "GET", ctx.now) },
        }),
      )).status,
      404,
    );
    equal(
      (await ctx.app(
        new Request(`${ctx.origin}/admin/api/blob/${hash}/content`, {
          headers: { authorization: `Bearer ${ctx.adminToken}` },
        }),
      )).status,
      200,
    );

    // Both unauthenticated and owner /list/<pubkey> hide quarantined blobs (parity with src/metadata.rs)
    const anonListRes = await ctx.app(new Request(`${ctx.origin}/list/${ownerPub}`));
    equal(anonListRes.status, 200);
    equal((await anonListRes.json() as unknown[]).length, 0);

    const listRes = await ctx.app(
      new Request(`${ctx.origin}/list/${ownerPub}`, {
        headers: { authorization: blossomAuth(ownerSk, "list", ctx.now) },
      }),
    );
    equal(listRes.status, 200);
    equal((await listRes.json() as unknown[]).length, 0);

    const adminList = await ctx.app(
      new Request(`${ctx.origin}/admin/api/user/${ownerPub}`, {
        headers: { authorization: `Bearer ${ctx.adminToken}` },
      }),
    );
    equal(adminList.status, 200);
    equal((await adminList.json() as { blobs: { hash: string }[] }).blobs.map((b) => b.hash), [
      hash,
    ]);

    // Owner DELETE and DELETE /vanish must refuse to delete quarantined blobs
    const delWhileQuarantined = await ctx.app(
      new Request(`${ctx.origin}/${hash}`, {
        method: "DELETE",
        headers: { authorization: blossomAuth(ownerSk, "delete", ctx.now, hash) },
      }),
    );
    equal(delWhileQuarantined.status, 403);

    const vanishWhileQuarantined = await ctx.app(
      new Request(`${ctx.origin}/vanish`, {
        method: "DELETE",
        headers: { authorization: blossomAuth(ownerSk, "vanish", ctx.now) },
      }),
    );
    equal(vanishWhileQuarantined.status, 202);
    const vanishQJson = await vanishWhileQuarantined.json() as {
      erased: number;
      skipped_held: number;
    };
    equal(vanishQJson.erased, 0);
    equal(vanishQJson.skipped_held, 1);

    // Legal hold soft delete blocks re-upload (403)
    await ctx.app(
      new Request(`${ctx.origin}/admin/api/delete`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: hash, reason: "DMCA test", legal_hold: true }),
      }),
    );
    const reup = await ctx.app(
      new Request(`${ctx.origin}/upload`, {
        method: "PUT",
        body: payload,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(ownerSk, "upload", ctx.now, hash),
        },
      }),
    );
    equal(reup.status, 403);

    // Release quarantine hold and restore, then verify GET drain is 405, then DELETE + POST drain erases B2
    const releaseRes = await ctx.app(
      new Request(`${ctx.origin}/admin/api/quarantine`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: hash, hold_id: "review-1", version: 2, action: "release" }),
      }),
    );
    equal(releaseRes.status, 200);
    const releaseJson = await releaseRes.json();
    equal(releaseJson.quarantined, false);
    equal(releaseJson.hold_ids, []);
    equal(releaseJson.holds, [{ hold_id: "review-1", version: 2, active: false }]);
    await ctx.app(
      new Request(`${ctx.origin}/admin/api/restore`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: hash, status: "active" }),
      }),
    );
    equal(
      (await ctx.app(
        new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
          method: "GET",
          headers: { authorization: `Bearer ${ctx.drainToken}` },
        }),
      )).status,
      405,
    );
    const delRes = await ctx.app(
      new Request(`${ctx.origin}/${hash}`, {
        method: "DELETE",
        headers: { authorization: blossomAuth(ownerSk, "delete", ctx.now, hash) },
      }),
    );
    equal(delRes.status, 202);
    const drain = await ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain?max=10`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.drainToken}` },
      }),
    );
    equal(drain.status, 200);
    const drainJson = await drain.json() as Record<string, number>;
    equal(Object.keys(drainJson).sort(), ["errors", "pending", "result", "unknown"]);
    equal(drainJson.result >= 1, true);
    equal(drainJson.errors, 0);
    equal(drainJson.unknown, 0);
    equal(ctx.blobs.deletedPrefixes.includes(hash), true);
    equal(ctx.blobs.store.size, 0);
    const repost = await ctx.app(
      new Request(`${ctx.origin}/upload`, {
        method: "PUT",
        body: payload,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(ownerSk, "upload", ctx.now, hash),
        },
      }),
    );
    equal(repost.status, 201);
    equal((await ctx.app(new Request(`${ctx.origin}/${hash}.mp4`))).status, 200);
  } finally {
    ctx.db.close();
  }
});

Deno.test("security hardening: mirror SSRF, report signature, drain hold-guard, and restricted list hiding", async () => {
  const ctx = await setup();
  try {
    const sk = generateSecretKey();
    const pub = getPublicKey(sk);

    // PUT /mirror rejects SSRF / non-public targets
    for (
      const badUrl of [
        "https://127.0.0.1/secret",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/internal",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://[::1]/loopback",
        "https://user:pass@example.com/a.mp4",
        "https://example.com:8443/a.mp4",
      ]
    ) {
      const res = await ctx.app(
        new Request(`${ctx.origin}/mirror`, {
          method: "PUT",
          headers: {
            authorization: blossomAuth(sk, "mirror", ctx.now),
            "content-type": "application/json",
          },
          body: JSON.stringify({ url: badUrl }),
        }),
      );
      equal(res.status, 400);
    }

    // PUT /report rejects unsigned kind 1984 events and accepts properly signed ones
    const unsignedReport = await ctx.app(
      new Request(`${ctx.origin}/report`, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: 1984, id: "fake", tags: [], content: "spam" }),
      }),
    );
    equal(unsignedReport.status, 400);

    const signedEvent = finalizeEvent(
      { kind: 1984, created_at: ctx.now, tags: [["x", "a".repeat(64), "spam"]], content: "spam" },
      sk,
    );
    const signedReport = await ctx.app(
      new Request(`${ctx.origin}/report`, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(signedEvent),
      }),
    );
    equal(signedReport.status, 200);

    // Restricted blob is hidden from unauthenticated GET /list/<pubkey>
    const h = "f".repeat(64);
    await ctx.catalog.cas(h, null, {
      revision: 1,
      hash: h,
      size: 128,
      type: "video/mp4",
      uploaded: ctx.now,
      owners: [pub],
      status: "restricted",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    });
    const anonList = await ctx.app(new Request(`${ctx.origin}/list/${pub}`));
    equal(anonList.status, 200);
    equal((await anonList.json() as unknown[]).length, 0);

    // Purge drain skips B2 deletePrefix when blob was restored to active or placed under legal hold
    await ctx.blobs.write(h, new Uint8Array([1, 2, 3]), "video/mp4");
    await ctx.catalog.enqueuePurge(h, "stale_delete", true, ctx.now);
    const drainRes = await ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.drainToken}` },
      }),
    );
    equal(drainRes.status, 200);
    const drainBody = await drainRes.json() as Record<string, number>;
    equal(Object.keys(drainBody).sort(), ["errors", "pending", "result", "unknown"]);
    equal(drainBody, { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal(ctx.blobs.deletedPrefixes.includes(h), false);
    equal(ctx.blobs.store.has(h), true);
  } finally {
    ctx.db.close();
  }
});

Deno.test("archive import and GDPR vanish work end-to-end", async () => {
  const ctx = await setup();
  try {
    const sk = generateSecretKey();
    const pub = getPublicKey(sk);
    const h = "e".repeat(64);
    const imp = await ctx.app(
      new Request(`${ctx.origin}/internal/archive/v1/register`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.archiveToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          sha256: h,
          size: 4096,
          type: "video/mp4",
          owner: pub,
          status: "active",
        }),
      }),
    );
    equal(imp.status, 200);
    const vanish = await ctx.app(
      new Request(`${ctx.origin}/vanish`, {
        method: "DELETE",
        headers: { authorization: blossomAuth(sk, "vanish", ctx.now) },
      }),
    );
    equal(vanish.status, 202);
    equal((await vanish.json() as { erased: number }).erased, 1);
    equal((await ctx.app(new Request(`${ctx.origin}/${h}`))).status, 404);
  } finally {
    ctx.db.close();
  }
});

Deno.test("both vanish routes continue across empty legacy pages", async () => {
  const ctx = await setup();
  try {
    // 1. User DELETE /vanish with explicit cursor paging across empty legacy pages.
    {
      const sk = generateSecretKey();
      const owner = getPublicKey(sk);
      const hashes = Array.from(
        { length: 31 },
        (_, i) => `b${i.toString(16).padStart(63, "0")}`,
      );
      const rows = new Map<string, string>();
      for (let index = 0; index < hashes.length; index++) {
        const hash = hashes[index];
        if (index < 20) {
          rows.set(
            `blob:${hash}`,
            JSON.stringify({ owner, status: "active", uploaded: ctx.now, size: 10 }),
          );
        } else if (index < 30) {
          // Tombstoned unowned legacy entries (no owner reference left).
          rows.set(`tombstone:${hash}`, JSON.stringify({ deleted_at: ctx.now }));
        } else {
          rows.set(
            `blob:${hash}`,
            JSON.stringify({ owner, status: "active", uploaded: ctx.now, size: 10 }),
          );
        }
      }
      rows.set(`list:${owner}`, JSON.stringify(hashes));
      const catalog = new FastlyKvOverlayCatalog(
        ctx.catalog,
        { storeId: "synthetic-store", apiToken: "synthetic", vanishImportVerified: true },
        (input) => {
          const key = decodeURIComponent(String(input).split("/keys/")[1]);
          const value = rows.get(key);
          return Promise.resolve(new Response(value ?? null, { status: value ? 200 : 404 }));
        },
      );
      for (const hash of hashes.slice(0, 20)) {
        const row = (await catalog.get(hash))!;
        equal(
          await catalog.cas(hash, 0, { ...row, revision: 1, status: "deleted", owners: [] }),
          true,
        );
      }
      const app = createApp({
        origin: ctx.origin,
        catalog,
        blobs: ctx.blobs,
        secrets: { adminToken: ctx.adminToken },
        writesEnabled: true,
        now: () => ctx.now,
      });
      const vanish = async (cursor?: string) => {
        const url = new URL("/vanish", ctx.origin);
        if (cursor) url.searchParams.set("cursor", cursor);
        const res = await app(
          new Request(url, {
            method: "DELETE",
            headers: { authorization: blossomAuth(sk, "vanish", ctx.now) },
          }),
        );
        equal(res.status, 202);
        const { erased, remaining, next_cursor } = await res.json();
        return { erased, remaining, next_cursor };
      };
      const first = await vanish();
      equal(first, { erased: 0, remaining: true, next_cursor: "kv:20" });
      const second = await vanish(first.next_cursor);
      equal(second, { erased: 0, remaining: true, next_cursor: "kv:30" });
      equal(await vanish(second.next_cursor), { erased: 1, remaining: false, next_cursor: null });
      equal((await ctx.catalog.get(hashes[30]))?.status, "deleted");
    }

    // 2. Admin POST /admin/api/vanish called WITHOUT a cursor (matching funnelcake-janitor's
    //    BlossomClient) advances past empty legacy prefix pages and converges to 200 vanished=true.
    {
      const sk = generateSecretKey();
      const owner = getPublicKey(sk);
      const hashes = Array.from(
        { length: 241 },
        (_, i) => `a${i.toString(16).padStart(63, "0")}`,
      );
      const rows = new Map<string, string>();
      for (let index = 0; index < hashes.length; index++) {
        const hash = hashes[index];
        if (index < 240) {
          rows.set(`tombstone:${hash}`, JSON.stringify({ deleted_at: ctx.now }));
        } else {
          rows.set(
            `blob:${hash}`,
            JSON.stringify({ owner, status: "active", uploaded: ctx.now, size: 10 }),
          );
        }
      }
      rows.set(`list:${owner}`, JSON.stringify(hashes));
      await ctx.blobs.write(hashes[240], new Uint8Array([1, 2, 3]), "video/mp4");
      const catalog = new FastlyKvOverlayCatalog(
        ctx.catalog,
        { storeId: "synthetic-store", apiToken: "synthetic", vanishImportVerified: true },
        (input) => {
          const key = decodeURIComponent(String(input).split("/keys/")[1]);
          const value = rows.get(key);
          return Promise.resolve(new Response(value ?? null, { status: value ? 200 : 404 }));
        },
      );
      const app = createApp({
        origin: ctx.origin,
        catalog,
        blobs: ctx.blobs,
        purger: ctx.purger,
        secrets: { adminToken: ctx.adminToken },
        writesEnabled: true,
        now: () => ctx.now,
      });
      // Repeated identical cursorless POSTs (240 empty legacy entries > 10 steps * 10 KV fetches = 100/call).
      let lastStatus = 0;
      let lastBody: Record<string, unknown> = {};
      let calls = 0;
      while (calls < 5) {
        calls++;
        const res = await app(
          new Request(`${ctx.origin}/admin/api/vanish`, {
            method: "POST",
            headers: { authorization: `Bearer ${ctx.adminToken}` },
            body: JSON.stringify({ pubkey: owner, reason: "NIP-62 vanish sweep" }),
          }),
        );
        lastStatus = res.status;
        lastBody = await res.json();
        if (lastStatus === 200) break;
        equal(lastStatus, 202);
        equal(lastBody.vanished, false);
        equal(Number(lastBody.pending) >= 1, true);
      }
      equal(calls > 1 && calls <= 4, true);
      equal(lastStatus, 200);
      equal(lastBody.vanished, true);
      equal(lastBody.fully_deleted, 1);
      equal(lastBody.unlinked, 0);
      equal(lastBody.pending, 0);
      equal(lastBody.errors, 0);
      equal(ctx.blobs.store.has(hashes[240]), false);
      equal((await ctx.catalog.get(hashes[240]))?.status, "deleted");
      equal((await ctx.catalog.get(hashes[240]))?.cleanupPending, false);
    }
  } finally {
    ctx.db.close();
  }
});

Deno.test("admin vanish enforces durable B2/CDN completion, all-owned visibility, and cross-page holds", async () => {
  const ctx = await setup();
  try {
    let failDelete = false;
    let failPurge = false;
    const purgedHashes: string[] = [];
    const blobs: typeof ctx.blobs = {
      ...ctx.blobs,
      read: ctx.blobs.read.bind(ctx.blobs),
      write: ctx.blobs.write.bind(ctx.blobs),
      deletePrefix(prefix: string) {
        if (failDelete) return Promise.reject(new Error("simulated B2 erase error"));
        return ctx.blobs.deletePrefix(prefix);
      },
    };
    const app = createApp({
      origin: ctx.origin,
      catalog: ctx.catalog,
      blobs,
      purger: {
        purgeHash(hash) {
          if (failPurge) return Promise.reject(new Error("simulated CDN purge error"));
          purgedHashes.push(hash);
          return Promise.resolve();
        },
      },
      secrets: { adminToken: ctx.adminToken, purgeDrainToken: ctx.drainToken },
      writesEnabled: true,
      now: () => ctx.now,
    });

    const postVanish = (pubkey: string, cursor?: string) => {
      const url = new URL("/admin/api/vanish", ctx.origin);
      if (cursor) url.searchParams.set("cursor", cursor);
      return app(
        new Request(url, {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey, reason: "NIP-62 vanish sweep" }),
        }),
      );
    };

    // 1. Sole-owner vanish fails closed (500, vanished=false, pending=0, errors=1) while B2 erase or CDN purge fails,
    //    stays pending on retries, and reports 200 vanished=true only after drain/erasure completes.
    const owner1 = getPublicKey(generateSecretKey());
    const h1 = "1".repeat(64);
    await blobs.write(h1, new Uint8Array([9, 8, 7]), "video/mp4");
    equal(
      await ctx.catalog.cas(h1, null, {
        revision: 1,
        hash: h1,
        size: 3,
        type: "video/mp4",
        uploaded: ctx.now,
        owners: [owner1],
        status: "active",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
      true,
    );

    failDelete = true;
    const v1Fail = await postVanish(owner1);
    equal(v1Fail.status, 500);
    const v1FailBody = await v1Fail.json();
    equal(v1FailBody.vanished, false);
    equal(v1FailBody.fully_deleted, 0);
    equal(v1FailBody.pending, 0);
    equal(v1FailBody.errors, 1);
    equal(v1FailBody.reason, "NIP-62 vanish sweep");
    equal(v1FailBody.malformed_hash_exceptions, 0);
    equal(await ctx.catalog.countPendingVanish(owner1), 1);
    equal(ctx.blobs.store.has(h1), true);

    // Neither an admin update nor a late archive registration can revive
    // a detached last-owner row while its erasure is still in progress.
    for (
      const [path, token, payload] of [
        ["/admin/api/restore", ctx.adminToken, { status: "active" }],
        ["/admin/moderate", ctx.adminToken, { action: "BAN" }],
        ["/admin/api/moderate", ctx.adminToken, { action: "APPROVE" }],
        ["/internal/archive/v1/register", ctx.archiveToken, { owner: owner1, size: 3 }],
      ] as const
    ) {
      const response = await ctx.app(
        new Request(ctx.origin + path, {
          method: "POST",
          headers: { authorization: `Bearer ${token}` },
          body: JSON.stringify({ sha256: h1, ...payload }),
        }),
      );
      equal(response.status, 409);
    }
    equal((await ctx.catalog.get(h1))?.cleanupPending, true);

    // Retry while B2 delete still fails must still report 500 pending=0 (never vanished=true).
    const v1Retry = await postVanish(owner1);
    equal(v1Retry.status, 500);
    const v1RetryBody = await v1Retry.json();
    equal(v1RetryBody.vanished, false);
    equal(v1RetryBody.pending, 0);
    equal(v1RetryBody.errors, 1);

    // Purge drain with throwing purger returns exact 4-key contract {result:0, pending:1, errors:1, unknown:0}.
    failDelete = false;
    failPurge = true;
    ctx.now += 600;
    const drainErr = await app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain?max=2`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.drainToken}` },
      }),
    );
    equal(drainErr.status, 200);
    equal(await drainErr.json(), { result: 0, pending: 1, errors: 1, unknown: 0 });

    // Once purger recovers, drain completes erasure + purge and vanish returns 200 vanished=true.
    failPurge = false;
    ctx.now += 600;
    const drainOk = await app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain?max=2`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.drainToken}` },
      }),
    );
    equal(drainOk.status, 200);
    equal(await drainOk.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal(ctx.blobs.store.has(h1), false);
    equal(purgedHashes.includes(h1), true);

    const v1Done = await postVanish(owner1);
    equal(v1Done.status, 200);
    const v1DoneBody = await v1Done.json();
    equal(v1DoneBody.vanished, true);
    equal(v1DoneBody.pending, 0);
    equal(v1DoneBody.errors, 0);

    // 2. Shared blob unlinks without erasing bytes; banned unheld blob is discovered and erased.
    const owner2 = getPublicKey(generateSecretKey());
    const coOwner = getPublicKey(generateSecretKey());
    const hShared = "2".repeat(64);
    const hBanned = "3".repeat(64);
    await blobs.write(hShared, new Uint8Array([1, 2]), "video/mp4");
    await blobs.write(hBanned, new Uint8Array([3, 4]), "video/mp4");
    equal(
      await ctx.catalog.cas(hShared, null, {
        revision: 1,
        hash: hShared,
        size: 2,
        type: "video/mp4",
        uploaded: ctx.now,
        owners: [owner2, coOwner],
        status: "active",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
      true,
    );
    equal(
      await ctx.catalog.cas(hBanned, null, {
        revision: 1,
        hash: hBanned,
        size: 2,
        type: "video/mp4",
        uploaded: ctx.now,
        owners: [owner2],
        status: "banned",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
      true,
    );
    const v2 = await postVanish(owner2);
    equal(v2.status, 200);
    const v2Body = await v2.json();
    equal(v2Body.vanished, true);
    equal(v2Body.unlinked, 1);
    equal(v2Body.fully_deleted, 1);
    equal(v2Body.pending, 0);
    equal(v2Body.errors, 0);
    equal(ctx.blobs.store.has(hShared), true);
    equal((await ctx.catalog.get(hShared))?.owners, [coOwner]);
    equal(ctx.blobs.store.has(hBanned), false);

    // 3. Legal-hold soft-deleted (held=true) and gated (gate!=null) owned blobs must keep vanished=false (202).
    const ownerHeld = getPublicKey(generateSecretKey());
    const hHeld = "4".repeat(64);
    await blobs.write(hHeld, new Uint8Array([5, 6]), "video/mp4");
    equal(
      await ctx.catalog.cas(hHeld, null, {
        revision: 1,
        hash: hHeld,
        size: 2,
        type: "video/mp4",
        uploaded: ctx.now,
        owners: [ownerHeld],
        status: "deleted",
        ageRestricted: false,
        held: true,
        gate: null,
        cleanupPending: false,
      }),
      true,
    );
    const vHeld = await postVanish(ownerHeld);
    equal(vHeld.status, 202);
    const vHeldBody = await vHeld.json();
    equal(vHeldBody.vanished, false);
    equal(vHeldBody.pending, 1);
    equal(vHeldBody.skipped_held, 1);
    equal(ctx.blobs.store.has(hHeld), true);

    const gatedKey = generateSecretKey();
    const ownerGated = getPublicKey(gatedKey);
    const hGated = "5".repeat(64);
    await blobs.write(hGated, new Uint8Array([7, 8]), "video/mp4");
    equal(
      await ctx.catalog.cas(hGated, null, {
        revision: 1,
        hash: hGated,
        size: 2,
        type: "video/mp4",
        uploaded: ctx.now,
        owners: [ownerGated],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: "copying",
        cleanupPending: false,
      }),
      true,
    );
    const vGated = await postVanish(ownerGated);
    equal(vGated.status, 202);
    const vGatedBody = await vGated.json();
    equal(vGatedBody.vanished, false);
    equal(vGatedBody.pending, 1);
    equal(ctx.blobs.store.has(hGated), true);

    // Archive registration must not assign an owner to an upload in flight.
    const registration = await ctx.app(
      new Request(ctx.origin + "/internal/archive/v1/register", {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.archiveToken}` },
        body: JSON.stringify({ sha256: hGated, owner: coOwner, size: 2 }),
      }),
    );
    equal(registration.status, 409);
    // An explicit last-owner delete of a legacy gated row can finish cleanup
    // without making the gated hash available for publication or repost.
    const deleted = await ctx.app(
      new Request(ctx.origin + "/" + hGated, {
        method: "DELETE",
        headers: { authorization: blossomAuth(gatedKey, "delete", ctx.now, hGated) },
      }),
    );
    equal(deleted.status, 202);
    const drained = await ctx.app(
      new Request(ctx.origin + "/admin/api/b2-cdn-purge/drain", {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.drainToken}` },
      }),
    );
    equal((await drained.json()).result, 1);
    equal(ctx.blobs.store.has(hGated), false);
    equal((await ctx.catalog.get(hGated))?.gate, "copying");
    equal((await postVanish(ownerGated)).status, 200);

    // 4. Cross-page quarantine hold: 101 blobs with a hold on blob #1.
    //    Page 2 (with skipped_held=0 and next_cursor=null) must STILL return 202 vanished=false.
    const ownerMulti = getPublicKey(generateSecretKey());
    const multiHashes = Array.from(
      { length: 101 },
      (_, i) => `9${i.toString(16).padStart(63, "0")}`,
    );
    for (let i = 0; i < multiHashes.length; i++) {
      const mh = multiHashes[i];
      await blobs.write(mh, new Uint8Array([1]), "video/mp4");
      equal(
        await ctx.catalog.cas(mh, null, {
          revision: 1,
          hash: mh,
          size: 1,
          type: "video/mp4",
          uploaded: ctx.now + (101 - i),
          owners: [ownerMulti],
          status: "active",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: false,
        }),
        true,
      );
    }
    await ctx.catalog.addQuarantineHold(multiHashes[0], "q-page1", ctx.now);
    const badCursor = await postVanish(ownerMulti, "not-a-valid-cursor");
    equal(badCursor.status, 400);
    // Explicit-cursor page 1 -> page 2 check
    const firstPage = await ctx.catalog.list(ownerMulti, 100, null, {
      includeRestricted: true,
      includeQuarantined: true,
      includeAllOwned: true,
    });
    equal(firstPage.items.length, 100);
    equal(firstPage.nextCursor !== null, true);
    const page2Res = await postVanish(ownerMulti, firstPage.nextCursor!);
    equal(page2Res.status, 202);
    const page2Body = await page2Res.json();
    equal(page2Body.vanished, false);
    equal(page2Body.pending >= 1, true);
    equal(page2Body.next_cursor, null);
    equal(ctx.blobs.store.has(multiHashes[0]), true);
  } finally {
    ctx.db.close();
  }
});

Deno.test("delegated PUT /upload publishes to SQL catalog, supports chunked bodies, dedupe, ProofMode forwarding, and hold enforcement", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const catalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  const blobs = new FakeBlobs();
  const purger = new FakePurger();
  const now = 1800000100;
  let clock = now;
  const origin = "https://media-bunny.divine.video";
  const adminToken = "synthetic-admin-token-1234567890";

  const seenRequests: { url: string; method: string; headers: Headers; bodyLen: number }[] = [];
  const modScans: { sha256: string; pubkey: string }[] = [];
  let nextUpstreamResponse: (() => Response) | null = null;

  const fakeFetcher: typeof fetch = async (input, init) => {
    const reqUrl = typeof input === "string"
      ? input
      : input instanceof URL
      ? input.toString()
      : input.url;
    const method = init?.method ?? (input instanceof Request ? input.method : "GET");
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : {}));
    const bodyBytes = init?.body
      ? new Uint8Array(
        await new Response(init.body as BodyInit).arrayBuffer(),
      )
      : new Uint8Array();
    seenRequests.push({ url: reqUrl, method, headers, bodyLen: bodyBytes.length });

    if (reqUrl === "https://moderation-api.divine.video/api/v1/scan") {
      const parsed = JSON.parse(new TextDecoder().decode(bodyBytes)) as {
        sha256: string;
        pubkey: string;
      };
      modScans.push(parsed);
      return new Response(JSON.stringify({ queued: true }), { status: 202 });
    }

    if (nextUpstreamResponse) {
      const fn = nextUpstreamResponse;
      nextUpstreamResponse = null;
      return fn();
    }

    if (reqUrl.startsWith("https://upload.divine.video/thumbnail/") && method === "GET") {
      return new Response(new Uint8Array([0xff, 0xd8, 0xff, 0xd9]), {
        status: 200,
        headers: { "content-type": "image/jpeg", "content-length": "4" },
      });
    }

    if (reqUrl === "https://upload.divine.video/upload" && method === "PUT") {
      // Enforce real Cloud Run header invariants: exact "Nostr " prefix and strict "copy-only" value.
      const authHeader = headers.get("authorization") ?? "";
      if (!authHeader.startsWith("Nostr ")) {
        return new Response(JSON.stringify({ error: "Invalid Authorization prefix" }), {
          status: 401,
        });
      }
      const procHeader = headers.get("x-divine-video-processing");
      if (procHeader !== null && procHeader !== "copy-only") {
        return new Response(
          JSON.stringify({
            error: "X-Divine-Video-Processing must contain exactly one copy-only value",
          }),
          { status: 400 },
        );
      }
      const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bodyBytes)));
      const contentType = headers.get("content-type") ?? "application/octet-stream";
      const signed = headers.get("authorization")?.slice("Nostr ".length) ?? "";
      // The current Cloud Run upload service accepts padded standard base64.
      if (btoa(atob(signed)) !== signed) return new Response(null, { status: 401 });
      await blobs.write(hash, bodyBytes, contentType);
      return new Response(
        JSON.stringify({
          sha256: hash,
          size: bodyBytes.length,
          type: contentType,
          uploaded: now,
          // Cloud Run returns its canonical CDN_BASE_URL; Bunny Blossom must still return its own origin in descriptor.url.
          url: `https://media.divine.video/${hash}`,
          thumbnail_url: contentType.startsWith("video/")
            ? `https://media.divine.video/${hash}.jpg`
            : undefined,
          dim: contentType.startsWith("video/") ? "720x1280" : undefined,
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    return new Response(JSON.stringify({ error: "unexpected upstream route" }), { status: 500 });
  };

  const app = createApp({
    origin,
    catalog,
    blobs,
    purger,
    secrets: { adminToken },
    upstreams: {
      uploadServiceUrl: "https://upload.divine.video",
      moderationApiUrl: "https://moderation-api.divine.video",
      moderationApiToken: "synthetic-mod-token",
      fetcher: fakeFetcher,
    },
    cache: { publicMediaCaching: true },
    writesEnabled: true,
    bunnyDeliveryHost: "media-bunny.divine.video",
    now: () => clock,
  });

  try {
    const sk1 = generateSecretKey();
    const pub1 = getPublicKey(sk1);
    const sk2 = generateSecretKey();
    const pub2 = getPublicKey(sk2);

    // 1. Streaming/chunked thumbnail PUT (> 8 KB, NO Content-Length header) like divine-mobile ThumbnailLegUploader
    const thumbBytes = new Uint8Array(16 * 1024);
    thumbBytes.fill(0xab);
    const thumbHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", thumbBytes)));
    const thumbStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(thumbBytes.slice(0, 8192));
        controller.enqueue(thumbBytes.slice(8192));
        controller.close();
      },
    });
    const authEvent = finalizeEvent({
      kind: 24242,
      created_at: now,
      tags: [["t", "upload"], ["x", thumbHash], ["expiration", String(now + 60)]],
      content: "Upload 📷️ 📷️ 📷️",
    }, sk1);
    const base64url = Buffer.from(JSON.stringify(authEvent)).toString("base64url");
    equal(/[-_]/.test(base64url), true);
    const thumbRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: thumbStream,
        headers: {
          "content-type": "image/jpeg",
          authorization: `Nostr ${base64url}`,
        },
      }),
    );
    equal(thumbRes.status, 201);
    const thumbDesc = await thumbRes.json() as {
      url: string;
      sha256: string;
      size: number;
      type: string;
      uploaded: number;
    };
    equal(thumbDesc.url, `${origin}/${thumbHash}.jpeg`);
    equal(thumbDesc.uploaded, now);
    equal(thumbDesc.sha256, thumbHash);
    equal(thumbDesc.size, thumbBytes.length);
    equal(thumbDesc.type, "image/jpeg");
    // Immediately readable via Blossom GET /<sha256> and GET /list/<pubkey>
    equal((await app(new Request(thumbDesc.url))).status, 200);
    equal((await (await app(new Request(`${origin}/list/${pub1}`))).json() as unknown[]).length, 1);
    const uploadThumbAgain = () =>
      app(
        new Request(`${origin}/upload`, {
          method: "PUT",
          body: thumbBytes,
          headers: {
            "content-type": "image/jpeg",
            authorization: blossomAuth(sk1, "upload", now, thumbHash),
          },
        }),
      );
    equal(
      (await app(
        new Request(`${origin}/${thumbHash}`, {
          method: "DELETE",
          headers: { authorization: blossomAuth(sk1, "delete", now, thumbHash) },
        }),
      )).status,
      202,
    );
    equal(await catalog.countPendingVanish(pub1), 1);
    const beforeCleanup = seenRequests.length;
    equal(
      (await app(
        new Request(`${origin}/upload`, {
          method: "HEAD",
          headers: { "x-sha-256": thumbHash },
        }),
      )).status,
      409,
    );
    const pendingRepost = await uploadThumbAgain();
    equal(pendingRepost.status, 503);
    equal(pendingRepost.headers.get("retry-after"), "5");
    equal(seenRequests.length, beforeCleanup);
    const drain = (handler = app) =>
      handler(
        new Request(`${origin}/admin/api/b2-cdn-purge/drain`, {
          method: "POST",
          headers: { authorization: `Bearer ${adminToken}` },
        }),
      );
    await catalog.addQuarantineHold(thumbHash, "cleanup-hold", now);
    equal(await (await drain()).json(), { result: 0, pending: 1, errors: 0, unknown: 0 });
    equal(blobs.store.has(thumbHash), true);
    await catalog.removeQuarantineHold(thumbHash, "cleanup-hold");
    clock += 60;
    // Releasing a hold cannot prove that the upstream original is gone.
    equal(await (await drain()).json(), { result: 0, pending: 1, errors: 0, unknown: 0 });
    equal((await catalog.get(thumbHash))?.cleanupPending, true);
    equal(await catalog.countPendingVanish(pub1), 1);
    equal(blobs.store.has(thumbHash), true);
    equal(purger.purged.includes(thumbHash), true);
    // Model a verified migration to B2-only storage, then retry the same job.
    const migrated = createApp({
      origin,
      catalog,
      blobs,
      purger,
      secrets: { adminToken },
      writesEnabled: true,
      now: () => clock,
    });
    clock += 60;
    equal(await (await drain(migrated)).json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal(blobs.store.has(thumbHash), false);
    equal(await catalog.countPendingVanish(pub1), 0);
    clock = now;
    // New bytes may arrive before the repost publishes its catalog revision.
    // Retrying an acknowledged deletion must not delete those bytes.
    await blobs.write(thumbHash, thumbBytes, "image/jpeg");
    await catalog.enqueuePurge(thumbHash, "owner_delete", true, now, pub1);
    equal(await (await drain()).json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal(blobs.store.has(thumbHash), true);
    const staleCompletion = await app(
      new Request(`${origin}/upload/up_previous/complete`, {
        method: "POST",
        headers: { authorization: blossomAuth(sk1, "upload", now, thumbHash) },
        body: JSON.stringify({ sha256: thumbHash }),
      }),
    );
    equal(staleCompletion.status, 503);
    equal(seenRequests.length, beforeCleanup);
    equal((await app(new Request(thumbDesc.url))).status, 404);
    equal((await uploadThumbAgain()).status, 201);
    // Simulate an acknowledgement retry after a same-owner repost.
    await catalog.enqueuePurge(thumbHash, "owner_delete", true, now, pub1);
    equal(await (await drain()).json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal(await catalog.countPendingVanish(pub1), 0);
    equal((await app(new Request(thumbDesc.url))).status, 200);
    equal((await catalog.get(thumbHash))?.owners, [pub1]);

    // Image uploads do not trigger video moderation scans
    equal(modScans.length, 0);

    // 2. Video PUT with ProofMode + copy-only headers
    const videoBytes = new TextEncoder().encode("synthetic-delegated-video-bytes-abcdef0123456789");
    const videoHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", videoBytes)));
    const videoRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: videoBytes,
        headers: {
          "content-type": "video/mp4",
          "x-divine-video-processing": "copy-only",
          "x-proofmode-manifest": "synthetic-proof-manifest",
          authorization: blossomAuth(sk1, "upload", now, videoHash),
        },
      }),
    );
    equal(videoRes.status, 201);
    const videoDesc = await videoRes.json() as {
      url: string;
      sha256: string;
      thumbnail?: string;
      dim?: string;
    };
    equal(videoDesc.url, `${origin}/${videoHash}.mp4`);
    equal(videoDesc.thumbnail, `${origin}/${videoHash}.jpg`);
    equal(videoDesc.dim, "720x1280");
    // Fetching the rewritten thumbnail URL delegates to Cloud Run /thumbnail/:hash (image/jpeg, NEVER raw MP4)
    const fetchedThumb = await app(new Request(videoDesc.thumbnail!));
    equal(fetchedThumb.status, 200);
    equal(fetchedThumb.headers.get("content-type"), "image/jpeg");
    equal(
      new Uint8Array(await fetchedThumb.arrayBuffer()),
      new Uint8Array([0xff, 0xd8, 0xff, 0xd9]),
    );
    equal(modScans.length, 1);
    equal(modScans[0].sha256, videoHash);
    const forwardedPut = seenRequests.find((r) =>
      r.url === "https://upload.divine.video/upload" &&
      r.headers.get("x-proofmode-manifest") === "synthetic-proof-manifest"
    );
    equal(Boolean(forwardedPut), true);
    equal(forwardedPut?.headers.get("x-divine-video-processing"), "copy-only");

    const storedVideo = await catalog.get(videoHash);
    equal(storedVideo?.videoEncodingAllowed, false);
    equal(storedVideo?.transcodeStatus, "pending");
    equal(storedVideo?.transcriptStatus, "pending");

    // 3. Re-upload dedupe by second owner adds second owner without duplicating moderation scan
    const reupRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: videoBytes,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk2, "upload", now, videoHash),
        },
      }),
    );
    equal(reupRes.status, 200);
    equal(modScans.length, 1);
    const deduped = await catalog.get(videoHash);
    equal(deduped?.owners, [pub1, pub2]);

    // 4. Auth x-tag mismatch rejected with 401
    const wrongHash = "1".repeat(64);
    const mismatchRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: videoBytes,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk1, "upload", now, wrongHash),
        },
      }),
    );
    equal(mismatchRes.status, 401);

    // 5. Legal-held blob rejected with 403 BOTH pre-proxy (with x tag) and post-proxy (without x tag)
    await app(
      new Request(`${origin}/admin/api/delete`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: videoHash, reason: "legal", legal_hold: true }),
      }),
    );
    const reqCountBefore = seenRequests.length;
    const heldPrecheck = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: videoBytes,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk1, "upload", now, videoHash),
        },
      }),
    );
    equal(heldPrecheck.status, 403);
    // Blocked before hitting Cloud Run!
    equal(seenRequests.length, reqCountBefore);

    const heldNoXTag = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: videoBytes,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk1, "upload", now),
        },
      }),
    );
    equal(heldNoXTag.status, 403);

    // 6. Upstream 503 preserves Retry-After header
    nextUpstreamResponse = () =>
      new Response(JSON.stringify({ error: "overloaded" }), {
        status: 503,
        headers: { "content-type": "application/json", "retry-after": "12" },
      });
    const busyBytes = new TextEncoder().encode("synthetic-busy-upload");
    const busyHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", busyBytes)));
    const busyRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: busyBytes,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk1, "upload", now, busyHash),
        },
      }),
    );
    equal(busyRes.status, 503);
    equal(busyRes.headers.get("retry-after"), "12");
  } finally {
    db.close();
  }
});

Deno.test("BUD-06 HEAD /upload pre-validation and Divine resumable init/complete publish to SQL catalog and Track 1 playback", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const catalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  const blobs = new FakeBlobs();
  const now = 1800000200;
  const origin = "https://media-bunny.divine.video";
  const adminToken = "synthetic-admin-token-1234567890";

  const videoBytes = new TextEncoder().encode("synthetic-resumable-video-stream-payload-9999");
  const videoHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", videoBytes)));

  const fakeFetcher: typeof fetch = async (input, init) => {
    const reqUrl = typeof input === "string"
      ? input
      : input instanceof URL
      ? input.toString()
      : input.url;
    const method = init?.method ?? (input instanceof Request ? input.method : "GET");

    if (reqUrl === "https://upload.divine.video/upload/init" && method === "POST") {
      return new Response(
        JSON.stringify({
          uploadId: "up_0123456789abcdef01234567",
          uploadUrl: "https://upload.divine.video/sessions/up_0123456789abcdef01234567",
          expiresAt: "2026-11-25T00:00:00Z",
          chunkSize: 8 * 1024 * 1024,
          nextOffset: 0,
          requiredHeaders: { "X-Upload-Token": "tok" },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    if (
      reqUrl === "https://upload.divine.video/upload/up_0123456789abcdef01234567/complete" &&
      method === "POST"
    ) {
      await blobs.write(videoHash, videoBytes, "video/mp4");
      return new Response(
        JSON.stringify({
          sha256: videoHash,
          size: videoBytes.length,
          contentType: "video/mp4",
          thumbnailUrl: `https://media.divine.video/${videoHash}.jpg`,
          dim: "1080x1920",
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    return new Response(JSON.stringify({ error: "unexpected route" }), { status: 500 });
  };

  const app = createApp({
    origin,
    catalog,
    blobs,
    secrets: { adminToken },
    upstreams: {
      uploadServiceUrl: "https://upload.divine.video",
      fetcher: fakeFetcher,
    },
    cache: { publicMediaCaching: true },
    writesEnabled: true,
    maxUploadBytes: 1024 * 1024,
    bunnyDeliveryHost: "media-bunny.divine.video",
    now: () => now,
  });

  try {
    const sk = generateSecretKey();
    const pub = getPublicKey(sk);

    // 1. BUD-06 HEAD /upload capability discovery and pre-validation
    const capRes = await app(new Request(`${origin}/upload`, { method: "HEAD" }));
    equal(capRes.status, 200);
    equal(capRes.headers.get("x-divine-upload-extensions"), "resumable-sessions");
    equal(capRes.headers.get("x-divine-upload-control-host"), "media-bunny.divine.video");
    equal(capRes.headers.get("x-divine-upload-data-host"), "upload.divine.video");

    const getCapRes = await app(new Request(`${origin}/upload`, { method: "GET" }));
    equal(getCapRes.status, 200);
    const getCapJson = await getCapRes.json() as { extensions: string[]; max_size: number };
    equal(getCapJson.extensions, ["resumable-sessions"]);
    equal(getCapJson.max_size, 1024 * 1024);

    const badShaHead = await app(
      new Request(`${origin}/upload`, {
        method: "HEAD",
        headers: { "x-sha-256": "not-a-hash" },
      }),
    );
    equal(badShaHead.status, 400);

    const zeroLenHead = await app(
      new Request(`${origin}/upload`, {
        method: "HEAD",
        headers: { "x-content-length": "0" },
      }),
    );
    equal(zeroLenHead.status, 400);

    const tooLargeHead = await app(
      new Request(`${origin}/upload`, {
        method: "HEAD",
        headers: { "x-content-length": String(2 * 1024 * 1024) },
      }),
    );
    equal(tooLargeHead.status, 413);

    const okPreHead = await app(
      new Request(`${origin}/upload`, {
        method: "HEAD",
        headers: {
          "x-sha-256": videoHash,
          "x-content-length": String(videoBytes.length),
          "x-content-type": "video/mp4",
        },
      }),
    );
    equal(okPreHead.status, 200);
    equal(okPreHead.headers.get("x-exists"), null);

    // 2. POST /upload/init rejects copy-only, auth hash mismatch, invalid size; accepts valid init
    const copyOnlyInit = await app(
      new Request(`${origin}/upload/init`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk, "upload", now, videoHash),
          "content-type": "application/json",
          "x-divine-video-processing": "copy-only",
        },
        body: JSON.stringify({
          sha256: videoHash,
          size: videoBytes.length,
          contentType: "video/mp4",
        }),
      }),
    );
    equal(copyOnlyInit.status, 400);

    const mismatchInit = await app(
      new Request(`${origin}/upload/init`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk, "upload", now, "2".repeat(64)),
          "content-type": "application/json",
        },
        body: JSON.stringify({
          sha256: videoHash,
          size: videoBytes.length,
          contentType: "video/mp4",
        }),
      }),
    );
    equal(mismatchInit.status, 401);

    const initRes = await app(
      new Request(`${origin}/upload/init`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk, "upload", now, videoHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({
          sha256: videoHash,
          size: videoBytes.length,
          contentType: "video/mp4",
          fileName: "clip.mp4",
        }),
      }),
    );
    equal(initRes.status, 200);
    equal(initRes.headers.get("x-divine-upload-data-host"), "upload.divine.video");
    const initJson = await initRes.json() as { uploadId: string; uploadUrl: string };
    equal(initJson.uploadId, "up_0123456789abcdef01234567");

    // 3. POST /upload/<id>/complete rejects path traversal and hash mismatches, then succeeds and publishes to catalog
    const badIdRes = await app(
      new Request(`${origin}/upload/bad..id/complete`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk, "upload", now, videoHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: videoHash }),
      }),
    );
    equal(badIdRes.status, 400);

    const authMismatchComplete = await app(
      new Request(`${origin}/upload/up_0123456789abcdef01234567/complete`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk, "upload", now, "3".repeat(64)),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: videoHash }),
      }),
    );
    equal(authMismatchComplete.status, 401);

    const responseMismatchComplete = await app(
      new Request(`${origin}/upload/up_0123456789abcdef01234567/complete`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk, "upload", now),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: "4".repeat(64) }),
      }),
    );
    equal(responseMismatchComplete.status, 502);

    const completeRes = await app(
      new Request(`${origin}/upload/up_0123456789abcdef01234567/complete`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk, "upload", now, videoHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: videoHash }),
      }),
    );
    equal(completeRes.status, 200);
    const completeDesc = await completeRes.json() as {
      thumbnail?: string;
      url: string;
      sha256: string;
      size: number;
      dim?: string;
    };
    equal(completeDesc.url, `${origin}/${videoHash}.mp4`);
    equal(completeDesc.sha256, videoHash);
    equal(completeDesc.size, videoBytes.length);
    equal(completeDesc.thumbnail, `${origin}/${videoHash}.jpg`);
    equal(completeDesc.dim, "1080x1920");

    // 4. Subsequent HEAD /upload reports X-Exists: true, POST /upload/init returns 409 with descriptor
    const existsHead = await app(
      new Request(`${origin}/upload`, {
        method: "HEAD",
        headers: { "x-sha-256": videoHash },
      }),
    );
    equal(existsHead.status, 200);
    equal(existsHead.headers.get("x-exists"), "true");

    const dupInit = await app(
      new Request(`${origin}/upload/init`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk, "upload", now, videoHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({
          sha256: videoHash,
          size: videoBytes.length,
          contentType: "video/mp4",
        }),
      }),
    );
    equal(dupInit.status, 409);
    const dupBody = await dupInit.json() as { descriptor: { sha256: string; url: string } };
    equal(dupBody.descriptor.sha256, videoHash);
    equal(dupBody.descriptor.url, `${origin}/${videoHash}.mp4`);

    // 5. Blob is immediately readable, listed for owner, and selectable by Track 1 /api/bunny-playback after approval
    equal((await app(new Request(`${origin}/${videoHash}`))).status, 200);
    equal((await (await app(new Request(`${origin}/list/${pub}`))).json() as unknown[]).length, 1);

    await app(
      new Request(`${origin}/admin/api/moderate`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: videoHash, action: "APPROVE" }),
      }),
    );
    const pbRes = await app(new Request(`${origin}/api/bunny-playback/${videoHash}`));
    equal(pbRes.status, 200);
    const pbBody = await pbRes.json() as { host: string; paths: string[] };
    equal(pbBody.host, "media-bunny.divine.video");
    equal(pbBody.paths, [`/${videoHash}`]);
  } finally {
    db.close();
  }
});

Deno.test("upload hardening: quarantine holds, restricted privacy, encoding policy, chunked size bounds, auth normalization, and derivative failures", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const catalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  const blobs = new FakeBlobs();
  const now = 1800000300;
  const origin = "https://media-bunny.divine.video";
  const adminToken = "synthetic-admin-token-1234567890";

  let upstreamCalls = 0;
  let customUpstreamHandler:
    | ((
      reqUrl: string,
      method: string,
      headers: Headers,
      body: Uint8Array,
    ) => Response | Promise<Response>)
    | null = null;

  const fakeFetcher: typeof fetch = async (input, init) => {
    upstreamCalls++;
    const reqUrl = typeof input === "string"
      ? input
      : input instanceof URL
      ? input.toString()
      : input.url;
    const method = init?.method ?? (input instanceof Request ? input.method : "GET");
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : {}));
    const bodyBytes = init?.body
      ? new Uint8Array(await new Response(init.body as BodyInit).arrayBuffer())
      : new Uint8Array();
    if (customUpstreamHandler) {
      return await customUpstreamHandler(reqUrl, method, headers, bodyBytes);
    }
    const authHeader = headers.get("authorization") ?? "";
    if (!authHeader.startsWith("Nostr ")) {
      return new Response(JSON.stringify({ error: "Invalid Authorization prefix" }), {
        status: 401,
      });
    }
    const procHeader = headers.get("x-divine-video-processing");
    if (procHeader !== null && procHeader !== "copy-only") {
      return new Response(
        JSON.stringify({
          error: "X-Divine-Video-Processing must contain exactly one copy-only value",
        }),
        { status: 400 },
      );
    }
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bodyBytes)));
    return new Response(
      JSON.stringify({
        sha256: hash,
        size: bodyBytes.length,
        type: headers.get("content-type") ?? "application/octet-stream",
        uploaded: now,
        url: `https://media.divine.video/${hash}`,
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };

  const makeApp = (writesEnabled = true) =>
    createApp({
      origin,
      catalog,
      blobs,
      purger: new FakePurger(),
      secrets: { adminToken },
      upstreams: {
        uploadServiceUrl: "https://upload.divine.video",
        fetcher: fakeFetcher,
      },
      writesEnabled,
      maxUploadBytes: 32 * 1024,
      now: () => now,
    });

  const app = makeApp(true);

  try {
    const sk1 = generateSecretKey();
    const pub1 = getPublicKey(sk1);
    const sk2 = generateSecretKey();
    const pub2 = getPublicKey(sk2);

    // 1. writesEnabled: false makes HEAD /upload return 503 even when uploadServiceUrl is set
    const readOnlyApp = makeApp(false);
    equal((await readOnlyApp(new Request(`${origin}/upload`, { method: "HEAD" }))).status, 503);

    // 2. Quarantine hold blocks HEAD /upload, POST /upload/init, PUT /upload, and POST /upload/:id/complete before upstream
    const qBytes = new TextEncoder().encode("synthetic-quarantined-payload-1");
    const qHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", qBytes)));
    await catalog.cas(qHash, null, {
      revision: 1,
      hash: qHash,
      size: qBytes.length,
      type: "video/mp4",
      uploaded: now,
      owners: [pub1],
      status: "active",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    });
    await catalog.addQuarantineHold(qHash, "review-hold-42", now);

    equal(
      (await app(
        new Request(`${origin}/upload`, {
          method: "HEAD",
          headers: { "x-sha-256": qHash },
        }),
      )).status,
      403,
    );
    const callsBeforeQuarantine = upstreamCalls;
    equal(
      (await app(
        new Request(`${origin}/upload/init`, {
          method: "POST",
          headers: {
            authorization: blossomAuth(sk2, "upload", now, qHash),
            "content-type": "application/json",
          },
          body: JSON.stringify({ sha256: qHash, size: qBytes.length, contentType: "video/mp4" }),
        }),
      )).status,
      403,
    );
    equal(
      (await app(
        new Request(`${origin}/upload`, {
          method: "PUT",
          body: qBytes,
          headers: {
            "content-type": "video/mp4",
            authorization: blossomAuth(sk2, "upload", now, qHash),
          },
        }),
      )).status,
      403,
    );
    equal(
      (await app(
        new Request(`${origin}/upload/up_q123/complete`, {
          method: "POST",
          headers: {
            authorization: blossomAuth(sk2, "upload", now, qHash),
            "content-type": "application/json",
          },
          body: JSON.stringify({ sha256: qHash }),
        }),
      )).status,
      403,
    );
    // None of those hit Cloud Run, and sk2 was never added to owners
    equal(upstreamCalls, callsBeforeQuarantine);
    equal((await catalog.get(qHash))?.owners, [pub1]);

    // 3. Restricted blob does not advertise X-Exists on HEAD /upload and blocks non-owner init/upload/complete (403, no owner grant)
    const rBytes = new TextEncoder().encode("synthetic-restricted-video-bytes-only-owner");
    const rHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", rBytes)));
    await catalog.cas(rHash, null, {
      revision: 1,
      hash: rHash,
      size: rBytes.length,
      type: "video/mp4",
      uploaded: now,
      owners: [pub1],
      status: "restricted",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    });
    const restrictedHead = await app(
      new Request(`${origin}/upload`, {
        method: "HEAD",
        headers: { "x-sha-256": rHash },
      }),
    );
    equal(restrictedHead.status, 200);
    equal(restrictedHead.headers.get("x-exists"), null);

    const restrictedInit = await app(
      new Request(`${origin}/upload/init`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk2, "upload", now, rHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: rHash, size: rBytes.length, contentType: "video/mp4" }),
      }),
    );
    equal(restrictedInit.status, 403);
    const restrictedInitJson = await restrictedInit.json() as Record<string, unknown>;
    equal("descriptor" in restrictedInitJson, false);

    // Non-owner PUT /upload (even without x tag!) and POST /complete must NOT append pub2 to owners
    const restrictedPut = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: rBytes,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk2, "upload", now),
        },
      }),
    );
    equal(restrictedPut.status, 403);
    const restrictedComplete = await app(
      new Request(`${origin}/upload/up_restr/complete`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk2, "upload", now, rHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: rHash }),
      }),
    );
    equal(restrictedComplete.status, 403);
    equal((await catalog.get(rHash))?.owners, [pub1]);

    // HEAD /upload returns 409 for deleted and gated blobs instead of "Upload would be accepted"
    const deletedHash = "9".repeat(64);
    await catalog.cas(deletedHash, null, {
      revision: 1,
      hash: deletedHash,
      size: 64,
      type: "video/mp4",
      uploaded: now,
      owners: [],
      status: "deleted",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: true,
    });
    equal(
      (await app(
        new Request(`${origin}/upload`, {
          method: "HEAD",
          headers: { "x-sha-256": deletedHash },
        }),
      )).status,
      409,
    );
    const gatedHash = "8".repeat(64);
    await catalog.cas(gatedHash, null, {
      revision: 1,
      hash: gatedHash,
      size: 64,
      type: "video/mp4",
      uploaded: now,
      owners: [],
      status: "pending",
      ageRestricted: false,
      held: false,
      gate: "in-flight-gate",
      cleanupPending: false,
    });
    equal(
      (await app(
        new Request(`${origin}/upload`, {
          method: "HEAD",
          headers: { "x-sha-256": gatedHash },
        }),
      )).status,
      409,
    );

    // 4. X-Divine-Video-Processing rejects "encode" with 400 on PUT /upload, POST /upload/init, POST /complete, PUT /mirror
    for (
      const req of [
        new Request(`${origin}/upload`, {
          method: "PUT",
          body: new Uint8Array([1, 2, 3]),
          headers: {
            authorization: blossomAuth(sk1, "upload", now),
            "x-divine-video-processing": "encode",
          },
        }),
        new Request(`${origin}/upload/init`, {
          method: "POST",
          body: JSON.stringify({ sha256: qHash, size: 10, contentType: "video/mp4" }),
          headers: {
            authorization: blossomAuth(sk1, "upload", now),
            "content-type": "application/json",
            "x-divine-video-processing": "encode",
          },
        }),
        new Request(`${origin}/upload/up_abc/complete`, {
          method: "POST",
          body: JSON.stringify({ sha256: qHash }),
          headers: {
            authorization: blossomAuth(sk1, "upload", now),
            "content-type": "application/json",
            "x-divine-video-processing": "encode",
          },
        }),
        new Request(`${origin}/mirror`, {
          method: "PUT",
          body: JSON.stringify({ url: "https://example.com/a.mp4" }),
          headers: {
            authorization: blossomAuth(sk1, "mirror", now),
            "content-type": "application/json",
            "x-divine-video-processing": "encode",
          },
        }),
      ]
    ) {
      equal((await app(req)).status, 400);
    }

    // 5. Lowercase "nostr " auth header is normalized to "Nostr " for Cloud Run, and X-SHA-256 is validated
    const okBytes = new TextEncoder().encode("synthetic-lowercase-nostr-header-test");
    const okHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", okBytes)));
    const lowerAuth = blossomAuth(sk1, "upload", now, okHash).replace(/^Nostr /, "nostr ");
    equal(
      (await app(
        new Request(`${origin}/upload`, {
          method: "PUT",
          body: okBytes,
          headers: {
            "content-type": "image/jpeg",
            "x-sha-256": "not-valid-hex",
            authorization: lowerAuth,
          },
        }),
      )).status,
      400,
    );
    equal(
      (await app(
        new Request(`${origin}/upload`, {
          method: "PUT",
          body: okBytes,
          headers: {
            "content-type": "image/jpeg",
            "x-sha-256": "b".repeat(64),
            authorization: lowerAuth,
          },
        }),
      )).status,
      401,
    );
    const lowerAuthRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: okBytes,
        headers: {
          "content-type": "image/jpeg",
          "x-sha-256": okHash,
          authorization: lowerAuth,
        },
      }),
    );
    equal(lowerAuthRes.status, 201);

    // 6. Chunked PUT exceeding maxUpload (32 KiB) returns 413 even when fetch() wraps stream errors as TypeError
    const origFetcher = customUpstreamHandler;
    customUpstreamHandler = null;
    const typeErrorWrappingApp = createApp({
      origin,
      catalog,
      blobs,
      secrets: { adminToken },
      upstreams: {
        uploadServiceUrl: "https://upload.divine.video",
        fetcher: async (_input, init) => {
          try {
            await new Response(init?.body as BodyInit).arrayBuffer();
          } catch {
            // Simulate WHATWG/Deno fetch() wrapping request-body stream errors in TypeError.
            throw new TypeError("request body stream errored");
          }
          return new Response("{}", { status: 200 });
        },
      },
      writesEnabled: true,
      maxUploadBytes: 32 * 1024,
      now: () => now,
    });
    const bigStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(20 * 1024));
        controller.enqueue(new Uint8Array(20 * 1024));
        controller.close();
      },
    });
    const tooBigChunked = await typeErrorWrappingApp(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: bigStream,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk1, "upload", now),
        },
      }),
    );
    equal(tooBigChunked.status, 413);
    customUpstreamHandler = origFetcher;

    customUpstreamHandler = (_u, _m, _h, body) =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            sha256: "c".repeat(64),
            type: "image/jpeg",
            // Intentionally omit `size` on a chunked request (no Content-Length)
            _len: body.length,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
    const missingSizeStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([1, 2, 3, 4]));
        controller.close();
      },
    });
    const missingSizeRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: missingSizeStream,
        headers: {
          "content-type": "image/jpeg",
          authorization: blossomAuth(sk1, "upload", now),
        },
      }),
    );
    equal(missingSizeRes.status, 502);
    customUpstreamHandler = null;

    // 7. JSON null payload on /upload/init returns 400 (not 503), non-string thumbnailUrl on /complete doesn't crash
    const nullInit = await app(
      new Request(`${origin}/upload/init`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk1, "upload", now),
          "content-type": "application/json",
        },
        body: "null",
      }),
    );
    equal(nullInit.status, 400);

    const weirdThumbHash = "d".repeat(64);
    customUpstreamHandler = () =>
      new Response(
        JSON.stringify({
          sha256: weirdThumbHash,
          size: 512,
          contentType: "video/mp4",
          thumbnailUrl: { unexpected: true },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    const weirdThumbRes = await app(
      new Request(`${origin}/upload/up_weirdthumb/complete`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk1, "upload", now, weirdThumbHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: weirdThumbHash }),
      }),
    );
    equal(weirdThumbRes.status, 200);
    const weirdThumbDesc = await weirdThumbRes.json() as Record<string, unknown>;
    equal("thumbnail" in weirdThumbDesc, false);
    customUpstreamHandler = null;

    // 8. Legacy/archive records (videoEncodingAllowed: undefined) must NOT reset failed transcode on clean re-upload,
    //    and derivative error clamping treats invalid_media as non-terminal while unsupported_media_type is terminal.
    const legacyBytes = new TextEncoder().encode("synthetic-legacy-archive-video-bytes");
    const legacyHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", legacyBytes)));
    await catalog.cas(legacyHash, null, {
      revision: 1,
      hash: legacyHash,
      size: legacyBytes.length,
      type: "video/mp4",
      uploaded: now,
      owners: [pub1],
      status: "active",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
      transcodeStatus: "failed",
      transcodeErrorCode: "old_err",
      // videoEncodingAllowed deliberately omitted (legacy / migrated record)
    });
    const legacyReup = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: legacyBytes,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk2, "upload", now, legacyHash),
        },
      }),
    );
    equal(legacyReup.status, 200);
    const legacyAfter = await catalog.get(legacyHash);
    equal(legacyAfter?.transcodeStatus, "failed");
    equal(legacyAfter?.owners, [pub1, pub2]);

    const errBytes = new TextEncoder().encode("synthetic-error-clamping-video");
    const errHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", errBytes)));
    customUpstreamHandler = () =>
      new Response(
        JSON.stringify({
          sha256: errHash,
          size: errBytes.length,
          type: "video/mp4",
          transcode_error_code: "invalid_media",
          transcode_error_message: "probe failed",
          transcode_terminal: true, // must be clamped to false for invalid_media
          transcript_error_code: "unsupported_media_type",
          transcript_terminal: true, // trusted as terminal
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    const errRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: errBytes,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk1, "upload", now, errHash),
        },
      }),
    );
    equal(errRes.status, 201);
    const errRec = await catalog.get(errHash);
    equal(errRec?.transcodeStatus, "failed");
    equal(errRec?.transcodeTerminal, false);
    equal(errRec?.transcriptStatus, "failed");
    equal(errRec?.transcriptTerminal, true);
    customUpstreamHandler = null;

    // 9. PUT /mirror with copy-only sets videoEncodingAllowed: false; restricting it blocks non-owner reads and mirrors
    const mirrorBytes = new TextEncoder().encode("synthetic-mirrored-copy-only-video");
    const mirrorHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", mirrorBytes)));
    customUpstreamHandler = () =>
      new Response(mirrorBytes, { status: 200, headers: { "content-type": "video/mp4" } });
    const mirrorRes = await app(
      new Request(`${origin}/mirror`, {
        method: "PUT",
        headers: {
          authorization: blossomAuth(sk1, "mirror", now),
          "content-type": "application/json",
          "x-divine-video-processing": "copy-only",
        },
        body: JSON.stringify({ url: "https://cdn.example.com/clip.mp4" }),
      }),
    );
    equal(mirrorRes.status, 200);
    const mirrorRec = await catalog.get(mirrorHash);
    equal(mirrorRec?.videoEncodingAllowed, false);
    equal(mirrorRec?.transcodeStatus, "pending");

    const restrictRes = await app(
      new Request(`${origin}/admin/api/moderate`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: mirrorHash, action: "RESTRICT" }),
      }),
    );
    equal(restrictRes.status, 200);
    equal((await app(new Request(`${origin}/${mirrorHash}`))).status, 404);
    const nonOwnerMirror = await app(
      new Request(`${origin}/mirror`, {
        method: "PUT",
        headers: {
          authorization: blossomAuth(sk2, "mirror", now),
          "content-type": "application/json",
        },
        body: JSON.stringify({ url: "https://cdn.example.com/clip.mp4" }),
      }),
    );
    equal(nonOwnerMirror.status, 403);
    customUpstreamHandler = null;

    // 10. Both /admin/api/restore and /admin/api/moderate APPROVE clear cleanupPending so a subsequent
    //     admin soft-delete + drain does NOT erase B2 bytes
    await blobs.write(mirrorHash, mirrorBytes, "video/mp4");
    const modDelRes = await app(
      new Request(`${origin}/admin/api/moderate`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: mirrorHash, action: "DELETE" }),
      }),
    );
    equal(modDelRes.status, 200);
    equal((await catalog.get(mirrorHash))?.cleanupPending, true);
    const modApproveRes = await app(
      new Request(`${origin}/admin/api/moderate`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: mirrorHash, action: "APPROVE" }),
      }),
    );
    equal(modApproveRes.status, 200);
    equal((await catalog.get(mirrorHash))?.cleanupPending, false);
    equal((await catalog.get(mirrorHash))?.deletedAt, undefined);
    const modDelAgain = await app(
      new Request(`${origin}/admin/api/moderate`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: mirrorHash, action: "DELETE" }),
      }),
    );
    equal(modDelAgain.status, 200);
    equal((await catalog.get(mirrorHash))?.cleanupPending, true);
    const restoreRes = await app(
      new Request(`${origin}/admin/api/restore`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: mirrorHash, status: "active" }),
      }),
    );
    equal(restoreRes.status, 200);
    equal((await catalog.get(mirrorHash))?.cleanupPending, false);
    const softDelRes = await app(
      new Request(`${origin}/admin/api/delete`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: mirrorHash, reason: "soft-only" }),
      }),
    );
    equal(softDelRes.status, 200);
    const softDelRow = await catalog.get(mirrorHash);
    equal(softDelRow?.status, "deleted");
    equal(softDelRow?.cleanupPending, false);
    const drainAfterRestore = await app(
      new Request(`${origin}/admin/api/b2-cdn-purge/drain?max=10`, {
        method: "POST",
        headers: { authorization: `Bearer ${adminToken}` },
      }),
    );
    equal(drainAfterRestore.status, 200);
    const drainAfterRestoreBody = await drainAfterRestore.json() as Record<string, number>;
    equal(Object.keys(drainAfterRestoreBody).sort(), ["errors", "pending", "result", "unknown"]);
    equal(drainAfterRestoreBody.result >= 2, true);
    equal(drainAfterRestoreBody.pending, 0);
    equal(drainAfterRestoreBody.errors, 0);
    equal(drainAfterRestoreBody.unknown, 0);
    equal(blobs.store.has(mirrorHash), true);

    // 11. /upload/:id/complete preserves Cloud Run 409 ("Upload incomplete"), /upload/init returns 400/503 on
    //     deleted/gated blobs (never 409), conflicting SHA headers return 400, and mixed-case Video/MP4
    //     thumbnail fallback runs policy re-check before returning 422
    customUpstreamHandler = () =>
      new Response(JSON.stringify({ error: "Upload incomplete: 10 of 20 bytes committed" }), {
        status: 409,
        headers: { "content-type": "application/json" },
      });
    const incompleteRes = await app(
      new Request(`${origin}/upload/up_incomplete/complete`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk1, "upload", now),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: "7".repeat(64) }),
      }),
    );
    equal(incompleteRes.status, 409);
    equal(
      (await incompleteRes.json() as { error: string }).error,
      "Upload incomplete: 10 of 20 bytes committed",
    );

    // /upload/init returns 503 on gated/unavailable blobs and 400 on settled owner-deleted blobs
    const gatedInitRes = await app(
      new Request(`${origin}/upload/init`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk1, "upload", now, gatedHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: gatedHash, size: 64, contentType: "video/mp4" }),
      }),
    );
    equal(gatedInitRes.status, 503);
    equal(gatedInitRes.headers.get("retry-after"), "5");

    const settledOwnerDeletedHash = "4".repeat(64);
    await catalog.cas(settledOwnerDeletedHash, null, {
      revision: 1,
      hash: settledOwnerDeletedHash,
      size: 64,
      type: "video/mp4",
      uploaded: now,
      owners: [],
      status: "deleted",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
      ownerDeleted: true,
    });
    const settledDeletedInitRes = await app(
      new Request(`${origin}/upload/init`, {
        method: "POST",
        headers: {
          authorization: blossomAuth(sk1, "upload", now, settledOwnerDeletedHash),
          "content-type": "application/json",
        },
        body: JSON.stringify({
          sha256: settledOwnerDeletedHash,
          size: 64,
          contentType: "video/mp4",
        }),
      }),
    );
    equal(settledDeletedInitRes.status, 400);

    const conflictShaRes = await app(
      new Request(`${origin}/upload`, {
        method: "PUT",
        body: new Uint8Array([1, 2, 3]),
        headers: {
          authorization: blossomAuth(sk1, "upload", now),
          "x-sha-256": "5".repeat(64),
          "x-sha256": "6".repeat(64),
        },
      }),
    );
    equal(conflictShaRes.status, 400);
    const conflictHeadShaRes = await app(
      new Request(`${origin}/upload`, {
        method: "HEAD",
        headers: {
          "x-sha-256": "5".repeat(64),
          "x-sha256": "6".repeat(64),
        },
      }),
    );
    equal(conflictHeadShaRes.status, 400);

    const mixedHash = "f".repeat(64);
    await catalog.cas(mixedHash, null, {
      revision: 1,
      hash: mixedHash,
      size: 16,
      type: "Video/MP4",
      uploaded: now,
      owners: [pub1],
      status: "active",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    });
    await blobs.write(mixedHash, new Uint8Array([9, 9, 9]), "Video/MP4");
    let thumbUpstreamCalls = 0;
    customUpstreamHandler = (reqUrl) => {
      equal(reqUrl, `https://upload.divine.video/thumbnail/${mixedHash}`);
      thumbUpstreamCalls++;
      return new Response(null, { status: 422 });
    };
    const unprocThumbRes = await app(new Request(`${origin}/${mixedHash}.jpg`));
    equal(unprocThumbRes.status, 422);
    equal(thumbUpstreamCalls, 1);

    customUpstreamHandler = async (reqUrl) => {
      equal(reqUrl, `https://upload.divine.video/thumbnail/${mixedHash}`);
      thumbUpstreamCalls++;
      // Simulate concurrent quarantine while Cloud Run generates the thumbnail and returns 422.
      await catalog.addQuarantineHold(mixedHash, "mid-flight-hold", now);
      return new Response(null, { status: 422 });
    };
    const revokedThumbRes = await app(new Request(`${origin}/${mixedHash}.jpg`));
    equal(revokedThumbRes.status, 404);
    equal(
      (await revokedThumbRes.json() as { error: string }).error,
      "policy changed during origin read",
    );
    equal(thumbUpstreamCalls, 2);
    equal((await catalog.getQuarantineHolds(mixedHash)).includes("mid-flight-hold"), true);
    customUpstreamHandler = null;
  } finally {
    db.close();
  }
});

Deno.test("video thumbnail requests never leak MP4 bytes and fall back to on-demand generator", async () => {
  const ctx = await setup();
  try {
    const ownerPub = getPublicKey(generateSecretKey());
    const videoHash = "b".repeat(64);
    const imageHash = "c".repeat(64);
    const mp4Bytes = new TextEncoder().encode("synthetic-mp4-not-jpeg");
    const jpegBytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);

    await ctx.catalog.cas(videoHash, null, {
      revision: 1,
      hash: videoHash,
      size: mp4Bytes.length,
      type: "video/mp4",
      uploaded: ctx.now,
      owners: [ownerPub],
      status: "active",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    });
    await ctx.blobs.write(videoHash, mp4Bytes, "video/mp4");

    await ctx.catalog.cas(imageHash, null, {
      revision: 1,
      hash: imageHash,
      size: jpegBytes.length,
      type: "image/jpeg",
      uploaded: ctx.now,
      owners: [ownerPub],
      status: "active",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    });
    await ctx.blobs.write(imageHash, jpegBytes, "image/jpeg");

    // 1. Without uploadServiceUrl, missing video .jpg returns 404 (never MP4 bytes)
    const missingNoUpstream = await ctx.app(new Request(`${ctx.origin}/${videoHash}.jpg`));
    equal(missingNoUpstream.status, 404);

    // 2. Native JPEG blob requested with .jpg still serves its original bytes
    const nativeJpg = await ctx.app(new Request(`${ctx.origin}/${imageHash}.jpg`));
    equal(nativeJpg.status, 200);
    equal(nativeJpg.headers.get("content-type"), "image/jpeg");
    equal(new Uint8Array(await nativeJpg.arrayBuffer()), jpegBytes);

    // 3. With uploadServiceUrl configured, GET falls back to /thumbnail/<hash>, HEAD does not
    const upstreamCalls: string[] = [];
    let upstreamMode: "ok" | "busy" | "unprocessable" | "throw" = "ok";
    const appWithThumbUpstream = createApp({
      origin: ctx.origin,
      catalog: ctx.catalog,
      blobs: ctx.blobs,
      purger: ctx.purger,
      upstreams: {
        uploadServiceUrl: "https://upload-service.invalid",
        fetcher: (input, init) => {
          const url = typeof input === "string"
            ? input
            : input instanceof URL
            ? input.href
            : input.url;
          upstreamCalls.push(`${init?.method ?? "GET"} ${url}`);
          if (upstreamMode === "throw") {
            return Promise.reject(new Error("timeout"));
          }
          if (upstreamMode === "busy") {
            return Promise.resolve(new Response('{"error":"busy"}', { status: 503 }));
          }
          if (upstreamMode === "unprocessable") {
            return Promise.resolve(new Response('{"error":"invalid"}', { status: 422 }));
          }
          return Promise.resolve(
            new Response(jpegBytes.slice(), {
              status: 200,
              headers: { "content-type": "image/jpeg" },
            }),
          );
        },
      },
      cache: { publicMediaCaching: true, browserMaxAgeSecs: 300, edgeMaxAgeSecs: 86400 },
      now: () => ctx.now,
    });

    const headMissing = await appWithThumbUpstream(
      new Request(`${ctx.origin}/${videoHash}.jpg`, { method: "HEAD" }),
    );
    equal(headMissing.status, 404);
    equal(upstreamCalls.length, 0);

    const generated = await appWithThumbUpstream(new Request(`${ctx.origin}/${videoHash}.jpg`));
    equal(generated.status, 200);
    equal(generated.headers.get("content-type"), "image/jpeg");
    equal(generated.headers.get("cache-control"), "public, max-age=300, s-maxage=86400");
    equal(new Uint8Array(await generated.arrayBuffer()), jpegBytes);
    equal(upstreamCalls, [`GET https://upload-service.invalid/thumbnail/${videoHash}`]);

    // 4. Upstream 503 busy propagates 503 + Retry-After + private no-store (never cached)
    upstreamMode = "busy";
    const busy = await appWithThumbUpstream(new Request(`${ctx.origin}/${videoHash}/thumbnail`));
    equal(busy.status, 503);
    equal(busy.headers.get("retry-after"), "5");
    equal(busy.headers.get("cache-control"), "private, no-store");

    // 5. Upstream network/timeout failure maps to 502 (never unhandled 500)
    upstreamMode = "throw";
    const netErr = await appWithThumbUpstream(new Request(`${ctx.origin}/${videoHash}.jpg`));
    equal(netErr.status, 502);

    // 6. Upstream 422 propagates 422 cleanly
    upstreamMode = "unprocessable";
    const bad = await appWithThumbUpstream(new Request(`${ctx.origin}/${videoHash}.jpg`));
    equal(bad.status, 422);

    // 7. Once {hash}.jpg exists in storage, upstream is never called
    await ctx.blobs.write(`${videoHash}.jpg`, jpegBytes, "image/jpeg");
    const callCountBefore = upstreamCalls.length;
    const stored = await appWithThumbUpstream(new Request(`${ctx.origin}/${videoHash}.jpg`));
    equal(stored.status, 200);
    equal(stored.headers.get("content-type"), "image/jpeg");
    equal(upstreamCalls.length, callCountBefore);
  } finally {
    ctx.db.close();
  }
});

Deno.test("production parity: allowedHosts, variant fallback (#429), thumbnail token (#417), media-status (#428), pending bunny-playback (#440), and CDN-Cache-Control", async () => {
  const ctx = await setup();
  try {
    const ownerPub = getPublicKey(generateSecretKey());
    const vineBytes = new TextEncoder().encode("classic-vine-copy-only-mp4-bytes");
    const vineHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", vineBytes)));
    const pendingBytes = new TextEncoder().encode("pending-public-upload-mp4-bytes");
    const pendingHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", pendingBytes)));
    const gatedBytes = new TextEncoder().encode("age-gated-upload-mp4-bytes");
    const gatedHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", gatedBytes)));

    await ctx.catalog.cas(vineHash, null, {
      revision: 1,
      hash: vineHash,
      size: vineBytes.byteLength,
      type: "video/mp4",
      uploaded: ctx.now,
      owners: [ownerPub],
      status: "active",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
      videoEncodingAllowed: false,
    });
    await ctx.blobs.write(vineHash, vineBytes, "video/mp4");

    await ctx.catalog.cas(pendingHash, null, {
      revision: 1,
      hash: pendingHash,
      size: pendingBytes.byteLength,
      type: "video/mp4",
      uploaded: ctx.now,
      owners: [ownerPub],
      status: "pending",
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    });
    await ctx.blobs.write(pendingHash, pendingBytes, "video/mp4");

    await ctx.catalog.cas(gatedHash, null, {
      revision: 1,
      hash: gatedHash,
      size: gatedBytes.byteLength,
      type: "video/mp4",
      uploaded: ctx.now,
      owners: [ownerPub],
      status: "age_restricted",
      ageRestricted: true,
      held: false,
      gate: null,
      cleanupPending: false,
    });
    await ctx.blobs.write(gatedHash, gatedBytes, "video/mp4");

    let capturedThumbHeaders: Headers | null = null;
    const parityApp = createApp({
      origin: ctx.origin,
      allowedHosts: ["staging-alias.bunny.run"],
      catalog: ctx.catalog,
      blobs: ctx.blobs,
      purger: ctx.purger,
      secrets: {
        adminToken: "admin-secret-token",
        webhookSecret: "webhook-secret-token",
        archiveImportToken: "archive-secret-token",
        thumbnailServiceToken: "thumb-secret-xyz",
        mediaStatusReadToken: "media-status-secret-only",
      },
      upstreams: {
        uploadServiceUrl: "https://upload-service.invalid",
        fetcher: (_input, init) => {
          capturedThumbHeaders = new Headers(init?.headers);
          return Promise.resolve(
            new Response(new Uint8Array([0xff, 0xd8, 0xff, 0xd9]), {
              status: 200,
              headers: {
                "content-type": "image/jpeg",
                "cache-control": "private, no-store",
                "vary": "X-Divine-Thumbnail-Token",
              },
            }),
          );
        },
      },
      cache: { publicMediaCaching: true, browserMaxAgeSecs: 300, edgeMaxAgeSecs: 86400 },
      bunnyDeliveryHost: "media-bunny.divine.video",
      now: () => ctx.now,
    });

    // 1. Host allowlist accepts canonical + allowed alias HTTPS hosts, rejects unknown/HTTP hosts.
    const aliasHealth = await parityApp(new Request("https://staging-alias.bunny.run/health"));
    equal(aliasHealth.status, 200);
    equal(aliasHealth.headers.get("cdn-cache-control"), "no-store");
    const badHost = await parityApp(new Request("https://evil.example.com/health"));
    equal(badHost.status, 421);
    equal(badHost.headers.get("cdn-cache-control"), "no-store");
    const httpReq = await parityApp(new Request("http://staging-alias.bunny.run/health"));
    equal(httpReq.status, 421);

    // 2. Classic Vine copy-only fallback (#429): missing /720p.mp4 serves original MP4 with X-Blossom-Fallback: original.
    const fallbackGet = await parityApp(new Request(`${ctx.origin}/${vineHash}/720p.mp4`));
    equal(fallbackGet.status, 200);
    equal(fallbackGet.headers.get("x-blossom-fallback"), "original");
    equal(fallbackGet.headers.get("content-type"), "video/mp4");
    equal(fallbackGet.headers.get("x-content-length"), String(vineBytes.byteLength));
    equal(fallbackGet.headers.get("cache-control"), "public, max-age=300, s-maxage=86400");
    equal(fallbackGet.headers.get("cdn-cache-control"), "public, max-age=86400");
    equal(new Uint8Array(await fallbackGet.arrayBuffer()), vineBytes);

    const fallbackHead = await parityApp(
      new Request(`${ctx.origin}/${vineHash}/480p.mp4`, { method: "HEAD" }),
    );
    equal(fallbackHead.status, 200);
    equal(fallbackHead.headers.get("x-blossom-fallback"), "original");

    // 3. Pending public media never gets public CDN caching, even on fallback.
    const pendingGet = await parityApp(new Request(`${ctx.origin}/${pendingHash}/720p.mp4`));
    equal(pendingGet.status, 200);
    equal(pendingGet.headers.get("x-blossom-fallback"), "original");
    equal(pendingGet.headers.get("cache-control"), "private, no-store");
    equal(pendingGet.headers.get("cdn-cache-control"), "no-store");

    // 4. Thumbnail service token (#417) sent from secret, never viewer header; upstream Vary/private dropped.
    const thumbRes = await parityApp(
      new Request(`${ctx.origin}/${vineHash}.jpg`, {
        headers: {
          "x-divine-thumbnail-token": "viewer-spoofed-token",
          "x-request-id": "req_123!@#abc",
        },
      }),
    );
    equal(thumbRes.status, 200);
    equal(thumbRes.headers.get("vary"), null);
    equal(thumbRes.headers.get("cdn-cache-control"), "public, max-age=86400");
    equal(capturedThumbHeaders!.get("x-divine-thumbnail-token"), "thumb-secret-xyz");
    equal(capturedThumbHeaders!.get("x-request-id"), "blossom-thumbnail-req_123abc");

    // 5. Offline public-media status route (#428): dedicated token only.
    const noToken = await parityApp(new Request(`${ctx.origin}/internal/media-status/${vineHash}`));
    equal(noToken.status, 401);
    const adminRejected = await parityApp(
      new Request(`${ctx.origin}/internal/media-status/${vineHash}`, {
        headers: { authorization: "Bearer admin-secret-token" },
      }),
    );
    equal(adminRejected.status, 401);
    const webhookRejected = await parityApp(
      new Request(`${ctx.origin}/internal/media-status/${vineHash}`, {
        headers: { authorization: "Bearer webhook-secret-token" },
      }),
    );
    equal(webhookRejected.status, 401);
    const statusOk = await parityApp(
      new Request(`${ctx.origin}/internal/media-status/${vineHash}`, {
        headers: { authorization: "Bearer media-status-secret-only" },
      }),
    );
    equal(statusOk.status, 200);
    equal(statusOk.headers.get("cache-control"), "private, no-store");
    equal(statusOk.headers.get("cdn-cache-control"), "no-store");
    equal(await statusOk.json(), { sha256: vineHash, status: "active", quarantined: false });

    // Unconfigured mediaStatusReadToken fails closed with 503 Retry-After: 5.
    const unconfiguredStatus = await ctx.app(
      new Request(`${ctx.origin}/internal/media-status/${vineHash}`, {
        headers: { authorization: "Bearer media-status-secret-only" },
      }),
    );
    equal(unconfiguredStatus.status, 503);
    equal(unconfiguredStatus.headers.get("retry-after"), "5");

    // 6. /api/bunny-playback/<parent> (#440): allows active AND pending public videos, denies age-gated.
    const selActive = await parityApp(new Request(`${ctx.origin}/api/bunny-playback/${vineHash}`));
    equal(selActive.status, 200);
    equal(await selActive.json(), {
      version: 1,
      host: "media-bunny.divine.video",
      paths: [`/${vineHash}`],
    });
    const selPending = await parityApp(
      new Request(`${ctx.origin}/api/bunny-playback/${pendingHash}`),
    );
    equal(selPending.status, 200);
    equal(await selPending.json(), {
      version: 1,
      host: "media-bunny.divine.video",
      paths: [`/${pendingHash}`],
    });
    const selGated = await parityApp(new Request(`${ctx.origin}/api/bunny-playback/${gatedHash}`));
    equal(selGated.status, 404);

    // 7. End-to-end takedown of an already-cached active blob: purge triggered, immediate 401/404 uncached.
    const purgesBefore = ctx.purger.purged.length;
    const modResp = await parityApp(
      new Request(`${ctx.origin}/admin/moderate`, {
        method: "POST",
        headers: {
          authorization: "Bearer webhook-secret-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({ sha256: vineHash, action: "BAN" }),
      }),
    );
    equal(modResp.status, 200);
    equal(ctx.purger.purged.length > purgesBefore, true);
    equal(ctx.purger.purged[ctx.purger.purged.length - 1], vineHash);
    const afterBanGet = await parityApp(new Request(`${ctx.origin}/${vineHash}/720p.mp4`));
    equal(afterBanGet.status, 404);
    equal(afterBanGet.headers.get("cdn-cache-control"), "no-store");
    const afterBanSel = await parityApp(
      new Request(`${ctx.origin}/api/bunny-playback/${vineHash}`),
    );
    equal(afterBanSel.status, 404);
    const afterBanStatus = await parityApp(
      new Request(`${ctx.origin}/internal/media-status/${vineHash}`, {
        headers: { authorization: "Bearer media-status-secret-only" },
      }),
    );
    equal(await afterBanStatus.json(), { sha256: vineHash, status: "banned", quarantined: false });

    // 8. cachePendingPublic: true caches unauthenticated, unquarantined pending media at the CDN edge
    // while keeping age-restricted, authenticated, and quarantined pending blobs strictly no-store.
    const pendingCachedApp = createApp({
      origin: ctx.origin,
      catalog: ctx.catalog,
      blobs: ctx.blobs,
      purger: ctx.purger,
      secrets: { adminToken: "admin-secret" },
      cache: {
        publicMediaCaching: true,
        cachePendingPublic: true,
        browserMaxAgeSecs: 300,
        edgeMaxAgeSecs: 86400,
      },
      now: () => ctx.now,
    });
    const cachedPending = await pendingCachedApp(new Request(`${ctx.origin}/${pendingHash}`));
    equal(cachedPending.status, 200);
    equal(cachedPending.headers.get("cache-control"), "public, max-age=300, s-maxage=86400");
    equal(cachedPending.headers.get("cdn-cache-control"), "public, max-age=86400");
    await cachedPending.body?.cancel();

    // Authenticated request on a pending blob stays uncached.
    const authPending = await pendingCachedApp(
      new Request(`${ctx.origin}/${pendingHash}`, {
        headers: { authorization: "Bearer admin-secret" },
      }),
    );
    equal(authPending.status, 200);
    equal(authPending.headers.get("cache-control"), "private, no-store");
    equal(authPending.headers.get("cdn-cache-control"), "no-store");
    await authPending.body?.cancel();

    // Age-restricted blob stays uncached even when cachePendingPublic is enabled.
    const gatedPendingApp = await pendingCachedApp(new Request(`${ctx.origin}/${gatedHash}`));
    equal(gatedPendingApp.status, 401);
    equal(gatedPendingApp.headers.get("cdn-cache-control"), "no-store");
  } finally {
    ctx.db.close();
  }
});

Deno.test("vanish drain waits for the tombstone, erasure and configured CDN purge", async () => {
  const ctx = await setup();
  try {
    const hash = "e".repeat(64);
    const owner = "b".repeat(64);
    await ctx.blobs.write(hash, new Uint8Array([1]), "video/mp4");
    const row = {
      hash,
      owners: [owner],
      revision: 1,
      uploaded: ctx.now,
      size: 1,
      type: "video/mp4",
      status: "active" as const,
      ageRestricted: false,
      held: false,
      gate: null,
      cleanupPending: false,
    };
    await ctx.catalog.cas(hash, null, row);
    // The B2 writer has persisted the job but has not published its tombstone yet.
    await ctx.catalog.enqueuePurge(hash, "admin_vanish", true, ctx.now, owner);
    const drain = () =>
      ctx.app(
        new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.drainToken}` },
        }),
      );
    equal(await (await drain()).json(), { result: 0, pending: 1, errors: 0, unknown: 0 });
    equal(ctx.blobs.store.has(hash), true);
    equal(await ctx.catalog.countPendingVanish(owner), 1);
    await ctx.catalog.cas(hash, 1, {
      ...row,
      revision: 2,
      status: "deleted",
      owners: [],
      cleanupPending: true,
    });
    const withoutPurger = createApp({
      origin: ctx.origin,
      catalog: ctx.catalog,
      blobs: ctx.blobs,
      secrets: { adminToken: ctx.adminToken },
      writesEnabled: true,
      now: () => ctx.now,
    });
    const request = () =>
      new Request(`${ctx.origin}/admin/api/vanish`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
        body: JSON.stringify({ pubkey: owner }),
      });
    const failed = await withoutPurger(request());
    equal(failed.status, 500);
    equal((await failed.json()).fully_deleted, 0);
    equal(ctx.blobs.store.has(hash), false);
    equal(await ctx.catalog.countPendingVanish(owner), 1);
    equal((await ctx.app(request())).status, 200);
    equal(ctx.blobs.store.has(hash), false);
    equal(ctx.purger.purged, [hash]);

    // A retry of an old job must never delete a different owner's repost
    // or count its still-present bytes as a fresh physical deletion.
    await ctx.catalog.enqueuePurge(hash, "admin_vanish", true, ctx.now, owner);
    await ctx.catalog.cas(hash, 3, { ...row, revision: 4, owners: ["c".repeat(64)] });
    await ctx.blobs.write(hash, new Uint8Array([1]), "video/mp4");
    const superseded = await ctx.app(request());
    equal(superseded.status, 200);
    equal((await superseded.json()).fully_deleted, 0);
    equal(ctx.blobs.store.has(hash), true);
    equal(await ctx.catalog.countPendingVanish(owner), 0);
  } finally {
    ctx.db.close();
  }
});

Deno.test("cursorless vanish finishes long empty scans without forgetting earlier holds", async () => {
  const ctx = await setup();
  try {
    const owner = "c".repeat(64);
    const held = {
      hash: "a".repeat(64),
      owners: [owner],
      revision: 1,
      uploaded: ctx.now,
      size: 1,
      type: "video/mp4",
      status: "deleted" as const,
      ageRestricted: false,
      held: true,
      gate: null,
      cleanupPending: false,
    };
    let heldAt: number | null = 1;
    let pages = 0;
    ctx.catalog.list = (_owner, _limit, cursor) => {
      pages++;
      const offset = cursor ? Number(cursor.slice(3)) : 0;
      return Promise.resolve({
        items: offset === heldAt ? [held] : [],
        nextCursor: offset < 125 ? `kv:${offset + 1}` : null,
      });
    };
    const post = async () => {
      pages = 0;
      const res = await ctx.app(
        new Request(`${ctx.origin}/admin/api/vanish`, {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
      equal(pages <= 20, true);
      return res.status;
    };
    for (let i = 0; i < 13; i++) equal(await post(), 202);
    heldAt = null;
    let status = 202;
    for (let i = 0; i < 30 && status === 202; i++) status = await post();
    equal(status, 200);
    equal(await ctx.catalog.getVanishCursor(owner), null);
  } finally {
    ctx.db.close();
  }
});

Deno.test("admin vanish rechecks primary after a concurrent legacy promotion", async () => {
  const ctx = await setup();
  try {
    const owner = "a".repeat(64);
    const hashes = Array.from({ length: 11 }, (_, i) => i.toString(16).padStart(64, "0"));
    const catalog = new FastlyKvOverlayCatalog(ctx.catalog, {
      storeId: "synthetic-store",
      apiToken: "synthetic",
      backfillOnRead: true,
      vanishImportVerified: true,
    }, (input) => {
      const key = decodeURIComponent(String(input).split("/keys/")[1]);
      const value = key === `list:${owner}`
        ? hashes
        : key.startsWith("blob:")
        ? { owner, status: "active", uploaded: ctx.now, size: 1 }
        : null;
      return Promise.resolve(
        new Response(value ? JSON.stringify(value) : null, { status: value ? 200 : 404 }),
      );
    });
    const cas = catalog.cas.bind(catalog);
    catalog.cas = async (...args) => {
      if (args[0] === hashes[0] && args[1] === 0) await catalog.get(hashes[10]);
      return cas(...args);
    };
    const app = createApp({
      origin: ctx.origin,
      catalog,
      blobs: ctx.blobs,
      purger: ctx.purger,
      writesEnabled: true,
      secrets: { adminToken: ctx.adminToken },
      now: () => ctx.now,
    });
    const post = () =>
      app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
    const first = await post();
    equal((await ctx.catalog.get(hashes[10]))?.owners, [owner]);
    equal(first.status, 202);
    equal((await first.json()).fully_deleted, 10);
    // The next scan finishes the legacy page and rediscovers the
    // promoted primary record. A fresh sweep can now detach it.
    equal((await post()).status, 202);
    equal((await post()).status, 200);
    equal((await ctx.catalog.get(hashes[10]))?.owners, []);
  } finally {
    ctx.db.close();
  }
});

Deno.test("account completion counts jobs created during final owner verification", async () => {
  const ctx = await setup();
  try {
    const hash = "d".repeat(64);
    const owner = "e".repeat(64);
    const list = ctx.catalog.list.bind(ctx.catalog);
    let scans = 0;
    ctx.catalog.list = async (...args) => {
      if (++scans === 2) await ctx.catalog.enqueuePurge(hash, "user_vanish", true, ctx.now, owner);
      return await list(...args);
    };
    const response = await ctx.app(
      new Request(ctx.origin + "/admin/api/vanish?cursor=1:" + hash, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
        body: JSON.stringify({ pubkey: owner }),
      }),
    );
    equal(scans, 2);
    equal(response.status, 202);
    equal((await response.json()).pending, 1);
  } finally {
    ctx.db.close();
  }
});

Deno.test("a ban before or after owner cleanup prevents repost without interrupting erasure", async () => {
  const ctx = await setup();
  try {
    for (const before of [true, false]) {
      const body = new Uint8Array([1, 2, before ? 3 : 4]);
      const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", body)));
      const key = generateSecretKey();
      const upload = () =>
        ctx.app(
          new Request(ctx.origin + "/upload", {
            method: "PUT",
            body,
            headers: {
              authorization: blossomAuth(key, "upload", ctx.now, hash),
              "content-type": "image/jpeg",
            },
          }),
        );
      const ban = () =>
        ctx.app(
          new Request(ctx.origin + "/admin/moderate", {
            method: "POST",
            headers: { authorization: `Bearer ${ctx.adminToken}` },
            body: JSON.stringify({ sha256: hash, action: "BAN" }),
          }),
        );
      equal((await upload()).status, 201);
      equal(
        (await ctx.app(
          new Request(ctx.origin + "/" + hash, {
            method: "DELETE",
            headers: { authorization: blossomAuth(key, "delete", ctx.now, hash) },
          }),
        )).status,
        202,
      );
      if (before) equal((await ban()).status, 200);
      const drain = await ctx.app(
        new Request(ctx.origin + "/admin/api/b2-cdn-purge/drain", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.drainToken}` },
        }),
      );
      equal((await drain.json()).pending, 0);
      if (!before) equal((await ban()).status, 200);
      equal((await ctx.catalog.get(hash))?.ownerDeleted, undefined);
      equal((await upload()).status, 503);
      equal(ctx.blobs.store.has(hash), false);
    }
  } finally {
    ctx.db.close();
  }
});

Deno.test("admin vanish catches a held legacy row promoted during prefix verification", async () => {
  const ctx = await setup();
  try {
    const owner = "a".repeat(64);
    const hash = "b".repeat(64);
    let reads = 0;
    const catalog: FastlyKvOverlayCatalog = new FastlyKvOverlayCatalog(ctx.catalog, {
      storeId: "synthetic-store",
      apiToken: "synthetic",
      backfillOnRead: true,
      vanishImportVerified: true,
    }, async (input): Promise<Response> => {
      const key = decodeURIComponent(String(input).split("/keys/")[1]);
      if (key === `list:${owner}`) {
        // Verification has already listed the primary when this read promotes the row.
        if (++reads === 2) await catalog.get(hash);
        return Response.json([hash]);
      }
      if (key === `blob:${hash}`) {
        return Response.json({ owner, status: "active", uploaded: ctx.now, size: 1 });
      }
      if (key === `tombstone:${hash}`) return Response.json({});
      return new Response(null, { status: 404 });
    });
    const app = createApp({
      origin: ctx.origin,
      catalog,
      blobs: ctx.blobs,
      purger: ctx.purger,
      writesEnabled: true,
      secrets: { adminToken: ctx.adminToken },
      now: () => ctx.now,
    });
    const response = await app(
      new Request(ctx.origin + "/admin/api/vanish?cursor=kv:1", {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
        body: JSON.stringify({ pubkey: owner }),
      }),
    );
    equal((await ctx.catalog.get(hash))?.held, true);
    equal(response.status, 202);
    equal((await response.json()).vanished, false);
  } finally {
    ctx.db.close();
  }
});

Deno.test("a lost acknowledgement clears the old purge but keeps a same-owner upload pending", async () => {
  const ctx = await setup();
  try {
    const body = new Uint8Array([4, 5, 6]);
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", body)));
    const key = generateSecretKey();
    const upload = () =>
      ctx.app(
        new Request(ctx.origin + "/upload", {
          method: "PUT",
          body,
          headers: {
            authorization: blossomAuth(key, "upload", ctx.now, hash),
            "content-type": "image/jpeg",
          },
        }),
      );
    const vanish = () =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: getPublicKey(key) }),
        }),
      );
    equal((await upload()).status, 201);
    equal(
      (await ctx.app(
        new Request(ctx.origin + "/" + hash, {
          method: "DELETE",
          headers: { authorization: blossomAuth(key, "delete", ctx.now, hash) },
        }),
      )).status,
      202,
    );
    const complete = ctx.catalog.completePurge.bind(ctx.catalog);
    ctx.catalog.completePurge = () => Promise.reject(new Error("lost acknowledgement"));
    equal((await vanish()).status, 500);
    ctx.catalog.completePurge = complete;
    equal((await ctx.catalog.get(hash))?.cleanupPending, false);
    const write = ctx.blobs.write.bind(ctx.blobs);
    ctx.blobs.write = async (...args) => {
      await write(...args);
      throw new Error("lost storage reply");
    };
    equal((await upload()).ok, false);
    const gate = (await ctx.catalog.get(hash))?.gate;
    equal(Boolean(gate), true);
    const admin = (path: string, payload: object) =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/" + path, {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify(payload),
        }),
      );
    const bulk = await admin("bulk-approve", { hashes: [hash] });
    equal((await bulk.json()).approved, 0);
    equal((await admin("moderate", { sha256: hash, action: "approve" })).status, 409);
    equal((await admin("restore", { sha256: hash })).status, 409);
    // A reservation approved by an earlier runtime still belongs to the repost.
    const row = (await ctx.catalog.get(hash))!;
    equal(
      await ctx.catalog.cas(hash, row.revision, {
        ...row,
        revision: row.revision + 1,
        status: "active",
      }),
      true,
    );
    const result = await vanish();
    equal(result.status, 202);
    const pending = await result.json();
    equal([pending.vanished, pending.pending, pending.fully_deleted], [false, 1, 0]);
    equal(await ctx.catalog.countPendingVanish(getPublicKey(key)), 0);
    equal((await ctx.catalog.get(hash))?.gate, gate);
    equal(ctx.blobs.store.has(hash), true);
    equal(ctx.blobs.deletedPrefixes, [hash]);
  } finally {
    ctx.db.close();
  }
});

Deno.test("SQL attributes deletion to the correct repost after a lost acknowledgement", async () => {
  const ctx = await setup();
  try {
    const hash = "f".repeat(64);
    const owner = "b".repeat(64);
    const other = "c".repeat(64);
    const row = {
      hash,
      size: 1,
      type: "image/jpeg",
      uploaded: ctx.now,
      status: "active" as const,
      held: false,
      gate: null,
      cleanupPending: false,
      ageRestricted: false,
    };
    const detach = (who: string, revision: number) =>
      ctx.catalog.cas(hash, revision - 1, {
        ...row,
        revision,
        owners: [],
        status: "deleted",
        ownerDeleted: true,
        cleanupPending: true,
      }, {
        purge: { reason: "owner_delete", vanishOwner: who, deleteB2: true, createdAt: ctx.now },
      });
    const vanish = (pubkey: string) =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey }),
        }),
      );
    await ctx.catalog.cas(hash, null, { ...row, revision: 1, owners: [owner] });
    equal(await detach(owner, 2), true);
    const complete = ctx.catalog.completePurge.bind(ctx.catalog);
    ctx.catalog.completePurge = () => Promise.reject(new Error("lost acknowledgement"));
    equal((await vanish(owner)).status, 500);
    ctx.catalog.completePurge = complete;
    equal(await ctx.catalog.cas(hash, 3, { ...row, revision: 4, owners: [other] }), true);
    await ctx.blobs.write(hash, new Uint8Array([2]), row.type);
    equal(await detach(other, 5), true);
    const result = await vanish(owner);
    equal(result.status, 200);
    equal((await result.json()).fully_deleted, 0);
    equal(ctx.blobs.store.has(hash), true);
    equal(await ctx.catalog.countPendingVanish(other), 1);
    equal((await (await vanish(other)).json()).fully_deleted, 1);
    equal(ctx.blobs.store.has(hash), false);
  } finally {
    ctx.db.close();
  }
});

Deno.test("admin vanish requires verified legacy import and counts malformed list entries", async () => {
  const ctx = await setup();
  try {
    const owner = "a".repeat(64);
    const hash = "b".repeat(64);
    const overlay = (vanishImportVerified?: boolean) =>
      new FastlyKvOverlayCatalog(ctx.catalog, {
        storeId: "synthetic-store",
        apiToken: "synthetic",
        vanishImportVerified,
      }, (input) => {
        const key = decodeURIComponent(String(input).split("/keys/")[1]);
        const value = key === `list:${owner}`
          ? ["invalid", null]
          : key === `blob:${hash}`
          ? { owner, uploaded: ctx.now, size: 2, status: "deleted" }
          : key === `tombstone:${hash}`
          ? {}
          : null;
        return Promise.resolve(value ? Response.json(value) : new Response(null, { status: 404 }));
      });
    const post = (catalog: FastlyKvOverlayCatalog) =>
      createApp({
        origin: ctx.origin,
        catalog,
        blobs: ctx.blobs,
        purger: ctx.purger,
        secrets: { adminToken: ctx.adminToken },
        writesEnabled: true,
        now: () => ctx.now,
      })(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner, reason: "synthetic sweep" }),
        }),
      );
    const legacy = overlay();
    const row = (await legacy.get(hash))!;
    equal(row.held, true);
    const blocked = await post(legacy);
    equal(blocked.status, 503);
    equal((await blocked.json()).vanished, false);
    equal(await ctx.catalog.cas(hash, null, { ...row, revision: 1 }), true);
    const response = await post(overlay(true));
    equal(response.status, 202);
    const body = await response.json();
    equal(body.skipped_held, 1);
    equal(body.reason, "synthetic sweep");
    equal(body.malformed_hash_exceptions, 2);
    const outage = await post(
      new FastlyKvOverlayCatalog(ctx.catalog, {
        storeId: "synthetic-store",
        apiToken: "synthetic",
        vanishImportVerified: true,
      }, () => Promise.reject(new Error("legacy list unavailable"))),
    );
    equal(outage.status, 202);
    const deferred = await outage.json();
    equal(deferred.pending, 1);
    equal(deferred.errors, 1);
  } finally {
    ctx.db.close();
  }
});

Deno.test("admin vanish distinguishes deferred holds, attempted failures and unavailable catalogs", async () => {
  const ctx = await setup();
  try {
    const owner = "b".repeat(64);
    const post = () =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner, reason: "retry" }),
        }),
      );
    for (const held of [true, false]) {
      const hash = (held ? "c" : "d").repeat(64);
      await ctx.catalog.cas(hash, null, {
        revision: 1,
        hash,
        size: 1,
        type: "image/jpeg",
        uploaded: ctx.now,
        owners: [owner],
        status: "active",
        held,
        ageRestricted: false,
        gate: null,
        cleanupPending: false,
      });
    }
    const origPurgeHash = ctx.purger.purgeHash.bind(ctx.purger);
    ctx.purger.purgeHash = () => Promise.reject(new Error("unavailable"));
    const mixed = await post();
    const result = await mixed.json();
    equal(mixed.status, 202);
    equal(result.pending, 1);
    equal(result.errors, 1);
    equal(result.skipped_held, 1);
    equal(await ctx.catalog.countPendingVanish(owner), 1);
    // When listing fails while CDN purge is also failing, the fallback CDN
    // attempt fails too: the queued job counts toward errors (while staying
    // durable) and the held owner stays pending.
    ctx.catalog.list = () => Promise.reject(new Error("unavailable"));
    const retryFailedCdn = await post();
    const retryFailedCdnBody = await retryFailedCdn.json();
    equal(retryFailedCdn.status, 202);
    equal(retryFailedCdnBody.pending, 1);
    equal(retryFailedCdnBody.errors, 2);
    equal(await ctx.catalog.countPendingVanish(owner), 1);
    // Once CDN purge succeeds, the independent SQL count still sees both the
    // held owner and the deferred queued job when the listing fails.
    ctx.purger.purgeHash = origPurgeHash;
    const retry = await post();
    const retryBody = await retry.json();
    equal(retry.status, 202);
    equal(retryBody.pending, 2);
    equal(retryBody.errors, 1);
    ctx.catalog.countPendingVanish = () => Promise.reject(new Error("unavailable"));
    // Even if countPendingVanish also fails, the fallback purge read still
    // verified the live detached job whose CDN purge succeeded -> 202 pending: 1.
    const partialOutage = await post();
    const partialOutageBody = await partialOutage.json();
    equal(partialOutage.status, 202);
    equal(partialOutageBody.pending, 1);
    equal(partialOutageBody.errors, 1);
    equal(partialOutageBody.vanished, false);
    // When queue listing is also unavailable, no pending work is observable -> 503.
    ctx.catalog.listPendingVanishPurges = () => Promise.reject(new Error("unavailable"));
    const failed = await post();
    const failure = await failed.json();
    equal(failed.status, 503);
    equal(failure.reason, "retry");
    equal(failure.pending, 0);
    equal(failure.errors, 1);
    equal(failure.vanished, false);
  } finally {
    ctx.db.close();
  }
});

Deno.test("known deferred work survives a later queue or count outage", async () => {
  for (const morePages of [true, false]) {
    const ctx = await setup();
    try {
      const owner = "b".repeat(64);
      for (let i = 0; i < (morePages ? 11 : 1); i++) {
        const hash = i.toString(16).padStart(64, "0");
        await ctx.catalog.cas(hash, null, {
          revision: 1,
          hash,
          size: 1,
          type: "image/jpeg",
          uploaded: ctx.now,
          owners: [owner],
          status: "active",
          held: false,
          ageRestricted: false,
          gate: null,
          cleanupPending: false,
        });
      }
      if (morePages) {
        ctx.catalog.listPendingVanishPurges = () => Promise.reject(new Error("queue unavailable"));
      } else {
        ctx.blobs.deletePrefix = () => Promise.resolve({ deleted: 1, remaining: true });
        ctx.catalog.countPendingVanish = () => Promise.reject(new Error("count unavailable"));
      }
      const result = await ctx.app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
      equal(result.status, 202);
      const body = await result.json();
      equal(body.pending, morePages ? 11 : 1);
      equal(body.errors, 1);
      equal(body.vanished, false);
    } finally {
      ctx.db.close();
    }
  }
});

Deno.test("drain preserves counters and later jobs when retry scheduling fails", async () => {
  const ctx = await setup();
  try {
    const drain = () =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/b2-cdn-purge/drain", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.drainToken}` },
        }),
      );
    await ctx.catalog.enqueuePurge("a".repeat(64), "test", true, ctx.now);
    await ctx.catalog.enqueuePurge("b".repeat(64), "test", false, ctx.now);
    ctx.blobs.deletePrefix = () => Promise.reject(new Error("erase failed"));
    ctx.catalog.deferPurge = () => Promise.reject(new Error("scheduling failed"));
    equal(await (await drain()).json(), { result: 1, pending: 1, errors: 1, unknown: 0 });
    equal((await ctx.catalog.listDuePurges(ctx.now, 10)).map((job) => job.hash), ["a".repeat(64)]);
    ctx.catalog.listDuePurges = () => Promise.reject(new Error("queue unavailable"));
    const failed = await drain();
    equal(failed.status, 503);
    equal(await failed.json(), { result: 0, pending: 0, errors: 1, unknown: 0 });
  } finally {
    ctx.db.close();
  }
});

Deno.test("a failed resumed scan retains earlier SQL holds in the pending count", async () => {
  const ctx = await setup();
  try {
    const owner = "a".repeat(64);
    const last = "f".repeat(64);
    for (let i = 0; i <= 100; i++) {
      const hash = i === 100 ? last : i.toString(16).padStart(64, "0");
      equal(
        await ctx.catalog.cas(hash, null, {
          revision: 1,
          hash,
          size: 1,
          type: "image/jpeg",
          uploaded: ctx.now - i,
          owners: [owner],
          status: "active",
          held: i < 100,
          ageRestricted: false,
          gate: null,
          cleanupPending: false,
        }),
        true,
      );
    }
    const post = () =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
    const first = await post();
    equal(first.status, 202);
    equal((await first.json()).skipped_held, 100);
    const holds = ctx.catalog.getQuarantineHolds.bind(ctx.catalog);
    ctx.catalog.getQuarantineHolds = (hash) =>
      hash === last ? Promise.reject(new Error("lookup unavailable")) : holds(hash);
    const resumed = await post();
    const body = await resumed.json();
    equal(resumed.status, 202);
    equal(body.pending > 0, true);
    equal(body.errors, 1);
    equal(body.vanished, false);
    ctx.catalog.getQuarantineHolds = holds;
    const recovered = await post();
    equal(recovered.status, 202);
    equal((await recovered.json()).fully_deleted, 1);
  } finally {
    ctx.db.close();
  }
});

Deno.test("canonical holds and gates need no quarantine lookup and do not block later erasure", async () => {
  const ctx = await setup();
  try {
    const owner = "b".repeat(64);
    const post = () =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
    const insert = (hash: string, held: boolean, gate: string | null, age: number) =>
      ctx.catalog.cas(hash, null, {
        revision: 1,
        hash,
        size: 1,
        type: "image/jpeg",
        uploaded: ctx.now - age,
        owners: [owner],
        status: "active",
        held,
        gate,
        ageRestricted: false,
        cleanupPending: false,
      });
    const actionable = "d".repeat(64);
    const holds = ctx.catalog.getQuarantineHolds.bind(ctx.catalog);
    ctx.catalog.getQuarantineHolds = (hash) =>
      hash === actionable ? holds(hash) : Promise.reject(new Error("unavailable"));
    await insert("a".repeat(64), true, null, 0);
    const first = await post();
    equal(first.status, 202);
    equal((await first.json()).pending, 1);
    await insert("c".repeat(64), false, "incomplete", 1);
    await insert(actionable, false, null, 2);
    const second = await post();
    equal(second.status, 202);
    const body = await second.json();
    equal(body.skipped_held, 2);
    equal(body.pending, 2);
    equal(body.errors, 0);
    equal(body.fully_deleted, 1);
  } finally {
    ctx.db.close();
  }
});

Deno.test("lost acknowledgement credits confirmed erasure exactly once without a repost", async () => {
  const ctx = await setup();
  try {
    const owner = "b".repeat(64);
    const hash = "d".repeat(64);
    await ctx.catalog.cas(hash, null, {
      hash,
      revision: 1,
      owners: [owner],
      uploaded: ctx.now,
      size: 1,
      type: "image/jpeg",
      held: false,
      gate: null,
      cleanupPending: false,
      status: "active",
      ageRestricted: false,
    });
    await ctx.blobs.write(hash, new Uint8Array([1]), "image/jpeg");
    const post = () =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
    const complete = ctx.catalog.completePurge.bind(ctx.catalog);
    ctx.catalog.completePurge = () => Promise.reject(new Error("lost acknowledgement"));
    const first = await post();
    equal(first.status, 500);
    const failed = await first.json();
    equal(failed.vanished, false);
    equal(failed.errors, 1);
    equal(await ctx.catalog.countPendingVanish(owner), 1);
    ctx.catalog.completePurge = complete;
    const retry = await post();
    equal(retry.status, 200);
    const done = await retry.json();
    equal(done.vanished, true);
    equal(failed.fully_deleted, 1);
    equal(done.fully_deleted, 0);
    equal(ctx.blobs.deletedPrefixes, [hash]);
    equal(await ctx.catalog.countPendingVanish(owner), 0);
  } finally {
    ctx.db.close();
  }
});

Deno.test("SQL rolls back the deletion and owner index when queue insertion fails", async () => {
  const ctx = await setup();
  try {
    const owner = "a".repeat(64);
    const hash = "c".repeat(64);
    await ctx.catalog.cas(hash, null, {
      revision: 1,
      hash,
      size: 1,
      type: "image/jpeg",
      uploaded: ctx.now,
      owners: [owner],
      status: "active",
      held: false,
      ageRestricted: false,
      gate: null,
      cleanupPending: false,
    });
    const post = () =>
      ctx.app(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
    ctx.db.exec(`CREATE TRIGGER reject_purge BEFORE INSERT ON purge_outbox
      BEGIN SELECT RAISE(ABORT, 'outbox unavailable'); END;`);
    for (let attempt = 0; attempt < 2; attempt++) {
      const failed = await post();
      equal(failed.status, 503);
      equal((await failed.json()).vanished, false);
      equal((await ctx.catalog.get(hash))?.owners, [owner]);
      equal((await ctx.catalog.list(owner, 1)).items.length, 1);
      equal(ctx.blobs.deletedPrefixes, []);
    }
    ctx.db.exec("DROP TRIGGER reject_purge");
    const retry = await post();
    equal(retry.status, 200);
    equal((await retry.json()).fully_deleted, 1);
    equal(ctx.blobs.deletedPrefixes, [hash]);
  } finally {
    ctx.db.close();
  }
});

Deno.test("explicit and cursorless SQL retries agree on failure after clean and held pages", async () => {
  for (const scenario of ["clean", "held", "explicit", "late", "multiple"]) {
    const held = scenario === "held";
    const ctx = await setup();
    try {
      const owner = "b".repeat(64);
      for (
        let i = held ? -1 : 0;
        i <= (scenario === "multiple" ? 24 : scenario === "explicit" ? 20 : 10);
        i++
      ) {
        const hash = (i + 1).toString(16).padStart(64, "0");
        await ctx.catalog.cas(hash, null, {
          revision: 1,
          hash,
          size: 1,
          type: "image/jpeg",
          uploaded: ctx.now - i,
          owners: [owner],
          status: "active",
          held: i < 0,
          ageRestricted: false,
          gate: null,
          cleanupPending: false,
        });
      }
      const post = (query = "") =>
        ctx.app(
          new Request(ctx.origin + "/admin/api/vanish" + query, {
            method: "POST",
            headers: { authorization: `Bearer ${ctx.adminToken}` },
            body: JSON.stringify({ pubkey: owner }),
          }),
        );
      const first = await post();
      equal(first.status, 202);
      let page = await first.json();
      equal(page.fully_deleted, 10);
      equal(Boolean(page.next_cursor), true);
      if (scenario === "multiple") {
        equal(page.pending, 15);
        continue;
      }
      if (scenario === "explicit") {
        page = await (await post("?cursor=" + encodeURIComponent(page.next_cursor))).json();
        equal(page.fully_deleted, 10);
        equal(Boolean(page.next_cursor), true);
      }
      if (scenario === "late") {
        const hash = "f".repeat(64);
        await ctx.catalog.cas(hash, null, {
          revision: 1,
          hash,
          size: 1,
          type: "image/jpeg",
          uploaded: ctx.now + 1,
          owners: [owner],
          status: "active",
          held: true,
          ageRestricted: false,
          gate: null,
          cleanupPending: false,
        });
      }
      ctx.db.exec(`CREATE TRIGGER reject_purge BEFORE INSERT ON purge_outbox
        BEGIN SELECT RAISE(ABORT, 'outbox unavailable'); END;`);
      const deferred = held || scenario === "late";
      for (const query of ["?cursor=" + encodeURIComponent(page.next_cursor), ""]) {
        const retry = await post(query);
        const body = await retry.json();
        equal(body.errors, 1);
        equal(body.pending, deferred ? 1 : 0);
        equal(retry.status, deferred ? 202 : 503);
      }
    } finally {
      ctx.db.close();
    }
  }
});

Deno.test("a restored moderation deletion cannot acknowledge a later owner deletion", async () => {
  const ctx = await setup();
  try {
    const sk = generateSecretKey();
    const owner = getPublicKey(sk);
    const hash = "f".repeat(64);
    await ctx.catalog.cas(hash, null, {
      revision: 1,
      hash,
      size: 1,
      type: "image/jpeg",
      uploaded: ctx.now,
      owners: [owner],
      status: "active",
      held: false,
      ageRestricted: false,
      gate: null,
      cleanupPending: false,
    });
    const app = createApp({
      origin: ctx.origin,
      catalog: ctx.catalog,
      blobs: ctx.blobs,
      writesEnabled: true,
      now: () => ctx.now,
      secrets: { adminToken: ctx.adminToken },
    });
    const admin = (path: string) =>
      new Request(ctx.origin + "/admin/api/" + path, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
        body: JSON.stringify({ sha256: hash, action: "delete", pubkey: owner }),
      });
    equal((await app(admin("moderate"))).status, 200);
    equal((await app(admin("restore"))).status, 200);
    equal(
      (await app(
        new Request(ctx.origin + "/" + hash, {
          method: "DELETE",
          headers: { authorization: blossomAuth(sk, "delete", ctx.now, hash) },
        }),
      )).status,
      202,
    );
    const drain = await app(admin("b2-cdn-purge/drain?max=1"));
    equal((await drain.json()).result, 1);
    equal((await ctx.catalog.get(hash))?.cleanupPending, true);
    equal(ctx.blobs.deletedPrefixes, []);
    equal((await app(admin("vanish"))).status, 500);
    equal((await ctx.catalog.get(hash))?.cleanupPending, true);
    const done = await ctx.app(admin("vanish"));
    equal(done.status, 200);
    equal((await done.json()).fully_deleted, 1);
    equal((await ctx.catalog.get(hash))?.cleanupPending, false);
  } finally {
    ctx.db.close();
  }
});

Deno.test("drain retains ordinary jobs until a configured purger succeeds", async () => {
  const ctx = await setup();
  try {
    const hashes = ["a", "b", "c"].map((c) => c.repeat(64));
    const reasons = ["admin_soft_delete", "quarantine", "moderate_deleted"];
    for (const [i, hash] of hashes.entries()) {
      await ctx.catalog.enqueuePurge(hash, reasons[i], i === 2, ctx.now);
    }
    const drain = (purger?: CdnPurger) =>
      createApp({
        origin: ctx.origin,
        catalog: ctx.catalog,
        blobs: ctx.blobs,
        purger,
        secrets: { adminToken: ctx.adminToken },
        writesEnabled: true,
        now: () => ctx.now + (purger ? 60 : 0),
      })(
        new Request(ctx.origin + "/admin/api/b2-cdn-purge/drain", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
        }),
      );
    equal(await (await drain()).json(), { result: 0, pending: 3, errors: 3, unknown: 0 });
    equal((await ctx.catalog.listDuePurges(ctx.now + 60, 10)).length, 3);
    equal(await (await drain(ctx.purger)).json(), { result: 3, pending: 0, errors: 0, unknown: 0 });
    equal(ctx.purger.purged, hashes);
    equal(await ctx.catalog.listDuePurges(ctx.now + 60, 10), []);
  } finally {
    ctx.db.close();
  }
});

Deno.test("admin vanish retries a bucket mismatch before crediting an empty B2 listing", async () => {
  const ctx = await setup();
  try {
    const owner = "a".repeat(64);
    const hash = "b".repeat(64);
    await ctx.catalog.cas(hash, null, {
      hash,
      owners: [owner],
      revision: 1,
      uploaded: ctx.now,
      status: "active",
      size: 1,
      type: "image/jpeg",
      gate: null,
      ageRestricted: false,
      held: false,
      cleanupPending: false,
    });
    const bucket = "synthetic-media";
    const listed: string[] = [];
    const post = (bucketId: string) => {
      const blobs = new B2Blobs({
        region: "us-east-005",
        bucket,
        prefix: "media/",
        allowCanonicalRoot: true,
        id: "synthetic",
        key: "synthetic",
        eraser: { id: "synthetic", key: "synthetic", bucketId },
      }, (input, init) => {
        if (String(input).endsWith("/b2_authorize_account")) {
          return Promise.resolve(Response.json({
            authorizationToken: "synthetic",
            apiInfo: {
              storageApi: {
                apiUrl: "https://api.invalid",
                allowed: {
                  buckets: [{
                    id: bucketId,
                    name: bucketId === "media-id" ? bucket : "synthetic-metadata",
                  }],
                  capabilities: ["listFiles", "deleteFiles"],
                  namePrefix: "media/",
                },
              },
            },
          }));
        }
        if (!String(input).endsWith("/b2_list_file_versions")) {
          throw new Error("unexpected request");
        }
        listed.push(JSON.parse(String(init?.body)).bucketId);
        return Promise.resolve(Response.json({ files: [], nextFileName: null }));
      });
      return createApp({
        origin: ctx.origin,
        catalog: ctx.catalog,
        blobs,
        purger: ctx.purger,
        writesEnabled: true,
        secrets: { adminToken: ctx.adminToken },
        now: () => ctx.now,
      })(
        new Request(ctx.origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: `Bearer ${ctx.adminToken}` },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
    };
    const failed = await post("metadata-id");
    const body = await failed.json();
    equal(failed.status, 500);
    equal(body.vanished, false);
    equal(body.fully_deleted, 0);
    equal(body.errors, 1);
    equal(listed, []);
    // CDN invalidation runs immediately even when B2 eraser authorization fails.
    equal(ctx.purger.purged, [hash]);
    equal((await ctx.catalog.get(hash))?.cleanupPending, true);
    equal(await ctx.catalog.countPendingVanish(owner), 1);
    const retry = await post("media-id");
    equal(retry.status, 200);
    equal((await retry.json()).fully_deleted, 1);
    equal(listed, ["media-id"]);
    equal(ctx.purger.purged, [hash, hash]);
    equal(await ctx.catalog.countPendingVanish(owner), 0);
  } finally {
    ctx.db.close();
  }
});

Deno.test("SQL upgrade backfills singular-owner held rows without re-indexing explicit empty owners", async () => {
  const db = new DatabaseSync(":memory:");
  try {
    const schema = await Deno.readTextFile("schema.sql");
    const upgradeSql = await Deno.readTextFile("upgrade_vanish.sql");
    db.exec(schema.split("CREATE TABLE IF NOT EXISTS purge_outbox")[0]);
    db.exec(`
      CREATE TABLE purge_outbox(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        hash TEXT NOT NULL CHECK(length(hash) = 64),
        reason TEXT NOT NULL,
        delete_b2 INTEGER NOT NULL DEFAULT 0,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_retry_at INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL DEFAULT 0
      );
    `);

    const heldOwner = "a".repeat(64);
    const detachedOwner = "b".repeat(64);
    const heldHash = "1".repeat(64);
    const detachedHash = "2".repeat(64);
    const now = 1800000000;
    db.prepare(
      "INSERT INTO blobs(hash, revision, status, held, uploaded, owner, body) VALUES (?, 1, 'deleted', 1, ?, ?, ?)",
    ).run(
      heldHash,
      now,
      heldOwner,
      JSON.stringify({
        hash: heldHash,
        revision: 1,
        size: 10,
        type: "video/mp4",
        uploaded: now,
        owner: heldOwner.toUpperCase(),
        status: "deleted",
        ageRestricted: false,
        held: true,
        gate: null,
        cleanupPending: false,
      }),
    );
    db.prepare(
      "INSERT INTO blobs(hash, revision, status, held, uploaded, owner, body) VALUES (?, 2, 'deleted', 0, ?, '', ?)",
    ).run(
      detachedHash,
      now,
      JSON.stringify({
        hash: detachedHash,
        revision: 2,
        size: 10,
        type: "video/mp4",
        uploaded: now,
        owners: [],
        owner: detachedOwner,
        status: "deleted",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
    );

    db.exec(upgradeSql);
    db.exec(schema);

    const catalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
    equal((await catalog.get(heldHash))?.owners[0], heldOwner);
    equal((await catalog.get(detachedHash))?.owners.length, 0);
    const app = createApp({
      origin: "https://media.divine.video",
      catalog,
      blobs: new FakeBlobs(),
      purger: new FakePurger(),
      secrets: { adminToken: "synthetic-admin-token" },
      writesEnabled: true,
      now: () => now,
    });
    const vanish = (pubkey: string) =>
      app(
        new Request("https://media.divine.video/admin/api/vanish", {
          method: "POST",
          headers: { authorization: "Bearer synthetic-admin-token" },
          body: JSON.stringify({ pubkey, reason: "gdpr" }),
        }),
      );

    const heldRes = await vanish(heldOwner);
    equal(heldRes.status, 202);
    const heldBody = await heldRes.json();
    equal(heldBody.vanished, false);
    equal(heldBody.pending, 1);
    equal(heldBody.skipped_held, 1);
    equal(heldBody.errors, 0);

    const detachedRes = await vanish(detachedOwner);
    equal(detachedRes.status, 200);
    const detachedBody = await detachedRes.json();
    equal(detachedBody.vanished, true);
    equal(detachedBody.pending, 0);
    equal(detachedBody.errors, 0);
  } finally {
    db.close();
  }
});

type PublicationSource = "upload" | "mirror";

async function publicationFixture() {
  const ctx = await setup();
  const { origin, catalog, blobs, purger, adminToken, now } = ctx;
  const bytes = new Uint8Array([9, 7, 3]);
  const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
  const sk = generateSecretKey();
  const owner = getPublicKey(sk);
  let clock = now;
  const advance = (seconds: number) => clock += seconds;
  const app = createApp({
    origin,
    catalog,
    blobs,
    purger,
    secrets: {
      adminToken,
      transcoderWebhookSecret: ctx.webhookSecret,
      purgeDrainToken: ctx.drainToken,
    },
    now: () => clock,
    writesEnabled: true,
    upstreams: {
      fetcher: () =>
        Promise.resolve(new Response(bytes, { headers: { "content-type": "image/jpeg" } })),
    },
  });
  const upload = () =>
    app(
      new Request(origin + "/upload", {
        method: "PUT",
        body: bytes,
        headers: {
          authorization: blossomAuth(sk, "upload", clock, hash),
          "content-type": "image/jpeg",
        },
      }),
    );
  const mirror = () =>
    app(
      new Request(origin + "/mirror", {
        method: "PUT",
        headers: {
          authorization: blossomAuth(sk, "mirror", clock),
          "content-type": "application/json",
        },
        body: JSON.stringify({ url: "https://cdn.example.com/clip.jpg" }),
      }),
    );
  const vanish = () =>
    app(
      new Request(origin + "/admin/api/vanish", {
        method: "POST",
        headers: { authorization: "Bearer " + adminToken },
        body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
      }),
    );
  const subtitles = () =>
    app(
      new Request(origin + "/v1/subtitles/jobs", {
        method: "POST",
        headers: { authorization: blossomAuth(sk, "media", clock) },
        body: JSON.stringify({ video_sha256: hash }),
      }),
    );
  return { ...ctx, app, advance, upload, mirror, vanish, subtitles, bytes, hash, sk, owner };
}

Deno.test("offline SQL repair of a stopped UUID upload restores held erasure without publishing", async () => {
  const { db, catalog, hash, owner, vanish, blobs, bytes, now, app, origin } =
    await publicationFixture();
  try {
    const gate = crypto.randomUUID();
    equal(
      await catalog.cas(hash, null, {
        hash,
        revision: 1,
        size: bytes.length,
        type: "image/jpeg",
        uploaded: now,
        owners: [],
        status: "pending",
        ageRestricted: false,
        held: true,
        gate,
        cleanupPending: false,
      }),
      true,
    );
    await blobs.write(hash, bytes, "image/jpeg");
    const row = (await catalog.get(hash))!;
    equal([row.gate, row.owners], [gate, []]);
    equal(await withdrawSettledWrite(catalog, hash, { gate }, row.revision), false);

    // The writer is stopped and the uploader independently verified offline.
    equal(
      await catalog.cas(hash, row.revision, {
        ...row,
        revision: row.revision + 1,
        owners: [owner],
        gate: `withdrawn:upload:${gate}`,
      }),
      true,
    );
    equal((await vanish()).status, 202);
    equal(blobs.deletedPrefixes, []);
    const repaired = (await catalog.get(hash))!;
    equal(repaired.held, true);
    equal(
      await catalog.cas(hash, repaired.revision, {
        ...repaired,
        revision: repaired.revision + 1,
        held: false,
      }),
      true,
    );
    equal((await app(new Request(origin + "/" + hash))).status, 404);
    const done = await vanish();
    equal(done.status, 200);
    equal((await done.json()).fully_deleted, 1);
    equal(blobs.store.has(hash), false);
  } finally {
    db.close();
  }
});

for (const source of ["upload", "mirror"] as const) {
  Deno.test(`a delayed ${source} keeps account erasure pending until publication`, () =>
    checkDelayedWrite(source));
  Deno.test(`a lost ${source} write reply keeps the hash gated and erasure pending`, () =>
    checkLostReply(source));
  Deno.test(`status callbacks cannot invalidate the ${source} reservation during storage`, () =>
    checkCallbacks(source));
  Deno.test(`a moderation purge cannot finish ahead of the ${source} storage write`, () =>
    checkModerationPurge(source));
}

async function checkDelayedWrite(source: PublicationSource) {
  const {
    db,
    blobs,
    purger,
    catalog,
    app,
    [source]: publish,
    mirror,
    upload,
    vanish,
    subtitles,
    origin,
    now,
    sk,
    owner,
    hash,
  } = await publicationFixture();
  const entered = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  const write = blobs.write.bind(blobs);
  let writes = 0;
  blobs.write = async (...args) => {
    if (++writes === 1) {
      entered.resolve();
      await release.promise;
    }
    await write(...args);
  };
  try {
    const first = publish();
    await entered.promise;
    const reserved = await catalog.get(hash);
    const competing = await mirror();
    const during = await vanish();
    const pending = await during.json();
    equal(competing.status, 409);
    equal(during.status, 202);
    equal([pending.vanished, pending.pending, pending.fully_deleted], [false, 1, 0]);
    equal(reserved?.owners, [owner]);
    equal(reserved?.gate?.startsWith(`${source}:`), true);
    equal((await subtitles()).status, 404);
    equal(await catalog.getSubtitleByHash(hash, "en"), null);
    equal((await app(new Request(origin + "/" + hash))).status, 404);
    equal((await upload()).status, 503);
    equal(
      (await app(
        new Request(origin + "/" + hash, {
          method: "DELETE",
          headers: { authorization: blossomAuth(sk, "delete", now, hash) },
        }),
      )).status,
      409,
    );
    equal(blobs.deletedPrefixes, []);
    release.resolve();
    equal((await first).status, source === "mirror" ? 200 : 201);
    equal((await catalog.get(hash))?.gate, null);
    equal((await subtitles()).status, 202);
    equal((await mirror()).status, 200);
    equal(writes, 1);
    const done = await vanish();
    equal(done.status, 200);
    const result = await done.json();
    equal([result.vanished, result.fully_deleted, result.pending, result.errors], [true, 1, 0, 0]);
    equal(blobs.deletedPrefixes, [hash]);
    equal(purger.purged, [hash]);
    equal((await (await vanish()).json()).fully_deleted, 0);
    equal(blobs.store.has(hash), false);
  } finally {
    release.resolve();
    db.close();
  }
}

async function checkLostReply(source: PublicationSource) {
  const { db, blobs, catalog, [source]: publish, vanish, subtitles, hash, owner } =
    await publicationFixture();
  const write = blobs.write.bind(blobs);
  blobs.write = async (...args) => {
    await write(...args);
    throw new Error("lost storage reply");
  };
  try {
    equal((await publish()).status, 503);
    equal((await subtitles()).status, 404);
    equal(blobs.store.has(hash), true);
    equal((await publish()).status, source === "mirror" ? 409 : 503);
    const during = await vanish();
    equal(during.status, 202);
    const pending = await during.json();
    equal([pending.vanished, pending.pending, pending.fully_deleted], [false, 1, 0]);
    const reserved = await catalog.get(hash);
    equal(reserved?.owners, [owner]);
    equal(reserved?.gate?.startsWith(`${source}:`), true);
    equal(blobs.deletedPrefixes, []);
    // Only offline evidence that the writer stopped permits this transition.
    const ticket = { gate: reserved!.gate! };
    equal(await withdrawSettledWrite(catalog, hash, ticket, reserved!.revision + 1), false);
    equal(
      await withdrawSettledWrite(catalog, hash, { gate: source + ":stale" }, reserved!.revision),
      false,
    );
    equal((await vanish()).status, 202);
    equal(await withdrawSettledWrite(catalog, hash, ticket, reserved!.revision), true);
    equal((await subtitles()).status, 404);
    equal((await vanish()).status, 200);
    equal(blobs.deletedPrefixes, [hash]);
    equal(blobs.store.has(hash), false);
  } finally {
    db.close();
  }
}

Deno.test("a mirror checks quarantine before storage and again before publication", async () => {
  const { db, blobs, catalog, mirror, vanish, hash, now } = await publicationFixture();
  const cas = catalog.cas.bind(catalog);
  const write = blobs.write.bind(blobs);
  try {
    catalog.cas = async (...args) => {
      await catalog.addQuarantineHold(hash, "before-reservation", now);
      return await cas(...args);
    };
    equal((await mirror()).status, 409);
    equal(blobs.store.has(hash), false);
    equal(await catalog.get(hash), null);
    catalog.cas = cas;
    await catalog.removeQuarantineHold(hash, "before-reservation");
    blobs.write = async (...args) => {
      await write(...args);
      await catalog.addQuarantineHold(hash, "during-write", now);
    };
    equal((await mirror()).status, 409);
    equal(Boolean((await catalog.get(hash))?.gate), true);
    equal((await vanish()).status, 202);
    equal(blobs.deletedPrefixes, []);
    await catalog.removeQuarantineHold(hash, "during-write");
    equal((await vanish()).status, 200);
    equal(blobs.store.has(hash), false);
  } finally {
    db.close();
  }
});

async function checkCallbacks(source: PublicationSource) {
  const { app, db, blobs, catalog, origin, [source]: publish, vanish, hash, webhookSecret } =
    await publicationFixture();
  const callback = (kind: string) =>
    app(
      new Request(origin + "/admin/" + kind + "-status", {
        method: "POST",
        headers: { authorization: "Bearer " + webhookSecret },
        body: JSON.stringify({ sha256: hash, status: "complete", generation: 1 }),
      }),
    );
  const write = blobs.write.bind(blobs);
  const statuses: number[] = [];
  blobs.write = async (...args) => {
    for (const kind of ["transcode", "transcript"]) statuses.push((await callback(kind)).status);
    await write(...args);
  };
  try {
    const result = await publish();
    equal(statuses, [503, 503]);
    equal(result.status, source === "mirror" ? 200 : 201);
    equal((await catalog.get(hash))?.gate, null);
    for (const kind of ["transcode", "transcript"]) equal((await callback(kind)).status, 200);
    equal((await vanish()).status, 200);
    equal(blobs.store.has(hash), false);
  } finally {
    db.close();
  }
}

async function checkModerationPurge(source: PublicationSource) {
  const {
    app,
    db,
    blobs,
    catalog,
    [source]: publish,
    vanish,
    hash,
    now,
    advance,
    origin,
    adminToken,
    drainToken,
  } = await publicationFixture();
  const write = blobs.write.bind(blobs);
  let moderationStatus = 0;
  let counters: unknown;
  const drainOnce = async () => {
    const drain = await app(
      new Request(origin + "/admin/api/b2-cdn-purge/drain", {
        method: "POST",
        headers: { authorization: "Bearer " + drainToken },
      }),
    );
    return await drain.json();
  };
  blobs.write = async (...args) => {
    moderationStatus = (await app(
      new Request(origin + "/admin/api/moderate", {
        method: "POST",
        headers: { authorization: "Bearer " + adminToken },
        body: JSON.stringify({ sha256: hash, action: "DELETE" }),
      }),
    )).status;
    counters = await drainOnce();
    await write(...args);
  };
  try {
    equal((await publish()).status, source === "mirror" ? 409 : 503);
    equal(moderationStatus, 200);
    equal(counters, { result: 0, pending: 1, errors: 0, unknown: 0 });
    equal(blobs.deletedPrefixes, []);
    equal((await catalog.get(hash))?.cleanupPending, true);
    equal((await publish()).status, source === "mirror" ? 409 : 503);
    equal((await catalog.listDuePurges(now + 60, 10)).length, 1);
    advance(61);
    equal(await drainOnce(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal(blobs.deletedPrefixes, [hash]);
    equal(blobs.store.has(hash), false);
    equal((await publish()).status, source === "mirror" ? 409 : 503);
    equal((await vanish()).status, 200);
  } finally {
    db.close();
  }
}

Deno.test("a rejected storage write allows erasure but an uncertain one stays pending", async () => {
  for (const status of [403, 503]) {
    const { db, blobs, catalog, upload, vanish, app, origin, hash } = await publicationFixture();
    const store = new B2Blobs({
      region: "us-east-005",
      bucket: "synthetic-bucket",
      prefix: "blossom-runtime-spike/00000000-0000-4000-8000-000000000001/",
      id: "test",
      key: "test",
    }, () => Promise.resolve(new Response(null, { status })));
    blobs.write = store.write.bind(store);
    try {
      equal((await upload()).status, 503);
      equal((await app(new Request(origin + "/" + hash))).status, 404);
      equal((await vanish()).status, status === 403 ? 200 : 202);
      equal(blobs.deletedPrefixes, status === 403 ? [hash] : []);
      equal((await catalog.get(hash))?.owners.length, status === 403 ? 0 : 1);
    } finally {
      db.close();
    }
  }
});

Deno.test("withdrawing an upload preserves a legal hold and never restores unpublished bytes", async () => {
  const { db, app, blobs, catalog, hash, origin, adminToken, upload, vanish } =
    await publicationFixture();
  const admin = (action: string) =>
    app(
      new Request(origin + "/admin/api/" + action, {
        method: "POST",
        headers: { authorization: "Bearer " + adminToken },
        body: JSON.stringify({ sha256: hash, legal_hold: true }),
      }),
    );
  const write = blobs.write.bind(blobs);
  blobs.write = async (...args) => {
    await write(...args);
    equal((await admin("delete")).status, 200);
  };
  try {
    equal((await upload()).status, 503);
    equal((await vanish()).status, 202);
    equal((await catalog.get(hash))?.held, true);
    equal(blobs.deletedPrefixes, []);
    equal((await admin("restore")).status, 200);
    equal((await catalog.get(hash))?.status, "deleted");
    equal((await app(new Request(origin + "/" + hash))).status, 404);
    equal((await vanish()).status, 200);
    equal(blobs.store.has(hash), false);
  } finally {
    db.close();
  }
});

for (const source of ["mirror", "upload"] as const) {
  Deno.test(`a refused ${source} permits a fresh write after storage recovers`, async () => {
    const {
      db,
      blobs,
      app,
      catalog,
      origin,
      hash,
      bytes,
      owner,
      now,
      [source]: publish,
      vanish,
    } = await publicationFixture();
    const store = new B2Blobs({
      region: "us-east-005",
      bucket: "synthetic-bucket",
      prefix: "blossom-runtime-spike/00000000-0000-4000-8000-000000000001/",
      id: "test",
      key: "test",
    }, () => Promise.resolve(new Response(null, { status: 403 })));
    const write = blobs.write.bind(blobs);
    try {
      blobs.write = store.write.bind(store);
      equal((await publish()).status, 503);
      const reserved = (await catalog.get(hash))!;
      equal(reserved.gate?.startsWith("withdrawn:"), true);
      equal(reserved.owners, [owner]);

      // A different account retrying the withdrawn hash (even while storage still
      // refuses writes) must NOT replace the recorded owner or mutate the row.
      const otherSk = generateSecretKey();
      const otherOwner = getPublicKey(otherSk);
      const otherRetry = source === "upload"
        ? await app(
          new Request(origin + "/upload", {
            method: "PUT",
            body: bytes,
            headers: {
              authorization: blossomAuth(otherSk, "upload", now, hash),
              "content-type": "image/jpeg",
            },
          }),
        )
        : await app(
          new Request(origin + "/mirror", {
            method: "PUT",
            headers: {
              authorization: blossomAuth(otherSk, "mirror", now),
              "content-type": "application/json",
            },
            body: JSON.stringify({ url: "https://cdn.example.com/clip.jpg" }),
          }),
        );
      equal(otherRetry.status, source === "mirror" ? 409 : 503);
      const stillReserved = (await catalog.get(hash))!;
      equal(stillReserved.revision, reserved.revision);
      equal(stillReserved.owners, [owner]);
      equal(
        (await catalog.list(owner, 10, null, { includeAllOwned: true }))
          .items.map((r) => r.hash),
        [hash],
      );
      equal(
        (await catalog.list(otherOwner, 10, null, { includeAllOwned: true })).items,
        [],
      );

      blobs.write = write;
      await catalog.addQuarantineHold(hash, "retry-hold", reserved.uploaded);
      equal((await publish()).status, 403);
      equal(blobs.store.has(hash), false);
      await catalog.removeQuarantineHold(hash, "retry-hold");
      const head = await app(
        new Request(origin + "/upload", { method: "HEAD", headers: { "x-sha256": hash } }),
      );
      equal(head.status, 200);
      equal(head.headers.get("x-exists"), null);
      equal((await publish()).status, source === "mirror" ? 200 : 201);
      equal(blobs.store.has(hash), true);
      equal((await catalog.get(hash))?.gate, null);
      equal((await catalog.get(hash))?.revision, reserved.revision + 2);
      equal((await vanish()).status, 200);
      equal(blobs.store.has(hash), false);
    } finally {
      db.close();
    }
  });
}

for (
  const mode of ["GCS fallback", "GCS bucket only", "delegated upload", "delegated upload and GCS"]
) {
  Deno.test(`admin vanish refuses originals outside B2 (${mode})`, async () => {
    const { db, catalog, origin, adminToken, purger, now } = await setup();
    try {
      const owner = "a".repeat(64);
      const hash = "b".repeat(64);
      const row = {
        hash,
        owners: [owner],
        revision: 1,
        uploaded: now,
        status: "active" as const,
        size: 1,
        type: "image/jpeg",
        gate: null,
        ageRestricted: false,
        held: false,
        cleanupPending: false,
      };
      equal(await catalog.cas(hash, null, row), true);
      const fallback = mode === "GCS fallback" || mode === "delegated upload and GCS";
      const blobs = new B2Blobs(
        {
          region: "us-east-005",
          bucket: "synthetic-media",
          prefix: "",
          allowCanonicalRoot: true,
          id: "synthetic",
          key: "synthetic",
          gcsFallback: fallback
            ? { bucket: "originals", id: "synthetic", key: "synthetic" }
            : mode === "GCS bucket only"
            ? { bucket: "originals" }
            : undefined,
        },
        (input) =>
          Promise.resolve(
            new URL((input as Request).url).hostname === "storage.googleapis.com"
              ? new Response("x")
              : new Response(null, { status: 404 }),
          ),
      );
      // A successful empty B2 listing says nothing about the upstream original.
      let deletes = 0;
      blobs.deletePrefix = () => {
        deletes++;
        return Promise.resolve({ deleted: 0, remaining: false });
      };
      const original = await blobs.read(hash, new Request(origin + "/" + hash));
      equal(original.status, fallback ? 200 : 404);
      if (fallback) equal(await original.text(), "x");
      const app = createApp({
        origin,
        catalog,
        blobs,
        purger,
        secrets: { adminToken },
        writesEnabled: true,
        now: () => now,
        upstreams: mode.startsWith("delegated")
          ? { uploadServiceUrl: "https://upload.invalid" }
          : undefined,
      });
      const res = await app(
        new Request(origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: "Bearer " + adminToken },
          body: JSON.stringify({ pubkey: owner }),
        }),
      );
      const body = await res.json();
      equal([res.status, body.vanished, body.fully_deleted, body.errors], [503, false, 0, 1]);
      equal((await catalog.get(hash))?.owners, [owner]);
      equal([deletes, purger.purged, await catalog.listDuePurges(now, 1)], [0, [], []]);
    } finally {
      db.close();
    }
  });
}

Deno.test("CDN purge runs immediately on partial, throwing, null-rejecting, blocked, hold-lookup-failing, and held B2 vanish erasures while job stays pending", async () => {
  for (
    const mode of [
      "partial",
      "throwing",
      "null-reject",
      "blocked",
      "hold-lookup-error",
      "held",
    ] as const
  ) {
    const { db, catalog, blobs, purger, hash, owner, vanish, upload, now } =
      await publicationFixture();
    try {
      equal((await upload()).status, 201);
      let attempts = 0;
      const origDeletePrefix = blobs.deletePrefix.bind(blobs);
      const origGetHolds = catalog.getQuarantineHolds.bind(catalog);
      let failHoldLookup = false;
      catalog.getQuarantineHolds = (h) =>
        failHoldLookup
          ? Promise.reject(new Error("quarantine hold lookup unavailable"))
          : origGetHolds(h);
      const b2Started = Promise.withResolvers<void>();
      const releaseB2 = Promise.withResolvers<void>();
      const cdnPurged = Promise.withResolvers<void>();
      if (mode === "blocked") {
        const origPurge = purger.purgeHash.bind(purger);
        purger.purgeHash = async (h) => {
          await origPurge(h);
          cdnPurged.resolve();
        };
      }
      blobs.deletePrefix = (prefix) => {
        attempts++;
        if (mode === "partial" && attempts === 1) {
          return Promise.resolve({ deleted: 1, remaining: true });
        }
        if (mode === "throwing" && attempts === 1) {
          return Promise.reject(new Error("B2 temporary outage"));
        }
        if (mode === "null-reject" && attempts === 1) {
          return Promise.reject(null);
        }
        if (mode === "blocked" && attempts === 1) {
          b2Started.resolve();
          return releaseB2.promise.then(() => ({ deleted: 1, remaining: true }));
        }
        return origDeletePrefix(prefix);
      };

      if (mode === "held" || mode === "hold-lookup-error") {
        // Simulate a hold or hold-lookup outage after the last-owner detachment commits.
        const row = (await catalog.get(hash))!;
        equal(
          await catalog.cas(
            hash,
            row.revision,
            {
              ...row,
              revision: row.revision + 1,
              owners: [],
              status: "deleted",
              cleanupPending: true,
              held: mode === "held",
              deletedAt: now,
            },
            {
              purge: {
                reason: "admin_vanish",
                deleteB2: true,
                createdAt: now,
                vanishOwner: owner,
              },
            },
          ),
          true,
        );
        if (mode === "hold-lookup-error") failHoldLookup = true;
      }

      const firstPromise = vanish();
      if (mode === "blocked") {
        // CDN purge must fire while deletePrefix is still blocked/in-flight.
        await b2Started.promise;
        await cdnPurged.promise;
        equal(purger.purged, [hash]);
        equal((await catalog.get(hash))?.cleanupPending, true);
        releaseB2.resolve();
      }
      const first = await firstPromise;
      const firstBody = await first.json();
      // CDN invalidation must run on the very first attempt regardless of B2 error/remaining/hold/hold-lookup failure.
      equal(purger.purged, [hash]);
      equal(firstBody.vanished, false);
      equal(firstBody.fully_deleted, 0);
      equal((await catalog.get(hash))?.cleanupPending, true);
      equal((await catalog.listPendingVanishPurges(owner, 10)).length, 1);

      if (mode === "partial" || mode === "blocked") {
        equal(first.status, 202);
        equal(firstBody.pending, 1);
        equal(firstBody.errors, 0);
        equal(attempts, 1);
      } else if (mode === "throwing" || mode === "null-reject") {
        equal(first.status, 500);
        equal(firstBody.pending, 0);
        equal(firstBody.errors, 1);
        equal(attempts, 1);
      } else if (mode === "hold-lookup-error") {
        equal(first.status, 500);
        equal(firstBody.pending, 0);
        equal(firstBody.errors, 1);
        equal(attempts, 0);
        failHoldLookup = false;
      } else {
        equal(first.status, 202);
        equal(firstBody.pending, 1);
        equal(firstBody.errors, 0);
        equal(attempts, 0);
        const heldRow = (await catalog.get(hash))!;
        equal(
          await catalog.cas(hash, heldRow.revision, {
            ...heldRow,
            revision: heldRow.revision + 1,
            held: false,
          }),
          true,
        );
      }

      const retry = await vanish();
      const retryBody = await retry.json();
      equal(retry.status, 200);
      equal(retryBody.vanished, true);
      equal(retryBody.fully_deleted, 1);
      equal(retryBody.pending, 0);
      equal(retryBody.errors, 0);
      equal((await catalog.get(hash))?.cleanupPending, false);
      equal(await catalog.listPendingVanishPurges(owner, 10), []);
      equal(blobs.store.has(hash), false);
      equal(purger.purged, [hash, hash]);
    } finally {
      db.close();
    }
  }
});

Deno.test("a blocked B2 erasure on one tombstone does not delay CDN purge of a second tombstone in vanish or drain", async () => {
  for (const endpoint of ["vanish", "drain"] as const) {
    const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
      await publicationFixture();
    try {
      const h1 = "1".repeat(64);
      const h2 = "2".repeat(64);
      for (const h of [h1, h2]) {
        await blobs.write(h, new Uint8Array([1, 2, 3]), "image/jpeg");
        equal(
          await catalog.cas(
            h,
            null,
            {
              hash: h,
              revision: 1,
              size: 3,
              type: "image/jpeg",
              uploaded: now,
              owners: [],
              status: "deleted",
              ageRestricted: false,
              held: false,
              gate: null,
              cleanupPending: true,
              deletedAt: now,
            },
            {
              purge: {
                reason: endpoint === "vanish" ? "admin_vanish" : "moderation_delete",
                deleteB2: true,
                createdAt: now,
                vanishOwner: endpoint === "vanish" ? owner : null,
              },
            },
          ),
          true,
        );
      }

      const h1Started = Promise.withResolvers<void>();
      const releaseH1 = Promise.withResolvers<void>();
      const bothPurged = Promise.withResolvers<void>();
      const origPurge = purger.purgeHash.bind(purger);
      purger.purgeHash = async (h) => {
        await origPurge(h);
        if (purger.purged.includes(h1) && purger.purged.includes(h2)) bothPurged.resolve();
      };
      const origDeletePrefix = blobs.deletePrefix.bind(blobs);
      blobs.deletePrefix = (prefix) => {
        if (prefix === h1) {
          h1Started.resolve();
          return releaseH1.promise.then(() => origDeletePrefix(prefix));
        }
        return origDeletePrefix(prefix);
      };

      const reqPromise = endpoint === "vanish"
        ? app(
          new Request(origin + "/admin/api/vanish", {
            method: "POST",
            headers: { authorization: "Bearer " + adminToken },
            body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
          }),
        )
        : app(
          new Request(origin + "/admin/api/b2-cdn-purge/drain", {
            method: "POST",
            headers: { authorization: "Bearer " + adminToken },
          }),
        );

      await h1Started.promise;
      // Both h1 and h2 must be invalidated at the CDN before h1's blocked B2 deletion resolves.
      await bothPurged.promise;
      equal(purger.purged.includes(h1), true);
      equal(purger.purged.includes(h2), true);
      equal((await catalog.get(h1))?.cleanupPending, true);
      releaseH1.resolve();

      const res = await reqPromise;
      equal(res.status, 200);
      const body = await res.json();
      if (endpoint === "vanish") {
        equal([body.vanished, body.fully_deleted, body.pending, body.errors], [true, 2, 0, 0]);
      } else {
        equal([body.result, body.pending, body.errors], [2, 0, 0]);
      }
      equal((await catalog.get(h1))?.cleanupPending, false);
      equal((await catalog.get(h2))?.cleanupPending, false);
    } finally {
      db.close();
    }
  }
});

Deno.test("a fatal catalog write failure on a later scanned blob does not prevent inline CDN purge of an earlier committed deletion", async () => {
  const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
    await publicationFixture();
  try {
    const h1 = "1".repeat(64);
    const h2 = "2".repeat(64);
    for (const [idx, h] of [h1, h2].entries()) {
      await blobs.write(h, new Uint8Array([1, 2, 3]), "image/jpeg");
      equal(
        await catalog.cas(h, null, {
          hash: h,
          revision: 1,
          size: 3,
          type: "image/jpeg",
          uploaded: now + (1 - idx),
          owners: [owner],
          status: "active",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: false,
        }),
        true,
      );
    }

    const origSetCursor = catalog.setVanishCursor.bind(catalog);
    let failCursor = true;
    catalog.setVanishCursor = (pk, cursor, ts, lease) =>
      failCursor
        ? Promise.reject(new Error("catalog cursor write unavailable"))
        : origSetCursor(pk, cursor, ts, lease);

    const postVanish = () =>
      app(
        new Request(origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: "Bearer " + adminToken },
          body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
        }),
      );

    // First attempt commits deletion of h1 and h2 then throws on cursor persistence.
    // CDN invalidation for committed deletions must still run inline while durable jobs remain queued.
    const first = await postVanish();
    const firstBody = await first.json();
    equal(first.status, 202);
    equal(firstBody.vanished, false);
    equal(firstBody.errors, 1);
    equal(purger.purged, [h1, h2]);
    equal((await catalog.get(h1))?.status, "deleted");
    equal((await catalog.get(h1))?.cleanupPending, true);
    equal((await catalog.listPendingVanishPurges(owner, 10)).length, 2);

    // Second attempt still throws on cursor persistence; queued committed deletions still get purged.
    const second = await postVanish();
    equal(second.status, 202);
    equal(purger.purged, [h1, h2, h1, h2]);

    // Third attempt throws on cursor persistence AND both fallback CDN purges reject:
    // the cursor outage plus two rejected fallback purges yield 503, errors: 3, pending: 0,
    // while both durable purge jobs remain queued for retry.
    const origPurge = purger.purgeHash.bind(purger);
    let failFallbackCdn = true;
    purger.purgeHash = (hash: string) =>
      failFallbackCdn ? Promise.reject(new Error("cdn unavailable")) : origPurge(hash);
    const third = await postVanish();
    const thirdBody = await third.json();
    equal(third.status, 503);
    equal(
      [thirdBody.vanished, thirdBody.fully_deleted, thirdBody.pending, thirdBody.errors],
      [false, 0, 0, 3],
    );
    equal((await catalog.listPendingVanishPurges(owner, 10)).length, 2);

    // Partial fallback CDN failure (only h1 rejects, h2 succeeds) reports 202, errors: 2, pending: 1.
    purger.purgeHash = (hash: string) =>
      hash === h1 ? Promise.reject(new Error("cdn unavailable")) : origPurge(hash);
    const partial = await postVanish();
    const partialBody = await partial.json();
    equal(partial.status, 202);
    equal(
      [partialBody.vanished, partialBody.fully_deleted, partialBody.pending, partialBody.errors],
      [false, 0, 1, 2],
    );
    equal((await catalog.listPendingVanishPurges(owner, 10)).length, 2);

    // Combined outage: cursor write fails, h1 CDN rejects, h2 CDN succeeds, and
    // countPendingVanish also fails -> h2's verified pending erasure still yields
    // 202, pending: 1, errors: 2 (never 503, pending: 0).
    const origCount = catalog.countPendingVanish.bind(catalog);
    catalog.countPendingVanish = () => Promise.reject(new Error("count unavailable"));
    const combinedOutage = await postVanish();
    const combinedBody = await combinedOutage.json();
    equal(combinedOutage.status, 202);
    equal(
      [
        combinedBody.vanished,
        combinedBody.fully_deleted,
        combinedBody.pending,
        combinedBody.errors,
      ],
      [false, 0, 1, 2],
    );
    equal((await catalog.listPendingVanishPurges(owner, 10)).length, 2);
    catalog.countPendingVanish = origCount;

    // Once cursor writes and CDN recover, retry erases both blobs and completes vanish.
    failFallbackCdn = false;
    purger.purgeHash = origPurge;
    failCursor = false;
    const done = await postVanish();
    const doneBody = await done.json();
    equal(done.status, 200);
    equal([doneBody.vanished, doneBody.fully_deleted, doneBody.pending, doneBody.errors], [
      true,
      2,
      0,
      0,
    ]);
    equal((await catalog.get(h1))?.cleanupPending, false);
    equal((await catalog.get(h2))?.cleanupPending, false);
    equal(blobs.store.has(h1), false);
    equal(blobs.store.has(h2), false);
  } finally {
    db.close();
  }
});

Deno.test("a purge queue backlog does not displace inline CDN invalidation for newly committed vanish deletions", async () => {
  const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
    await publicationFixture();
  try {
    // Seed 10 older held purge jobs that fill one drain page (maxMutations = 10).
    const backlog: string[] = [];
    for (let i = 0; i < 10; i++) {
      const h = `a${i.toString(16).padStart(63, "0")}`;
      backlog.push(h);
      await blobs.write(h, new Uint8Array([1]), "image/jpeg");
      equal(
        await catalog.cas(
          h,
          null,
          {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now - 100 + i,
            owners: [],
            status: "deleted",
            ageRestricted: false,
            held: true,
            gate: null,
            cleanupPending: true,
            deletedAt: now - 100,
          },
          {
            purge: {
              reason: "admin_vanish",
              deleteB2: true,
              createdAt: now - 100 + i,
              vanishOwner: owner,
            },
          },
        ),
        true,
      );
    }
    // Seed 10 fresh active sole-owner blobs for the same account.
    const fresh: string[] = [];
    for (let i = 0; i < 10; i++) {
      const h = `b${i.toString(16).padStart(63, "0")}`;
      fresh.push(h);
      await blobs.write(h, new Uint8Array([2]), "image/jpeg");
      equal(
        await catalog.cas(h, null, {
          hash: h,
          revision: 1,
          size: 1,
          type: "image/jpeg",
          uploaded: now + i,
          owners: [owner],
          status: "active",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: false,
        }),
        true,
      );
    }

    const res = await app(
      new Request(origin + "/admin/api/vanish", {
        method: "POST",
        headers: { authorization: "Bearer " + adminToken },
        body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
      }),
    );
    const body = await res.json();
    equal(res.status, 202);
    equal(body.vanished, false);
    // Every newly detached blob must have had its CDN copy invalidated immediately
    // even though the 10 older backlog jobs occupied the drain page.
    for (const h of fresh) {
      equal(purger.purged.includes(h), true);
      equal((await catalog.get(h))?.status, "deleted");
      equal((await catalog.get(h))?.cleanupPending, true);
    }
    for (const h of backlog) {
      equal(purger.purged.includes(h), true);
    }
    // Each hash is purged at most once per request.
    equal(purger.purged.length, new Set(purger.purged).size);
  } finally {
    db.close();
  }
});

Deno.test("admin vanish reports failed off-page inline CDN purges as errors, deduplicates drain failures, and retains jobs for retry", async () => {
  // 1. 10 older held backlog jobs fill the drain page; all 10 newly detached
  //    off-page hashes reject inline CDN purge -> 202, errors: 10, pending: 10,
  //    all 20 durable jobs retained, and retry erases all 10 once CDN recovers.
  {
    const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
      await publicationFixture();
    try {
      const freshSet = new Set<string>();
      for (let i = 0; i < 10; i++) {
        const h = `a${i.toString(16).padStart(63, "0")}`;
        await blobs.write(h, new Uint8Array([1]), "image/jpeg");
        equal(
          await catalog.cas(
            h,
            null,
            {
              hash: h,
              revision: 1,
              size: 1,
              type: "image/jpeg",
              uploaded: now - 100 + i,
              owners: [],
              status: "deleted",
              ageRestricted: false,
              held: true,
              gate: null,
              cleanupPending: true,
              deletedAt: now - 100,
            },
            {
              purge: {
                reason: "admin_vanish",
                deleteB2: true,
                createdAt: now - 100 + i,
                vanishOwner: owner,
              },
            },
          ),
          true,
        );
      }
      for (let i = 0; i < 10; i++) {
        const h = `b${i.toString(16).padStart(63, "0")}`;
        freshSet.add(h);
        await blobs.write(h, new Uint8Array([2]), "image/jpeg");
        equal(
          await catalog.cas(h, null, {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now + i,
            owners: [owner],
            status: "active",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: false,
          }),
          true,
        );
      }
      let failFreshCdn = true;
      const origPurge = purger.purgeHash.bind(purger);
      purger.purgeHash = (hash: string) => {
        if (failFreshCdn && freshSet.has(hash)) {
          return Promise.reject(new Error("cdn unavailable"));
        }
        return origPurge(hash);
      };

      const first = await app(
        new Request(origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: "Bearer " + adminToken },
          body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
        }),
      );
      const firstBody = await first.json();
      equal(first.status, 202);
      equal(firstBody.vanished, false);
      equal(firstBody.fully_deleted, 0);
      equal(firstBody.errors, 10);
      equal(firstBody.pending, 10);
      equal((await catalog.listPendingVanishPurges(owner, 50)).length, 20);

      // Once CDN recovers, retrying drains and erases the 10 retained jobs.
      failFreshCdn = false;
      const retry = await app(
        new Request(origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: "Bearer " + adminToken },
          body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
        }),
      );
      const retryBody = await retry.json();
      equal(retry.status, 202);
      equal(retryBody.vanished, false);
      equal(retryBody.fully_deleted, 10);
      equal(retryBody.errors, 0);
      equal(retryBody.pending, 10);
      equal((await catalog.listPendingVanishPurges(owner, 50)).length, 10);
    } finally {
      db.close();
    }
  }

  // 2. Partial backlog (5 held + 10 newly detached failing CDN): 5 fresh hashes
  //    fail on the drain page and 5 fail off-page -> deduplicated errors: 10,
  //    pending: 5, all 15 jobs retained.
  {
    const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
      await publicationFixture();
    try {
      const freshSet = new Set<string>();
      for (let i = 0; i < 5; i++) {
        const h = `c${i.toString(16).padStart(63, "0")}`;
        await blobs.write(h, new Uint8Array([1]), "image/jpeg");
        equal(
          await catalog.cas(
            h,
            null,
            {
              hash: h,
              revision: 1,
              size: 1,
              type: "image/jpeg",
              uploaded: now - 100 + i,
              owners: [],
              status: "deleted",
              ageRestricted: false,
              held: true,
              gate: null,
              cleanupPending: true,
              deletedAt: now - 100,
            },
            {
              purge: {
                reason: "admin_vanish",
                deleteB2: true,
                createdAt: now - 100 + i,
                vanishOwner: owner,
              },
            },
          ),
          true,
        );
      }
      for (let i = 0; i < 10; i++) {
        const h = `d${i.toString(16).padStart(63, "0")}`;
        freshSet.add(h);
        await blobs.write(h, new Uint8Array([2]), "image/jpeg");
        equal(
          await catalog.cas(h, null, {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now + i,
            owners: [owner],
            status: "active",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: false,
          }),
          true,
        );
      }
      const origPurge = purger.purgeHash.bind(purger);
      purger.purgeHash = (hash: string) => {
        if (freshSet.has(hash)) return Promise.reject(new Error("cdn unavailable"));
        return origPurge(hash);
      };

      const res = await app(
        new Request(origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: "Bearer " + adminToken },
          body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
        }),
      );
      const body = await res.json();
      equal(res.status, 202);
      equal(body.vanished, false);
      equal(body.errors, 10);
      equal(body.pending, 5);
      equal((await catalog.listPendingVanishPurges(owner, 50)).length, 15);
    } finally {
      db.close();
    }
  }

  // 3. When 10 older unheld backlog jobs complete while 10 off-page inline CDN
  //    purges reject, pending is 0 and errors is 10 -> HTTP 500, vanished: false,
  //    and the 10 failed jobs remain durable.
  {
    const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
      await publicationFixture();
    try {
      const freshSet = new Set<string>();
      for (let i = 0; i < 10; i++) {
        const h = `e${i.toString(16).padStart(63, "0")}`;
        await blobs.write(h, new Uint8Array([1]), "image/jpeg");
        equal(
          await catalog.cas(
            h,
            null,
            {
              hash: h,
              revision: 1,
              size: 1,
              type: "image/jpeg",
              uploaded: now - 100 + i,
              owners: [],
              status: "deleted",
              ageRestricted: false,
              held: false,
              gate: null,
              cleanupPending: true,
              deletedAt: now - 100,
            },
            {
              purge: {
                reason: "admin_vanish",
                deleteB2: true,
                createdAt: now - 100 + i,
                vanishOwner: owner,
              },
            },
          ),
          true,
        );
      }
      for (let i = 0; i < 10; i++) {
        const h = `f${i.toString(16).padStart(63, "0")}`;
        freshSet.add(h);
        await blobs.write(h, new Uint8Array([2]), "image/jpeg");
        equal(
          await catalog.cas(h, null, {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now + i,
            owners: [owner],
            status: "active",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: false,
          }),
          true,
        );
      }
      const origPurge = purger.purgeHash.bind(purger);
      purger.purgeHash = (hash: string) => {
        if (freshSet.has(hash)) return Promise.reject(new Error("cdn unavailable"));
        return origPurge(hash);
      };

      const res = await app(
        new Request(origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: "Bearer " + adminToken },
          body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
        }),
      );
      const body = await res.json();
      equal(res.status, 500);
      equal(body.vanished, false);
      equal(body.fully_deleted, 10);
      equal(body.errors, 10);
      equal(body.pending, 0);
      equal((await catalog.listPendingVanishPurges(owner, 50)).length, 10);
    } finally {
      db.close();
    }
  }
});

Deno.test("replayed explicit admin vanish cursor clears persisted cursor before 200 and blocks 200 if cursor removal fails", async () => {
  const { db, app, origin, adminToken, catalog, blobs, owner, now } = await publicationFixture();
  try {
    for (let i = 0; i < 21; i++) {
      const h = `c${i.toString(16).padStart(63, "0")}`;
      await blobs.write(h, new Uint8Array([1]), "image/jpeg");
      equal(
        await catalog.cas(h, null, {
          hash: h,
          revision: 1,
          size: 1,
          type: "image/jpeg",
          uploaded: now + i,
          owners: [owner],
          status: "active",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: false,
        }),
        true,
      );
    }

    const post = (cursor?: string) =>
      app(
        new Request(
          origin + "/admin/api/vanish" + (cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""),
          {
            method: "POST",
            headers: { authorization: "Bearer " + adminToken },
            body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
          },
        ),
      );

    const b1 = await (await post()).json();
    equal([b1.vanished, b1.fully_deleted], [false, 10]);
    const firstCursor = b1.next_cursor as string;
    equal(Boolean(firstCursor), true);

    const b2 = await (await post()).json();
    equal([b2.vanished, b2.fully_deleted], [false, 10]);
    equal(Boolean(await catalog.getVanishCursor(owner)), true);

    // Fail cursor clearing on the replayed explicit cursor -> must NOT return 200 vanished=true.
    const origSetCursor = catalog.setVanishCursor.bind(catalog);
    let failClear = true;
    catalog.setVanishCursor = (p, c, ts, lease) => {
      if (failClear && c === null) return Promise.reject(new Error("cursor delete failed"));
      return origSetCursor(p, c, ts, lease);
    };
    const failedClear = await post(firstCursor);
    const failedBody = await failedClear.json();
    equal(failedClear.status, 503);
    equal(failedBody.vanished, false);
    equal(failedBody.errors, 1);
    equal(Boolean(await catalog.getVanishCursor(owner)), true);

    // Once cursor clearing recovers, retry clears the persisted cursor and returns 200 vanished=true.
    failClear = false;
    const done = await post(firstCursor);
    const doneBody = await done.json();
    equal(done.status, 200);
    equal([doneBody.vanished, doneBody.pending, doneBody.errors], [true, 0, 0]);
    equal(await catalog.getVanishCursor(owner), null);
  } finally {
    db.close();
  }
});

Deno.test("purge drain bounds simultaneous catalog, B2, and CDN fetches within the 10-fetch concurrency budget across a 25-job batch", async () => {
  const { db, app, origin, adminToken, catalog, blobs, purger, now } = await publicationFixture();
  try {
    for (let i = 0; i < 25; i++) {
      const h = `d${i.toString(16).padStart(63, "0")}`;
      await blobs.write(h, new Uint8Array([1]), "image/jpeg");
      equal(
        await catalog.cas(
          h,
          null,
          {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now + i,
            owners: [],
            status: "deleted",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: true,
            deletedAt: now,
          },
          {
            purge: {
              reason: "moderation_delete",
              deleteB2: true,
              createdAt: now,
            },
          },
        ),
        true,
      );
    }

    // Track every underlying transport-level call (catalog reads/writes, holds,
    // B2 erasure + beforeDelete callback, and CDN purges) at the fetch boundary.
    let inFlight = 0;
    let peakInFlight = 0;
    const track = async <T>(fn: () => Promise<T>): Promise<T> => {
      inFlight++;
      if (inFlight > peakInFlight) peakInFlight = inFlight;
      try {
        await new Promise((r) => setTimeout(r, 2));
        return await fn();
      } finally {
        inFlight--;
      }
    };
    const origGet = catalog.get.bind(catalog);
    const origHolds = catalog.getQuarantineHolds.bind(catalog);
    const origCas = catalog.cas.bind(catalog);
    const origComplete = catalog.completePurge.bind(catalog);
    const origDefer = catalog.deferPurge.bind(catalog);
    const origPurge = purger.purgeHash.bind(purger);
    const origDelete = blobs.deletePrefix.bind(blobs);
    catalog.get = (h) => track(() => origGet(h));
    catalog.getQuarantineHolds = (h) => track(() => origHolds(h));
    catalog.cas = (...args) => track(() => origCas(...args));
    catalog.completePurge = (...args) => track(() => origComplete(...args));
    catalog.deferPurge = (...args) => track(() => origDefer(...args));
    purger.purgeHash = (h) => track(() => origPurge(h));
    (blobs as {
      deletePrefix: (
        prefix: string,
        stillDeletable?: () => Promise<boolean>,
      ) => Promise<{ deleted: number; remaining: boolean }>;
    }).deletePrefix = async (p: string, stillDeletable?: () => Promise<boolean>) => {
      if (stillDeletable) {
        const ok = await stillDeletable();
        if (!ok) return { deleted: 0, remaining: true };
      }
      return await track(() => origDelete(p));
    };

    const res = await app(
      new Request(origin + "/admin/api/b2-cdn-purge/drain?max=25", {
        method: "POST",
        headers: { authorization: "Bearer " + adminToken },
      }),
    );
    equal(res.status, 200);
    const body = await res.json();
    equal([body.result, body.pending, body.errors], [25, 0, 0]);
    // Separate fast (max 4) and B2 (max 4) limiters keep peak simultaneous
    // transport fetches <= 8 (strictly within Bunny's 10-concurrent-fetch limit).
    equal(peakInFlight <= 8, true);
    equal(peakInFlight >= 2, true);
  } finally {
    db.close();
  }
});

Deno.test("purge drain invalidates a fifth queued hash on CDN while four earlier B2 erasures are blocked", async () => {
  const { db, app, origin, adminToken, catalog, blobs, purger, now } = await publicationFixture();
  try {
    const hashes = Array.from({ length: 5 }, (_, i) => `e${i.toString(16).padStart(63, "0")}`);
    for (let i = 0; i < hashes.length; i++) {
      const h = hashes[i];
      await blobs.write(h, new Uint8Array([1]), "image/jpeg");
      equal(
        await catalog.cas(
          h,
          null,
          {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now + i,
            owners: [],
            status: "deleted",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: true,
            deletedAt: now,
          },
          {
            purge: {
              reason: "moderation_delete",
              deleteB2: true,
              createdAt: now,
            },
          },
        ),
        true,
      );
    }

    const blockedSet = new Set(hashes.slice(0, 4));
    const startedBlocked = new Set<string>();
    const releaseBlocked = Promise.withResolvers<void>();
    const allFivePurged = Promise.withResolvers<void>();
    const purgedOrder: string[] = [];

    const origPurge = purger.purgeHash.bind(purger);
    const origDelete = blobs.deletePrefix.bind(blobs);
    purger.purgeHash = async (h) => {
      await origPurge(h);
      purgedOrder.push(h);
      if (purgedOrder.length === 5) allFivePurged.resolve();
    };
    blobs.deletePrefix = async (p: string) => {
      if (blockedSet.has(p)) {
        startedBlocked.add(p);
        await releaseBlocked.promise;
      }
      return await origDelete(p);
    };

    const pendingRes = app(
      new Request(origin + "/admin/api/b2-cdn-purge/drain?max=10", {
        method: "POST",
        headers: { authorization: "Bearer " + adminToken },
      }),
    );

    // Wait for all 5 CDN purges to finish BEFORE releasing any of the 4 blocked B2 erasures.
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
    equal(purgedOrder.length, 5);
    equal(purgedOrder.includes(hashes[4]), true);
    equal(startedBlocked.size, 4);

    releaseBlocked.resolve();
    const res = await pendingRes;
    equal(res.status, 200);
    const body = await res.json();
    equal([body.result, body.pending, body.errors], [5, 0, 0]);
  } finally {
    db.close();
  }
});

Deno.test("admin vanish advances past a persistent per-hash hold lookup failure and erases later healthy blobs", async () => {
  const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
    await publicationFixture();
  try {
    // 11 unheld blobs spanning 2 pages (10-item page bound); the first hash
    // persistently fails getQuarantineHolds while the remaining 10 are healthy.
    const hashes = Array.from({ length: 11 }, (_, i) => `f${i.toString(16).padStart(63, "0")}`);
    for (let i = 0; i < hashes.length; i++) {
      const h = hashes[i];
      await blobs.write(h, new Uint8Array([1, 2, 3]), "image/jpeg");
      equal(
        await catalog.cas(h, null, {
          hash: h,
          revision: 1,
          size: 3,
          type: "image/jpeg",
          uploaded: now + (hashes.length - i),
          owners: [owner],
          status: "active",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: false,
        }),
        true,
      );
    }

    const failingHash = hashes[0];
    const origGetHolds = catalog.getQuarantineHolds.bind(catalog);
    let failFirst = true;
    catalog.getQuarantineHolds = (h) =>
      failFirst && h === failingHash
        ? Promise.reject(new Error("hold lookup unavailable for first hash"))
        : origGetHolds(h);

    const postVanish = () =>
      app(
        new Request(origin + "/admin/api/vanish", {
          method: "POST",
          headers: { authorization: "Bearer " + adminToken },
          body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
        }),
      );

    // First cursorless call fails on hashes[0] and erases the other 9 blobs on page 1
    // (10 total attempts within the per-call budget), persisting the cursor for page 2.
    const first = await postVanish();
    const firstBody = await first.json();
    equal(first.status, 202);
    equal(firstBody.vanished, false);
    equal(firstBody.fully_deleted, 9);
    equal(firstBody.pending, 1);
    equal(firstBody.errors, 1);

    // Second cursorless call resumes at page 2 and erases the 10th healthy blob.
    const secondPage = await postVanish();
    const secondPageBody = await secondPage.json();
    equal(secondPage.status, 202);
    equal(
      [
        secondPageBody.vanished,
        secondPageBody.fully_deleted,
        secondPageBody.pending,
        secondPageBody.errors,
      ],
      [false, 1, 1, 0],
    );
    // hashes[0] stays active and its bytes remain protected; all 10 later blobs are gone.
    equal((await catalog.get(failingHash))?.status, "active");
    equal(blobs.store.has(failingHash), true);
    for (const h of hashes.slice(1)) {
      equal((await catalog.get(h))?.cleanupPending, false);
      equal(blobs.store.has(h), false);
      equal(purger.purged.includes(h), true);
    }

    // Repeating while hashes[0] still fails remains retryable and never certifies vanish.
    const second = await postVanish();
    const secondBody = await second.json();
    equal(second.status, 503);
    equal([secondBody.vanished, secondBody.fully_deleted, secondBody.pending, secondBody.errors], [
      false,
      0,
      0,
      1,
    ]);
    equal(blobs.store.has(failingHash), true);

    // Once hold lookups for hashes[0] recover, the next retry completes erasure.
    failFirst = false;
    const done = await postVanish();
    const doneBody = await done.json();
    equal(done.status, 200);
    equal([doneBody.vanished, doneBody.fully_deleted, doneBody.pending, doneBody.errors], [
      true,
      1,
      0,
      0,
    ]);
    equal((await catalog.get(failingHash))?.cleanupPending, false);
    equal(blobs.store.has(failingHash), false);
    equal(purger.purged.includes(failingHash), true);
  } finally {
    db.close();
  }
});

Deno.test("a persistent final-page hold lookup error wraps around so earlier unheld blobs still erase", async () => {
  for (const mode of ["cursorless", "explicit"] as const) {
    const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
      await publicationFixture();
    try {
      // 100 held blobs on pages 1-10 + 1 final-page blob whose hold lookup
      // persistently fails. When an earlier blob's hold is later cleared,
      // both cursorless retries and callers following next_cursor must wrap
      // back to page 1 and erase the released blob while protecting last.
      const last = "f".repeat(64);
      const firstHash = "0".repeat(64);
      for (let i = 0; i <= 100; i++) {
        const h = i === 100 ? last : i.toString(16).padStart(64, "0");
        await blobs.write(h, new Uint8Array([1]), "image/jpeg");
        equal(
          await catalog.cas(h, null, {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now - i,
            owners: [owner],
            status: "active",
            ageRestricted: false,
            held: i < 100,
            gate: null,
            cleanupPending: false,
          }),
          true,
        );
      }

      const origGetHolds = catalog.getQuarantineHolds.bind(catalog);
      catalog.getQuarantineHolds = (h) =>
        h === last ? Promise.reject(new Error("persistent lookup failure")) : origGetHolds(h);

      let cursor: string | null = null;
      const postVanish = async () => {
        const q = mode === "explicit" && cursor ? `?cursor=${encodeURIComponent(cursor)}` : "";
        const res = await app(
          new Request(origin + "/admin/api/vanish" + q, {
            method: "POST",
            headers: { authorization: "Bearer " + adminToken },
            body: JSON.stringify({ pubkey: owner }),
          }),
        );
        const body = await res.json();
        if (mode === "explicit") {
          cursor = typeof body.next_cursor === "string" ? body.next_cursor : null;
        }
        return { status: res.status, body };
      };

      // Advance past all 100 held blobs to reach the final page (1 call cursorless,
      // 10 single-page calls in explicit-cursor mode).
      let reachedFinal = false;
      for (let step = 0; step < 12; step++) {
        const r = await postVanish();
        equal(r.status, 202);
        if (r.body.errors === 1) {
          reachedFinal = true;
          break;
        }
      }
      equal(reachedFinal, true);
      if (mode === "explicit") {
        // First final-page error keeps the raw final-page cursor (without retry:).
        const savedCursor = cursor as string | null;
        equal(typeof savedCursor === "string" && !savedCursor.startsWith("retry:"), true);
      }

      // Release the hold on the very first blob (on page 1).
      const firstRow = (await catalog.get(firstHash))!;
      equal(
        await catalog.cas(firstHash, firstRow.revision, {
          ...firstRow,
          revision: firstRow.revision + 1,
          held: false,
        }),
        true,
      );

      // Next call retries the final page once, sees the persistent error again,
      // clears the retry checkpoint, and returns next_cursor: null so the
      // following call wraps back to page 1.
      const lastAckCursor = cursor as string | null;
      const retryFinal = await postVanish();
      equal(retryFinal.status, 202);
      equal(retryFinal.body.errors, 1);
      equal(retryFinal.body.next_cursor, null);
      if (mode === "explicit") {
        equal(cursor, null);
        // Simulate losing the reset response: replaying the last acknowledged
        // explicit cursor when the checkpoint is already cleared must still
        // return next_cursor: null so the caller restarts at page 1.
        cursor = lastAckCursor;
        const replayed = await postVanish();
        equal(replayed.status, 202);
        equal(replayed.body.errors, 1);
        equal(replayed.body.next_cursor, null);
        equal(cursor, null);
      }

      // Following call wraps back to page 1 and erases the now-unheld firstHash!
      const wrapped = await postVanish();
      equal(wrapped.status, 202);
      equal(wrapped.body.fully_deleted, 1);
      equal((await catalog.get(firstHash))?.cleanupPending, false);
      equal(blobs.store.has(firstHash), false);
      equal(purger.purged.includes(firstHash), true);
      // The persistently failing final-page blob stays protected.
      equal((await catalog.get(last))?.status, "active");
      equal(blobs.store.has(last), true);
    } finally {
      db.close();
    }
  }
});

Deno.test("overlapping Fastly KV overlay admin vanish paused before checkpoint write cannot recreate SQL cursor", async () => {
  for (const expireLease of [false, true]) {
    const { db, catalog: primary, blobs, purger, origin, adminToken, owner, now } =
      await publicationFixture();
    try {
      const other = "c".repeat(64);
      const hashes = Array.from({ length: 10 }, (_, i) => `c${i.toString(16).padStart(63, "0")}`);
      for (let i = 0; i < hashes.length; i++) {
        const h = hashes[i];
        equal(
          await primary.cas(h, null, {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now - i,
            owners: [owner, other],
            status: "active",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: false,
          }),
          true,
        );
      }

      const kvFetcher: typeof fetch = (input) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        if (decodeURIComponent(url.pathname).endsWith(`/list:${owner}`)) {
          return Promise.resolve(Response.json(hashes));
        }
        return Promise.resolve(new Response(null, { status: 404 }));
      };
      const overlay = new FastlyKvOverlayCatalog(
        primary,
        { storeId: "kv-store", apiToken: "kv-token", vanishImportVerified: true },
        kvFetcher,
      );

      // Pause Request A right BEFORE calling setVanishCursor("clean:sql:kv:0").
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

      const app = createApp({
        origin,
        catalog: overlay,
        blobs,
        purger,
        writesEnabled: true,
        secrets: { adminToken },
      });
      const post = () =>
        app(
          new Request(origin + "/admin/api/vanish", {
            method: "POST",
            headers: { authorization: "Bearer " + adminToken },
            body: JSON.stringify({ pubkey: owner }),
          }),
        );

      const pendingA = post();
      await pausedBeforeCursor.promise;

      const realNow = Date.now;
      try {
        if (expireLease) {
          // Simulate Request A hanging past the 60s SQL lease expiry: Request B
          // takes over, finishes with 200 vanished: true, and deletes vanish_cursors.
          Date.now = () => realNow() + 65_000;
          const resB = await post();
          equal(resB.status, 200);
          equal((await resB.json()).vanished, true);
          equal(await primary.getVanishCursor(owner), null);

          // Resuming stale Request A must NOT recreate vanish_cursors.
          resumeBeforeCursor.resolve();
          const resA = await pendingA;
          equal(resA.status !== 200, true);
          equal(await primary.getVanishCursor(owner), null);
          const rows = db.prepare("SELECT cursor FROM vanish_cursors WHERE owner = ?").all(owner);
          equal(rows.length, 0);
        } else {
          // While Request A's lease is active, Request B must defer (202) and
          // never certify 200 ahead of A's in-flight checkpoint write.
          const resB = await post();
          equal(resB.status, 202);
          equal((await resB.json()).vanished, false);

          resumeBeforeCursor.resolve();
          const resA = await pendingA;
          equal(resA.status, 202);

          // Follow-up retry finishes cleanly with zero cursor rows left.
          const resC = await post();
          equal(resC.status, 200);
          equal((await resC.json()).vanished, true);
          const rows = db.prepare("SELECT cursor FROM vanish_cursors WHERE owner = ?").all(owner);
          equal(rows.length, 0);
        }
      } finally {
        Date.now = realNow;
      }
    } finally {
      db.close();
    }
  }
});

Deno.test("durable last-owner erasure retires SQL subtitle jobs before repost while shared unlinks preserve them", async () => {
  const ctx = await setup();
  try {
    const sk1 = generateSecretKey();
    const sk2 = generateSecretKey();
    const bytes1 = new TextEncoder().encode("sql-subtitle-erasure-repost-blob");
    const hash1 = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes1)));

    // 1. Sole-owner upload, ready subtitle job + VTT, delete, drain, then repost.
    const up1 = await ctx.app(
      new Request(`${ctx.origin}/upload`, {
        method: "PUT",
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk1, "upload", ctx.now, hash1),
        },
        body: bytes1,
      }),
    );
    equal(up1.status, 201);
    await ctx.blobs.write(
      `${hash1}.vtt`,
      new TextEncoder().encode("WEBVTT\n\n00:00.000 --> 00:01.000\nhello\n"),
      "text/vtt",
    );

    const subCreate = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk1, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash1, lang: "en" }),
      }),
    );
    equal(subCreate.status, 202);
    const oldJob = await subCreate.json();
    await ctx.catalog.upsertSubtitleJob({
      ...oldJob,
      status: "ready",
      updated_at: oldJob.updated_at + 1,
    });

    // Confirm ready job is reused prior to deletion.
    const subReuse = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk1, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash1, lang: "en" }),
      }),
    );
    equal(subReuse.status, 200);
    equal((await subReuse.json()).job_id, oldJob.job_id);

    const del1 = await ctx.app(
      new Request(`${ctx.origin}/${hash1}`, {
        method: "DELETE",
        headers: { authorization: blossomAuth(sk1, "delete", ctx.now, hash1) },
      }),
    );
    equal(del1.status, 202);

    const drain1 = await ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
      }),
    );
    equal(drain1.status, 200);
    equal(await drain1.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal(ctx.blobs.store.has(`${hash1}.vtt`), false);
    equal((await ctx.app(new Request(`${ctx.origin}/v1/subtitles/by-hash/${hash1}`))).status, 404);
    equal(
      (await ctx.app(new Request(`${ctx.origin}/v1/subtitles/jobs/${oldJob.job_id}`))).status,
      404,
    );

    // Reposting the same bytes must queue a fresh subtitle job rather than returning the stale ready job.
    const repost = await ctx.app(
      new Request(`${ctx.origin}/upload`, {
        method: "PUT",
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk1, "upload", ctx.now, hash1),
        },
        body: bytes1,
      }),
    );
    equal(repost.status, 201);

    const subAfterRepost = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk1, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash1, lang: "en" }),
      }),
    );
    equal(subAfterRepost.status, 202);
    const freshJob = await subAfterRepost.json();
    equal(freshJob.status, "queued");
    equal(freshJob.job_id !== oldJob.job_id, true);

    // 2. Shared-owner unlink must preserve existing subtitle jobs.
    const bytes2 = new TextEncoder().encode("sql-subtitle-shared-unlink-blob");
    const hash2 = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes2)));
    for (const [idx, sk] of [sk1, sk2].entries()) {
      const up = await ctx.app(
        new Request(`${ctx.origin}/upload`, {
          method: "PUT",
          headers: {
            "content-type": "video/mp4",
            authorization: blossomAuth(sk, "upload", ctx.now, hash2),
          },
          body: bytes2,
        }),
      );
      equal(up.status, idx === 0 ? 201 : 200);
    }
    const sharedSubRes = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk2, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash2, lang: "en" }),
      }),
    );
    equal(sharedSubRes.status, 202);
    const sharedJob = await sharedSubRes.json();
    await ctx.catalog.upsertSubtitleJob({
      ...sharedJob,
      status: "ready",
      updated_at: sharedJob.updated_at + 1,
    });

    const unlink1 = await ctx.app(
      new Request(`${ctx.origin}/${hash2}`, {
        method: "DELETE",
        headers: { authorization: blossomAuth(sk1, "delete", ctx.now, hash2) },
      }),
    );
    equal(unlink1.status, 202);
    const drain2 = await ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
      }),
    );
    equal(drain2.status, 200);

    const sharedSubAfter = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk2, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash2, lang: "en" }),
      }),
    );
    equal(sharedSubAfter.status, 200);
    equal((await sharedSubAfter.json()).job_id, sharedJob.job_id);
  } finally {
    ctx.db.close();
  }
});

Deno.test("overlapping SQL drain cannot delete subtitle jobs created after a repost", async () => {
  const ctx = await setup();
  try {
    const sk = generateSecretKey();
    const bytes = new TextEncoder().encode("sql-overlapping-drain-repost-subtitle");
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

    const up = await ctx.app(
      new Request(`${ctx.origin}/upload`, {
        method: "PUT",
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk, "upload", ctx.now, hash),
        },
        body: bytes,
      }),
    );
    equal(up.status, 201);

    const oldSubRes = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash, lang: "en" }),
      }),
    );
    equal(oldSubRes.status, 202);
    const oldJob = await oldSubRes.json();
    await ctx.catalog.upsertSubtitleJob({
      ...oldJob,
      status: "ready",
      updated_at: oldJob.updated_at + 1,
    });

    const del = await ctx.app(
      new Request(`${ctx.origin}/${hash}`, {
        method: "DELETE",
        headers: { authorization: blossomAuth(sk, "delete", ctx.now, hash) },
      }),
    );
    equal(del.status, 202);

    // Pause Drain A right before its cleanup CAS (after deletePrefix + CDN purge).
    const pausedA = Promise.withResolvers<void>();
    const resumeA = Promise.withResolvers<void>();
    let pauseOnce = true;
    const origCas = ctx.catalog.cas.bind(ctx.catalog);
    ctx.catalog.cas = async (h, expected, value, options) => {
      if (pauseOnce && options?.retireSubtitles) {
        pauseOnce = false;
        pausedA.resolve();
        await resumeA.promise;
      }
      return await origCas(h, expected, value, options);
    };

    const drainA = ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
      }),
    );
    await pausedA.promise;

    // Competing Drain B finishes cleanup, retiring oldJob and clearing cleanupPending.
    const drainB = await ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
      }),
    );
    equal(drainB.status, 200);
    equal(await drainB.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal((await ctx.app(new Request(`${ctx.origin}/v1/subtitles/by-hash/${hash}`))).status, 404);

    // Repost the same bytes and create a fresh subtitle job before stale Drain A resumes.
    const repost = await ctx.app(
      new Request(`${ctx.origin}/upload`, {
        method: "PUT",
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(sk, "upload", ctx.now, hash),
        },
        body: bytes,
      }),
    );
    equal(repost.status, 201);

    const newSubRes = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash, lang: "en" }),
      }),
    );
    equal(newSubRes.status, 202);
    const repostJob = await newSubRes.json();
    equal(repostJob.job_id !== oldJob.job_id, true);

    // Resuming stale Drain A must fail its guarded CAS and leave repostJob untouched.
    resumeA.resolve();
    const resA = await drainA;
    equal(resA.status, 200);
    equal((await resA.json()).result, 0);

    const byHashAfter = await ctx.app(new Request(`${ctx.origin}/v1/subtitles/by-hash/${hash}`));
    equal(byHashAfter.status, 200);
    equal((await byHashAfter.json()).job_id, repostJob.job_id);
    const byJobAfter = await ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs/${repostJob.job_id}`),
    );
    equal(byJobAfter.status, 200);
    equal((await byJobAfter.json()).job_id, repostJob.job_id);
  } finally {
    ctx.db.close();
  }
});

Deno.test("SQL subtitle creation admitted before deletion cannot write after erasure completes", async () => {
  const ctx = await setup();
  try {
    const sk = generateSecretKey();
    const bytes = new TextEncoder().encode("sql-subtitle-create-vs-erasure-race");
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

    equal(
      (await ctx.app(
        new Request(`${ctx.origin}/upload`, {
          method: "PUT",
          headers: {
            "content-type": "video/mp4",
            authorization: blossomAuth(sk, "upload", ctx.now, hash),
          },
          body: bytes,
        }),
      )).status,
      201,
    );

    const pausedCreate = Promise.withResolvers<void>();
    const resumeCreate = Promise.withResolvers<void>();
    let pauseOnce = true;
    const origUpsert = ctx.catalog.upsertSubtitleJob.bind(ctx.catalog);
    ctx.catalog.upsertSubtitleJob = async (job, options) => {
      if (pauseOnce) {
        pauseOnce = false;
        pausedCreate.resolve();
        await resumeCreate.promise;
      }
      return await origUpsert(job, options);
    };

    const pendingSub = ctx.app(
      new Request(`${ctx.origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk, "media", ctx.now),
        },
        body: JSON.stringify({ video_sha256: hash, lang: "en" }),
      }),
    );
    await pausedCreate.promise;

    // Delete and drain to terminal completion while the admitted subtitle request is paused.
    equal(
      (await ctx.app(
        new Request(`${ctx.origin}/${hash}`, {
          method: "DELETE",
          headers: { authorization: blossomAuth(sk, "delete", ctx.now, hash) },
        }),
      )).status,
      202,
    );
    const drain = await ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
      }),
    );
    equal(drain.status, 200);
    equal(await drain.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });

    // Resuming the admitted subtitle request must fail with 404 and leave zero SQL subtitle rows.
    resumeCreate.resolve();
    const subRes = await pendingSub;
    equal(subRes.status, 404);
    equal(ctx.db.prepare("SELECT job_id FROM subtitles WHERE video_sha256 = ?").all(hash), []);
  } finally {
    ctx.db.close();
  }
});

Deno.test("late quarantine hold defers SQL metadata-less subtitle purge until hold release", async () => {
  const ctx = await setup();
  try {
    const hash = "e".repeat(64);
    await ctx.catalog.upsertSubtitleJob({
      job_id: "orphaned-sub-job-1",
      video_sha256: hash,
      lang: "en",
      status: "ready",
      vtt_key: `${hash}.vtt`,
      error: null,
      created_at: ctx.now,
      updated_at: ctx.now,
    });
    await ctx.catalog.enqueuePurge(hash, "metadata_less_erasure", true, ctx.now);

    // Inject a quarantine hold right after app.ts's pre-check and before SQL deleteSubtitleJobs runs.
    let injectHoldOnce = true;
    const origDeleteSub = ctx.catalog.deleteSubtitleJobs.bind(ctx.catalog);
    ctx.catalog.deleteSubtitleJobs = async (h) => {
      if (injectHoldOnce) {
        injectHoldOnce = false;
        await ctx.catalog.addQuarantineHold(h, "late-hold", ctx.now);
      }
      return await origDeleteSub(h);
    };

    const drainHeld = await ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
      }),
    );
    equal(drainHeld.status, 200);
    equal(await drainHeld.json(), { result: 0, pending: 1, errors: 0, unknown: 0 });
    equal(
      (await ctx.app(new Request(`${ctx.origin}/v1/subtitles/jobs/orphaned-sub-job-1`))).status,
      200,
    );
    equal(ctx.db.prepare("SELECT id FROM purge_outbox WHERE hash = ?").all(hash).length, 1);

    // Release the hold and make the deferred job due again: next drain deletes the subtitle row.
    await ctx.catalog.removeQuarantineHold(hash, "late-hold");
    ctx.db.prepare("UPDATE purge_outbox SET next_retry_at = 0 WHERE hash = ?").run(hash);
    const drainOk = await ctx.app(
      new Request(`${ctx.origin}/admin/api/b2-cdn-purge/drain`, {
        method: "POST",
        headers: { authorization: `Bearer ${ctx.adminToken}` },
      }),
    );
    equal(drainOk.status, 200);
    equal(await drainOk.json(), { result: 1, pending: 0, errors: 0, unknown: 0 });
    equal(
      (await ctx.app(new Request(`${ctx.origin}/v1/subtitles/jobs/orphaned-sub-job-1`))).status,
      404,
    );
  } finally {
    ctx.db.close();
  }
});

Deno.test("copy-on-write Fastly KV overlay promotes eligible video for subtitle creation and handles competing primary mutations", async () => {
  const { db, catalog: primary } = await setup();
  try {
    const sk = generateSecretKey();
    const owner = getPublicKey(sk);
    const otherSk = generateSecretKey();
    const otherOwner = getPublicKey(otherSk);
    const nowTs = 1770000100;
    const hashOk = "1".repeat(64);
    const hashDeleted = "2".repeat(64);
    const hashPromoted = "3".repeat(64);
    const kv = new Map<string, string>([
      [
        `blob:${hashOk}`,
        JSON.stringify({
          sha256: hashOk,
          size: 128,
          type: "video/mp4",
          uploaded: nowTs,
          owner,
          status: "active",
        }),
      ],
      [
        `blob:${hashDeleted}`,
        JSON.stringify({
          sha256: hashDeleted,
          size: 128,
          type: "video/mp4",
          uploaded: nowTs,
          owner,
          status: "active",
        }),
      ],
      [
        `blob:${hashPromoted}`,
        JSON.stringify({
          sha256: hashPromoted,
          size: 128,
          type: "video/mp4",
          uploaded: nowTs,
          owner,
          status: "active",
        }),
      ],
    ]);

    const overlay = new FastlyKvOverlayCatalog(
      primary,
      {
        apiToken: "synthetic",
        storeId: "synthetic",
        backfillOnRead: false,
      },
      (input) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        const key = decodeURIComponent(url.pathname.split("/keys/")[1] ?? "");
        const val = kv.get(key);
        return Promise.resolve(
          val !== undefined
            ? new Response(val, { status: 200 })
            : new Response("", { status: 404 }),
        );
      },
    );

    const origin = "https://media.invalid";
    const app = createApp({
      origin,
      catalog: overlay,
      writesEnabled: true,
      now: () => nowTs,
      blobs: {
        read: () => Promise.resolve(new Response(null, { status: 404 })),
        write: () => Promise.resolve(),
        deletePrefix: () => Promise.resolve({ deleted: 0, remaining: false }),
      },
      purger: { purgeHash: () => Promise.resolve() },
    });

    // 1. Eligible legacy video at revision 0 promotes on write -> 202, then 200 reuse.
    equal(await primary.get(hashOk), null);
    const sub1 = await app(
      new Request(`${origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk, "media", nowTs),
        },
        body: JSON.stringify({ video_sha256: hashOk, lang: "en" }),
      }),
    );
    equal(sub1.status, 202);
    const job1 = await sub1.json();
    equal((await primary.get(hashOk))?.revision, 1);

    const sub1Reuse = await app(
      new Request(`${origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk, "media", nowTs),
        },
        body: JSON.stringify({ video_sha256: hashOk, lang: "en" }),
      }),
    );
    equal(sub1Reuse.status, 200);
    equal((await sub1Reuse.json()).job_id, job1.job_id);

    // 2. Competing primary deletion during copy-on-write promotion -> 404 and zero subtitle rows.
    const origCas = overlay.cas.bind(overlay);
    let raceDeleteOnce = true;
    let racePromoteOnce = true;
    overlay.cas = async (h, expected, value, options) => {
      if (raceDeleteOnce && h === hashDeleted && expected === 0) {
        raceDeleteOnce = false;
        await primary.cas(hashDeleted, null, {
          ...value,
          revision: 1,
          owners: [],
          status: "deleted",
          cleanupPending: true,
        });
      }
      if (racePromoteOnce && h === hashPromoted && expected === 0) {
        racePromoteOnce = false;
        await primary.cas(hashPromoted, null, {
          ...value,
          revision: 1,
          owners: [owner, otherOwner],
        });
      }
      return await origCas(h, expected, value, options);
    };

    const subDeleted = await app(
      new Request(`${origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk, "media", nowTs),
        },
        body: JSON.stringify({ video_sha256: hashDeleted, lang: "en" }),
      }),
    );
    equal(subDeleted.status, 404);
    equal(db.prepare("SELECT job_id FROM subtitles WHERE video_sha256 = ?").all(hashDeleted), []);

    // 3. Competing benign primary promotion keeping the caller as owner -> 202 guarded on primary revision.
    const subPromoted = await app(
      new Request(`${origin}/v1/subtitles/jobs`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: blossomAuth(sk, "media", nowTs),
        },
        body: JSON.stringify({ video_sha256: hashPromoted, lang: "en" }),
      }),
    );
    equal(subPromoted.status, 202);
    const jobPromoted = await subPromoted.json();
    equal((await overlay.getSubtitleByHash(hashPromoted, "en"))?.job_id, jobPromoted.job_id);
  } finally {
    db.close();
  }
});

Deno.test("signed DELETE /vanish keeps unsettled upload reservations retryable across pages and detaches after publication", async () => {
  for (const extraBlobs of [0, 101]) {
    const ctx = await setup();
    try {
      const sk = generateSecretKey();
      const owner = getPublicKey(sk);

      // Seed older blobs so the 101-blob case spans two vanish pages (page size 100).
      for (let i = 0; i < extraBlobs; i++) {
        const h = i.toString(16).padStart(64, "a");
        await ctx.catalog.cas(h, null, {
          hash: h,
          revision: 1,
          size: 16,
          type: "video/mp4",
          uploaded: ctx.now - 1000 + i,
          owners: [owner],
          status: "active",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: false,
        });
      }

      const bytes = new TextEncoder().encode(`signed-vanish-gated-${extraBlobs}`);
      const gatedHash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
      const pausedWrite = Promise.withResolvers<void>();
      const resumeWrite = Promise.withResolvers<void>();
      const origWrite = ctx.blobs.write.bind(ctx.blobs);
      ctx.blobs.write = async (key, body, type) => {
        if (key === gatedHash) {
          pausedWrite.resolve();
          await resumeWrite.promise;
        }
        return await origWrite(key, body, type);
      };

      const pendingUpload = ctx.app(
        new Request(`${ctx.origin}/upload`, {
          method: "PUT",
          headers: {
            "content-type": "video/mp4",
            authorization: blossomAuth(sk, "upload", ctx.now, gatedHash),
          },
          body: bytes,
        }),
      );
      await pausedWrite.promise;

      // Validate malformed revisit and trailing-field cursors are rejected with 400 on both vanish and admin user list.
      for (const bad of ["r:", "r:r:1:a", `1:${gatedHash}:extra`, `r:1:${gatedHash}:extra`]) {
        const badRes = await ctx.app(
          new Request(`${ctx.origin}/vanish?cursor=${encodeURIComponent(bad)}`, {
            method: "DELETE",
            headers: { authorization: blossomAuth(sk, "vanish", ctx.now) },
          }),
        );
        equal(badRes.status, 400);
      }
      const badAdminList = await ctx.app(
        new Request(
          `${ctx.origin}/admin/api/user/${owner}?cursor=${
            encodeURIComponent(`1:${gatedHash}:extra`)
          }`,
          { headers: { authorization: `Bearer ${ctx.adminToken}` } },
        ),
      );
      equal(badAdminList.status, 400);

      const callVanish = async (cursor: string | null) => {
        const qs = cursor === null ? "" : `?cursor=${encodeURIComponent(cursor)}`;
        const res = await ctx.app(
          new Request(`${ctx.origin}/vanish${qs}`, {
            method: "DELETE",
            headers: { authorization: blossomAuth(sk, "vanish", ctx.now) },
          }),
        );
        equal(res.status, 202);
        return await res.json() as {
          erased: number;
          skipped_held: number;
          remaining: boolean;
          next_cursor: string | null;
        };
      };

      // Follow only the continuations returned by signed DELETE /vanish while upload is paused.
      const first = await callVanish(null);
      equal(first.remaining, true);
      equal(first.skipped_held, 1);

      let nextCursor = first.next_cursor;
      if (extraBlobs > 0) {
        equal(nextCursor !== null && nextCursor.startsWith("r:"), true);
        const second = await callVanish(nextCursor);
        equal(second.erased, 2);
        equal(second.remaining, true);
        equal(second.next_cursor, null);
        nextCursor = second.next_cursor;
      } else {
        equal(nextCursor, null);
      }

      // Release the paused upload: it publishes (201), then the next signed vanish retry detaches it.
      resumeWrite.resolve();
      const upRes = await pendingUpload;
      equal(upRes.status, 201);

      const finalPass = await callVanish(nextCursor);
      equal(finalPass.erased, 1);
      equal(finalPass.remaining, false);
      equal(finalPass.next_cursor, null);

      const rowAfter = await ctx.catalog.get(gatedHash);
      equal(rowAfter?.status, "deleted");
      equal(rowAfter?.owners, []);
      equal(rowAfter?.cleanupPending, true);
      equal(
        ctx.db.prepare("SELECT id FROM purge_outbox WHERE hash = ?").all(gatedHash).length,
        1,
      );
    } finally {
      ctx.db.close();
    }
  }
});

Deno.test("admin vanish continues past a rejected CAS to erase healthy blobs and reconciles ambiguous CAS writes on retry", async () => {
  // 1. 11 sole-owner blobs: persistent CAS failure on the first blob must not block
  //    erasure of the 10 healthy blobs, and cursorless retry finishes the account once restored.
  {
    const { db, app, origin, adminToken, catalog, blobs, owner, now } = await publicationFixture();
    try {
      const hashes = Array.from({ length: 11 }, (_, i) => i.toString(16).padStart(64, "b"));
      for (const [idx, h] of hashes.entries()) {
        await blobs.write(h, new Uint8Array([idx + 1]), "image/jpeg");
        equal(
          await catalog.cas(h, null, {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now + (11 - idx),
            owners: [owner],
            status: "active",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: false,
          }),
          true,
        );
      }

      const failingHash = hashes[0];
      let rejectFirst = true;
      const origCas = catalog.cas.bind(catalog);
      catalog.cas = (h, expectedRevision, value, options) =>
        rejectFirst && h === failingHash
          ? Promise.reject(new Error("injected single-row CAS rejection"))
          : origCas(h, expectedRevision, value, options);

      const post = () =>
        app(
          new Request(origin + "/admin/api/vanish", {
            method: "POST",
            headers: { authorization: "Bearer " + adminToken },
            body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
          }),
        );

      let totalDeleted = 0;
      for (let i = 0; i < 3; i++) {
        const res = await post();
        const body = await res.json();
        equal(body.vanished, false);
        totalDeleted += body.fully_deleted;
      }
      // All 10 healthy blobs must have been completely erased despite the first blob failing.
      equal(totalDeleted, 10);
      for (const healthy of hashes.slice(1)) {
        const rec = await catalog.get(healthy);
        equal(rec?.status, "deleted");
        equal(rec?.owners, []);
        equal(rec?.cleanupPending, false);
      }
      equal((await catalog.get(failingHash))?.owners, [owner]);

      // Restore the write: cursorless retry finishes the failing blob and returns 200 vanished=true.
      rejectFirst = false;
      const done = await post();
      equal(done.status, 200);
      const doneBody = await done.json();
      equal([doneBody.vanished, doneBody.fully_deleted, doneBody.pending, doneBody.errors], [
        true,
        1,
        0,
        0,
      ]);
      equal((await catalog.get(failingHash))?.cleanupPending, false);
    } finally {
      db.close();
    }
  }

  // 2. Ambiguous CAS failure where commit + purge queue succeed BEFORE onCommitted callback runs:
  //    must still invalidate CDN inline, report fully_deleted=0 / errors=1, keep job queued,
  //    and reconcile cleanly on retry.
  {
    const { db, app, origin, adminToken, catalog, blobs, purger, owner, now } =
      await publicationFixture();
    try {
      const h = "d".repeat(64);
      await blobs.write(h, new Uint8Array([9, 8, 7]), "image/jpeg");
      equal(
        await catalog.cas(h, null, {
          hash: h,
          revision: 1,
          size: 3,
          type: "image/jpeg",
          uploaded: now,
          owners: [owner],
          status: "active",
          ageRestricted: false,
          held: false,
          gate: null,
          cleanupPending: false,
        }),
        true,
      );

      let throwBeforeCallback = true;
      const origCas = catalog.cas.bind(catalog);
      catalog.cas = async (hash, expectedRevision, value, options) => {
        if (throwBeforeCallback && hash === h) {
          throwBeforeCallback = false;
          // Commit without delivering onCommitted, simulating a lost ack after commit.
          await origCas(hash, expectedRevision, value, { ...options, onCommitted: undefined });
          throw new Error("ambiguous commit timeout before callback");
        }
        return await origCas(hash, expectedRevision, value, options);
      };

      const post = () =>
        app(
          new Request(origin + "/admin/api/vanish", {
            method: "POST",
            headers: { authorization: "Bearer " + adminToken },
            body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
          }),
        );

      const first = await post();
      const firstBody = await first.json();
      equal(first.status, 503);
      equal([firstBody.vanished, firstBody.fully_deleted, firstBody.errors], [false, 0, 1]);
      equal(purger.purged, [h]);
      equal((await catalog.get(h))?.cleanupPending, true);
      equal((await catalog.listPendingVanishPurges(owner, 10)).length, 1);

      const retry = await post();
      equal(retry.status, 200);
      const retryBody = await retry.json();
      equal([retryBody.vanished, retryBody.fully_deleted, retryBody.pending, retryBody.errors], [
        true,
        1,
        0,
        0,
      ]);
      equal((await catalog.get(h))?.cleanupPending, false);
    } finally {
      db.close();
    }
  }

  // 3. Both rejected CAS and CAS conflicts (false) count against the 10-entry vanish budget,
  //    persist the continuation cursor so request 2 erases rows 11-20, and revisit rows 1-10 once cleared.
  for (const mode of ["reject", "conflict"] as const) {
    const { db, app, origin, adminToken, catalog, blobs, owner, now } = await publicationFixture();
    try {
      const hashes = Array.from({ length: 20 }, (_, i) => i.toString(16).padStart(64, "c"));
      for (const [idx, h] of hashes.entries()) {
        await blobs.write(h, new Uint8Array([idx + 1]), "image/jpeg");
        equal(
          await catalog.cas(h, null, {
            hash: h,
            revision: 1,
            size: 1,
            type: "image/jpeg",
            uploaded: now + (20 - idx),
            owners: [owner],
            status: "active",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: false,
          }),
          true,
        );
      }

      const failingSet = new Set(hashes.slice(0, 10));
      let blockFirstTen = true;
      let scanCasAttempts = 0;
      const origCas = catalog.cas.bind(catalog);
      catalog.cas = (h, expectedRevision, value, options) => {
        if (!options?.retireSubtitles) scanCasAttempts++;
        if (blockFirstTen && failingSet.has(h)) {
          return mode === "reject"
            ? Promise.reject(new Error("page-1 write failure"))
            : Promise.resolve(false);
        }
        return origCas(h, expectedRevision, value, options);
      };

      const post = () =>
        app(
          new Request(origin + "/admin/api/vanish", {
            method: "POST",
            headers: { authorization: "Bearer " + adminToken },
            body: JSON.stringify({ pubkey: owner, reason: "gdpr" }),
          }),
        );

      const req1 = await post();
      const body1 = await req1.json();
      equal(req1.status, 202);
      equal(scanCasAttempts, 10);
      equal(
        [body1.vanished, body1.errors, body1.fully_deleted],
        [false, mode === "reject" ? 10 : 0, 0],
      );
      if (mode === "conflict") equal(body1.pending, 20);
      equal(body1.next_cursor !== null, true);

      // Second identical cursorless request resumes at page 2 and erases all 10 healthy blobs.
      scanCasAttempts = 0;
      const req2 = await post();
      const body2 = await req2.json();
      equal(req2.status, 202);
      equal(scanCasAttempts, 10);
      equal([body2.vanished, body2.errors, body2.fully_deleted], [false, 0, 10]);
      equal(body2.pending, 10);
      for (const healthy of hashes.slice(10)) {
        equal((await catalog.get(healthy))?.cleanupPending, false);
      }

      // Clear page-1 conflicts/errors: cursorless retry revisits rows 1-10 and completes vanish.
      blockFirstTen = false;
      const req3 = await post();
      const body3 = await req3.json();
      equal(req3.status, 200);
      equal([body3.vanished, body3.fully_deleted, body3.pending, body3.errors], [true, 10, 0, 0]);
    } finally {
      db.close();
    }
  }
});

Deno.test("signed DELETE /<sha256> and DELETE /vanish reconcile CDN purge when CAS commits before losing ack", async () => {
  for (const route of ["delete", "vanish"] as const) {
    const ctx = await setup();
    try {
      const sk = generateSecretKey();
      const bytes = new TextEncoder().encode(`signed-lost-ack-${route}`);
      const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

      equal(
        (await ctx.app(
          new Request(`${ctx.origin}/upload`, {
            method: "PUT",
            headers: {
              "content-type": "video/mp4",
              authorization: blossomAuth(sk, "upload", ctx.now, hash),
            },
            body: bytes,
          }),
        )).status,
        201,
      );

      let throwBeforeCallback = true;
      const origCas = ctx.catalog.cas.bind(ctx.catalog);
      ctx.catalog.cas = async (h, expectedRevision, value, options) => {
        if (throwBeforeCallback && h === hash) {
          throwBeforeCallback = false;
          // Commit without invoking onCommitted, simulating a lost ack after commit.
          await origCas(h, expectedRevision, value, { ...options, onCommitted: undefined });
          throw new Error("ambiguous signed delete ack failure");
        }
        return await origCas(h, expectedRevision, value, options);
      };

      const res = await ctx.app(
        route === "delete"
          ? new Request(`${ctx.origin}/${hash}`, {
            method: "DELETE",
            headers: { authorization: blossomAuth(sk, "delete", ctx.now, hash) },
          })
          : new Request(`${ctx.origin}/vanish`, {
            method: "DELETE",
            headers: { authorization: blossomAuth(sk, "vanish", ctx.now) },
          }),
      );
      equal(res.status, 503);
      // Inline CDN invalidation must still have fired while cleanupPending & purge job stay durable.
      equal(ctx.purger.purged, [hash]);
      equal((await ctx.catalog.get(hash))?.status, "deleted");
      equal((await ctx.catalog.get(hash))?.cleanupPending, true);
      equal(ctx.db.prepare("SELECT id FROM purge_outbox WHERE hash = ?").all(hash).length, 1);
    } finally {
      ctx.db.close();
    }
  }

  // Signed DELETE /<sha256> must still reconcile inline CDN invalidation when a
  // moderation update revokes repost permission (advancing revision while keeping
  // deletionRevision) between the committed tombstone and the lost acknowledgement.
  {
    const ctx = await setup();
    try {
      const sk = generateSecretKey();
      const bytes = new TextEncoder().encode("signed-lost-ack-moderation-interleave");
      const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));

      equal(
        (await ctx.app(
          new Request(`${ctx.origin}/upload`, {
            method: "PUT",
            headers: {
              "content-type": "video/mp4",
              authorization: blossomAuth(sk, "upload", ctx.now, hash),
            },
            body: bytes,
          }),
        )).status,
        201,
      );

      let interleaveOnce = true;
      const origCas = ctx.catalog.cas.bind(ctx.catalog);
      ctx.catalog.cas = async (h, expectedRevision, value, options) => {
        if (interleaveOnce && h === hash && options?.purge?.reason === "owner_delete") {
          interleaveOnce = false;
          // Commit without invoking onCommitted, then apply a moderation update
          // that revokes ownerDeleted and advances revision before the delete ack fails.
          await origCas(h, expectedRevision, value, { ...options, onCommitted: undefined });
          const modRes = await ctx.app(
            new Request(`${ctx.origin}/admin/api/moderate`, {
              method: "POST",
              headers: {
                authorization: `Bearer ${ctx.adminToken}`,
                "content-type": "application/json",
              },
              body: JSON.stringify({ sha256: hash, action: "BAN", reason: "policy" }),
            }),
          );
          equal(modRes.status, 200);
          throw new Error("ambiguous delete ack after moderation update");
        }
        return await origCas(h, expectedRevision, value, options);
      };

      const res = await ctx.app(
        new Request(`${ctx.origin}/${hash}`, {
          method: "DELETE",
          headers: { authorization: blossomAuth(sk, "delete", ctx.now, hash) },
        }),
      );
      equal(res.status, 503);
      const after = await ctx.catalog.get(hash);
      equal(after?.status, "deleted");
      equal(after?.ownerDeleted, undefined);
      equal(after?.revision !== after?.deletionRevision, true);
      equal(after?.cleanupPending, true);
      equal(ctx.purger.purged, [hash]);
      equal(ctx.db.prepare("SELECT id FROM purge_outbox WHERE hash = ?").all(hash).length, 1);
    } finally {
      ctx.db.close();
    }
  }

  // Signed DELETE /vanish must also settle an earlier committed row's inline CDN purge
  // when a subsequent row's quarantine-hold lookup throws before returning 503.
  {
    const ctx = await setup();
    try {
      const sk = generateSecretKey();
      const owner = getPublicKey(sk);
      const h1 = "1".repeat(64);
      const h2 = "2".repeat(64);
      for (const [idx, h] of [h1, h2].entries()) {
        equal(
          await ctx.catalog.cas(h, null, {
            hash: h,
            revision: 1,
            size: 16,
            type: "video/mp4",
            uploaded: ctx.now + (2 - idx),
            owners: [owner],
            status: "active",
            ageRestricted: false,
            held: false,
            gate: null,
            cleanupPending: false,
          }),
          true,
        );
      }

      const purgeStarted = Promise.withResolvers<void>();
      const releasePurge = Promise.withResolvers<void>();
      let purgeSettled = false;
      const origPurge = ctx.purger.purgeHash.bind(ctx.purger);
      ctx.purger.purgeHash = async (h) => {
        if (h === h1) {
          purgeStarted.resolve();
          await releasePurge.promise;
          purgeSettled = true;
        }
        return await origPurge(h);
      };

      const origGetHolds = ctx.catalog.getQuarantineHolds.bind(ctx.catalog);
      ctx.catalog.getQuarantineHolds = (h) =>
        h === h2
          ? Promise.reject(new Error("second-row hold lookup unavailable"))
          : origGetHolds(h);

      let responseResolved = false;
      const pendingRes = ctx.app(
        new Request(`${ctx.origin}/vanish`, {
          method: "DELETE",
          headers: { authorization: blossomAuth(sk, "vanish", ctx.now) },
        }),
      ).then((r) => {
        responseResolved = true;
        return r;
      });

      await purgeStarted.promise;
      // Flush microtasks: 503 must NOT resolve while h1's inline CDN purge is still open.
      await new Promise((r) => setTimeout(r, 20));
      equal(responseResolved, false);
      equal(purgeSettled, false);

      releasePurge.resolve();
      const res = await pendingRes;
      equal(res.status, 503);
      equal(purgeSettled, true);
      equal(ctx.purger.purged, [h1]);
      equal((await ctx.catalog.get(h1))?.cleanupPending, true);
      equal(ctx.db.prepare("SELECT id FROM purge_outbox WHERE hash = ?").all(h1).length, 1);
    } finally {
      ctx.db.close();
    }
  }
});

Deno.test("SQL admin vanish and public owner listing enforce both column-only and body-only publication gates", async () => {
  const ctx = await setup();
  try {
    const sk = generateSecretKey();
    const pubkey = getPublicKey(sk);
    const colOnlyHash = "a1".repeat(32);
    const bodyOnlyHash = "b2".repeat(32);
    const publicHash = "c3".repeat(32);
    ctx.db.prepare(
      "INSERT INTO blobs (hash, revision, status, held, gate, cleanup_pending, uploaded, body) VALUES (?, 1, 'pending', 0, ?, 0, ?, ?)",
    ).run(
      colOnlyHash,
      "upload:col-only-gate",
      1700000100,
      JSON.stringify({
        hash: colOnlyHash,
        revision: 1,
        size: 16,
        type: "video/mp4",
        uploaded: 1700000100,
        owner: pubkey,
        owners: [pubkey],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
    );
    ctx.db.prepare(
      "INSERT INTO blobs (hash, revision, status, held, gate, cleanup_pending, uploaded, body) VALUES (?, 1, 'pending', 0, NULL, 0, ?, ?)",
    ).run(
      bodyOnlyHash,
      1700000200,
      JSON.stringify({
        hash: bodyOnlyHash,
        revision: 1,
        size: 16,
        type: "video/mp4",
        uploaded: 1700000200,
        owner: pubkey,
        owners: [pubkey],
        status: "pending",
        ageRestricted: false,
        held: false,
        gate: "upload:body-only-gate",
        cleanupPending: false,
      }),
    );
    ctx.db.prepare(
      "INSERT INTO blobs (hash, revision, status, held, gate, cleanup_pending, uploaded, body) VALUES (?, 1, 'active', 0, NULL, 0, ?, ?)",
    ).run(
      publicHash,
      1700000300,
      JSON.stringify({
        hash: publicHash,
        revision: 1,
        size: 16,
        type: "video/mp4",
        uploaded: 1700000300,
        owner: pubkey,
        owners: [pubkey],
        status: "active",
        ageRestricted: false,
        held: false,
        gate: null,
        cleanupPending: false,
      }),
    );
    for (
      const [h, ts] of [[colOnlyHash, 1700000100], [bodyOnlyHash, 1700000200], [
        publicHash,
        1700000300,
      ]] as const
    ) {
      ctx.db.prepare("INSERT INTO blob_owners (owner, hash, uploaded) VALUES (?, ?, ?)").run(
        pubkey,
        h,
        ts,
      );
    }

    // Public list must hide both column-only and body-only gated blobs.
    const listRes = await ctx.app(new Request(`${ctx.origin}/list/${pubkey}`));
    equal(listRes.status, 200);
    const listed = (await listRes.json()) as Array<{ sha256: string }>;
    equal(listed.map((item) => item.sha256), [publicHash]);

    // Admin vanish must treat both column-only and body-only gated blobs as in-flight gates
    // (pending, HTTP 202, NOT physically erased).
    const vanishRes = await ctx.app(
      new Request(`${ctx.origin}/admin/api/vanish`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ctx.adminToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ pubkey }),
      }),
    );
    equal(vanishRes.status, 202);
    const vanishBody = await vanishRes.json();
    equal(vanishBody.vanished, false);
    equal(vanishBody.fully_deleted, 1);
    equal(vanishBody.pending, 2);
    equal(ctx.blobs.deletedPrefixes, [publicHash]);
  } finally {
    ctx.db.close();
  }
});

Deno.test("versioned quarantine holds match Fastly semantics and commit purge outbox atomically", async () => {
  const ctx = await setup();
  try {
    const ownerSk = generateSecretKey();
    const ownerPub = getPublicKey(ownerSk);
    const payload = new TextEncoder().encode("synthetic-quarantine-parity-video");
    const hash = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", payload)));
    const absentHash = "f".repeat(64);

    // Upload an active video so base_status is known.
    const up = await ctx.app(
      new Request(`${ctx.origin}/upload`, {
        method: "PUT",
        body: payload,
        headers: {
          "content-type": "video/mp4",
          authorization: blossomAuth(ownerSk, "upload", ctx.now, hash),
        },
      }),
    );
    equal(up.status, 201);

    const postQuarantine = (body: unknown) =>
      ctx.app(
        new Request(`${ctx.origin}/admin/api/quarantine`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${ctx.adminToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify(body),
        }),
      );
    const getQuarantine = (target: string) =>
      ctx.app(
        new Request(`${ctx.origin}/admin/api/quarantine/${target}`, {
          headers: { authorization: `Bearer ${ctx.adminToken}` },
        }),
      );

    // 1. Validation: reject legacy add/remove, unknown fields, missing/bad version, bad hold_id.
    for (
      const bad of [
        { sha256: hash, hold_id: "review:1", action: "add" },
        { sha256: hash, hold_id: "review:1", version: 1, action: "add" },
        { sha256: hash, hold_id: "review:1", version: 1, action: "hold", extra: true },
        { sha256: hash, hold_id: "review:1", version: 0, action: "hold" },
        { sha256: hash, hold_id: "review:1", version: -1, action: "hold" },
        { sha256: hash, hold_id: "review:1", version: 1.5, action: "hold" },
        { sha256: hash, hold_id: "review:1", version: 9_007_199_254_740_992, action: "hold" },
        { sha256: hash, hold_id: " review:1", version: 1, action: "hold" },
        { sha256: hash, hold_id: "bad/slash", version: 1, action: "hold" },
        { sha256: hash, hold_id: "", version: 1, action: "hold" },
      ]
    ) {
      equal((await postQuarantine(bad)).status, 400);
    }

    // 2. Apply v1 hold on existing blob: returns Fastly status shape and commits purge_outbox row.
    const h1 = await postQuarantine({
      sha256: hash.toUpperCase(),
      hold_id: "review:case-1",
      version: 1,
      action: "hold",
    });
    equal(h1.status, 200);
    equal(h1.headers.get("cache-control"), "private, no-store");
    equal(await h1.json(), {
      sha256: hash,
      base_status: "pending",
      effective_status: "quarantined",
      quarantined: true,
      hold_ids: ["review:case-1"],
      holds: [{ hold_id: "review:case-1", version: 1, active: true }],
    });
    equal((await ctx.catalog.listDuePurges(ctx.now, 20)).length, 1);

    // 3. Same version + same action is idempotent (200) and still enqueues a retry purge.
    const h1Dup = await postQuarantine({
      sha256: hash,
      hold_id: "review:case-1",
      version: 1,
      action: "hold",
    });
    equal(h1Dup.status, 200);
    equal((await ctx.catalog.listDuePurges(ctx.now, 20)).length, 2);

    // 4. Same version + opposite action returns 409 Conflict without mutating state or outbox.
    const h1Conflict = await postQuarantine({
      sha256: hash,
      hold_id: "review:case-1",
      version: 1,
      action: "release",
    });
    equal(h1Conflict.status, 409);
    equal((await ctx.catalog.listDuePurges(ctx.now, 20)).length, 2);

    // 5. Higher version release (v2) releases hold while preserving inactive entry.
    const r2 = await postQuarantine({
      sha256: hash,
      hold_id: "review:case-1",
      version: 2,
      action: "release",
    });
    equal(r2.status, 200);
    equal(await r2.json(), {
      sha256: hash,
      base_status: "pending",
      effective_status: "pending",
      quarantined: false,
      hold_ids: [],
      holds: [{ hold_id: "review:case-1", version: 2, active: false }],
    });

    // 6. Delayed v1 hold after v2 release is a no-op and MUST NOT reactivate the hold.
    const staleHold = await postQuarantine({
      sha256: hash,
      hold_id: "review:case-1",
      version: 1,
      action: "hold",
    });
    equal(staleHold.status, 200);
    equal(await staleHold.json(), {
      sha256: hash,
      base_status: "pending",
      effective_status: "pending",
      quarantined: false,
      hold_ids: [],
      holds: [{ hold_id: "review:case-1", version: 2, active: false }],
    });
    // Viewer access, public list, and requireUnquarantined CAS all see the blob as unquarantined.
    equal((await ctx.app(new Request(`${ctx.origin}/${hash}`))).status, 200);
    equal(
      ((await (await ctx.app(new Request(`${ctx.origin}/list/${ownerPub}`))).json()) as unknown[])
        .length,
      1,
    );

    // 7. GET /admin/api/quarantine/<sha256> returns identical shape, including for absent base blobs.
    const getExisting = await getQuarantine(hash);
    equal(getExisting.status, 200);
    equal(await getExisting.json(), {
      sha256: hash,
      base_status: "pending",
      effective_status: "pending",
      quarantined: false,
      hold_ids: [],
      holds: [{ hold_id: "review:case-1", version: 2, active: false }],
    });

    const getAbsent = await getQuarantine(absentHash);
    equal(getAbsent.status, 200);
    equal(await getAbsent.json(), {
      sha256: absentHash,
      base_status: null,
      effective_status: "not_found",
      quarantined: false,
      hold_ids: [],
      holds: [],
    });

    // 8. 128 distinct hold IDs capacity (counting released entries); 129th new ID -> 409,
    // while updating an existing ID still succeeds.
    for (let i = 0; i < 128; i++) {
      const res = await postQuarantine({
        sha256: absentHash,
        hold_id: `hold_${String(i).padStart(3, "0")}`,
        version: 1,
        action: i === 0 ? "release" : "hold",
      });
      equal(res.status, 200);
    }
    const overflow = await postQuarantine({
      sha256: absentHash,
      hold_id: "hold_overflow",
      version: 1,
      action: "hold",
    });
    equal(overflow.status, 409);
    const updateExistingAtCap = await postQuarantine({
      sha256: absentHash,
      hold_id: "hold_000",
      version: 2,
      action: "hold",
    });
    equal(updateExistingAtCap.status, 200);

    // 9. Immediate purger failure still leaves both the hold transition and durable purge outbox committed.
    const origPurge = ctx.purger.purgeHash.bind(ctx.purger);
    ctx.purger.purgeHash = () => Promise.reject(new Error("bunny purge 503"));
    try {
      const countOutbox = () =>
        Number(
          (ctx.db.prepare("SELECT COUNT(*) AS cnt FROM purge_outbox WHERE hash = ?").get(
            hash,
          ) as { cnt: number }).cnt,
        );
      const outboxBefore = countOutbox();
      const hold3 = await postQuarantine({
        sha256: hash,
        hold_id: "review:case-1",
        version: 3,
        action: "hold",
      });
      equal(hold3.status, 200);
      equal((await hold3.json()).quarantined, true);
      equal(countOutbox(), outboxBefore + 1);
    } finally {
      ctx.purger.purgeHash = origPurge;
    }
  } finally {
    ctx.db.close();
  }
});

Deno.test("transfer: delegated upload progress, headers, and response each have a fresh window", async () => {
  await withTransferClock(async (tick) => {
    const origin = "https://media.invalid";
    const now = 1800000100;
    const sk = generateSecretKey();
    const catalog = new SqlCatalog("https://primary.invalid", "synthetic");
    const app = createApp({
      origin,
      catalog,
      blobs: new FakeBlobs(),
      writesEnabled: true,
      now: () => now,
      upstreams: {
        uploadServiceUrl: "https://upload.invalid",
        fetcher: async (_, init) => {
          const signal = init!.signal!;
          const reader = (init!.body as ReadableStream<Uint8Array>).getReader();
          for (let i = 0; i < 3; i++) {
            tick(35_000);
            equal((await reader.read()).value?.byteLength, 1);
            signal.throwIfAborted();
          }
          equal((await reader.read()).done, true);
          tick(55_000);
          signal.throwIfAborted();
          const parts = ['{"error":"', 'slow response"}'];
          return new Response(
            new ReadableStream({
              pull(controller) {
                tick(40_000);
                signal.throwIfAborted();
                controller.enqueue(new TextEncoder().encode(parts.shift()));
                if (parts.length === 0) controller.close();
              },
            }, { highWaterMark: 0 }),
            { status: 422 },
          );
        },
      },
    });
    const result = await app(
      new Request(origin + "/upload", {
        method: "PUT",
        headers: { authorization: blossomAuth(sk, "upload", now), "content-type": "video/mp4" },
        body: new ReadableStream({
          start(controller) {
            for (let i = 0; i < 3; i++) controller.enqueue(Uint8Array.of(i));
            controller.close();
          },
        }),
      }),
    );
    equal(result.status, 422);
    equal(await result.json(), { error: "slow response" });
  });
});

Deno.test("transfer: early reply, timeout, and mid-read upload stall cancel bytes and unlock stream", async () => {
  await withTransferClock(async (tick) => {
    const origin = "https://media.invalid";
    const now = 1800000100;
    const authorization = blossomAuth(generateSecretKey(), "upload", now);
    for (const mode of ["earlyReply", "headerTimeout", "midReadStall"] as const) {
      let cancelled = false;
      const app = createApp({
        origin,
        catalog: new SqlCatalog("https://primary.invalid", "synthetic"),
        blobs: new FakeBlobs(),
        writesEnabled: true,
        now: () => now,
        upstreams: {
          uploadServiceUrl: "https://upload.invalid",
          fetcher: async (_, init) => {
            if (mode === "earlyReply") {
              return Response.json({ error: "rejected" }, { status: 413 });
            }
            if (mode === "midReadStall") {
              const reader = (init!.body as ReadableStream<Uint8Array>).getReader();
              // Pull first chunk, then block waiting for a second chunk that never arrives.
              equal((await reader.read()).value?.byteLength, 1);
              const stalledRead = reader.read();
              tick(60_001);
              // Wrapped upload stream must error (not cleanly close EOF) when aborted/stalled.
              await rejects(() => stalledRead);
              throw init!.signal!.reason ?? new Error("expected mid-read stall timeout");
            }
            tick(60_001);
            init!.signal!.throwIfAborted();
            throw new Error("expected timeout");
          },
        },
      });
      let sentFirst = false;
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (!sentFirst) {
            sentFirst = true;
            controller.enqueue(Uint8Array.of(1));
          }
          // Leave stream open without closing to simulate unconsumed/stalled upload bytes.
        },
        cancel() {
          cancelled = true;
        },
      });
      const result = await app(
        new Request(origin + "/upload", {
          method: "PUT",
          headers: { authorization, "content-type": "video/mp4" },
          body,
        }),
      );
      equal(result.status, mode === "earlyReply" ? 413 : 503);
      if (mode === "earlyReply") equal(await result.json(), { error: "rejected" });
      equal(cancelled, true);
      equal(body.locked, false);
    }
  });
});

Deno.test("transfer: delegated PUT /upload enforces maxBodyBytes mid-stream and returns 413", async () => {
  await withTransferClock(async () => {
    const origin = "https://media.invalid";
    const now = 1800000100;
    const authorization = blossomAuth(generateSecretKey(), "upload", now);
    let cancelled = false;
    const app = createApp({
      origin,
      catalog: new SqlCatalog("https://primary.invalid", "synthetic"),
      blobs: new FakeBlobs(),
      writesEnabled: true,
      maxUploadBytes: 10,
      now: () => now,
      upstreams: {
        uploadServiceUrl: "https://upload.invalid",
        fetcher: async (_, init) => {
          const reader = (init!.body as ReadableStream<Uint8Array>).getReader();
          try {
            while (true) {
              const { done } = await reader.read();
              if (done) break;
            }
          } catch (err) {
            // Simulate WHATWG/Deno fetch wrapping request body stream errors in TypeError.
            throw new TypeError(`request body failed: ${err}`);
          }
          return new Response("ok");
        },
      },
    });
    const chunk = new Uint8Array(6);
    let sent = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sent < 3) {
          sent++;
          controller.enqueue(chunk);
        } else {
          controller.close();
        }
      },
      cancel() {
        cancelled = true;
      },
    });
    const result = await app(
      new Request(origin + "/upload", {
        method: "PUT",
        headers: { authorization, "content-type": "video/mp4" },
        body,
      }),
    );
    equal(result.status, 413);
    equal(cancelled, true);
    equal(body.locked, false);
  });
});

Deno.test("transfer: slow upload cancel, abort during cleanup, and racing maxBodyBytes reply stay leak-free", async () => {
  await withTransferClock(async (tick) => {
    const { fetchTransfer } = await import("./transfer.ts");

    // 1. Slow upload.cancel() after headers arrive must not trip the header deadline.
    let releaseCancel!: () => void;
    let respCancelled = false;
    const slowCancelBody = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(Uint8Array.of(1));
      },
      cancel() {
        return new Promise<void>((resolve) => {
          releaseCancel = resolve;
        });
      },
    });
    const slowCancelTransfer = fetchTransfer(
      () =>
        Promise.resolve(
          new Response(
            new ReadableStream({
              start(c) {
                c.enqueue(Uint8Array.of(79, 75));
                c.close();
              },
              cancel() {
                respCancelled = true;
              },
            }),
            { status: 413 },
          ),
        ),
      "https://upload.invalid/upload",
      { method: "PUT", body: slowCancelBody },
      10_000,
    );
    await Promise.resolve();
    await Promise.resolve();
    tick(20_000);
    releaseCancel();
    const slowCancelResp = await slowCancelTransfer;
    equal(slowCancelResp.status, 413);
    equal(await slowCancelResp.text(), "OK");
    equal(respCancelled, false);

    // 2. Client abort arriving during async upload.cancel() must cancel response.body and reject.
    let releaseAbortCancel!: () => void;
    let abortedRespCancelled = false;
    const callerAbort = new AbortController();
    const abortCancelBody = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(Uint8Array.of(1));
      },
      cancel() {
        return new Promise<void>((resolve) => {
          releaseAbortCancel = resolve;
        });
      },
    });
    const abortDuringCleanup = fetchTransfer(
      () =>
        Promise.resolve(
          new Response(
            new ReadableStream({
              cancel() {
                abortedRespCancelled = true;
              },
            }),
            { status: 200 },
          ),
        ),
      "https://upload.invalid/upload",
      { method: "PUT", body: abortCancelBody, signal: callerAbort.signal },
      10_000,
    );
    await Promise.resolve();
    await Promise.resolve();
    callerAbort.abort(new DOMException("client gone", "AbortError"));
    releaseAbortCancel();
    await rejects(() => abortDuringCleanup);
    equal(abortedRespCancelled, true);

    // 3. maxUploadBytes breach aborts signal and wins even if fetcher races to resolve 200.
    let racedRespCancelled = false;
    let seenSignalAborted = false;
    const oversizedStream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array(6));
        c.enqueue(new Uint8Array(6));
        c.close();
      },
    });
    await rejects(async () => {
      try {
        await fetchTransfer(
          async (_, init) => {
            const reader = (init!.body as ReadableStream<Uint8Array>).getReader();
            await reader.read();
            try {
              await reader.read();
            } catch {
              seenSignalAborted = init!.signal!.aborted;
            }
            return new Response(
              new ReadableStream({
                cancel() {
                  racedRespCancelled = true;
                },
              }),
              { status: 200 },
            );
          },
          "https://upload.invalid/upload",
          { method: "PUT", body: oversizedStream },
          10_000,
          10,
        );
      } catch (err) {
        equal(err instanceof RangeError, true);
        throw err;
      }
    });
    equal(seenSignalAborted, true);
    equal(racedRespCancelled, true);

    // 4. Non-ReadableStream body exceeding maxUploadBytes rejects immediately with RangeError.
    let fetcherCalled = false;
    await rejects(async () => {
      try {
        await fetchTransfer(
          () => {
            fetcherCalled = true;
            return Promise.resolve(new Response("ok"));
          },
          "https://upload.invalid/upload",
          { method: "PUT", body: new Uint8Array(11) },
          10_000,
          10,
        );
      } catch (err) {
        equal(err instanceof RangeError, true);
        throw err;
      }
    });
    equal(fetcherCalled, false);

    // 5. Early reply while upload is mid-read must cancel/unlock source without faking clean EOF.
    let earlySourceCancelled = false;
    let earlySent = false;
    const earlyBody = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (!earlySent) {
          earlySent = true;
          controller.enqueue(Uint8Array.of(1));
        }
      },
      cancel() {
        earlySourceCancelled = true;
      },
    });
    let forwardedReadSettled = false;
    const earlyResp = await fetchTransfer(
      async (_, init) => {
        const reader = (init!.body as ReadableStream<Uint8Array>).getReader();
        equal((await reader.read()).value?.byteLength, 1);
        void reader.read().then(() => {
          forwardedReadSettled = true;
        });
        return new Response("early", { status: 413 });
      },
      "https://upload.invalid/upload",
      { method: "PUT", body: earlyBody },
      10_000,
    );
    await Promise.resolve();
    await Promise.resolve();
    equal(earlyResp.status, 413);
    equal(await earlyResp.text(), "early");
    equal(earlySourceCancelled, true);
    equal(earlyBody.locked, false);
    equal(forwardedReadSettled, false);
  });
});

Deno.test("app records verifiedB2Version on direct upload and exposes it only on token-authenticated bare HEAD", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(await Deno.readTextFile("schema.sql"));
  const catalog = new SqlCatalog("https://primary.invalid", "synthetic", sqliteExecutor(db));
  const blobs = new FakeBlobs();
  const origWrite = blobs.write.bind(blobs);
  blobs.write = async (key, body, type) => {
    await origWrite(key, body, type);
    return "4_zAppDirectUploadVer";
  };
  const nowSecs = 1_767_000_000;
  const app = createApp({
    origin: "https://media.example",
    catalog,
    blobs,
    secrets: { readOriginToken: "synthetic-read-origin-token" },
    now: () => nowSecs,
    writesEnabled: true,
    cache: { publicMediaCaching: true },
  });
  const sk = generateSecretKey();
  const bytes = new TextEncoder().encode("synthetic clip bytes");
  const digest = hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
  const auth = blossomAuth(sk, "upload", nowSecs, digest);

  const put = await app(
    new Request("https://media.example/upload", {
      method: "PUT",
      headers: { authorization: auth, "content-type": "video/mp4" },
      body: bytes,
    }),
  );
  equal(put.status, 201);
  const stored = await catalog.get(digest);
  equal(stored?.verifiedB2Version, "4_zAppDirectUploadVer");

  // Unauthenticated and wrong-token HEAD never expose the internal B2 version.
  const anonHead = await app(new Request(`https://media.example/${digest}`, { method: "HEAD" }));
  equal(anonHead.status, 200);
  equal(anonHead.headers.get("x-content-length"), String(bytes.length));
  equal(anonHead.headers.get("x-blossom-verified-b2-version"), null);

  const wrongTokHead = await app(
    new Request(`https://media.example/${digest}`, {
      method: "HEAD",
      headers: { "x-blossom-read-origin-token": "wrong-token" },
    }),
  );
  equal(wrongTokHead.status, 200);
  equal(wrongTokHead.headers.get("x-blossom-verified-b2-version"), null);

  // Extension HEAD does not expose it even with the token; only bare HEAD /<hash> does,
  // and marks the response uncacheable at shared CDN layers.
  const extHead = await app(
    new Request(`https://media.example/${digest}.mp4`, {
      method: "HEAD",
      headers: { "x-blossom-read-origin-token": "synthetic-read-origin-token" },
    }),
  );
  equal(extHead.status, 200);
  equal(extHead.headers.get("x-blossom-verified-b2-version"), null);

  const authHead = await app(
    new Request(`https://media.example/${digest}`, {
      method: "HEAD",
      headers: { "x-blossom-read-origin-token": "synthetic-read-origin-token" },
    }),
  );
  equal(authHead.status, 200);
  equal(authHead.headers.get("x-content-length"), String(bytes.length));
  equal(authHead.headers.get("x-blossom-verified-b2-version"), "4_zAppDirectUploadVer");
  equal(authHead.headers.get("cdn-cache-control"), "no-store");
  equal(authHead.headers.get("surrogate-control"), "no-store");
  equal(authHead.headers.get("vary"), "x-blossom-read-origin-token");

  const get = await app(
    new Request(`https://media.example/${digest}`, {
      method: "GET",
      headers: { "x-blossom-read-origin-token": "synthetic-read-origin-token" },
    }),
  );
  equal(get.status, 200);
  equal(get.headers.get("x-content-length"), String(bytes.length));
  equal(get.headers.get("x-blossom-verified-b2-version"), null);
  await get.body?.cancel();
});
