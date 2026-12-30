import { metadataHandler } from "./metadata.ts";
import {
  DEFAULT_RECHECK_AFTER_MS,
  MAX_RECHECK_AFTER_MS,
  mediaOrigin,
  type MediaOriginOptions,
  parsePolicyCacheConfig,
  parseRecheckAfterMs,
} from "./media_origin.ts";
const hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const base = "https://writer.example";
const request = (suffix = "", init?: RequestInit) =>
  new Request("https://media.example/" + hash + suffix, init);
function eq(got: unknown, want: unknown) {
  if (got !== want) throw Error(String(got) + " != " + String(want));
}
function fixture(
  statuses = [200, 200],
  body = "abc",
  missing: boolean | 200 | 416 = false,
  cache: string | string[] = "public, max-age=86400",
  mime = "video/mp4",
  options?: MediaOriginOptions,
) {
  const keys: string[] = [];
  let checks = 0;
  const methods: string[] = [];
  const serve = mediaOrigin(
    base,
    {
      read(key, req) {
        keys.push(key);
        methods.push(req.method);
        if (key === hash) eq(req.headers.has("range"), false);
        if (key !== hash && missing === 200) {
          return Promise.resolve(new Response(null, { headers: { "content-length": "0" } }));
        }
        if (key !== hash && missing === 416) {
          return Promise.resolve(
            new Response(null, { status: 416, headers: { "content-range": "bytes */0" } }),
          );
        }
        if (missing && key !== hash) return Promise.resolve(new Response(null, { status: 404 }));
        return Promise.resolve(
          new Response(body, { headers: { "content-length": String(body.length) } }),
        );
      },
    },
    (url, init) => {
      eq(url, base + "/" + hash);
      eq(init?.method, "HEAD");
      eq(init?.headers, undefined);
      eq(init?.redirect, "error");
      return Promise.resolve(
        new Response(null, {
          status: statuses[checks++],
          headers: {
            "x-sha256": hash,
            "content-type": mime,
            "x-content-length": "3",
            "cache-control": typeof cache === "string" ? cache : cache[checks - 1],
          },
        }),
      );
    },
    undefined,
    undefined,
    options,
  );
  return { serve, keys, methods, checks: () => checks };
}
const slow: MediaOriginOptions = { recheckAfterMs: 0 };
Deno.test("only explicit binary routes, never writes or derived audio aliases", async () => {
  const f = fixture();
  for (const suffix of ["/provenance", ".audio.m4a", "/hls/unknown", "/admin", ".hls", "/sound"]) {
    eq((await f.serve(request(suffix))).status, 404);
  }
  eq((await f.serve(request("", { method: "DELETE" }))).status, 405);
  eq(f.checks(), 0);
});
Deno.test("original must match its address even for ranges", async () => {
  for (const [range, result] of [["bytes=1-999", "bc"], ["bytes=-1", "c"], ["bytes=0-0", "a"]]) {
    const f = fixture();
    const r = await f.serve(request(".mp4", { headers: { range } }));
    eq(r.status, 206);
    eq(await r.text(), result);
    eq(f.checks(), 1);
  }
  eq((await fixture().serve(request("", { headers: { range: "bytes=3-" } }))).status, 416);
  eq((await fixture(undefined, "xyz").serve(request())).status, 502);
  eq((await fixture().serve(request("", { method: "HEAD" }))).body, null);
});
Deno.test("deny before opening storage and recheck slow reads before releasing bytes", async () => {
  for (const code of [401, 403, 404, 503]) {
    for (const early of [true, false]) {
      const f = fixture(
        early ? [code] : [200, code],
        "abc",
        false,
        "public, max-age=86400",
        "video/mp4",
        slow,
      );
      const r = await f.serve(request("/720p.mp4"));
      eq(r.status, code);
      eq(r.body, null);
      eq(r.headers.get("cache-control"), "private, no-store");
      eq(f.keys.length, early ? 0 : 1);
    }
  }
});
Deno.test("quality paths keep transport formats, no shared auth or query caching", async () => {
  for (
    const [suffix, key] of [
      ["/720p", "/hls/stream_720p.ts"],
      ["/480p.mp4", "/hls/stream_480p.mp4"],
      [".jpg", ".jpg"],
      ["/hls/stream_720p.ts", "/hls/stream_720p.ts"],
    ]
  ) {
    const f = fixture();
    const r = await f.serve(request(suffix));
    eq(r.status, 200);
    eq(f.keys[0], hash + key);
    eq(r.headers.get("cache-control"), "public, max-age=300, s-maxage=604800");
  }
  for (
    const r of [
      await fixture(undefined, "abc", true).serve(request("/480p.mp4")),
      await fixture().serve(request("?x")),
      await fixture().serve(request("", { headers: { authorization: "test" } })),
    ]
  ) {
    eq(r.status, 200);
    eq(r.headers.get("cache-control"), "private, no-store");
  }
});
Deno.test("a missing public 720p MP4 shares the verified original at the derivative TTL under the parent tag", async () => {
  for (const init of [{}, { headers: { range: "bytes=1-2" } }]) {
    const f = fixture(undefined, "abc", true);
    const r = await f.serve(request("/720p.mp4", init));
    eq(f.keys.join(), [hash + "/hls/stream_720p.mp4", hash].join());
    eq(f.checks(), 1);
    eq(r.status, init.headers ? 206 : 200);
    eq(r.headers.get("x-blossom-fallback"), "original");
    eq(r.headers.get("cache-control"), "public, max-age=300, s-maxage=604800");
    eq(r.headers.get("cdn-cache-control"), "public, max-age=604800");
    eq(r.headers.get("cdn-tag"), hash);
    eq(r.headers.get("content-range"), init.headers ? "bytes 1-2/3" : null);
    eq(await r.text(), init.headers ? "bc" : "abc");
  }
});

Deno.test("720p MP4 fallback caching requires an anonymous canonical request, verified bytes and public checks", async () => {
  const path = "/720p.mp4";
  const missing = () => fixture(undefined, "abc", true);
  const pub = "public, max-age=86400";
  const priv = "private, no-store";
  for (
    const [r, status] of [
      [await missing().serve(request(path + "?token=test")), 200],
      [await missing().serve(request(path, { headers: { authorization: "viewer" } })), 200],
      [await missing().serve(request(path, { headers: { cookie: "viewer" } })), 200],
      [
        await missing().serve(new Request("https://media.example/" + hash.toUpperCase() + path)),
        200,
      ],
      [
        await fixture(undefined, "abc", true, [pub, priv], "video/mp4", slow).serve(request(path)),
        200,
      ],
      [
        await fixture(undefined, "abc", true, [priv, pub], "video/mp4", slow).serve(request(path)),
        200,
      ],
      [await fixture([200, 404], "abc", true, pub, "video/mp4", slow).serve(request(path)), 404],
      [await fixture(undefined, "xyz", true).serve(request(path)), 502],
      [await missing().serve(request(path, { headers: { range: "bytes=4-" } })), 416],
      [await missing().serve(request("/hls/stream_720p.mp4")), 404],
    ] as const
  ) {
    eq(r.status, status);
    eq(r.headers.get("cache-control"), "private, no-store");
    eq(r.headers.get("cdn-cache-control"), "no-store");
    eq(r.headers.get("cdn-tag"), null);
  }
});

Deno.test("empty renditions cannot be cached, MP4 falls back to verified original", async () => {
  for (const status of [200, 416] as const) {
    const r = await fixture(undefined, "abc", status).serve(request("/720p.mp4"));
    eq(await r.text(), "abc");
    eq(r.headers.get("x-content-length"), "3");
    eq(r.headers.get("cache-control"), "private, no-store");
    const ts = await fixture(undefined, "abc", status).serve(request("/720p"));
    eq(ts.status, 404);
    eq(ts.headers.get("cache-control"), "private, no-store");
  }
});
Deno.test("writer cache policies and original length", async () => {
  for (
    const [cache, expected] of [[
      "public, max-age=31536000, immutable",
      "public, max-age=300, s-maxage=2592000",
    ], [
      "public, max-age=86400",
      "public, max-age=300, s-maxage=2592000",
    ], ["private, no-store", "private, no-store"]]
  ) {
    const r = await fixture(undefined, "abc", false, cache).serve(request());
    eq(r.headers.get("x-content-length"), "3");
    eq(r.headers.get("cache-control"), expected);
  }
});
Deno.test("HEAD returns only metadata with no GET, thumbnail generation, recheck or cache fill", async () => {
  for (const suffix of ["", ".mp4", "/720p.mp4", ".jpg", "/thumbnail", "/hls/stream_720p.mp4"]) {
    const original = !suffix || suffix === ".mp4";
    const f = fixture([200], "abc", false, "public, max-age=86400", "video/mp4", slow);
    const r = await f.serve(request(suffix, { method: "HEAD", headers: { range: "bytes=1-2" } }));
    eq(r.status, 200);
    eq(r.body, null);
    eq(f.checks(), 1);
    eq(f.keys.length, 1);
    eq(f.methods.join(), "HEAD");
    if (original) eq(f.keys[0], hash);
    eq(r.headers.get("content-length"), "3");
    eq(r.headers.get("cache-control"), "private, no-store");
    eq(r.headers.get("cdn-cache-control"), "no-store");
    eq(r.headers.get("cdn-tag"), null);
    eq(r.headers.get("x-sha256"), hash);
    eq(r.headers.get("content-range"), null);
    eq(r.headers.get("x-blossom-metadata"), "head");
  }
  const missing = fixture([200], "abc", true, "public, max-age=86400", "video/mp4", slow);
  const fallback = await missing.serve(request("/720p.mp4", { method: "HEAD" }));
  eq(missing.keys.join(), [hash + "/hls/stream_720p.mp4", hash].join());
  eq(missing.methods.join(), "HEAD,HEAD");
  eq(missing.checks(), 1);
  eq(fallback.headers.get("x-blossom-fallback"), "original");
  eq(fallback.headers.get("content-length"), "3");
  eq(fallback.headers.get("cache-control"), "private, no-store");
  const denied = await fixture([404]).serve(request("", { method: "HEAD" }));
  eq(denied.status, 404);
  eq(denied.headers.get("content-length"), null);
  eq(denied.headers.get("x-sha256"), null);
});

Deno.test("missing poster HEAD never runs the generator or requests a storage body", async () => {
  let methods = "";
  const serve = mediaOrigin(base, {
    read: (_key, req) => {
      methods += req.method;
      eq(req.headers.has("range"), false);
      return Promise.resolve(new Response(null, { status: 404 }));
    },
  }, (_url, init) => {
    methods += init?.method;
    return Promise.resolve(
      new Response(null, {
        headers: { "x-sha256": hash, "content-type": "video/mp4", "x-content-length": "3" },
      }),
    );
  }, { origin: "https://upload.example", token: "fixture" });
  const r = await serve(request(".jpg", { method: "HEAD", headers: { range: "bytes=0-0" } }));
  eq(r.status, 404);
  eq(methods, "HEADHEAD");
});

Deno.test("thumbnail misses use only the generator credential and recheck policy", async () => {
  for (
    const [status, revoked, expected] of [[200, false, 200], [200, true, 404], [503, false, 503], [
      401,
      false,
      502,
    ], [404, false, 404]] as const
  ) {
    let checks = 0;
    let generated = 0;
    const serve = mediaOrigin(base, {
      read: () => Promise.resolve(new Response(null, { status: 404 })),
    }, (url, init) => {
      if (init?.method === "HEAD") {
        checks++;
        return Promise.resolve(
          new Response(null, {
            status: checks === 2 && revoked ? 404 : 200,
            headers: { "x-sha256": hash, "content-type": "video/mp4" },
          }),
        );
      }
      eq(url, "https://upload.example/thumbnail/" + hash);
      eq(checks, 1);
      generated++;
      const headers = new Headers(init?.headers);
      eq(init?.redirect, "error");
      eq(headers.get("x-divine-thumbnail-token"), "fixture");
      eq(headers.has("authorization"), false);
      eq(headers.has("cookie"), false);
      return Promise.resolve(
        new Response("thumbnail", {
          status,
          headers: { "content-type": "image/jpeg", "set-cookie": "private" },
        }),
      );
    }, { origin: "https://upload.example", token: "fixture" });
    const r = await serve(
      request(".jpg", { headers: { authorization: "viewer", cookie: "viewer" } }),
    );
    eq(generated, 1);
    eq(r.status, expected);
    eq(r.headers.get("set-cookie"), null);
    eq(await r.text(), expected === 200 ? "thumbnail" : "");
    eq(checks, status === 200 ? 2 : 1);
  }
});

Deno.test("jpg is the verified original for native JPEG uploads and a poster for video", async () => {
  for (const suffix of [".jpg", ".jpeg"]) {
    const f = fixture(undefined, "abc", true, undefined, "image/jpeg");
    const r = await f.serve(request(suffix));
    eq(f.keys.join(), hash);
    eq(r.headers.get("cdn-cache-control"), "public, max-age=2592000");
    eq(r.status, 200);
    eq(r.headers.get("content-type"), "image/jpeg");
    eq(await r.text(), "abc");
    eq(
      (await fixture(undefined, "xyz", false, undefined, "image/jpeg").serve(request(suffix)))
        .status,
      502,
    );
  }
  eq((await fixture(undefined, "abc", true).serve(request(".jpg"))).status, 404);
});

Deno.test("verified originals outlive replaceable derivatives under the same purge tag", async () => {
  for (
    const [seconds, suffixes] of [
      [2592000, ["", ".mp4", ".png", ".m4a", ".webm"]],
      [604800, [
        ".jpg",
        "/thumbnail",
        "/480p.mp4",
        "/720p.mp4",
        "/720p",
        "/hls/segment_1.ts",
        "/hls/stream_480p.mp4",
      ]],
    ] as const
  ) {
    for (const suffix of suffixes) {
      for (const init of [{}, { headers: { range: "bytes=0-1" } }]) {
        const r = await fixture().serve(request(suffix, init));
        eq(r.headers.get("cache-control"), `public, max-age=300, s-maxage=${seconds}`);
        eq(r.headers.get("cdn-cache-control"), `public, max-age=${seconds}`);
        eq(r.headers.get("cdn-tag"), hash);
      }
    }
  }
});

Deno.test("uncacheable requests, failed checks and private policy never permit shared caching", async () => {
  for (
    const r of [
      await fixture().serve(request("?v=1")),
      await fixture().serve(request("", { headers: { authorization: "viewer" } })),
      await fixture().serve(request("", { headers: { cookie: "session=viewer" } })),
      await fixture().serve(new Request("https://media.example/" + hash.toUpperCase())),
      await fixture(undefined, "abc", true).serve(request("/720p.mp4?version=1")),
      await fixture([200, 404], "abc", false, "public, max-age=86400", "video/mp4", slow).serve(
        request(),
      ),
      await fixture(
        undefined,
        "abc",
        false,
        ["public, max-age=86400", "private, no-store"],
        "video/mp4",
        slow,
      ).serve(request()),
      await fixture(
        undefined,
        "abc",
        false,
        ["private, no-store", "public, max-age=86400"],
        "video/mp4",
        slow,
      ).serve(request()),
      await fixture(undefined, "xyz").serve(request()),
      await fixture(undefined, "abc", false, "private, no-store").serve(request()),
    ]
  ) {
    eq(r.headers.get("cache-control"), "private, no-store");
    eq(r.headers.get("cdn-cache-control"), "no-store");
    eq(r.headers.get("cdn-tag"), null);
  }
});

Deno.test("overlapping public ranges share only the verified bytes, never policy decisions", async () => {
  const f = fixture(
    [200, 200, 200, 200, 200, 200],
    "abc",
    false,
    "public, max-age=86400",
    "video/mp4",
    slow,
  );
  const [a, b] = await Promise.all([
    f.serve(request("", { headers: { range: "bytes=0-0" } })),
    f.serve(request(".mp4", { headers: { range: "bytes=1-" } })),
  ]);
  eq(f.keys.length, 1);
  eq(f.checks(), 4);
  eq(a.headers.get("content-range"), "bytes 0-0/3");
  eq(b.headers.get("content-range"), "bytes 1-2/3");
  eq(await a.text(), "a");
  eq(await b.text(), "bc");
  eq(await (await f.serve(request())).text(), "abc");
  eq(f.keys.length, 2);
});

Deno.test("a late denial affects only its own viewer and failed fills can retry", async () => {
  const f = fixture([200, 200, 404, 200], "abc", false, "public, max-age=86400", "video/mp4", slow);
  const responses = await Promise.all([f.serve(request()), f.serve(request())]);
  eq(f.keys.length, 1);
  eq(responses.map((r) => r.status).sort().join(), "200,404");
  eq(responses.find((r) => r.status === 404)?.body, null);
  const broken = fixture(undefined, "xyz");
  for (const r of await Promise.all([broken.serve(request()), broken.serve(request())])) {
    eq(r.status, 502);
    eq(r.body, null);
  }
  eq(broken.keys.length, 1);
  eq((await broken.serve(request())).status, 502);
  eq(broken.keys.length, 2);
});

Deno.test("a disconnected viewer cannot cancel another reader's verified original", async () => {
  const f = fixture([200, 200, 200]);
  const controller = new AbortController();
  const first = f.serve(request("", { signal: controller.signal }));
  const second = f.serve(request());
  for (let i = 0; i < 10 && !f.keys.length; i++) await Promise.resolve();
  eq(f.keys.length, 1);
  controller.abort();
  eq(await (await second).text(), "abc");
  eq((await first).status, 503);
  eq(f.keys.length, 1);
});

Deno.test("private and authenticated requests never join a public fill", async () => {
  const f = fixture([200, 200, 200, 200, 200, 200]);
  await Promise.all([
    f.serve(request()),
    f.serve(request("?v=2")),
    f.serve(request("", { headers: { authorization: "viewer" } })),
  ]);
  eq(f.keys.length, 3);
  const privateRead = fixture([200, 200, 200, 200], "abc", false, "private, no-store");
  await Promise.all([privateRead.serve(request()), privateRead.serve(request())]);
  eq(privateRead.keys.length, 2);
});

Deno.test("the client hook preserves HEAD when the CDN converts its origin request to GET", async () => {
  for (const [suffix, missing] of [["", false], [".jpg", false], ["/720p.mp4", true]] as const) {
    const f = fixture(undefined, "abc", missing);
    const handle = metadataHandler(base, (url, init) => {
      eq(url, base + "/_metadata/" + hash + suffix);
      eq(init?.method, "HEAD");
      eq(init?.headers, undefined);
      eq(init?.redirect, "error");
      return f.serve(new Request(String(url), { headers: { range: "bytes=0-5242879" } })).then(
        (r) => {
          eq(r.body, null);
          eq(r.headers.get("content-length"), "0");
          eq(r.headers.get("cdn-cache-control"), "no-store");
          return r;
        },
      );
    });
    const r = await handle(request(suffix, { method: "HEAD", headers: { range: "bytes=2-2" } }));
    if (!(r instanceof Response)) throw Error("expected metadata response");
    eq(r.status, 200);
    eq(r.headers.get("content-length"), "3");
    eq(r.headers.get("x-sha256"), hash);
    eq(r.headers.get("x-blossom-fallback"), missing ? "original" : null);
    eq(r.headers.get("cache-control"), "private, no-store");
    eq(r.body, null);
    eq(f.methods.join(), missing ? "HEAD,HEAD" : "HEAD");
    eq(f.checks(), 1);
  }
});

Deno.test("the client hook passes through non-media, auth and ordinary GET or write requests untouched", async () => {
  const handle = metadataHandler(base, () => {
    throw Error("unexpected lookup");
  });
  for (
    const req of [
      request(),
      request(".jpg"),
      request("/720p.mp4", { method: "HEAD", headers: { authorization: "test" } }),
      request("", { method: "HEAD", headers: { cookie: "viewer" } }),
      request("?signed=test", { method: "HEAD" }),
      request("", { method: "DELETE" }),
      new Request(base + "/upload", { method: "PUT", body: "upload" }),
      new Request(base + "/.well-known/acme-challenge/foo", { method: "HEAD" }),
      new Request(base + "/upload", { method: "HEAD" }),
    ]
  ) {
    eq(await handle(req), req);
    eq(req.bodyUsed, false);
  }
});
Deno.test("untrusted metadata, denial and upstream errors cannot populate a cache or disclose length", async () => {
  for (
    const [status, expected] of [[401, 401], [404, 404], [503, 503], [200, 502], [206, 502], [
      302,
      502,
    ], [0, 503]]
  ) {
    const handle = metadataHandler(base, () => {
      if (!status) throw Error("timeout");
      return Promise.resolve(
        new Response(null, {
          status,
          headers: {
            "content-type": "video/mp4",
            "x-blossom-metadata": "head",
            "x-blossom-metadata-length": "3",
            "x-sha256": "a".repeat(64),
          },
        }),
      );
    });
    const r = await handle(request("", { method: "HEAD" }));
    if (!(r instanceof Response)) throw Error("missing denial");
    eq(r.status, expected);
    eq(r.headers.get("content-length"), null);
    eq(r.headers.get("cdn-cache-control"), "no-store");
    eq(r.body, null);
  }
});

Deno.test("catalog metadata cannot hide missing or truncated storage on original and fallback HEAD", async () => {
  for (const suffix of ["", ".mp4", "/720p.mp4"]) {
    for (const [storage, expected] of [[404, 404], [200, 502]]) {
      const serve = mediaOrigin(
        base,
        {
          read: (key, req) => {
            if (req.method !== "HEAD" || req.headers.has("range")) {
              throw Error("unexpected body request");
            }
            if (key !== hash) return Promise.resolve(new Response(null, { status: 404 }));
            return Promise.resolve(
              new Response(null, { status: storage, headers: { "content-length": "2" } }),
            );
          },
        },
        () =>
          Promise.resolve(
            new Response(null, {
              headers: { "x-sha256": hash, "x-content-length": "3", "content-type": "video/mp4" },
            }),
          ),
      );
      const res = await serve(request(suffix, { method: "HEAD", headers: { range: "bytes=0-1" } }));
      eq(res.status, expected);
      eq(res.headers.get("x-sha256"), null);
      eq(res.headers.get("cdn-cache-control"), "no-store");
    }
  }
});

Deno.test("fast GET reads skip post-storage recheck while slow reads and clock anomalies recheck", async () => {
  for (
    const [elapsed, expectedChecks, status, expectedStatus] of [
      [0, 1, [200, 404], 200],
      [DEFAULT_RECHECK_AFTER_MS - 1, 1, [200, 404], 200],
      [DEFAULT_RECHECK_AFTER_MS, 2, [200, 404], 404],
      [-1, 2, [200, 404], 404],
      [Number.NaN, 2, [200, 404], 404],
    ] as const
  ) {
    let calls = 0;
    const f = fixture([...status], "abc", false, "public, max-age=86400", "video/mp4", {
      now: () => (calls++ === 0 ? 1000 : 1000 + elapsed),
    });
    const r = await f.serve(request("/720p.mp4"));
    eq(f.checks(), expectedChecks);
    eq(r.status, expectedStatus);
    if (expectedStatus === 200) {
      eq(r.headers.get("cdn-cache-control"), "public, max-age=604800");
      eq(r.headers.get("cdn-tag"), hash);
      eq(await r.text(), "abc");
    } else {
      eq(r.headers.get("cdn-cache-control"), "no-store");
      eq(r.body, null);
    }
  }
});

Deno.test("slow reads recheck metadata drift and fail closed with 503", async () => {
  let checks = 0;
  let clock = 0;
  const serve = mediaOrigin(
    base,
    {
      read: () => {
        clock += DEFAULT_RECHECK_AFTER_MS;
        return Promise.resolve(new Response("abc", { headers: { "content-length": "3" } }));
      },
    },
    () => {
      checks++;
      return Promise.resolve(
        new Response(null, {
          headers: {
            "x-sha256": hash,
            "content-type": checks === 1 ? "video/mp4" : "video/webm",
            "x-content-length": "3",
            "cache-control": "public, max-age=86400",
          },
        }),
      );
    },
    undefined,
    undefined,
    { now: () => clock },
  );
  const r = await serve(request("/720p.mp4"));
  eq(checks, 2);
  eq(r.status, 503);
  eq(r.headers.get("cdn-cache-control"), "no-store");
});

Deno.test("shared original readers enforce independent policy freshness windows", async () => {
  let nowMs = 0;
  let releaseRead!: () => void;
  const readGate = new Promise<void>((resolve) => {
    releaseRead = resolve;
  });
  let checks = 0;
  const serve = mediaOrigin(
    base,
    {
      read: async () => {
        await readGate;
        return new Response("abc", { headers: { "content-length": "3" } });
      },
    },
    () => {
      checks++;
      return Promise.resolve(
        new Response(null, {
          headers: {
            "x-sha256": hash,
            "content-type": "video/mp4",
            "x-content-length": "3",
            "cache-control": "public, max-age=86400",
          },
        }),
      );
    },
    undefined,
    undefined,
    { now: () => nowMs },
  );
  // Viewer A starts at t=0; viewer B joins at t=300; storage finishes at t=600.
  const aPromise = serve(request("", { headers: { range: "bytes=0-0" } }));
  await Promise.resolve();
  nowMs = 300;
  const bPromise = serve(request(".mp4", { headers: { range: "bytes=1-2" } }));
  await Promise.resolve();
  nowMs = 600;
  releaseRead();
  const [a, b] = await Promise.all([aPromise, bPromise]);
  eq(a.status, 206);
  eq(b.status, 206);
  eq(await a.text(), "a");
  eq(await b.text(), "bc");
  // Viewer A (age 600 >= 500) rechecked; viewer B (age 300 < 500) skipped recheck.
  eq(checks, 3);
});

Deno.test("recheck window parser and constructor reject out-of-bounds values", () => {
  eq(parseRecheckAfterMs(undefined), undefined);
  eq(parseRecheckAfterMs(""), undefined);
  eq(parseRecheckAfterMs("  "), undefined);
  eq(parseRecheckAfterMs("0"), 0);
  eq(parseRecheckAfterMs("500"), 500);
  eq(parseRecheckAfterMs(String(MAX_RECHECK_AFTER_MS)), MAX_RECHECK_AFTER_MS);
  for (const bad of ["-1", String(MAX_RECHECK_AFTER_MS + 1), "1.5", "abc", "500ms"]) {
    let threw = false;
    try {
      parseRecheckAfterMs(bad);
    } catch {
      threw = true;
    }
    eq(threw, true);
  }
  for (const bad of [-1, MAX_RECHECK_AFTER_MS + 1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    let threw = false;
    try {
      mediaOrigin(
        base,
        { read: () => Promise.resolve(new Response(null)) },
        fetch,
        undefined,
        undefined,
        { recheckAfterMs: bad },
      );
    } catch {
      threw = true;
    }
    eq(threw, true);
  }
});

Deno.test("policy cache serves initial checks without hitting live policy origin on fast GET and HEAD", async () => {
  const calls: Array<{ url: string; method: string; token: string | null }> = [];
  const serve = mediaOrigin(
    base,
    {
      read: () => Promise.resolve(new Response("abc", { headers: { "content-length": "3" } })),
    },
    (url, init) => {
      const headers = new Headers(init?.headers);
      calls.push({
        url: String(url),
        method: init?.method ?? "GET",
        token: headers.get("x-divine-policy-token"),
      });
      eq(String(url), "https://policy.example/internal/public-policy/" + hash);
      eq(init?.method, "GET");
      eq(headers.get("x-divine-policy-token"), "cache-secret");
      return Promise.resolve(
        new Response(
          JSON.stringify({
            sha256: hash,
            content_type: "video/mp4",
            size: 3,
            public_cache: true,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
    },
    undefined,
    undefined,
    {
      policyCache: { origin: "https://policy.example", token: "cache-secret" },
      now: () => 100,
    },
  );
  const getResp = await serve(request("/720p.mp4"));
  eq(getResp.status, 200);
  eq(getResp.headers.get("cdn-cache-control"), "public, max-age=604800");
  eq(getResp.headers.get("cdn-tag"), hash);
  eq(await getResp.text(), "abc");
  const headResp = await serve(request("/720p.mp4", { method: "HEAD" }));
  eq(headResp.status, 200);
  eq(headResp.headers.get("content-length"), "3");
  eq(headResp.headers.get("cdn-cache-control"), "no-store");
  eq(calls.length, 2);
});

Deno.test("policy cache respects public_cache=false and fails closed on denials without live fallback", async () => {
  for (const status of [401, 403, 404]) {
    let storageReads = 0;
    let liveCalls = 0;
    const serve = mediaOrigin(
      base,
      {
        read: () => {
          storageReads++;
          return Promise.resolve(new Response("abc", { headers: { "content-length": "3" } }));
        },
      },
      (url) => {
        if (String(url).startsWith(base)) liveCalls++;
        return Promise.resolve(new Response(null, { status }));
      },
      undefined,
      undefined,
      { policyCache: { origin: "https://policy.example", token: "cache-secret" } },
    );
    const resp = await serve(request("/720p.mp4"));
    eq(resp.status, status);
    eq(resp.headers.get("cdn-cache-control"), "no-store");
    eq(storageReads, 0);
    eq(liveCalls, 0);
  }

  const privateServe = mediaOrigin(
    base,
    { read: () => Promise.resolve(new Response("abc", { headers: { "content-length": "3" } })) },
    () =>
      Promise.resolve(
        new Response(
          JSON.stringify({
            sha256: hash,
            content_type: "application/octet-stream",
            size: 3,
            public_cache: false,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      ),
    undefined,
    undefined,
    { policyCache: { origin: "https://policy.example", token: "cache-secret" }, now: () => 100 },
  );
  const privResp = await privateServe(request());
  eq(privResp.status, 200);
  eq(privResp.headers.get("cache-control"), "private, no-store");
  eq(privResp.headers.get("cdn-cache-control"), "no-store");
  eq(privResp.headers.get("cdn-tag"), null);
});

Deno.test("policy cache falls back to live origin on outages or bad payloads, and slow reads always recheck live", async () => {
  for (
    const badResponse of [
      () => Promise.resolve(new Response(null, { status: 503 })),
      () => Promise.reject(new Error("timeout")),
      () => Promise.resolve(new Response("not-json", { status: 200 })),
      () =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              sha256: "0".repeat(64),
              content_type: "video/mp4",
              size: 3,
              public_cache: true,
            }),
            { status: 200 },
          ),
        ),
    ]
  ) {
    let liveCalls = 0;
    const serve = mediaOrigin(
      base,
      { read: () => Promise.resolve(new Response("abc", { headers: { "content-length": "3" } })) },
      (url, init) => {
        if (String(url).startsWith("https://policy.example")) return badResponse();
        liveCalls++;
        eq(init?.method, "HEAD");
        return Promise.resolve(
          new Response(null, {
            status: 200,
            headers: {
              "x-sha256": hash,
              "content-type": "video/mp4",
              "x-content-length": "3",
              "cache-control": "public, max-age=86400",
            },
          }),
        );
      },
      undefined,
      undefined,
      { policyCache: { origin: "https://policy.example", token: "cache-secret" }, now: () => 100 },
    );
    const resp = await serve(request("/720p.mp4"));
    eq(resp.status, 200);
    eq(liveCalls, 1);
    eq(await resp.text(), "abc");
  }

  // Slow read: initial check uses policy cache, recheck MUST bypass cache and hit live policy origin.
  let clock = 0;
  const seenUrls: string[] = [];
  const slowServe = mediaOrigin(
    base,
    {
      read: () => {
        clock += DEFAULT_RECHECK_AFTER_MS;
        return Promise.resolve(new Response("abc", { headers: { "content-length": "3" } }));
      },
    },
    (url) => {
      seenUrls.push(String(url));
      if (String(url).startsWith("https://policy.example")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              sha256: hash,
              content_type: "video/mp4",
              size: 3,
              public_cache: true,
            }),
            { status: 200 },
          ),
        );
      }
      // Revoked at live origin before bytes are released.
      return Promise.resolve(new Response(null, { status: 404 }));
    },
    undefined,
    undefined,
    { policyCache: { origin: "https://policy.example", token: "cache-secret" }, now: () => clock },
  );
  const revoked = await slowServe(request("/720p.mp4"));
  eq(revoked.status, 404);
  eq(
    seenUrls.join(),
    [
      "https://policy.example/internal/public-policy/" + hash,
      base + "/" + hash,
    ].join(),
  );
});

Deno.test("policy cache config parser requires paired valid HTTPS origin and token", () => {
  eq(parsePolicyCacheConfig(undefined, undefined), undefined);
  eq(parsePolicyCacheConfig("", "  "), undefined);
  const valid = parsePolicyCacheConfig("https://policy.example/", "tok-123");
  eq(valid?.origin, "https://policy.example");
  eq(valid?.token, "tok-123");
  for (
    const [origin, token] of [
      ["https://policy.example", undefined],
      [undefined, "tok-123"],
      ["http://policy.example", "tok-123"],
      ["https://policy.example/prefix", "tok-123"],
      ["https://policy.example", "bad token"],
    ] as const
  ) {
    let threw = false;
    try {
      parsePolicyCacheConfig(origin, token);
    } catch {
      threw = true;
    }
    eq(threw, true);
  }
});

Deno.test("verified storage versions stream partial original ranges directly without full download or 24 MiB cap", async () => {
  const bigSize = 40 * 1024 * 1024;
  let fullReads = 0;
  let pinnedCalls = 0;
  const serve = mediaOrigin(
    base,
    {
      read: (key) => {
        if (key === hash) fullReads++;
        return Promise.resolve(new Response(null, { status: 404 }));
      },
      readPinned: (key, req, opts) => {
        pinnedCalls++;
        eq(key, hash);
        eq(opts.expectedSize, bigSize);
        eq(opts.b2Version, "4_zVerifiedLarge");
        eq(opts.gcsGeneration, "998877");
        if (req.method === "HEAD") {
          eq(req.headers.has("range"), false);
          return Promise.resolve({
            provider: "b2",
            version: "4_zVerifiedLarge",
            response: new Response(null, {
              status: 200,
              headers: { "content-length": String(bigSize) },
            }),
          });
        }
        eq(req.headers.get("range"), "bytes=0-3");
        return Promise.resolve({
          provider: "b2",
          version: "4_zVerifiedLarge",
          response: new Response("head", {
            status: 206,
            headers: {
              "content-length": "4",
              "content-range": `bytes 0-3/${bigSize}`,
            },
          }),
        });
      },
    },
    (_url, init) => {
      eq(new Headers(init?.headers).get("x-blossom-read-origin-token"), "synthetic-origin-token");
      return Promise.resolve(
        new Response(null, {
          headers: {
            "x-sha256": hash,
            "content-type": "video/mp4",
            "x-content-length": String(bigSize),
            "cache-control": "public, max-age=86400",
            "x-blossom-verified-b2-version": "4_zVerifiedLarge",
            "x-blossom-verified-gcs-generation": "998877",
          },
        }),
      );
    },
    undefined,
    "synthetic-origin-token",
  );

  // Range GET on a 40 MiB original streams only the 4 requested bytes and never exposes version headers.
  const partial = await serve(request(".mp4", { headers: { range: "bytes=0-3" } }));
  eq(partial.status, 206);
  eq(await partial.text(), "head");
  eq(partial.headers.get("content-range"), `bytes 0-3/${bigSize}`);
  eq(partial.headers.get("x-content-length"), String(bigSize));
  eq(partial.headers.get("cdn-cache-control"), "public, max-age=2592000");
  eq(partial.headers.get("x-blossom-verified-b2-version"), null);
  eq(partial.headers.get("x-blossom-verified-gcs-generation"), null);
  eq(fullReads, 0);

  // Missing /720p.mp4 falls back to the pinned original range without downloading 40 MiB.
  const fallback = await serve(request("/720p.mp4", { headers: { range: "bytes=0-3" } }));
  eq(fallback.status, 206);
  eq(await fallback.text(), "head");
  eq(fallback.headers.get("x-blossom-fallback"), "original");
  eq(fallback.headers.get("cdn-cache-control"), "public, max-age=604800");
  eq(fullReads, 0);

  // HEAD on a 40 MiB verified original also uses pinned HEAD without hitting the 24 MiB cap.
  const head = await serve(request("", { method: "HEAD", headers: { range: "bytes=0-3" } }));
  eq(head.status, 200);
  eq(head.body, null);
  eq(head.headers.get("content-length"), String(bigSize));
  eq(head.headers.get("x-blossom-verified-b2-version"), null);
  eq(pinnedCalls, 3);
  eq(fullReads, 0);
});

Deno.test("pinned read fails closed on version drift or integrity 502 and falls back to full-hash on missing pinned version", async () => {
  // 1. Version changes between pre-read and post-read HEAD -> cancel body and return 503.
  let cancelled = false;
  let headCount = 0;
  const drifted = mediaOrigin(
    base,
    {
      read: () => {
        throw Error("unexpected unpinned read");
      },
      readPinned: () =>
        Promise.resolve({
          provider: "b2",
          version: "4_zOld",
          response: new Response(
            new ReadableStream({
              cancel() {
                cancelled = true;
              },
            }),
            {
              status: 206,
              headers: { "content-length": "1", "content-range": "bytes 0-0/3" },
            },
          ),
        }),
    },
    () => {
      headCount++;
      return Promise.resolve(
        new Response(null, {
          headers: {
            "x-sha256": hash,
            "content-type": "video/mp4",
            "x-content-length": "3",
            "cache-control": "public, max-age=86400",
            "x-blossom-verified-b2-version": headCount === 1 ? "4_zOld" : "4_zNew",
          },
        }),
      );
    },
    undefined,
    undefined,
    slow,
  );
  const driftRes = await drifted(request("", { headers: { range: "bytes=0-0" } }));
  eq(driftRes.status, 503);
  eq(driftRes.headers.get("cdn-cache-control"), "no-store");
  eq(cancelled, true);

  // 2. Integrity failure (502) from readPinned never falls back to unpinned read.
  const corrupt = mediaOrigin(
    base,
    {
      read: () => {
        throw Error("must not fall back after pinned integrity failure");
      },
      readPinned: () =>
        Promise.resolve({
          provider: "gcs",
          version: "77",
          response: new Response(null, { status: 502 }),
        }),
    },
    () =>
      Promise.resolve(
        new Response(null, {
          headers: {
            "x-sha256": hash,
            "content-type": "video/mp4",
            "x-content-length": "3",
            "x-blossom-verified-gcs-generation": "77",
          },
        }),
      ),
  );
  eq((await corrupt(request("", { headers: { range: "bytes=0-0" } }))).status, 502);

  // 3. Missing pinned version (null) falls back cleanly to full-object SHA-256 verification.
  let fallbackReads = 0;
  const fallback = mediaOrigin(
    base,
    {
      read: (_key, req) => {
        fallbackReads++;
        eq(req.headers.has("range"), false);
        return Promise.resolve(new Response("abc", { headers: { "content-length": "3" } }));
      },
      readPinned: () => Promise.resolve(null),
    },
    () =>
      Promise.resolve(
        new Response(null, {
          headers: {
            "x-sha256": hash,
            "content-type": "video/mp4",
            "x-content-length": "3",
            "cache-control": "public, max-age=86400",
            "x-blossom-verified-b2-version": "4_zStale",
          },
        }),
      ),
  );
  const fbRes = await fallback(request("", { headers: { range: "bytes=1-2" } }));
  eq(fbRes.status, 206);
  eq(await fbRes.text(), "bc");
  eq(fallbackReads, 1);

  // 4. Non-canonical x-content-length (e.g. scientific/hex/whitespace) fails closed with 503.
  for (const rawLen of ["1e2", "0x10", " 3 ", "0"]) {
    const weirdLen = mediaOrigin(
      base,
      {
        read: () => {
          throw Error("must not open storage for non-canonical length");
        },
        readPinned: () => {
          throw Error("must not open pinned storage for non-canonical length");
        },
      },
      () =>
        Promise.resolve(
          new Response(null, {
            headers: {
              "x-sha256": hash,
              "content-type": "video/mp4",
              "x-content-length": rawLen,
              "x-blossom-verified-b2-version": "4_zAny",
            },
          }),
        ),
    );
    eq((await weirdLen(request("", { headers: { range: "bytes=0-0" } }))).status, 503);
  }
});

Deno.test("policy cache preserves pinned streaming for >24 MiB originals and fallbacks", async () => {
  const largeSize = 30 * 1024 * 1024;
  const seenUrls: string[] = [];
  let pinnedCalls = 0;
  const serve = mediaOrigin(
    base,
    {
      read: (key) => {
        if (key === hash + "/hls/stream_720p.mp4") {
          return Promise.resolve(new Response(null, { status: 404 }));
        }
        if (key === hash + ".jpg") {
          return Promise.resolve(new Response("img", { headers: { "content-length": "3" } }));
        }
        throw Error("unexpected unpinned original read: " + key);
      },
      readPinned: (_h, req, opts) => {
        pinnedCalls++;
        eq(opts.expectedSize, largeSize);
        eq(opts.b2Version, "4_zLarge");
        if (req.method === "HEAD") {
          return Promise.resolve({
            provider: "b2",
            version: "4_zLarge",
            response: new Response(null, {
              status: 200,
              headers: { "content-length": String(largeSize) },
            }),
          });
        }
        return Promise.resolve({
          provider: "b2",
          version: "4_zLarge",
          response: new Response("slice", {
            status: 206,
            headers: {
              "content-length": "5",
              "content-range": `bytes 0-4/${largeSize}`,
            },
          }),
        });
      },
    },
    (url, init) => {
      seenUrls.push(String(url));
      if (String(url).startsWith("https://policy.example")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              sha256: hash,
              content_type: "video/mp4",
              size: largeSize,
              public_cache: true,
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      const headers = new Headers(init?.headers);
      eq(init?.method, "HEAD");
      eq(headers.get("x-blossom-read-origin-token"), "origin-secret");
      return Promise.resolve(
        new Response(null, {
          status: 200,
          headers: {
            "x-sha256": hash,
            "content-type": "video/mp4",
            "x-content-length": String(largeSize),
            "cache-control": "public, max-age=86400",
            "x-blossom-verified-b2-version": "4_zLarge",
          },
        }),
      );
    },
    undefined,
    "origin-secret",
    {
      policyCache: { origin: "https://policy.example", token: "cache-secret" },
      now: () => 100,
    },
  );

  // 1. Direct >24 MiB original GET and HEAD bypass policy cache and stream via readPinned.
  const origGet = await serve(request("", { headers: { range: "bytes=0-4" } }));
  eq(origGet.status, 206);
  eq(await origGet.text(), "slice");
  const origHead = await serve(request("", { method: "HEAD" }));
  eq(origHead.status, 200);
  eq(origHead.headers.get("content-length"), String(largeSize));
  eq(pinnedCalls, 2);
  eq(seenUrls.every((u) => u === base + "/" + hash), true);

  // 2. Missing /720p.mp4 falling back to >24 MiB original upgrades to live HEAD + readPinned.
  seenUrls.length = 0;
  const fbGet = await serve(request("/720p.mp4", { headers: { range: "bytes=0-4" } }));
  eq(fbGet.status, 206);
  eq(await fbGet.text(), "slice");
  eq(fbGet.headers.get("x-blossom-fallback"), "original");
  eq(pinnedCalls, 3);
  eq(
    seenUrls.join(),
    [
      "https://policy.example/internal/public-policy/" + hash,
      base + "/" + hash,
    ].join(),
  );

  // 3. Stored derivative (.jpg) stays on the policy cache with zero live origin calls.
  seenUrls.length = 0;
  const thumb = await serve(request(".jpg"));
  eq(thumb.status, 200);
  eq(await thumb.text(), "img");
  eq(seenUrls.join(), "https://policy.example/internal/public-policy/" + hash);
});
