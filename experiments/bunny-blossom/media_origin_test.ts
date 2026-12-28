import { mediaOrigin } from "./media_origin.ts";
const hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const base = "https://writer.example";
const request = (suffix = "", init?: RequestInit) =>
  new Request("https://media.example/" + hash + suffix, init);
function eq(got: unknown, want: unknown) {
  if (got !== want) throw Error(String(got) + " != " + String(want));
}
function fixture(statuses = [200, 200], body = "abc", missing = false) {
  const keys: string[] = [];
  let checks = 0;
  const serve = mediaOrigin(base, {
    read(key, req) {
      keys.push(key);
      if (key === hash) eq(req.headers.has("range"), false);
      if (missing && key !== hash) return Promise.resolve(new Response(null, { status: 404 }));
      return Promise.resolve(
        new Response(body, { headers: { "content-length": String(body.length) } }),
      );
    },
  }, (url, init) => {
    eq(url, base + "/" + hash);
    eq(init?.method, "HEAD");
    eq(init?.headers, undefined);
    eq(init?.redirect, "error");
    return Promise.resolve(
      new Response(null, {
        status: statuses[checks++],
        headers: {
          "x-sha256": hash,
          "content-type": "video/mp4",
          "x-content-length": "3",
          "cache-control": "public, max-age=86400",
        },
      }),
    );
  });
  return { serve, keys, checks: () => checks };
}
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
    eq(f.checks(), 2);
  }
  eq((await fixture().serve(request("", { headers: { range: "bytes=3-" } }))).status, 416);
  eq((await fixture(undefined, "xyz").serve(request())).status, 502);
  eq((await fixture().serve(request("", { method: "HEAD" }))).body, null);
});
Deno.test("deny before opening storage and recheck before releasing bytes", async () => {
  for (const code of [401, 403, 404, 503]) {
    for (const early of [true, false]) {
      const f = fixture(early ? [code] : [200, code]);
      const r = await f.serve(request("/720p.mp4"));
      eq(r.status, code);
      eq(r.body, null);
      eq(r.headers.get("cache-control"), "private, no-store");
      eq(f.keys.length, early ? 0 : 1);
    }
  }
});
Deno.test("quality paths keep transport formats, no shared fallback, auth or query caching", async () => {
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
    eq(r.headers.get("cache-control"), "public, max-age=15");
  }
  for (
    const r of [
      await fixture(undefined, "abc", true).serve(request("/720p.mp4")),
      await fixture().serve(request("?x")),
      await fixture().serve(request("", { headers: { authorization: "test" } })),
    ]
  ) {
    eq(r.status, 200);
    eq(r.headers.get("cache-control"), "private, no-store");
  }
});
