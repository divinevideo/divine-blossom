// The cache can turn HEAD into a ranged GET before contacting the origin.
// Use a separate path so even a method conversion cannot download a video.
import { metadataPath, route } from "./media_origin.ts";

const privateHeaders = {
  "cache-control": "private, no-store",
  "cdn-cache-control": "no-store",
  "access-control-allow-origin": "*",
  "access-control-expose-headers":
    "Content-Length, Content-Range, Accept-Ranges, X-Sha256, X-Content-Length",
  "x-content-type-options": "nosniff",
};

export function metadataHandler(origin: string, fetcher: typeof fetch = fetch) {
  if (!origin.startsWith("https://") || new URL(origin).origin !== origin) {
    throw Error("Invalid read origin");
  }
  return (request: Request): Promise<Request> | Promise<Response> => {
    if (
      request.method !== "HEAD" || request.headers.has("authorization") ||
      request.headers.has("cookie")
    ) return Promise.resolve(request);
    const { pathname, search } = new URL(request.url);
    if (search || pathname !== pathname.toLowerCase()) return Promise.resolve(request);
    const media = route(pathname);
    if (!media) return Promise.resolve(request);

    return lookup(pathname, media.hash);
  };
  async function lookup(pathname: string, hash: string) {
    const empty = (status: number) => new Response(null, { status, headers: privateHeaders });
    try {
      const res = await fetcher(origin + metadataPath + pathname, {
        method: "HEAD",
        redirect: "error",
        signal: AbortSignal.timeout(12000),
      });
      await res.body?.cancel();
      if (res.status !== 200) {
        return empty([401, 403, 404, 422, 503].includes(res.status) ? res.status : 502);
      }
      const length = res.headers.get("x-blossom-metadata-length");
      if (
        res.headers.get("x-sha256") !== hash ||
        res.headers.get("x-blossom-metadata") !== "head" ||
        !length || !/^[1-9][0-9]*$/.test(length) || !Number.isSafeInteger(Number(length)) ||
        !res.headers.has("content-type")
      ) return empty(502);
      const headers = new Headers(privateHeaders);
      for (
        const key of [
          "content-type",
          "x-sha256",
          "x-content-length",
          "x-blossom-fallback",
          "accept-ranges",
        ]
      ) {
        const value = res.headers.get(key);
        if (value) headers.set(key, value);
      }
      headers.set("content-length", length);
      headers.set("x-blossom-metadata", "head");
      return new Response(null, { headers });
    } catch {
      return empty(503);
    }
  }
}
