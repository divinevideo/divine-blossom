// Dedicated pre-cache middleware. Keep the configured origin and all non-media
// traffic intact, including streaming uploads and certificate challenges.
import * as BunnySDK from "@bunny.net/edgescript-sdk";
import { metadataHandler } from "./metadata.ts";

const readOrigin = Deno.env.get("BLOSSOM_READ_ORIGIN") ?? "";
const handle = metadataHandler(readOrigin);
BunnySDK.net.http.servePullZone({ url: readOrigin }).onClientRequest(({ request }) =>
  handle(request)
);
