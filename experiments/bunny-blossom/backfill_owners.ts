// Offline upgrade for existing B2 metadata buckets.
import { B2Catalog } from "./b2_catalog.ts";

function required(name: string): string {
  const value = Deno.env.get(name)?.trim();
  if (!value) throw new Error(`Missing ${name}`);
  return value;
}

const catalog = new B2Catalog({
  bucket: required("BLOSSOM_KV_B2_BUCKET"),
  region: Deno.env.get("BLOSSOM_KV_B2_REGION")?.trim() ||
    Deno.env.get("BLOSSOM_B2_REGION")?.trim() ||
    "us-east-005",
  prefix: Deno.env.get("BLOSSOM_KV_B2_PREFIX")?.trim() ?? "",
  id: required("BLOSSOM_KV_B2_KEY_ID"),
  key: required("BLOSSOM_KV_B2_KEY"),
});
console.log("Canonical blob records scanned", await catalog.backfillOwnerIndex());
