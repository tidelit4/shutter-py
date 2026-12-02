// TS half of the interop check: see interop/py_side.py.
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import * as sdk from "@shutter-network/shutter-sdk";

const [, , casesPath, outPath] = process.argv;
const c = JSON.parse(readFileSync(casesPath, "utf8"));
const require = createRequire(import.meta.url);
const pkgJson = require.resolve("@shutter-network/shutter-sdk").replace(/dist[\\/].*$/, "package.json");
const sdkVersion = JSON.parse(readFileSync(pkgJson, "utf8")).version;
console.log("sdk", sdkVersion, "exports:", Object.keys(sdk).join(", "));
const sdkDecrypt = sdk.decrypt ?? sdk.decryptData;
if (!sdkDecrypt) throw new Error("SDK exports no decrypt function");

const results = [];
for (const k of c.cases) {
  const sameSigma = await sdk.encryptData(k.msg, c.identity_preimage, c.eon_key, k.sigma);
  const fresh = await sdk.encryptData(k.msg, c.identity_preimage, c.eon_key, "0x" + randomBytes(32).toString("hex"));
  const dec = await sdkDecrypt(k.py_ct, c.epoch_secret_key);
  results.push({ ts_ct_same_sigma: sameSigma, ts_ct_fresh_sigma: fresh, ts_decrypt_of_py: dec });
}
writeFileSync(outPath, JSON.stringify({ sdk_version: sdkVersion, results }, null, 1));
console.log("wrote", results.length, "results");
