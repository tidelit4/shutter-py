// TS half of the interop check: see interop/py_side.py.
// CommonJS on purpose: the SDK's ESM build (dist/index.mjs, 0.0.2) fails in Node with
// 'Dynamic require of "fs" is not supported' when blst initialises.
const { readFileSync, writeFileSync } = require("node:fs");
const { randomBytes } = require("node:crypto");
const path = require("node:path");
const sdk = require("@shutter-network/shutter-sdk");

async function main() {
  const [, , casesPath, outPath] = process.argv;
  const c = JSON.parse(readFileSync(casesPath, "utf8"));
  const pkgJson = path.join(path.dirname(require.resolve("@shutter-network/shutter-sdk")), "..", "package.json");
  const sdkVersion = JSON.parse(readFileSync(pkgJson, "utf8")).version;
  console.log("sdk", sdkVersion, "exports:", Object.keys(sdk).join(", "));

  const results = [];
  for (const k of c.cases) {
    const sameSigma = await sdk.encryptData(k.msg, c.identity_preimage, c.eon_key, k.sigma);
    const fresh = await sdk.encryptData(k.msg, c.identity_preimage, c.eon_key, "0x" + randomBytes(32).toString("hex"));
    const dec = await sdk.decrypt(k.py_ct, c.epoch_secret_key);
    results.push({ ts_ct_same_sigma: sameSigma, ts_ct_fresh_sigma: fresh, ts_decrypt_of_py: dec });
  }
  writeFileSync(outPath, JSON.stringify({ sdk_version: sdkVersion, results }, null, 1));
  console.log("wrote", results.length, "results");
}

main().catch((e) => { console.error(e); process.exit(1); });
