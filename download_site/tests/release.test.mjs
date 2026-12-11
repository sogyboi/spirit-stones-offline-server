import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { readRelease } from "../release.js";

async function fixture(name) {
  return JSON.parse(await readFile(new URL(name, import.meta.url), "utf8"));
}

test("ships with downloads disabled", async () => {
  assert.equal(readRelease(await fixture("../release.json")), null);
});

test("accepts the documented release settings", async () => {
  const { release } = await fixture("../release.example.json");
  assert.deepEqual(readRelease({ release }), release);
});

test("refuses invalid metadata and unsafe download URLs", async () => {
  const { release } = await fixture("../release.example.json");
  const credentialUrl = new URL(release.url);
  credentialUrl.username = 'sample-user';
  credentialUrl.password = 'sample-password';
  for (const url of [
    "http://downloads.example.org/example.apk",
    "javascript:fake.apk",
    credentialUrl.href,
    "https://downloads.example.org/example.zip",
  ]) {
    assert.throws(() => readRelease({ release: { ...release, url } }));
  }
  assert.throws(() => readRelease({ release: { ...release, sha256: "invalid" } }));
});
