export function readRelease(data) {
  const release = data?.release;
  if (release === null) return null;
  if (
    typeof release?.version !== "string" ||
    !release.version.trim() ||
    typeof release.url !== "string" ||
    typeof release.sha256 !== "string" ||
    !/^[0-9a-f]{64}$/i.test(release.sha256)
  ) {
    throw new Error("A release needs a version, an HTTPS APK URL, and a SHA-256 checksum.");
  }

  const url = new URL(release.url);
  if (url.protocol !== "https:" || url.username || url.password || !url.pathname.toLowerCase().endsWith(".apk")) {
    throw new Error("Use an HTTPS URL pointing directly to an APK, without embedded credentials.");
  }

  return { version: release.version.trim(), url: url.href, sha256: release.sha256.toLowerCase() };
}

async function showRelease() {
  const status = document.getElementById("release-status");
  try {
    const response = await fetch(new URL("release.json", import.meta.url), { cache: "no-cache" });
    if (!response.ok) throw new Error("Release data is unavailable.");
    const release = readRelease(await response.json());
    if (!release) return;

    const download = document.getElementById("download-link");
    download.href = release.url;
    document.getElementById("release-version").textContent = release.version;
    document.getElementById("release-checksum").textContent = release.sha256;
    status.textContent = "An Android build is available from this site’s operator.";
    download.hidden = false;
    document.getElementById("release-verification").hidden = false;
  } catch {
    status.textContent = "Release information could not be loaded.";
  }
}

if (typeof document !== "undefined") void showRelease();
