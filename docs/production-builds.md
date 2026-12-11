# Production builds

The current release references are recorded in [production.json](../releases/production.json). The ZimaBoard API reported `og-zima-player-fixes-20260928-210` and the public update manifest listed Android **Build 239**, version code **3243**, when checked on December 10, 2026. The original release bundle and signed APK are local reference inputs for verification.

## Package the Server 210 source for ZimaBoard

Use Python 3.11 or later. Supply the authorized Server 210 R2 release archive, or its extracted `payload/` directory, as the input for game catalogs, campaign data, and other non-source release data. The builder takes the Python modules and templates from this checkout. It checks the local input hashes before packaging them. The path and validation rules match the release format used by the ZimaBoard.

From the repo root, run the following in PowerShell. Set `$inputs` to the path of your local reference archive or payload directory.

~~~powershell
$work = Join-Path $env:LOCALAPPDATA 'SpiritStonesBuild\candidate210'
python -B tools/build_server_release.py `
  --inputs $inputs `
  --output (Join-Path $work 'server210-git-candidate.tar.gz') `
  --build-id server210-git-candidate
python -B tools/release_validator.py stage `
  (Join-Path $work 'server210-git-candidate.tar.gz') `
  (Join-Path $work 'validated-candidate') `
  --expected-build server210-git-candidate
~~~

Use a unique candidate ID for each build. The archive and its SHA-256 sidecar go to the output directory. Persistent player state, production credentials, and ingress settings belong in the operator's instance configuration. The four public-export source differences preserve loopback demo defaults, generic endpoint examples, and empty-catalog startup for the demo. Set the production bind and advertised host explicitly and supply the required catalogs for deployment. See [Server configuration](self-hosting.md).

The historical live bundle was built before this repo became the build source. A candidate from this checkout has the same 88 payload paths and validation checks, with the public-export differences described above. The candidate passed the release validator and the production configuration preflight on Linux without opening a listener. Building or staging a candidate is a local operation.

## Rebuild the online Build 239 APK payload

The Build 239 delta uses the exact **Build 238 / 3242** APK as its authorized local base. It reassembles the secondary DEX and updates Android's binary manifest. The primary DEX, native libraries, and game assets come from the supplied base APK. The builder verifies the two changed entries against the shipped Build 239 payload.

Use Python 3.11 or later, a JDK, Apktool **2.12.1**, and `zipalign` from Android Build Tools **35.0.1**. Set `$baseApk` to your authorized Build 238 APK and `$apktool` to the Apktool JAR. The script checks the base hash before starting.

~~~powershell
$work = Join-Path $env:LOCALAPPDATA 'SpiritStonesBuild\candidate239'
$zipalign = Join-Path $env:ANDROID_HOME 'build-tools\35.0.1\zipalign.exe'
python -B tools/android/build_player_apk.py `
  --base-apk $baseApk `
  --apktool $apktool `
  --zipalign $zipalign `
  --output (Join-Path $work 'spirit-stones-build239-unsigned.apk')
~~~

The output is an aligned, unsigned APK. In the verification build, all 4,004 archive entries matched the published APK byte for byte. Sign a local test build separately for an isolated device. Updating existing player installs requires the authorized release signer. Keep signing credentials outside Git. Rebuilding the Build 238 base from the stock game remains a separate dependency of this release. See [Data and provenance](data-and-provenance.md).
