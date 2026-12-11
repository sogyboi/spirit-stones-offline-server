# Android

The notification companion and the embedded server are separate Android development builds. The original game client is a separate input for compatibility testing. Build and sign Android components in a disposable workspace outside the checkout, using a local development key for your own devices.

For the current online player APK, see [Production builds](production-builds.md). The sections below cover development apps and original-client compatibility.

## Notification companion

### Requirements

- Python 3.11 or newer.
- JDK 17 or newer with `JAVA_HOME` set.
- Android SDK Platform 35 and Build Tools 35.0.1, with `ANDROID_HOME` or `ANDROID_SDK_ROOT` pointing to the SDK.

### Build

From the repository root, build a development APK using a writable temporary folder. The commands below use PowerShell.

~~~powershell
$buildRoot = Join-Path $env:TEMP 'spirit-stones-alerts-build'
New-Item -ItemType Directory -Force $buildRoot | Out-Null
python -B tools/android/build_notification_companion.py `
  --output (Join-Path $buildRoot 'spirit-stones-alerts-dev.apk') `
  --work-dir $buildRoot
~~~

The builder creates a development signing key in the temporary workspace when given no existing key. Retain the same local key if you want later development builds to install as updates over your copy. Pass `--debug-keystore` with the path to that keystore for subsequent builds. In the app, enter an HTTPS `/offline_notifications/poll` endpoint on your own host, using a certificate trusted by Android. The app starts with an empty endpoint field and rejects cleartext and redirects. Use a private test instance before connecting it to a persistent service.

An APK build check validates tooling, compilation, and signing. The notification delivery flow also requires an Android device or emulator and a configured service.

## Embedded server preview

This Gradle app packages the project-authored Python server into a development APK. The build generates a schema-only preview payload and packages a manifest of expected native runtime hashes. Artifact verification compares the bundled libraries with that manifest.

- JDK 17 or newer, Android SDK Platform 35, and Gradle 8.11.1.
- Host Python 3.12 and dependency access for Android Gradle Plugin 8.6.1 and Chaquopy 17.0.0.
- A complete checkout copied to a disposable build directory. The Android module assembles its payload from the top-level `server/` directory, so the full directory layout matters.

From the build copy, set `SPIRIT_ANDROID_BUILD_PYTHON` to the Python 3.12 executable if `python3.12` is unavailable on your PATH. Then assemble the debug APK.

~~~sh
gradle -p mobile_android/server_app :app:assembleDebug
~~~

The output is `mobile_android/server_app/app/build/outputs/apk/debug/app-debug.apk`. The development application ID is `com.spiritstones.offline.server.dev`. The build targets `arm64-v8a` and `x86_64` devices. Assembly and artifact checks cover the build. On-device startup and gameplay with a separately supplied client need their own verification.

## Original game client compatibility

A compatible install of the original client, its original assets, and any required authorized client or game-data inputs are obtained separately. This checkout distributes the project's authored server and Android tooling. It provides a synthetic server environment for development before compatibility work begins. Rebuilding an installable game client from a stock APK is a separate workflow and remains unverified for this export.

1. Identify the exact version of the client you intend to test and record its checksum in your local notes.
2. Keep the original copy and any locally extracted artifacts outside this repository. Use a dedicated test device or emulator profile and an isolated server.
3. Verify connectivity and identity checks first. A full test also needs login, a gameplay path that changes state, and a restart to verify persistence.
4. To report compatibility results, share the client version, observed behavior, and sanitized test steps. Keep original APKs, account data, and proprietary asset dumps out of issue uploads.

[Data and provenance](data-and-provenance.md) explains the separation between published source, synthetic examples, and game inputs.
