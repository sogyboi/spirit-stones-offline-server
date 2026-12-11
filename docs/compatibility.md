# Compatibility

The public checkout supports a synthetic server preview and two Android development builds. A complete gameplay test requires a compatible original client and authorized game data.

| Component | Verified | Still to verify |
| --- | --- | --- |
| Python loopback server | A fresh Windows clone with Python 3.12 passed the readiness, synthetic login, and account-read smoke checks. The readiness endpoint returns HTTP 503 in this preview because the original catalogs are absent. | Original-client login, saves, and gameplay with a compatible catalog. |
| Static download site | All three tests passed with Node.js 24. The default and configured-example pages rendered in Chrome. | A hosted release and a download from that deployment. |
| Android notification companion | The development APK compiled and its signature verified. See the [Android build guide](android.md) for tool versions. | Installation, HTTPS endpoint polling, and notification delivery on a device. |
| Android embedded server | The development APK compiled for `arm64-v8a` and `x86_64`. Its signature, embedded Python payload, and native library hashes verified. The packaged Python server imported on a host running Python 3.12. | Startup on a device, local TLS behavior on Android, original-client pairing, and gameplay. |
| Linux systemd example | The unit is included as a loopback configuration example. | Startup and shutdown under systemd on Linux. |

## Original client versions

No original-client APK version or checksum has been verified end to end with this public checkout. When contributing a result, record the app version and build number, APK SHA-256, Android version and CPU architecture, server commit, and the furthest workflow you verified. Share sanitized steps and the checksum. Keep the APK and game data with your own authorized test inputs. See [Data and provenance](data-and-provenance.md).
