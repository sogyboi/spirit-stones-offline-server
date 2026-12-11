# Compatibility

The public checkout supports a synthetic server preview and two Android development builds. A complete gameplay test requires a compatible original client and authorized game data.

| Component | Verified | Still to verify |
| --- | --- | --- |
| Python loopback server | A fresh Windows clone with Python 3.12 passed the readiness, synthetic login, and account-read smoke checks. The readiness endpoint returns HTTP 503 in this preview because the original catalogs are absent. | Original-client login, saves, and gameplay with a compatible catalog. |
| Python loopback server with local catalogs | An anonymous GitHub clone started with a blank state directory, 17 separately supplied catalog tables, and the campaign manifest. `/healthz` returned HTTP 200 with `status: ok`. | An original client completing login and gameplay against this checkout. |
| Static download site | All three tests passed with Node.js 24. The default and configured-example pages rendered in Chrome. | A hosted release and a download from that deployment. |
| Android notification companion | The development APK compiled and its signature verified. See the [Android build guide](android.md) for tool versions. | Installation, HTTPS endpoint polling, and notification delivery on a device. |
| Android embedded server | The development APK compiled for `arm64-v8a` and `x86_64`. Its signature, embedded Python payload, and native library hashes verified. The packaged Python server imported on a host running Python 3.12. | Startup on a device, local TLS behavior on Android, original-client pairing, and gameplay. |
| Linux systemd example | The unit is included as a loopback configuration example. | Startup and shutdown under systemd on Linux. |

## Original client versions

No original-client APK version or checksum has been verified end to end with this public checkout. When contributing a result, record the app version and build number, APK SHA-256, Android version and CPU architecture, server commit, and the furthest workflow you verified. Share sanitized steps and the checksum. Keep the APK and game data with your own authorized test inputs. See [Data and provenance](data-and-provenance.md).

## Separate offline pair test

On a fresh Android 11 Google APIs x86-64 emulator with 32-bit ARM translation, the local SSOS 108 app started its embedded server and opened the paired game. With a new local profile, the game completed onboarding, skipped social sign-in, and granted the first daily reward. The APKs below were supplied as local inputs for this separate test. Building the public checkout produces the development packages in the [Android guide](android.md).

| Local test input | Version | SHA-256 |
| --- | --- | --- |
| SSOS game | `2.2.6-ssos.108` | `03bec9c900f4c24b03e780a78ec19824226d648d06a365a68006d7acc01a1f95` |
| SSOS embedded server | `1.0.0-ssos.108` | `8845ca7ba187e7cc8fa945b7b00eb872d72dd5e41fc3a21c25746f4e7cfb07e9` |

An older `2.2.6` local-routing build rendered its opening artwork but tried to look up legacy Gamevil hosts on first launch. A compatible local client needs to handle that startup path as well as point gameplay requests at its server.
