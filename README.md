# Spirit Stones Offline Server

Community server software for the original Spirit Stones Android client. This repository tracks the live Server 210 source and the Android Build 239 update. It also includes a synthetic loopback demo, Android development tools, and a static download page. The original game and its assets are separate inputs. The Godot remake is a separate project.

## Run the local demo

From the repository root with Python 3.11 or newer installed, run the automated server check below.

~~~sh
python -B server/smoke_public.py
~~~

See [Quickstart](docs/quickstart.md) for interactive startup, expected results, and troubleshooting. The server check exercises the local service. An end-to-end gameplay check requires a locally supplied compatible client and game data.

## Documentation

| To do | Read |
| --- | --- |
| Start the server and verify your checkout | [Quickstart](docs/quickstart.md) |
| Package a ZimaBoard candidate or rebuild the current player APK | [Production builds](docs/production-builds.md) |
| See which workflows have been tested and which still need a device | [Compatibility](docs/compatibility.md) |
| See how the server, Android projects, and website fit together | [Architecture and supported workflows](docs/architecture.md) |
| Configure an isolated instance and understand self-hosting requirements | [Server configuration](docs/self-hosting.md) |
| Build the Android companion or embedded server | [Android](docs/android.md) |
| Understand source, fixtures, and game data provenance | [Data and provenance](docs/data-and-provenance.md) |
| Preview the download site and prepare release artifacts | [Maintainer guide](docs/maintainer-guide.md) |
| Make a contribution or report a security issue | [Contributing](CONTRIBUTING.md) and [Security](SECURITY.md) |

The [MIT License](LICENSE) covers the project-authored contributions described in [Data and provenance](docs/data-and-provenance.md). Dependencies and separately supplied material keep their own terms.
