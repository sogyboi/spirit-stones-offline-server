# Architecture and supported workflows

The project preserves the server side of interaction with the original Spirit Stones Android game. The public checkout supports a standalone server development workflow using synthetic inputs. A compatibility workflow adds separately supplied client software and game data. Deployment-specific operator dashboards are outside this source snapshot.

~~~mermaid
flowchart LR
    D[Local demo or HTTP smoke] --> H[Python HTTP service]
    C[Separately supplied compatible client] -. authorized setup .-> H
    H --> M[Game rules and data loaders]
    H --> S[Progression and social state]
    S --> J[Local JSON and optional SQLite stores]
    M --> F[Synthetic fixtures or local data]
    A[Android notification companion] -. explicitly configured service .-> H
    W[Static download page] -. maintainer-supplied manifest .-> R[Release files]
~~~

| Area | Responsibility |
| --- | --- |
| `server/run_local.py` | Start the public loopback demo with state in a designated local directory. It uses the Python standard library. |
| `server/server.py` | Process compatibility requests and dispatch to account, progression, and gameplay handlers. |
| `server/request_auth.py` and `server/network_guard.py` | Centralize request authentication decisions and network framing and admission limits. |
| `server/state_validation.py` and `server/safe_json_store.py` | Validate persisted state and handle safe local writes. |
| `server/federation_*.py` | Model peer identity, events, and optional synchronization. Federation deployment requires separate configuration and acceptance tests. |
| `mobile_android/` and `tools/android/` | Source and builders for the Android components described in [Android](android.md). |
| `deploy/` | Example service and configuration for a private instance. |
| `download_site/` | Static download page that displays releases from `download_site/release.json`. |

## Request lifecycle

The server checks connection and request limits before dispatching a compatibility request. Route-specific handlers then resolve account and game state and assemble responses from the loaded rules and catalogs. A run that uses the loopback demo stores its progression, social, and shared state under the chosen state directory.

The health endpoint reports **game-data readiness**. Distinguish a listener that responds from a game-ready instance that meets the catalog and campaign checks. The public smoke verifies the expected preview response, so a deliberately incomplete catalog can still support server development.

## Capability guide

| Workflow | Inputs | Verification |
| --- | --- | --- |
| Local server development | This checkout, Python, and synthetic fixtures | Run the health check and server smoke from [Quickstart](quickstart.md). |
| Android notification companion | This checkout, an Android SDK, JDK, and a development signing identity | Build and inspect a local APK. Endpoint and device behavior require separate testing. |
| Android embedded server preview | This checkout, Android SDK, JDK, Gradle 8.11.1, and host Python 3.12 | Assemble a development APK with the schema-only server payload. On-device testing is separate. |
| Static download page | This checkout and Python for local preview | Inspect the default unavailable state and test with a synthetic release manifest. |
| Original-client gameplay | A compatible client and any authorized game data required by that version | Test login, progression, rewards, and restarts together with your own local inputs. |
| Shared multiplayer and public hosting | Separately provisioned operators, clients, persistent data, release settings, and deployment credentials | Require their own integration and operating procedures. Demo success establishes the local software baseline. |

The historical compatibility implementation includes systems that depend on particular versions of the original client. A feature appearing in the source is a starting point for testing its compatibility with your setup.
