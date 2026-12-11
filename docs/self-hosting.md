# Server configuration and self-hosting

Use [Quickstart](quickstart.md) to establish that the checkout works before configuring a running instance. Each instance should have its own state directory and keys. Select a different directory for testing and keep it outside the Git checkout.

See [Production builds](production-builds.md) for a Server 210 deployment candidate in the ZimaBoard release format.

## Choose a deployment scope

| Scope | Listener and data | Intended use |
| --- | --- | --- |
| Local demo | Loopback HTTP and synthetic state in a designated local directory | Health checks, development, and exploring server behavior on the same machine. |
| Private service example | Loopback listener, a dedicated service account, and a local state directory | Repeatable startup and supervised restarts on a Linux host. See the [systemd service example](../deploy/README.md). |
| Client compatibility or public service | An intentionally configured endpoint, instance-specific state, and client-specific data and testing | Separate installation, identity, and operational choices. Start by proving the exact game build in a private instance. |

## Configuration areas

The demo runner clears inherited `SPIRIT_STONES_*` settings and supplies loopback connection, state, and preview settings. The defaults are port `8443` and `./local-state`. Specify a fresh external `--state-dir` to isolate a new run. Begin with `python server/run_local.py --help` for supported demo options. For the underlying compatibility server, the source reads `SPIRIT_STONES_*` settings. These are the major groups to check when reviewing a local configuration.

| Purpose | Setting examples |
| --- | --- |
| Network interface and port | `SPIRIT_STONES_BIND_HOST`, `SPIRIT_STONES_BIND_PORT` |
| Address advertised to clients | `SPIRIT_STONES_ADVERTISE_IP`, `SPIRIT_STONES_ADVERTISE_PORT` |
| TLS at the origin | `SPIRIT_STONES_CERT`, `SPIRIT_STONES_KEY`, `SPIRIT_STONES_DISABLE_TLS` |
| Progression and social state | `SPIRIT_STONES_PROGRESS_STATE_PATH`, `SPIRIT_STONES_SOCIAL_STATE_PATH`, `SPIRIT_STONES_GUILD_STATE_PATH` |
| Profile and shared state | `SPIRIT_STONES_PROFILE_STATE_DIR`, `SPIRIT_STONES_SHARED_STATE_PATH` |
| Administrative capability | `SPIRIT_STONES_OPERATOR_ENABLED`, `SPIRIT_STONES_ADMIN_CAPABILITY_FILE` |
| Log location | `SPIRIT_STONES_LOG_PATH` |

The bind address is where the service listens. The advertised address is what a compatible client is directed to use. For an entirely local instance, both can use loopback. Keep HTTP-only listeners local. For networked clients, arrange HTTPS with a verified hostname, secure the ingress to the origin, and test login and updates against the intended endpoint.

Keep operator features disabled for the demo. For an instance with persistent state, store configuration and capabilities in access-controlled files separate from source and protect the service account's access to them.

## Persistent state

1. Create a dedicated state directory with permissions appropriate for the local service account. Point progression, profile, social, guild, and shared databases there.
2. Start from an empty state or reviewed synthetic fixtures. Migration from an existing instance requires a deliberate backup and compatibility check.
3. Keep routine backups off the public repository. Stop writes or use a database-aware backup when taking SQLite snapshots. Include associated data needed for restoration.
4. Test restoration against a second local instance before relying on a backup. Treat state, snapshots, diagnostics, and logs as sensitive.

## Validate your own instance

Check the readiness response after startup, verify the service is listening on the intended interface, and inspect the log for startup errors. The synthetic preview can respond with HTTP 503 while required production data is absent. Restart it and check that your test state persists. To exercise gameplay, use a separate test account and the exact client version you intend to support. A compatible release needs its own fresh-login, persistence, and client-update checks.
