# Contributing

Start with the [local smoke test](docs/quickstart.md). Keep changes focused and include instructions that a new contributor can run from a clean checkout. For behavior that depends on a specific game build, describe which version you exercised and provide sanitized results.

## Pull requests

- Explain the user-visible behavior or compatibility issue and the test you ran.
- Prefer synthetic fixtures and source code that can be reviewed. Include fixture provenance whenever it matters.
- Keep runtime state and generated artifacts outside commits. Use relative paths and environment variables for machine-specific settings.
- Capture expected behavior at a normal entry point. For Android or UI changes, a sanitized screenshot or short recording can help reviewers.
- Document relevant cross-platform assumptions, external inputs, and known unverified workflows.

## Bug reports

Provide the component, repository revision, operating system or platform, minimal steps, and expected and observed behavior. For Android, include the client or companion version and whether it was a device or emulator. Omit full account profiles, exact local paths, machine names, credentials, and original game files. Use the [security reporting guidance](SECURITY.md) for sensitive findings.
