# Security reporting

If you find a security issue, use the repository's private vulnerability reporting form when available. If private reporting is unavailable, ask the maintainer for a private contact route before sharing details. Public issues are suitable for ordinary bugs and sanitized reproduction steps.

A useful private report identifies the affected component and version, expected behavior, observed behavior, and any relevant synthetic test fixture. Share the minimum data needed to reproduce the issue. Test against an environment you own or have permission to use.

## Running a private instance

Keep the development demo on loopback. Use a dedicated state directory and service account for hosted instances. Keep deployment credentials, TLS and signing keys, administrative capabilities, player state, and backups outside the public checkout. Verify the endpoint and update path of any APK you send to players.

If you find a credential in a public artifact or commit, notify the maintainer privately. Treat active exposed credentials as a rotation issue, even if a subsequent commit deletes the file. [GitHub secret scanning guidance](https://docs.github.com/en/code-security/concepts/secret-security/secret-scanning)
