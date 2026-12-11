# Maintainer guide

## Preview the download page

Run the local preview from the root of the checkout.

~~~sh
python -m http.server 8090 --bind 127.0.0.1 --directory download_site
~~~

Open [http://127.0.0.1:8090/](http://127.0.0.1:8090/). The default `download_site/release.json` represents an unavailable release. See `download_site/release.example.json` for a version, HTTPS APK URL, and SHA-256 example. To preview the release UI, copy a synthetic release into the active manifest in a disposable test copy. Run the manifest tests with `node --test download_site/tests/release.test.mjs`. The page displays release metadata. Publishing a build and configuring the actual download host are separate maintainer actions.

## Prepare a public source change

1. Select specific authored source files, documentation, schemas, and synthetic examples. Include the smallest fixture set needed for repeatable tests.
2. Read new configuration, entrypoints, comments, fixtures, and filenames for local paths, developer names, workstation names, private account data, and operational credentials.
3. Set the repository-local Git author handle and a private commit address if desired. Review the author identity on the first commit.
4. Inspect the exact files staged for commit. Run the repository audit from the root.

   ~~~sh
   python -B tools/audit_public_tree.py
   ~~~

5. Exercise the [Quickstart](quickstart.md) from a fresh copy of the staged source. Test Android or website changes against their own documented entrypoints.

GitHub's secret scanning is a supplementary control. The staged review also needs to cover non-secret personal information, attached files, and actual data provenance. [GitHub secret scanning](https://docs.github.com/en/code-security/concepts/secret-security/secret-scanning) · [Commit email settings](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address)

## Prepare a release artifact

- Build in a disposable workspace from the exact source revision you intend to tag and record the resulting checksum.
- Inspect packaged filenames, archive members, binary metadata, and signing identity. Check manifests and embedded resources for test or production configuration that could route traffic unexpectedly.
- Use a signing identity appropriate to the distribution channel. The notification companion's default key is for development installs. Keep the private key and signing credentials in private storage. Review the public signer certificate fields before distribution.
- Verify install and startup on the target platform. For software that logs into a service, test hostname verification and trusted HTTPS. For updates, confirm the download endpoint and signature checks.
- Include a release note describing which component is packaged, which steps were tested, and any additional inputs it requires. Link only redistributable files in the public manifest. [GitHub guidance on large files and release binaries](https://docs.github.com/en/repositories/working-with-files/managing-large-files/about-large-files-on-github)

Reproducing the source build, creating a GitHub release, changing a download manifest, and updating a running service are separate actions.
