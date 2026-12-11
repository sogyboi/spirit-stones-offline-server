# Download page

This static page is an optional way for a self-host operator to list a redistributable Android release. The default `release.json` has downloads disabled. The page requires no Node dependencies, database, or hosting account.

## Preview

Run from the repository root with Python 3.

```sh
python -m http.server 8090 --bind 127.0.0.1 --directory download_site
```

Open `http://127.0.0.1:8090/`. Loading the HTML file directly from disk can prevent the browser from reading the JSON configuration.

## List a release on your own copy

Use `release.example.json` as a guide when editing `release.json`. Supply the actual version label, a direct HTTPS link to the signed APK, and a SHA-256 checksum of that exact file. Use an operator-controlled distribution channel for a package you have permission to share. The example URL and checksum are placeholders. This page displays a checksum for users to verify, and the operator handles release signing and hosting.

Serve `index.html`, `styles.css`, `release.js`, and your `release.json` from the same directory. Use HTTPS for a hosted site. To unlist a download, set `release` to `null`.

## Check changes

With Node.js installed, run from the repository root.

```sh
node --test download_site/tests/release.test.mjs
```
