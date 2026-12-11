"""Compile, debug-sign and verify the standalone Android notification companion."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "mobile_android" / "notification_companion"
MIN_SDK = "23"
TARGET_SDK = "35"
BUILD_TOOLS = "35.0.1"


def find_tool(name: str, directory: Path | None = None) -> Path:
    executable = shutil.which(name, path=str(directory) if directory else None)
    if not executable and directory and (directory / name).is_file():
        executable = str(directory / name)
    if not executable:
        raise FileNotFoundError(f"Cannot find {name} in {directory or 'PATH'}")
    return Path(executable).resolve()


def run(arguments: list[Path | str], environment: dict[str, str]) -> None:
    subprocess.run([str(value) for value in arguments], env=environment, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--debug-keystore", type=Path, help="Optional Android debug keystore for repeatable local installs")
    args = parser.parse_args()

    sdk_root = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME")
    if not sdk_root:
        parser.error("Set ANDROID_HOME or ANDROID_SDK_ROOT to the Android SDK directory.")
    java_home = os.environ.get("JAVA_HOME")
    if not java_home:
        parser.error("Set JAVA_HOME to a JDK 17 or newer directory.")

    platform = Path(sdk_root) / "platforms" / f"android-{TARGET_SDK}" / "android.jar"
    build_tools = Path(sdk_root) / "build-tools" / BUILD_TOOLS
    if not platform.is_file():
        parser.error(f"Install Android SDK Platform {TARGET_SDK} with SDK Manager.")

    java_bin = Path(java_home) / "bin"
    env = {**os.environ, "PATH": f"{java_bin}{os.pathsep}{os.environ.get('PATH', '')}"}
    output = args.output.resolve()
    work = args.work_dir.resolve()
    if os.name == "nt" and any(path.drive.upper() != "C:" for path in (work, output)):
        parser.error("Use C: for both the Windows build workspace and the APK output.")
    output.parent.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    keystore = args.debug_keystore.resolve() if args.debug_keystore else work / "notification-debug.keystore"
    if args.debug_keystore and not keystore.is_file():
        parser.error("The supplied Android debug keystore does not exist.")
    if not keystore.is_file():
        run([
            find_tool("keytool", java_bin), "-genkeypair", "-keystore", keystore, "-storetype", "PKCS12",
            "-storepass", "android", "-keypass", "android", "-alias", "androiddebugkey",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
            "-dname", "CN=Android Debug,O=Android,C=US",
        ], env)

    with tempfile.TemporaryDirectory(prefix="spirit-alerts-", dir=work) as tmp:
        build = Path(tmp)
        compiled = build / "compiled.zip"
        unsigned = build / "unsigned.apk"
        aligned = build / "aligned.apk"
        generated = build / "generated"
        classes = build / "classes"
        dex = build / "dex"
        for directory in (generated, classes, dex):
            directory.mkdir()

        aapt2 = find_tool("aapt2", build_tools)
        run([aapt2, "compile", "--dir", SOURCE / "res", "-o", compiled], env)
        run([
            aapt2, "link", "-o", unsigned, "-I", platform,
            "--manifest", SOURCE / "AndroidManifest.xml", "--java", generated,
            "--min-sdk-version", MIN_SDK, "--target-sdk-version", TARGET_SDK,
            "--version-code", "1", "--version-name", "1.0", compiled,
        ], env)

        java_sources = sorted((SOURCE / "src").rglob("*.java")) + sorted(generated.rglob("*.java"))
        run([
            find_tool("javac", java_bin), "-encoding", "UTF-8", "-source", "8", "-target", "8",
            "-bootclasspath", platform, "-d", classes, *java_sources,
        ], env)
        run([
            find_tool("d8", build_tools), "--lib", platform, "--min-api", MIN_SDK,
            "--output", dex, *sorted(classes.rglob("*.class")),
        ], env)
        with zipfile.ZipFile(unsigned, "a", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.write(dex / "classes.dex", "classes.dex")
        run([find_tool("zipalign", build_tools), "-f", "4", unsigned, aligned], env)
        signer = find_tool("apksigner", build_tools)
        verified = build / "verified.apk"
        run([
            signer, "sign", "--ks", keystore, "--ks-key-alias", "androiddebugkey",
            "--ks-pass", "pass:android", "--key-pass", "pass:android", "--out", verified, aligned,
        ], env)
        run([signer, "verify", "--verbose", verified], env)
        shutil.copyfile(verified, output)

    with output.open("rb") as package:
        print(f"{hashlib.file_digest(package, 'sha256').hexdigest()}  {output.name}")


if __name__ == "__main__":
    main()
