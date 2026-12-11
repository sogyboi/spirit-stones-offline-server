"""Rebuild the Build 239 APK payload from an authorized local Build 238 APK."""

import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[2]


def reassemble_wrapper(base: zipfile.ZipFile, java: str, apktool: Path, work: Path) -> bytes:
    carrier = work / "wrapper-input.apk"
    with zipfile.ZipFile(carrier, "w") as wrapper:
        for name in ("AndroidManifest.xml", "resources.arsc"):
            wrapper.writestr(name, base.read(name))
        wrapper.writestr("classes.dex", base.read("classes2.dex"))

    decoded = work / "wrapper-decoded"
    tool = [java, "-jar", str(apktool)]
    subprocess.run([*tool, "d", "-r", str(carrier), "-o", str(decoded)], check=True)
    for path in (decoded / "smali").rglob("*.smali"):
        original = path.read_text(encoding="utf-8")
        updated = original.replace("spiritstones-online-238", "spiritstones-online-239")
        updated = updated.replace("0.238-", "0.239-")
        if path.name == "BuildConfig.smali":
            updated = updated.replace("VERSION_CODE:I = 0xca7", "VERSION_CODE:I = 0xcab")
        if updated != original:
            path.write_text(updated, encoding="utf-8")
    rebuilt = work / "wrapper-rebuilt.apk"
    subprocess.run([*tool, "b", str(decoded), "-o", str(rebuilt)], check=True)
    with zipfile.ZipFile(rebuilt) as wrapper:
        return wrapper.read("classes.dex")


def build(base_apk: Path, apktool: Path, zipalign: Path, java: str, output: Path) -> None:
    reference = json.loads((ROOT / "releases" / "production.json").read_text(encoding="utf-8"))["android"]
    if output.exists():
        raise ValueError("The output APK already exists.")
    with base_apk.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != reference["baseApkSha256"]:
            raise ValueError("The supplied base APK is not the recorded Build 238 APK.")

    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(base_apk) as base, tempfile.TemporaryDirectory(
        prefix="spirit-stones-239-", dir=output.parent
    ) as temporary:
        work = Path(temporary)
        manifest = base.read("AndroidManifest.xml")
        old_code = struct.pack("<I", 3242)
        if manifest.count(old_code) != 1:
            raise ValueError("The input version code was missing or ambiguous.")
        manifest = manifest.replace(old_code, struct.pack("<I", 3243))
        manifest = manifest.replace("0.238-".encode("utf-16le"), "0.239-".encode("utf-16le"))
        replacements = {
            "AndroidManifest.xml": manifest,
            "classes2.dex": reassemble_wrapper(base, java, apktool, work),
        }
        for name, data in replacements.items():
            if hashlib.sha256(data).hexdigest() != reference["updatedApkEntrySha256"][name]:
                raise ValueError(f"Rebuilt {name} differs from the released Build 239 payload.")

        unaligned = work / "unaligned.apk"
        with zipfile.ZipFile(unaligned, "w") as result:
            for entry in base.infolist():
                if entry.filename in replacements:
                    result.writestr(copy.copy(entry), replacements[entry.filename])
                else:
                    with base.open(entry) as source, result.open(copy.copy(entry), "w") as destination:
                        shutil.copyfileobj(source, destination)

        aligned = work / "aligned.apk"
        subprocess.run([str(zipalign), "-f", "-P", "16", "4", str(unaligned), str(aligned)], check=True)
        subprocess.run([str(zipalign), "-c", "-P", "16", "4", str(aligned)], check=True)
        aligned.replace(output)
    print("Build 239: manifest and secondary DEX match the released payload. The APK is unsigned.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-apk", required=True, type=Path)
    parser.add_argument("--apktool", required=True, type=Path, help="Apktool 2.12.1 JAR")
    parser.add_argument("--zipalign", required=True, type=Path, help="Android Build Tools zipalign executable")
    parser.add_argument("--java", default="java", help="JDK Java executable or command name")
    parser.add_argument("--output", required=True, type=Path, help="New unsigned APK outside the checkout")
    args = parser.parse_args()
    try:
        build(args.base_apk.resolve(), args.apktool.resolve(), args.zipalign.resolve(), args.java, args.output.resolve())
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
