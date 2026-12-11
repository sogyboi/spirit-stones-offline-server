"""Build a Zima-compatible candidate from Git source and authorized local data."""

import argparse
from contextlib import nullcontext
import json
from pathlib import Path
import shutil
import tarfile
import tempfile

from build_zima_release import build_release, sha256_file


ROOT = Path(__file__).resolve().parents[1]


def package(inputs: Path, output: Path, build_id: str) -> None:
    reference = json.loads((ROOT / "releases" / "production.json").read_text(encoding="utf-8"))["server"]
    if build_id == reference["deployedRelease"]:
        raise ValueError("Choose a new candidate build ID. The deployed release is immutable.")
    checksum = output.with_name(output.name + ".sha256")
    if output.exists() or checksum.exists():
        raise ValueError("The output archive or checksum file already exists.")
    if inputs.is_dir():
        archive_context = nullcontext()
    else:
        if sha256_file(inputs) != reference["referenceBundleSha256"]:
            raise ValueError("The local reference archive does not match the recorded release.")
        archive_context = tarfile.open(inputs, "r:gz")

    output.parent.mkdir(parents=True, exist_ok=True)
    with archive_context as archive, tempfile.TemporaryDirectory(
        prefix="spirit-stones-server-", dir=output.parent
    ) as work:
        work_dir = Path(work)
        payload = work_dir / "payload"
        for name in reference["sourcePaths"]:
            source = ROOT / name
            destination = payload / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)

        for name, expected in reference["localInputSha256"].items():
            destination = payload / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            if archive is None:
                stream = (inputs / name).open("rb")
            else:
                member = archive.getmember("payload/" + name)
                if not member.isfile():
                    raise ValueError(f"Invalid local archive member: {name}")
                stream = archive.extractfile(member)
            with stream, destination.open("wb") as staged:
                shutil.copyfileobj(stream, staged)
            if sha256_file(destination) != expected:
                raise ValueError(f"Local input SHA-256 does not match: {name}")

        staged_output = work_dir / output.name
        result = build_release(
            payload,
            staged_output,
            build_id,
            required=reference["requiredPaths"],
            json_checks=reference["jsonChecks"],
        )
        staged_output.replace(output)
        staged_output.with_name(checksum.name).replace(checksum)
    print(f"{build_id}: {len(result['manifest']['files'])} files, SHA-256 {result['sha256']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path, help="Authorized Server 210 release archive or its payload directory")
    parser.add_argument("--output", required=True, type=Path, help="New candidate archive outside the checkout")
    parser.add_argument("--build-id", required=True, help="Unique candidate release ID")
    args = parser.parse_args()
    try:
        package(args.inputs.resolve(), args.output.resolve(), args.build_id)
    except (OSError, ValueError, tarfile.TarError, KeyError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
