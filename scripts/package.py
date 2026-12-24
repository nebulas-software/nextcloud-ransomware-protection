"""Build a local test package or sign a release with a Nextcloud-issued app certificate."""
import argparse
import base64
import gzip
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
APP = "ransomware_protection"
FILES = ["COPYING", "NOTICE.md", "README.md", "CHANGELOG.md", "appinfo/info.xml",
         "lib/*.php", "img/*.svg", "js/*.js", "css/*.css", "templates/*.php", "resources/*.txt"]


def stage(app):
    tracked = subprocess.check_output(["git", "ls-files", "-z", "--", *FILES], cwd=ROOT)
    for name in tracked.decode().split("\0"):
        if not name:
            continue
        source = ROOT / name
        if source.is_symlink() or not source.resolve().is_relative_to(ROOT):
            raise ValueError(f"Unexpected link in release files: {name}")
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, app / name)
    info = ET.parse(app / "appinfo/info.xml")
    version = info.findtext("version", "")
    if info.findtext("id") != APP or not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("Unexpected app ID or version")
    return version


def archive(app, target):
    # Stable ownership, permissions, timestamps and order across build hosts.
    with target.open("wb") as output, gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as gz:
        with tarfile.open(mode="w", fileobj=gz, format=tarfile.USTAR_FORMAT) as tar:
            for source in [app, *sorted(app.rglob("*"), key=lambda path: path.as_posix())]:
                name = source.relative_to(app.parent).as_posix()
                item = tarfile.TarInfo(name)
                if source.is_dir():
                    item.type = tarfile.DIRTYPE
                    item.mode = 0o755
                    tar.addfile(item)
                else:
                    item.size = source.stat().st_size
                    item.mode = 0o644
                    with source.open("rb") as stream:
                        tar.addfile(item, stream)


def sign_tree(app, occ, key, certificate):
    subprocess.run(["openssl", "x509", "-in", certificate, "-checkend", "0", "-noout"], check=True)
    command = ["php", str(occ.resolve())]
    subprocess.run([*command, "integrity:sign-app", f"--path={app}", f"--privateKey={key.resolve()}",
                    f"--certificate={certificate.resolve()}"], cwd=occ.resolve().parent, check=True)
    if not (app / "appinfo/signature.json").is_file():
        raise RuntimeError("Nextcloud did not produce an app signature")
    subprocess.run([*command, "integrity:check-app", APP, f"--path={app}"], cwd=occ.resolve().parent, check=True)


def sign_archive(package, key, certificate):
    public = package.parent / "certificate.pub"
    signature = package.parent / "signature.bin"
    subprocess.run(["openssl", "x509", "-in", certificate, "-pubkey", "-noout", "-out", public], check=True)
    subprocess.run(["openssl", "dgst", "-sha512", "-sign", key, "-out", signature, package], check=True)
    subprocess.run(["openssl", "dgst", "-sha512", "-verify", public, "-signature", signature, package], check=True)
    return base64.b64encode(signature.read_bytes()) + b"\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "build")
    parser.add_argument("--occ", type=Path, help="Path to occ on the signing host")
    parser.add_argument("--key", type=Path, help="Path to the app signing key, outside the repository")
    parser.add_argument("--certificate", type=Path, help="Path to the Nextcloud app certificate")
    args = parser.parse_args()
    signing = (args.occ, args.key, args.certificate)
    if any(signing) and not all(signing):
        parser.error("Signing requires --occ, --key and --certificate together")
    if args.key and args.key.resolve().is_relative_to(ROOT):
        parser.error("The app signing key must stay outside the source tree")

    with tempfile.TemporaryDirectory() as work:
        app = Path(work) / APP
        version = stage(app)
        if args.occ:
            sign_tree(app, *signing)
        name = f"{APP}-{version}" + ("" if args.occ else "-unsigned") + ".tar.gz"
        package = Path(work) / name
        archive(app, package)
        if args.occ:
            signature = sign_archive(package, args.key, args.certificate)
        with package.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        args.output.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(package, args.output / name)
        (args.output / (name + ".sha256")).write_bytes(f"{digest}  {name}\n".encode())
        if args.occ:
            (args.output / (name + ".signature")).write_bytes(signature)
        print(args.output / name)


if __name__ == "__main__":
    main()
