#!/usr/bin/env python3
"""Build an OpenWrt IPK with LuCI assets and the AckTier daemon."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
OPENWRT = ROOT / "apps" / "openwrt"
PACKAGE = "luci-app-acktier"
PACKAGE_DIR = OPENWRT / PACKAGE
ARCH_MAP = {
    "amd64": ("x86_64", {"GOARCH": "amd64", "GOAMD64": "v1"}),
    "arm64": ("aarch64_generic", {"GOARCH": "arm64"}),
    "arm": ("arm_cortex-a7", {"GOARCH": "arm", "GOARM": "7"}),
    "mipsle": ("mipsel_24kc", {"GOARCH": "mipsle", "GOMIPS": "softfloat"}),
}
ASSETS = "luci-static/resources/acktier"
DAEMON_LINK = "usr/bin/acktierd"
DAEMON_ON_DATA_DISK = "root/main/acktier/bin/acktierd"
CONFIG = "etc/config/acktier"


def add_file(archive, source, destination, mode=0o644):
    entry = archive.gettarinfo(source, f"./{destination}")
    entry.mode = mode
    entry.uid = entry.gid = 0
    entry.uname = entry.gname = "root"
    with source.open("rb") as content:
        archive.addfile(entry, content)


def build_payload(work, daemon_target, goarch="amd64", assets_dir=None):
    if assets_dir is not None:
        assets = Path(assets_dir).resolve()
    else:
        frontend = work / "apps" / "openwrt" / "frontend"
        shutil.copytree(
            OPENWRT / "frontend",
            frontend,
            ignore=shutil.ignore_patterns("node_modules", "dist"),
        )
        shutil.copytree(ROOT / "web" / "shared", work / "web" / "shared")
        assets = work / "assets"
        npm = "npm.cmd" if os.name == "nt" else "npm"
        subprocess.run([npm, "ci", "--no-audit", "--no-fund"], cwd=frontend, check=True)
        subprocess.run(
            [npm, "run", "build", "--", "--outDir", str(assets)],
            cwd=frontend,
            check=True,
        )
    manifest = json.loads((assets / "manifest.json").read_text(encoding="utf-8"))
    for entry in ("src/main.js", "style.css"):
        name = manifest.get(entry, {}).get("file")
        if not name or not (assets / name).is_file():
            raise SystemExit(f"LuCI build is missing the asset for {entry}")

    binary = work / "acktierd"
    _, go_env = ARCH_MAP[goarch]
    subprocess.run(
        [
            "go",
            "build",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags=-s -w",
            "-o",
            str(binary),
            "./cmd/acktierd",
        ],
        cwd=ROOT,
        env=dict(os.environ, GOOS="linux", CGO_ENABLED="0", **go_env),
        check=True,
    )

    files = {daemon_target: binary}
    for prefix, directory in (("", PACKAGE_DIR / "root"), ("www/", PACKAGE_DIR / "htdocs")):
        for path in directory.rglob("*"):
            relative = path.relative_to(directory).as_posix()
            if path.is_file() and not relative.startswith(f"{ASSETS}/"):
                files[prefix + relative] = path
    for path in assets.rglob("*"):
        if path.is_file():
            files[f"www/{ASSETS}/{path.relative_to(assets).as_posix()}"] = path

    executables = {daemon_target, "etc/init.d/acktier", "usr/libexec/rpcd/acktier"}
    with tarfile.open(work / "data.tar.gz", "w:gz", format=tarfile.GNU_FORMAT) as archive:
        directories = {
            directory.as_posix()
            for filename in files.keys() | {DAEMON_LINK}
            for directory in PurePosixPath(filename).parents
        } - {".", "root", "root/main"}
        for directory in sorted(directories):
            entry = tarfile.TarInfo(f"./{directory}")
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o755
            archive.addfile(entry)
        for destination, source in sorted(files.items()):
            add_file(archive, source, destination, 0o755 if destination in executables else 0o644)
        if daemon_target != DAEMON_LINK:
            link = tarfile.TarInfo(f"./{DAEMON_LINK}")
            link.type = tarfile.SYMTYPE
            link.linkname = f"/{daemon_target}"
            link.mode = 0o777
            archive.addfile(link)

    root_size = sum(path.stat().st_size for dest, path in files.items() if dest != DAEMON_ON_DATA_DISK)
    installed_size = sum(path.stat().st_size for path in files.values())
    return root_size, installed_size


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--home-router",
        action="store_true",
        help="put acktierd on the home router's persistent /root/main data disk",
    )
    parser.add_argument(
        "--arch",
        choices=tuple(ARCH_MAP.keys()),
        default="amd64",
        help="target Go architecture for OpenWrt (default: amd64 / x86_64)",
    )
    parser.add_argument(
        "--version",
        default=None,
        help="override IPK version (default: from luci-app-acktier/Makefile)",
    )
    parser.add_argument(
        "--assets-dir",
        type=Path,
        default=None,
        help="reuse pre-built OpenWrt LuCI frontend assets directory",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "dist" / "openwrt")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    daemon_target = DAEMON_ON_DATA_DISK if args.home_router else DAEMON_LINK
    pkg_arch, _ = ARCH_MAP[args.arch]
    makefile = dict(
        line.split(":=", 1)
        for line in (PACKAGE_DIR / "Makefile").read_text(encoding="utf-8").splitlines()
        if ":=" in line
    )
    if args.version:
        version = args.version.removeprefix("v")
    else:
        version = f"{makefile['PKG_VERSION']}-r{makefile['PKG_RELEASE']}"
    if args.home_router:
        version += ".home"
    dependencies = ", ".join(item.lstrip("+") for item in makefile["LUCI_DEPENDS"].split())
    name = f"{PACKAGE}_{version}_{pkg_arch}.ipk"

    with tempfile.TemporaryDirectory(prefix="build-", dir=output) as temporary:
        work = Path(temporary)
        root_size, installed_size = build_payload(
            work, daemon_target, goarch=args.arch, assets_dir=args.assets_dir,
        )
        (work / "control").write_bytes(
            f"Package: {PACKAGE}\nVersion: {version}\nArchitecture: {pkg_arch}\n"
            f"Depends: {dependencies}\nInstalled-Size: {installed_size}\n"
            "Section: luci\nDescription: AckTier LuCI plugin and node daemon\n".encode()
        )
        (work / "conffiles").write_bytes(f"/{CONFIG}\n".encode())
        with tarfile.open(work / "control.tar.gz", "w:gz", format=tarfile.GNU_FORMAT) as archive:
            add_file(archive, work / "control", "control")
            add_file(archive, work / "conffiles", "conffiles")

        (work / "debian-binary").write_bytes(b"2.0\n")
        with tarfile.open(work / name, "w:gz", format=tarfile.GNU_FORMAT) as archive:
            for member in ("debian-binary", "control.tar.gz", "data.tar.gz"):
                add_file(archive, work / member, member)
        package = (work / name).replace(output / name)

    print(package)
    print(f"Payload: {root_size:,} bytes on the system partition; {installed_size:,} bytes total")


if __name__ == "__main__":
    main()
