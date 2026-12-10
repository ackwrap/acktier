#!/usr/bin/env python3
"""Build and package the AckTier Flutter desktop app with bundled acktierd."""

import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile

from package_release import prepare_wintun
from package_desktop_installers import package_macos_installer, package_windows_installer, write_notices


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "acktier"
VALID_TARGETS = {
    ("windows", "amd64"),
    ("linux", "amd64"),
    ("macos", "arm64"),
    ("macos", "amd64"),
}


def require_tool(name):
    found = shutil.which(name)
    if found is None:
        raise SystemExit(f"Required tool not found on PATH: {name}")
    return found


def build_daemon(target_os, arch, work):
    go = require_tool("go")
    goos = "darwin" if target_os == "macos" else target_os
    suffix = ".exe" if target_os == "windows" else ""
    daemon = work / f"acktierd{suffix}"
    env = dict(
        os.environ,
        GOOS=goos,
        GOARCH=arch,
        CGO_ENABLED="0",
    )
    if arch == "amd64":
        env["GOAMD64"] = "v1"
    if target_os == "windows":
        # Go ignores go.mod if its module root shares the system temp root.
        env["TEMP"] = str(work)
        env["TMP"] = str(work)
    subprocess.run(
        [
            go, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w",
            "-o", str(daemon), "./cmd/acktierd",
        ],
        cwd=ROOT,
        env=env,
        check=True,
    )
    if target_os != "windows":
        daemon.chmod(0o755)
    return daemon, env


def build_flutter(target_os, no_pub):
    flutter = require_tool("flutter.bat" if os.name == "nt" else "flutter")
    cmd = [flutter, "build", target_os, "--release"]
    if no_pub:
        cmd.append("--no-pub")
    subprocess.run(cmd, cwd=APP, check=True)


def write_zip_tree(archive_path, root_name, source_dir):
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(source_dir.rglob("*")):
            rel = path.relative_to(source_dir).as_posix()
            if path.is_dir():
                continue
            zf.write(path, f"{root_name}/{rel}")


def write_tar_tree(archive_path, root_name, source_dir, executable_names):
    with tarfile.open(archive_path, "w:gz") as tf:
        for path in sorted(source_dir.rglob("*")):
            rel = path.relative_to(source_dir).as_posix()
            arcname = f"{root_name}/{rel}"
            info = tf.gettarinfo(path, arcname=arcname)
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            if path.is_symlink():
                tf.addfile(info)
            elif path.is_dir():
                info.mode = 0o755
                tf.addfile(info)
            else:
                mode = path.stat().st_mode
                is_exec = path.name in executable_names or bool(mode & stat.S_IXUSR)
                info.mode = 0o755 if is_exec else 0o644
                with path.open("rb") as fh:
                    tf.addfile(info, fh)


def package_windows(version, arch, output, work, daemon, env):
    release = APP / "build" / "windows" / "x64" / "runner" / "Release"
    for required in ("acktier_app.exe", "flutter_windows.dll", "data/app.so",
                     "file_selector_windows_plugin.dll", "url_launcher_windows_plugin.dll",
                     "msvcp140.dll", "vcruntime140.dll"):
        if not (release / required).is_file():
            raise SystemExit(f"Flutter Windows Release missing {required}: {release}")
    wintun = prepare_wintun(arch, work)
    staged = work / "bundle"
    shutil.copytree(release, staged)
    shutil.copy2(daemon, staged / "acktierd.exe")
    for name, src in wintun.items():
        shutil.copy2(src, staged / name)
    write_notices(staged / "THIRD-PARTY-NOTICES.txt", staged / "data/flutter_assets/NOTICES.Z", env)
    shutil.copy2(ROOT / "docs" / "INSTALL.md", staged / "INSTALL.md")
    bundle_name = f"acktier-desktop-{version}-windows-{arch}"
    archive = work / f"{bundle_name}.zip"
    write_zip_tree(archive, bundle_name, staged)
    installer = package_windows_installer(version, bundle_name, staged, work)
    return [archive.replace(output / archive.name), installer.replace(output / installer.name)]


def package_linux(version, arch, output, work, daemon):
    release = APP / "build" / "linux" / "x64" / "release" / "bundle"
    for required in ("acktier_app", "lib/libapp.so", "lib/libflutter_linux_gtk.so",
                     "lib/libfile_selector_linux_plugin.so", "lib/liburl_launcher_linux_plugin.so"):
        if not (release / required).is_file():
            raise SystemExit(f"Flutter Linux Release missing {required}: {release}")
    staged = work / "bundle"
    shutil.copytree(release, staged, symlinks=True)
    shutil.copy2(daemon, staged / "acktierd")
    (staged / "acktierd").chmod(0o755)
    (staged / "acktier_app").chmod(0o755)
    shutil.copy2(ROOT / "docs" / "INSTALL.md", staged / "INSTALL.md")
    bundle_name = f"acktier-desktop-{version}-linux-{arch}"
    archive = work / f"{bundle_name}.tar.gz"
    write_tar_tree(archive, bundle_name, staged, {"acktier_app", "acktierd"})
    result = archive.replace(output / archive.name)
    return result


def package_macos(version, arch, output, work, daemon, env):
    products = APP / "build" / "macos" / "Build" / "Products" / "Release"
    apps = sorted(products.glob("*.app"))
    if not apps:
        raise SystemExit(f"Flutter macOS Release produced no .app bundle in {products}")
    app_bundle = apps[0]
    bundle_name = f"acktier-desktop-{version}-macos-{arch}"
    staged_root = work / bundle_name
    staged_root.mkdir(parents=True)
    staged_app = staged_root / "AckTier.app"
    shutil.copytree(app_bundle, staged_app, symlinks=True)
    bundled_daemon = staged_app / "Contents" / "MacOS" / "acktierd"
    shutil.copy2(daemon, bundled_daemon)
    bundled_daemon.chmod(0o755)
    resources = staged_app / "Contents" / "Resources"
    resources.mkdir(exist_ok=True)
    flutter_assets = staged_app / "Contents/Frameworks/App.framework/Resources/flutter_assets"
    write_notices(resources / "THIRD-PARTY-NOTICES.txt", flutter_assets / "NOTICES.Z", env)
    shutil.copy2(ROOT / "docs" / "INSTALL.md", staged_root / "INSTALL.md")
    # Re-apply ad-hoc signature after embedding acktierd inside the .app bundle.
    subprocess.run([require_tool("codesign"), "--force", "--deep", "--sign", "-", staged_app], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", staged_app], check=True)
    archive = work / f"{bundle_name}.zip"
    ditto = require_tool("ditto")
    subprocess.run(
        [ditto, "-c", "-k", "--sequesterRsrc", "--keepParent", str(staged_root), str(archive)],
        check=True,
    )
    installer = package_macos_installer(version, arch, bundle_name, staged_app, work)
    return [archive.replace(output / archive.name), installer.replace(output / installer.name)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("target", choices=("windows", "linux", "macos"))
    parser.add_argument("arch", choices=("amd64", "arm64"))
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--no-pub", action="store_true", help="pass --no-pub to flutter build")
    args = parser.parse_args()
    if (args.target, args.arch) not in VALID_TARGETS:
        parser.error(f"Unsupported desktop target: {args.target}/{args.arch}")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,127}", args.version):
        parser.error("version must be a safe archive name component")

    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="acktier-desktop-pkg-", dir=args.output) as tmp:
        work = Path(tmp).resolve()
        daemon, env = build_daemon(args.target, args.arch, work)
        build_flutter(args.target, no_pub=args.no_pub)
        if args.target == "windows":
            results = package_windows(args.version, args.arch, args.output, work, daemon, env)
        elif args.target == "linux":
            results = [package_linux(args.version, args.arch, args.output, work, daemon)]
        else:
            results = package_macos(args.version, args.arch, args.output, work, daemon, env)
    for result in results:
        print(result.resolve())


if __name__ == "__main__":
    main()
