#!/usr/bin/env python3
"""Package the AckTier Flutter embedding library and its sample host."""

import argparse
from pathlib import Path
import re
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "apps" / "acktier"
LIB = APP / "lib"
ENTRY = LIB / "acktier.dart"
DIRECTIVE = re.compile(r"^(?:import|export|part)\s+(['\"].*?);", re.M | re.S)
URI = re.compile(r"""['"]([^'"]+)['"]""")


def library_files():
    pending = [ENTRY]
    files = set()
    packages = {"flutter"}
    while pending:
        source = pending.pop()
        if source in files:
            continue
        if not source.is_relative_to(LIB):
            raise ValueError(f"Dart library references a file outside lib: {source}")
        files.add(source)
        for directive in DIRECTIVE.findall(source.read_text(encoding="utf-8")):
            for uri in URI.findall(directive):
                if uri.startswith("dart:"):
                    continue
                if uri.startswith("package:"):
                    name, path = uri.removeprefix("package:").split("/", 1)
                    if name == "acktier_app":
                        pending.append((LIB / path).resolve())
                    else:
                        packages.add(name)
                else:
                    pending.append((source.parent / uri).resolve())
    return sorted(files), packages


def package_pubspec(packages):
    source = (APP / "pubspec.yaml").read_text(encoding="utf-8")
    environment = source.split("\nenvironment:\n", 1)[1].split("\ndependencies:", 1)[0].rstrip()
    dependencies = source.split("\ndependencies:\n", 1)[1].split("\ndev_dependencies:", 1)[0]
    sections = re.split(r"(?m)^  ([a-z][a-z0-9_]*):", dependencies)
    entries = dict(zip(sections[1::2], sections[2::2]))
    version = re.search(r"(?m)^version: ([0-9][0-9A-Za-z.+-]*)$", source)
    if not version or not packages.issubset(entries):
        raise ValueError("Update the toolkit packer for the app's pubspec layout")
    selected = "\n".join(f"  {name}:{entries[name].rstrip()}" for name in sorted(packages))
    return version[1], (
        "name: acktier_app\n"
        "description: Embeddable AckTier workbenches and node backend contracts.\n"
        "publish_to: none\n"
        f"version: {version[1]}\n\n"
        f"environment:\n{environment}\n\n"
        f"dependencies:\n{selected}\n\n"
        "flutter:\n"
        "  uses-material-design: true\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    args = parser.parse_args()

    sources, packages = library_files()
    version, pubspec = package_pubspec(packages)
    name = f"acktier_app-{version}"
    files = {
        "README.md": APP / "EMBEDDING.md",
        "example/pubspec.yaml": APP / "example" / "pubspec.yaml",
        **{
            source.relative_to(APP).as_posix(): source
            for folder in ("lib", "test")
            for source in (APP / "example" / folder).rglob("*.dart")
        },
        **{
            f"example/test/{name}": APP / "test" / name
            for name in (
                "embedded_enrollment_test.dart",
                "embedded_policy_test.dart",
                "embedded_workbench_test.dart",
            )
        },
        **{source.relative_to(APP).as_posix(): source for source in sources},
    }
    args.output.mkdir(parents=True, exist_ok=True)
    result = args.output / f"{name}.zip"
    with tempfile.TemporaryDirectory(prefix="acktier-toolkit-", dir=args.output) as work:
        archive = Path(work) / result.name
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr(f"{name}/pubspec.yaml", pubspec)
            for path, source in files.items():
                bundle.write(source, f"{name}/{path}")
        archive.replace(result)
    print(result.resolve())


if __name__ == "__main__":
    main()
