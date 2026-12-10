"""Build native desktop installers and collect the bundled license texts."""

import gzip
import plistlib
import re
from pathlib import Path
import shutil
import subprocess
from xml.etree import ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy/desktop"


def component_notices(directory):
    files = sorted(path for path in directory.iterdir() if path.is_file() and
                   re.match(r"^(licen[sc]e|copying|notice|patents|copyright|authors)([.-]|$)",
                            path.name, re.IGNORECASE))
    if not files:
        raise RuntimeError(f"License material is missing from {directory}")
    return "\n\n".join(f"{path.name}\n{path.read_text(encoding='utf-8')}" for path in files)


def write_notices(destination, flutter_notices, env):
    # Include the modules actually linked for this packaging target, honoring replacements.
    modules = subprocess.check_output([
        "go", "list", "-deps", "-f",
        "{{with .Module}}{{if not .Main}}{{.Path}}|{{if .Replace}}{{.Replace.Dir}}{{else}}{{.Dir}}{{end}}{{end}}{{end}}",
        "./cmd/acktierd",
    ], cwd=ROOT, env=env, encoding="utf-8")
    goroot = Path(subprocess.check_output(["go", "env", "GOROOT"], cwd=ROOT, env=env,
                                         encoding="utf-8").strip())
    entries = ["AckTier desktop — third-party notices", "Go runtime\n" + component_notices(goroot)]
    for line in sorted(set(modules.splitlines()) - {""}):
        name, directory = line.split("|", 1)
        entries.append(f"{name}\n{component_notices(Path(directory))}")
    for bundled in ("quic-go", "hysteria-bbr"):
        entries.append(f"{bundled}\n{component_notices(ROOT / 'third_party' / bundled)}")
    font_license = ROOT / "apps/acktier/assets/fonts/LICENSE"
    entries.append("Noto Color Emoji flag font\n" + font_license.read_text(encoding="utf-8"))
    entries.append("Flutter and Dart dependencies\n" + gzip.decompress(flutter_notices.read_bytes()).decode("utf-8"))
    wintun = destination.parent / "WINTUN-LICENSE.txt"
    if wintun.is_file():
        entries.append("Wintun\n" + wintun.read_text(encoding="utf-8"))
    destination.write_text("\n\n".join(entries), encoding="utf-8")


def file_version(version):
    match = re.match(r"^v?(\d+\.\d+\.\d+)(?:-|$)", version)
    return match[1] if match else "0.0.0"


def package_windows_installer(version, name, bundle, work):
    notice = work / "install-notice.txt"
    notice.write_text((DEPLOY / notice.name).read_text(encoding="utf-8") + "\n\n" +
                      (bundle / "WINTUN-LICENSE.txt").read_text(encoding="utf-8"), encoding="utf-8-sig")
    subprocess.run([
        "ISCC.exe", "/Qp", f"/DVersion={version}", f"/DFileVersion={file_version(version)}",
        f"/DBundle={bundle}", f"/DOutputDir={work}", f"/DOutputName={name}", f"/DInstallNotice={notice}",
        DEPLOY / "windows/AckTier.iss",
    ], check=True)
    return work / f"{name}.exe"


def package_macos_installer(version, arch, name, app, work):
    payload = work / "payload"
    applications = payload / "Applications"
    applications.mkdir(parents=True)
    shutil.copytree(app, applications / app.name, symlinks=True)
    service = payload / "Library/AckTier"
    service.mkdir(parents=True)
    shutil.copy2(app / "Contents/MacOS/acktierd", service / "acktierd")
    components = work / "components.plist"
    subprocess.run(["pkgbuild", "--analyze", "--root", payload, components], check=True)
    bundles = plistlib.loads(components.read_bytes())
    for bundle in bundles:
        bundle.update(BundleIsRelocatable=False, BundleIsVersionChecked=False, BundleOverwriteAction="upgrade")
    components.write_bytes(plistlib.dumps(bundles))
    scripts = work / "installer-scripts"
    scripts.mkdir()
    for name_in in ("preinstall", "postinstall"):
        shutil.copyfile(DEPLOY / "macos" / name_in, scripts / name_in)
        (scripts / name_in).chmod(0o755)
    identifier = "io.acktier.desktop"
    component = work / "AckTier-component.pkg"
    subprocess.run([
        "pkgbuild", "--root", payload, "--component-plist", components,
        "--scripts", scripts, "--identifier", identifier, "--version", file_version(version),
        "--ownership", "recommended", "--install-location", "/", component,
    ], check=True)

    distribution = ET.Element("installer-gui-script", {"minSpecVersion": "2"})
    ET.SubElement(distribution, "title").text = "AckTier"
    ET.SubElement(distribution, "license", {"file": "install-notice.txt"})
    ET.SubElement(distribution, "options", {"customize": "never", "hostArchitectures": "x86_64" if arch == "amd64" else "arm64"})
    ET.SubElement(distribution, "domains", {"enable_localSystem": "true", "enable_currentUserHome": "false", "enable_anywhere": "false"})
    outline = ET.SubElement(distribution, "choices-outline")
    ET.SubElement(outline, "line", {"choice": "desktop"})
    choice = ET.SubElement(distribution, "choice", {"id": "desktop", "visible": "false"})
    ET.SubElement(choice, "pkg-ref", {"id": identifier})
    ET.SubElement(distribution, "pkg-ref", {"id": identifier, "version": file_version(version),
                                           "auth": "root"}).text = component.name
    distribution_file = work / "Distribution.xml"
    ET.ElementTree(distribution).write(distribution_file, encoding="utf-8", xml_declaration=True)
    resources = work / "installer-resources"
    resources.mkdir()
    shutil.copyfile(DEPLOY / "install-notice.txt", resources / "install-notice.txt")
    output = work / f"{name}.pkg"
    subprocess.run(["productbuild", "--distribution", distribution_file, "--resources", resources,
                    "--package-path", work, output], check=True)
    return output
