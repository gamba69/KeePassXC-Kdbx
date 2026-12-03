"""Inspect official dependency metadata and prepare a coordinated, unpublished candidate."""
import argparse
import datetime as dt
import json
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK_METADATA = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json"


def numeric(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+\.\d+(?:\.\d+)?", value):
        return None
    return tuple(map(int, value.split("."))) + ((0,) if value.count(".") == 2 else ())


def newest(values, current, same_major=False):
    base = numeric(current)
    if base is None:
        raise ValueError(f"Expected a pinned stable numeric version: {current}")
    eligible = [(numeric(v), v) for v in values if numeric(v) is not None
                and (not same_major or numeric(v)[0] == base[0])]
    return max(eligible + [(base, current)])[1]


def get_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "KeePassXC-Kdbx-dependency-audit/1", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def sdk_status(current, metadata):
    latest = metadata["latest-sdk"]
    if numeric(current) is None or numeric(latest) is None or current.split(".")[:2] != ["10", "0"] or latest.split(".")[:2] != ["10", "0"]:
        raise ValueError("Unexpected .NET 10 SDK release metadata")
    if numeric(latest) < numeric(current):
        raise ValueError("SDK metadata is older than the pinned SDK")
    releases = metadata["releases"]
    pinned = []
    for release in releases:
        sdks = release.get("sdks", []) + [release.get("sdk") or {}]
        if any(s.get("version") == current for s in sdks):
            pinned.append(numeric(release["release-version"]))
    if not pinned or any(v is None for v in pinned):
        raise ValueError("Pinned SDK could not be mapped to its official runtime release")
    security = [r["release-version"] for r in releases if r.get("security") is True
                and numeric(r["release-version"]) is not None
                and numeric(r["release-version"]) > max(pinned)]
    return latest, security


def replace_once(path, old, new):
    content = path.read_text(encoding="utf-8")
    if content.count(old) != 1:
        raise ValueError(f"Expected exactly one matching value in {path.name}: {old}")
    path.write_text(content.replace(old, new, 1), encoding="utf-8", newline="\n")


def inspect():
    sdk = json.loads((ROOT / "global.json").read_text(encoding="utf-8"))["sdk"]
    if sdk["rollForward"] != "disable" or sdk["allowPrerelease"] is not False:
        raise ValueError("SDK must be pinned exactly without prereleases")
    latest_sdk, security = sdk_status(sdk["version"], get_json(SDK_METADATA))
    print(f".NET SDK: {sdk['version']} -> {latest_sdk}")
    if security:
        print("::warning::Newer .NET security releases: " + ", ".join(security))
    packages = []
    for node in ET.parse(ROOT / "Directory.Packages.props").getroot().iter("PackageVersion"):
        name, version = node.attrib["Include"], node.attrib["Version"]
        versions = get_json(f"https://api.nuget.org/v3-flatcontainer/{name.lower()}/index.json")["versions"]
        if version.lower() not in versions:
            raise ValueError(f"Pinned NuGet version is missing from official feed: {name} {version}")
        candidate = newest(versions, version, True)
        overall = newest(versions, version)
        print(f"{name}: {version} -> {candidate} (latest stable: {overall})")
        if numeric(overall)[0] > numeric(version)[0]:
            print(f"::warning::Major update requires review: {name} {overall}")
        packages.append((name, version, candidate))
    if not packages:
        raise ValueError("No central NuGet versions found")
    requirement = (ROOT / "docs/site/requirements.txt").read_text(encoding="utf-8").strip()
    match = re.fullmatch(r"mistune==(\d+\.\d+\.\d+)", requirement)
    if not match:
        raise ValueError("Unexpected documentation dependency; review audit policy")
    pinned = match[1]
    pypi = get_json(f"https://pypi.org/pypi/mistune/{pinned}/json")
    advisories = [item["id"] for item in pypi["vulnerabilities"] if not item.get("withdrawn")]
    print(f"mistune {pinned}: {len(advisories)} active PyPI advisories")
    for advisory in advisories:
        print(f"::error::mistune {pinned}: {advisory}")
    return sdk["version"], latest_sdk, security, packages, advisories


def prepare(current, latest, packages):
    props = ROOT / "Directory.Build.props"
    old = ET.parse(props).getroot().find("PropertyGroup/Version").text
    if not re.fullmatch(r"\d+\.\d+\.\d+", old):
        raise ValueError("Candidate generation requires a three-part release version")
    major, minor, patch = map(int, old.split("."))
    version = f"{major}.{minor}.{patch + 1}"
    changes = []
    if current != latest:
        replace_once(ROOT / "global.json", f'"version": "{current}"', f'"version": "{latest}"')
        changes.append(f"- .NET SDK: {current} -> {latest}.")
    for name, before, after in packages:
        if before != after:
            replace_once(ROOT / "Directory.Packages.props", f'Include="{name}" Version="{before}"', f'Include="{name}" Version="{after}"')
            changes.append(f"- {name}: {before} -> {after}.")
    replace_once(props, f"<Version>{old}</Version>", f"<Version>{version}</Version>")
    replace_once(ROOT / "README.md", f"dotnet add package KeePassXC.Kdbx --version {old}", f"dotnet add package KeePassXC.Kdbx --version {version}")
    entry = f"# Changelog\n\n## [{version}] - {dt.datetime.now(dt.timezone.utc).date()}\n\n"
    entry += "- Refresh the active dependency lock graphs using the pinned SDK; retain locked restore and full validation.\n"
    entry += "".join(c + "\n" for c in changes)
    replace_once(ROOT / "CHANGELOG.md", "# Changelog\n", entry)
    print(f"Prepared candidate {version}; run the full build with -UpdateLocks before accepting it.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--check-security", action="store_true")
    args = parser.parse_args()
    current, latest, security, packages, advisories = inspect()
    if args.prepare:
        if advisories:
            raise ValueError("Resolve the documentation dependency advisory before preparing a release candidate")
        prepare(current, latest, packages)
    if args.check_security and (security or advisories):
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"Dependency metadata check failed: {error}", file=sys.stderr)
        sys.exit(1)
