"""Report CycloneDX component metadata gaps without inventing licence data."""

import argparse
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote


PURL = re.compile(r"^pkg:([a-z][a-z0-9.+-]*)/([^\s?#]+)(?:\?[^\s#]+)?(?:#[^\s]+)?$")
UNKNOWN = {"none", "noassertion", "unknown"}


def known_text(value):
    return isinstance(value, str) and bool(value.strip()) and value.strip().lower() not in UNKNOWN


def has_license(component):
    licenses = component.get("licenses")
    if not isinstance(licenses, list):
        return False
    for choice in licenses:
        if not isinstance(choice, dict):
            continue
        if known_text(choice.get("expression")):
            return True
        license_data = choice.get("license")
        if isinstance(license_data, dict) and any(known_text(license_data.get(key)) for key in ("id", "name")):
            return True
    return False


def components(document):
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError("expected a CycloneDX document")
    pending = [document.get("components")]
    while pending:
        group = pending.pop()
        if not isinstance(group, list):
            raise ValueError("components must be an array")
        for component in group:
            if not isinstance(component, dict):
                raise ValueError("component must be an object")
            yield component
            if "components" in component:
                pending.append(component["components"])


def purl_ecosystem(value):
    """Recognize the package type and a nonempty name in a basic PURL shape."""
    match = PURL.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    coordinate = match.group(2)
    segments = coordinate.split("/")
    if any(not segment for segment in segments):
        return None
    name, separator, version = segments[-1].partition("@")
    if not name or (separator and not version) or re.search(r"%(?![0-9a-fA-F]{2})", coordinate):
        return None
    try:
        decoded_name = unquote(name, errors="strict")
    except UnicodeDecodeError:
        return None
    if not decoded_name.strip() or decoded_name in (".", "..") or any(
        ch.isspace() or ord(ch) < 32 for ch in decoded_name
    ):
        return None
    return match.group(1)


def audit(document):
    report = {"components": 0, "missing_licenses": [], "missing_versions": [], "missing_purls": []}
    ecosystems = set()
    for component in components(document):
        report["components"] += 1
        identity = {key: component[key] for key in ("bom-ref", "name", "version", "purl") if known_text(component.get(key))}
        if not has_license(component):
            report["missing_licenses"].append(identity)
        if not known_text(component.get("version")):
            report["missing_versions"].append(identity)
        ecosystem = purl_ecosystem(component.get("purl"))
        if ecosystem is None:
            report["missing_purls"].append(identity)
        else:
            ecosystems.add(ecosystem)
    report["ecosystems"] = sorted(ecosystems)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sbom", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        report = audit(json.loads(args.sbom.read_text(encoding="utf-8")))
        args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        print(f"SBOM quality check failed: {exc}", file=sys.stderr)
        return 1

    print("## CycloneDX SBOM metadata coverage")
    print(f"- Components: {report['components']}")
    print(f"- Missing declared licences: {len(report['missing_licenses'])}")
    print(f"- Missing versions: {len(report['missing_versions'])}")
    print(f"- Missing or malformed package URLs: {len(report['missing_purls'])}")
    print("Unknown metadata is reported for investigation.")
    if not {"golang", "npm"}.issubset(report["ecosystems"]):
        print("SBOM must contain Go and npm package URLs", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
