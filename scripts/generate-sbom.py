#!/usr/bin/env python3
"""Generate a deterministic CycloneDX 1.5 JSON SBOM from Cargo.toml and Cargo.lock."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import tomllib
import uuid


def load_toml(path: pathlib.Path) -> dict:
    with path.open("rb") as fh:
        return tomllib.load(fh)


def pkg_bom_ref(name: str, version: str) -> str:
    return f"pkg:cargo/{name}@{version}"


def build_sbom(root: pathlib.Path) -> dict:
    cargo_toml = load_toml(root / "Cargo.toml")
    cargo_lock = load_toml(root / "Cargo.lock")

    ws_pkg = cargo_toml.get("workspace", {}).get("package", {})
    app_version = ws_pkg.get("version", "0.0.0")
    app_license = ws_pkg.get("license", "GPL-3.0-or-later")
    app_repo = ws_pkg.get("repository", "")

    packages = cargo_lock.get("package", [])
    by_name: dict[str, list[dict]] = {}
    for pkg in packages:
        by_name.setdefault(pkg["name"], []).append(pkg)

    root_ref = pkg_bom_ref("ferrum-itsm", app_version)
    components = []
    dependencies = []

    for pkg in sorted(packages, key=lambda p: (p["name"], p["version"])):
        name = pkg["name"]
        version = pkg["version"]
        ref = pkg_bom_ref(name, version)

        comp: dict = {
            "type": "library",
            "bom-ref": ref,
            "name": name,
            "version": version,
            "purl": ref,
        }
        if "checksum" in pkg:
            comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
        if pkg.get("source"):
            comp["scope"] = "required"
        components.append(comp)

        dep_refs = []
        for dep in pkg.get("dependencies", []):
            parts = dep.split()
            dep_name = parts[0]
            if len(parts) >= 2:
                dep_refs.append(pkg_bom_ref(dep_name, parts[1]))
            else:
                candidates = by_name.get(dep_name, [])
                if len(candidates) == 1:
                    dep_refs.append(pkg_bom_ref(dep_name, candidates[0]["version"]))
        dependencies.append({"ref": ref, "dependsOn": sorted(set(dep_refs))})

    lock_digest = hashlib.sha256((root / "Cargo.lock").read_bytes()).hexdigest()
    serial = str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://ferrum-itsm.local/sbom/{app_version}/{lock_digest}"))

    bom: dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [
                {
                    "vendor": "Ferrum ITSM",
                    "name": "generate-sbom.py",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": "ferrum-itsm",
                "version": app_version,
                "licenses": [{"license": {"id": app_license}}],
                **({"externalReferences": [{"type": "vcs", "url": app_repo}]} if app_repo else {}),
            },
        },
        "components": components,
        "dependencies": dependencies,
    }
    return bom


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX 1.5 SBOM from Cargo.lock")
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=pathlib.Path(__file__).resolve().parent.parent,
        help="Repository root path",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=pathlib.Path("dist/ferrum-itsm.cdx.json"),
        help="Output SBOM JSON path",
    )
    args = parser.parse_args()

    bom = build_sbom(args.root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    print(f"Generated CycloneDX 1.5 SBOM ({len(bom['components'])} components) -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
