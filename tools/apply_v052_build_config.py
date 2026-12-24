from __future__ import annotations

import argparse
import re
from pathlib import Path

_VERSION_RE = re.compile(r'(?m)^NOXIS_VERSION\s*=\s*["\']([^"\']+)["\']\s*$')


def project_version(root: Path) -> str:
    """Read the authoritative application version without importing runtime modules."""
    version_file = root / "noxis_version.py"
    if version_file.exists():
        import ast
        for node in ast.parse(version_file.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "VERSION" for t in node.targets):
                version = ast.literal_eval(node.value)
                if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version):
                    return version
        raise RuntimeError("Invalid application version")
    server_py = root / "noxis_core" / "server.py"
    if not server_py.exists():
        raise FileNotFoundError(server_py)
    match = _VERSION_RE.search(server_py.read_text(encoding="utf-8"))
    if not match:
        raise RuntimeError("noxis_core/server.py has no NOXIS_VERSION declaration")
    version = match.group(1).strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version):
        raise RuntimeError(f"invalid NOXIS_VERSION: {version!r}")
    return version


def patch_buildozer(path: Path, *, version: str | None = None) -> bool:
    if not path.exists():
        raise FileNotFoundError(path)
    root = path.resolve().parent
    expected_version = (version or project_version(root)).strip()

    text = path.read_text(encoding="utf-8")
    original = text

    permissions_pattern = re.compile(r"(?m)^(\s*android\.permissions\s*=\s*)(.*)$")
    match = permissions_pattern.search(text)
    if not match:
        raise RuntimeError("buildozer.spec has no android.permissions entry")
    parts = [item.strip() for item in match.group(2).strip().split(",") if item.strip()]
    required_permissions = ("USE_BIOMETRIC", "USE_FINGERPRINT")
    normalized = {item.split(".")[-1].upper() for item in parts}
    for required in required_permissions:
        if required not in normalized:
            parts.append(required)
            normalized.add(required)
    replacement = match.group(1) + ", ".join(parts)
    text = text[: match.start()] + replacement + text[match.end() :]

    requirements_pattern = re.compile(r"(?m)^(\s*requirements\s*=\s*)(.*)$")
    req_match = requirements_pattern.search(text)
    if not req_match:
        raise RuntimeError("buildozer.spec has no requirements entry")
    requirements = [item.strip() for item in req_match.group(2).split(",") if item.strip()]
    if not any(item.lower() == "cryptg" for item in requirements):
        try:
            telethon_index = next(i for i, item in enumerate(requirements) if item.lower() == "telethon")
            requirements.insert(telethon_index + 1, "cryptg")
        except StopIteration:
            requirements.append("cryptg")
    req_replacement = req_match.group(1) + ",".join(requirements)
    text = text[: req_match.start()] + req_replacement + text[req_match.end() :]

    local_recipe_pattern = re.compile(r"(?m)^\s*p4a\.local_recipes\s*=.*$")
    if local_recipe_pattern.search(text):
        text = local_recipe_pattern.sub("p4a.local_recipes = p4a-recipes", text, count=1)
    else:
        hook_pattern = re.compile(r"(?m)^(\s*p4a\.hook\s*=.*)$")
        hook_match = hook_pattern.search(text)
        if not hook_match:
            raise RuntimeError("buildozer.spec has no p4a.hook entry")
        text = text[: hook_match.end()] + "\np4a.local_recipes = p4a-recipes" + text[hook_match.end() :]

    version_pattern = re.compile(r"(?m)^(\s*version\s*=\s*).*$")
    if not version_pattern.search(text):
        raise RuntimeError("buildozer.spec has no version entry")
    text = version_pattern.sub(lambda m: f"{m.group(1)}{expected_version}", text, count=1)

    changed = text != original
    if changed:
        path.write_text(text, encoding="utf-8")
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply current NØXIS Android build configuration to a full source tree")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    args = parser.parse_args()
    root = Path(args.root).expanduser().resolve()
    version = project_version(root)
    changed = patch_buildozer(root / "buildozer.spec", version=version)
    print(f"buildozer.spec: {'patched' if changed else 'already up to date'} (version {version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
