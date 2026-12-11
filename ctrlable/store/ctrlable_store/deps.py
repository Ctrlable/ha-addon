"""Store dependencies: what has to be installed first, and what would break.

A release lists what it `requires` (the catalog carries it, from the zip's
manifest.json). Names that are not Store products (mqtt, http, ...) are
Home Assistant's own and are ignored here. Pure functions: no I/O except
reading installed manifests, so tests run without Home Assistant.
"""
from __future__ import annotations

import json
import os


class DependencyError(ValueError):
    """A product cannot be installed or removed because of a dependency."""


def install_plan(product: str, products: list[dict], installed: set[str]) -> list[str]:
    """Products to install, dependencies first, ending with `product`.

    Already-installed dependencies are skipped (their version is left alone).
    Raises DependencyError for a cycle or for `product` missing from the
    catalog. A required Store product that is missing from the catalog is
    not ours to install: also an error, naming it.
    """
    by_name = {p["product"]: p for p in products}
    if product not in by_name:
        raise DependencyError(f"{product} is not in this site's Store catalog")
    order: list[str] = []
    visiting: set[str] = set()

    def visit(name: str, chain: tuple[str, ...]) -> None:
        if name in order:
            return
        if name in visiting:
            raise DependencyError("dependency loop: " + " → ".join(chain + (name,)))
        visiting.add(name)
        for dep in by_name[name].get("requires") or []:
            if dep in by_name:
                if dep not in installed:
                    visit(dep, chain + (name,))
            elif dep.startswith("ctrlable_") and dep not in installed:
                raise DependencyError(f"{name} needs {dep}, which this site's Store does not offer")
        visiting.discard(name)
        order.append(name)

    visit(product, ())
    return order


def _manifest(cc_dir: str, name: str) -> dict:
    try:
        with open(os.path.join(cc_dir, name, "manifest.json")) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def requires_of(manifest: dict) -> list[str]:
    """Same rule as the portal: HA dependencies + ctrlable.requires + addon_for."""
    extra = manifest.get("ctrlable") if isinstance(manifest.get("ctrlable"), dict) else {}
    out: list[str] = []
    for n in list(manifest.get("dependencies") or []) + list(extra.get("requires") or []) + [extra.get("addon_for")]:
        if isinstance(n, str) and n and n not in out:
            out.append(n)
    return out


def dependents(cc_dir: str, product: str) -> list[str]:
    """Installed components that need `product` (so removing it breaks them)."""
    out = []
    try:
        names = sorted(os.listdir(cc_dir))
    except OSError:
        return out
    for name in names:
        if name == product or name.startswith("."):
            continue
        if product in requires_of(_manifest(cc_dir, name)):
            out.append(name)
    return out
