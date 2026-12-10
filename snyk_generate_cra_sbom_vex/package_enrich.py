"""Optional enrichment of aggregate SBOM components from the Snyk package API.

Snyk's SBOM API doesn't report a component's supplier or source
repository. For npm, PyPI, Maven, NuGet and Go components this module
asks Snyk's package API (GET /rest/orgs/{org}/ecosystems/{ecosystem}/
packages/{name}) and fills in:

- supplier: `{"name": <owner>}`, where the owner is the account that owns
  the package's source repository (for GitHub-hosted code, the GitHub
  organisation or user name, e.g. `psf` or `JamesNK`). It is the
  repository owner, not necessarily the legal entity that publishes the
  package;
- externalReferences: `vcs`, the package's source repository URL.

Only data the API returns is written -- nothing is guessed -- and values
already present on a component (for example a supplier taken from a
Maven POM by --enrich-maven) are left alone. Lookups are made once per
unique package (versions share one answer), however many occurrences the
aggregate SBOM holds. A package the API doesn't know, a component with no
usable purl, and a lookup that fails are counted and left unchanged.
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .progress import Progress

logger = logging.getLogger(__name__)

_PURL_RE = re.compile(r"^pkg:([A-Za-z][A-Za-z0-9.+-]*)/([^@?#]+?)(?:@[^?#]*)?(?:[?#].*)?$")
_PEP503_RE = re.compile(r"[-_.]+")
_WORKERS = 8

# purl type -> package API ecosystem
ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "pypi",
    "maven": "maven",
    "nuget": "nuget",
    "golang": "golang",
}

# get_package(ecosystem, name) -> the package's attributes, or None when unknown.
PackageLookup = Callable[[str, str], Optional[Dict[str, Any]]]
Package = Tuple[str, str]  # (ecosystem, name as the API expects it)


@dataclass(frozen=True)
class PackageEnrichResult:
    component_count: int = 0
    unique_packages: int = 0
    supplier: int = 0  # components given a supplier
    vcs: int = 0  # components given a vcs reference
    not_found: int = 0  # unique packages the API doesn't know
    failed: int = 0  # unique packages whose lookup errored
    unsupported: int = 0  # components with no purl of a supported type


@dataclass(frozen=True)
class _Info:
    owner: Optional[str] = None
    repository_url: Optional[str] = None


def package_for_purl(purl: Optional[str]) -> Optional[Package]:
    """The (ecosystem, name) to look a purl up by, or None if unsupported."""
    match = _PURL_RE.match(purl or "")
    if not match:
        return None
    ecosystem = ECOSYSTEMS.get(match.group(1).lower())
    if ecosystem is None:
        return None
    segments = [urllib.parse.unquote(s) for s in match.group(2).split("/") if s]
    if not segments:
        return None
    if ecosystem == "maven":
        if len(segments) != 2:
            return None
        return ecosystem, f"{segments[0]}:{segments[1]}"
    if ecosystem == "npm":
        if len(segments) > 2 or (len(segments) == 2 and not segments[0].startswith("@")):
            return None
        return ecosystem, "/".join(segments)
    if ecosystem == "pypi":
        if len(segments) != 1:
            return None
        return ecosystem, _PEP503_RE.sub("-", segments[0]).lower()
    if ecosystem == "nuget":
        if len(segments) != 1:
            return None
        return ecosystem, segments[0].lower()
    return ecosystem, "/".join(segments)  # golang: the full module path


def _http_url(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    value = value.strip()
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return value


def _info(attributes: Dict[str, Any]) -> _Info:
    owner = (attributes.get("owner_details") or {}).get("name")
    owner = owner.strip() if isinstance(owner, str) and owner.strip() else None
    repo = _http_url((attributes.get("package_details") or {}).get("repository_url"))
    return _Info(owner=owner, repository_url=repo)


def _apply(component: Dict[str, Any], info: _Info) -> Tuple[bool, bool]:
    """Adds missing fields; returns (supplier added, vcs added)."""
    supplied = linked = False
    if info.owner and not component.get("supplier"):
        component["supplier"] = {"name": info.owner}
        supplied = True
    if info.repository_url:
        refs = component.get("externalReferences") or []
        if not any(r.get("type") == "vcs" for r in refs):
            refs.append({"type": "vcs", "url": info.repository_url})
            component["externalReferences"] = refs
            linked = True
    return supplied, linked


def enrich_from_package_api(
    document: Dict[str, Any],
    get_package: PackageLookup,
    show_progress: bool = False,
) -> PackageEnrichResult:
    """Enriches `document`'s components in place from the Snyk package API."""
    components: List[Dict[str, Any]] = document.get("components") or []
    by_package: Dict[Package, List[Dict[str, Any]]] = {}
    unsupported = 0
    for component in components:
        package = package_for_purl(component.get("purl"))
        if package is None:
            unsupported += 1
        else:
            by_package.setdefault(package, []).append(component)

    infos: Dict[Package, Optional[_Info]] = {}
    failed = 0
    with Progress("Enriching from the Snyk package API", len(by_package), enabled=show_progress) as bar:
        with ThreadPoolExecutor(max_workers=_WORKERS) as pool:
            futures = {pool.submit(get_package, eco, name): (eco, name) for eco, name in sorted(by_package)}
            for future in as_completed(futures):
                package = futures[future]
                try:
                    attributes = future.result()
                    infos[package] = None if attributes is None else _info(attributes)
                except Exception as exc:  # one package's failure must not abort the run
                    logger.warning("package lookup failed for %s %s: %s", package[0], package[1], exc)
                    infos[package] = _Info()
                    failed += 1
                bar.advance()

    supplied = linked = 0
    for package, comps in by_package.items():
        info = infos.get(package)
        if info is None:
            continue
        for component in comps:
            s, v = _apply(component, info)
            supplied += s
            linked += v
    return PackageEnrichResult(
        component_count=len(components),
        unique_packages=len(by_package),
        supplier=supplied,
        vcs=linked,
        not_found=sum(1 for i in infos.values() if i is None),
        failed=failed,
        unsupported=unsupported,
    )
