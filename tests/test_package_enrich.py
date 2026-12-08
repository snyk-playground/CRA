import unittest
from unittest.mock import patch

from snyk_generate_cra_sbom_vex import package_enrich
from snyk_generate_cra_sbom_vex.snyk_api.client import SnykClient

from tests.test_client import _http_error, _response


def attrs(owner=None, repo=None):
    a = {}
    if owner is not None:
        a["owner_details"] = {"name": owner, "followers_count": 1, "repositories_count": 1, "total_stars": 1}
    if repo is not None:
        a["package_details"] = {"repository_url": repo}
    return a


def fake_lookup(known, calls=None):
    def get_package(ecosystem, name):
        if calls is not None:
            calls.append((ecosystem, name))
        return known.get((ecosystem, name))
    return get_package


def doc(*purls):
    return {"components": [{"bom-ref": f"r{i}", "name": "x", "purl": p} for i, p in enumerate(purls)]}


class PurlMappingTests(unittest.TestCase):
    def test_maps_supported_purls_to_api_names(self):
        cases = {
            "pkg:npm/react@18.0.0": ("npm", "react"),
            "pkg:npm/%40babel/core@7.0.0": ("npm", "@babel/core"),
            "pkg:pypi/Zope.Interface@5.0?extension=whl": ("pypi", "zope-interface"),
            "pkg:pypi/typing_extensions@4.0": ("pypi", "typing-extensions"),
            "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.17.0?type=jar": (
                "maven", "com.fasterxml.jackson.core:jackson-databind"),
            "pkg:nuget/Newtonsoft.Json@13.0.3": ("nuget", "newtonsoft.json"),
            "pkg:golang/github.com/gin-gonic/gin@v1.9.1": ("golang", "github.com/gin-gonic/gin"),
            "pkg:golang/golang.org/x/net@v0.20.0#html": ("golang", "golang.org/x/net"),
        }
        for purl, expected in cases.items():
            with self.subTest(purl=purl):
                self.assertEqual(package_enrich.package_for_purl(purl), expected)

    def test_rejects_unsupported_or_malformed_purls(self):
        for purl in (None, "", "pkg:deb/debian/curl@8", "pkg:maven/onlyname@1", "pkg:npm/a/b@1", "not-a-purl"):
            with self.subTest(purl=purl):
                self.assertIsNone(package_enrich.package_for_purl(purl))


class EnrichTests(unittest.TestCase):
    def test_adds_supplier_and_vcs(self):
        d = doc("pkg:npm/react@18.0.0")
        known = {("npm", "react"): attrs("react", "https://github.com/react/react")}
        r = package_enrich.enrich_from_package_api(d, fake_lookup(known))
        c = d["components"][0]
        self.assertEqual(c["supplier"], {"name": "react"})
        self.assertEqual(c["externalReferences"], [{"type": "vcs", "url": "https://github.com/react/react"}])
        self.assertEqual((r.supplier, r.vcs, r.not_found, r.failed, r.unsupported), (1, 1, 0, 0, 0))

    def test_looks_up_each_unique_package_once_across_versions(self):
        calls = []
        d = doc("pkg:npm/react@17.0.0", "pkg:npm/react@18.0.0", "pkg:npm/react@18.0.0")
        known = {("npm", "react"): attrs("react")}
        r = package_enrich.enrich_from_package_api(d, fake_lookup(known, calls))
        self.assertEqual(calls, [("npm", "react")])
        self.assertEqual((r.unique_packages, r.supplier), (1, 3))

    def test_keeps_existing_supplier_and_vcs(self):
        d = doc("pkg:maven/org.acme/lib@1.0")
        d["components"][0]["supplier"] = {"name": "Acme Inc."}
        d["components"][0]["externalReferences"] = [{"type": "vcs", "url": "https://github.com/acme/lib"}]
        known = {("maven", "org.acme:lib"): attrs("someone", "https://github.com/someone/lib")}
        r = package_enrich.enrich_from_package_api(d, fake_lookup(known))
        c = d["components"][0]
        self.assertEqual(c["supplier"], {"name": "Acme Inc."})
        self.assertEqual(c["externalReferences"], [{"type": "vcs", "url": "https://github.com/acme/lib"}])
        self.assertEqual((r.supplier, r.vcs), (0, 0))

    def test_adds_vcs_beside_other_references(self):
        d = doc("pkg:npm/react@18.0.0")
        d["components"][0]["externalReferences"] = [{"type": "distribution", "url": "https://x.test/r.tgz"}]
        known = {("npm", "react"): attrs(repo="https://github.com/react/react")}
        package_enrich.enrich_from_package_api(d, fake_lookup(known))
        self.assertEqual([r["type"] for r in d["components"][0]["externalReferences"]], ["distribution", "vcs"])

    def test_never_guesses(self):
        d = doc("pkg:npm/unknown@1", "pkg:golang/golang.org/x/net@v0.20.0", "pkg:npm/odd@1")
        known = {
            ("golang", "golang.org/x/net"): attrs(repo="https://cs.opensource.google/go/x/net"),
            ("npm", "odd"): attrs(owner="  ", repo="git+ssh://git@github.com/o/odd.git"),
        }
        r = package_enrich.enrich_from_package_api(d, fake_lookup(known))
        unknown, gonet, odd = d["components"]
        self.assertNotIn("supplier", unknown)
        self.assertNotIn("externalReferences", unknown)
        self.assertNotIn("supplier", gonet)
        self.assertEqual(gonet["externalReferences"][0]["url"], "https://cs.opensource.google/go/x/net")
        self.assertNotIn("supplier", odd)
        self.assertNotIn("externalReferences", odd)
        self.assertEqual(r.not_found, 1)

    def test_skips_unsupported_and_survives_failures(self):
        def get_package(ecosystem, name):
            raise RuntimeError("boom")
        d = doc("pkg:npm/react@18.0.0", "pkg:deb/debian/curl@8")
        r = package_enrich.enrich_from_package_api(d, get_package)
        self.assertNotIn("supplier", d["components"][0])
        self.assertEqual((r.failed, r.unsupported, r.not_found), (1, 1, 0))


class ClientGetPackageTests(unittest.TestCase):
    def test_escapes_name_as_one_segment_and_returns_attributes(self):
        payload = {"data": {"type": "package", "id": "x", "attributes": attrs("babel")}}
        client = SnykClient(token="t", api_version="2024-10-15")
        with patch("urllib.request.urlopen", return_value=_response(payload)) as urlopen:
            result = client.get_package("o1", "npm", "@babel/core")
        self.assertEqual(result["owner_details"]["name"], "babel")
        url = urlopen.call_args[0][0].full_url
        self.assertIn("/rest/orgs/o1/ecosystems/npm/packages/%40babel%2Fcore?", url)
        self.assertIn("version=2024-10-15", url)

    def test_404_is_none(self):
        client = SnykClient(token="t", api_version="2024-10-15")
        with patch("urllib.request.urlopen", side_effect=_http_error(404, {"errors": [{"detail": "Not Found"}]})):
            self.assertIsNone(client.get_package("o1", "nuget", "missing"))


if __name__ == "__main__":
    unittest.main()
