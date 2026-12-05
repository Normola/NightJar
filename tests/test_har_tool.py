"""zap/tools/har_api_endpoints.py: API listing and --from-js extraction (offline)."""
import base64
import importlib.util
import unittest

from _util import ZAP

spec = importlib.util.spec_from_file_location("har_api_endpoints", ZAP / "tools" / "har_api_endpoints.py")
har = importlib.util.module_from_spec(spec)
spec.loader.exec_module(har)

APP_JS = r"""
const api = axios.create({ baseURL: "https://api.example.com/v2" });
fetch("/api/users/" + id);
fetch(`/api/orders/${orderId}/items`);
axios.post('/api/login', creds);
axios({ method: 'put', url: '/api/profile' });
var x = new XMLHttpRequest(); x.open("DELETE", "/rest/session");
$.getJSON("/v1/config");
const ADMIN = "/api/admin/export";            // never called by the crawl
const q = gql`query GetCart($id: ID!) { cart(id: $id) { total } }`;
const m = "mutation AddItem { addItem }";
const logo = "/static/logo.png";               // static asset, must be ignored
"""
INLINE_HTML = '<html><script>fetch("/api/inline-thing")</script><script src="/app.js"></script></html>'


def entry(method, url, mime="application/json", text="", b64=False):
    content = {"mimeType": mime, "text": base64.b64encode(text.encode()).decode() if b64 else text}
    if b64:
        content["encoding"] = "base64"
    return {"request": {"method": method, "url": url, "headers": []},
            "response": {"status": 200, "headers": [], "content": content}}


ENTRIES = [
    entry("GET", "https://www.example.com/", "text/html", INLINE_HTML),
    entry("GET", "https://www.example.com/app.js", "application/javascript", APP_JS, b64=True),
    entry("GET", "https://www.example.com/api/users/42"),
    entry("POST", "https://www.example.com/api/login"),
]


class FromJs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        seen = {har.template(har.urlsplit(e["request"]["url"]).path) for e in ENTRIES}
        cls.refs = {r["ref"]: r for r in har.js_endpoints(ENTRIES, seen)}

    def test_patterns_found(self):
        for ref in ("/api/users/", "/api/orders/{orderId}/items", "/api/login", "/api/profile",
                    "/rest/session", "/v1/config", "/api/admin/export", "/api/inline-thing",
                    "https://api.example.com/v2"):
            self.assertIn(ref, self.refs, f"missed {ref}")

    def test_methods_detected(self):
        self.assertEqual(self.refs["/api/login"]["methods"], ["POST"])
        self.assertEqual(self.refs["/rest/session"]["methods"], ["DELETE"])
        self.assertEqual(self.refs["/v1/config"]["methods"], ["GET"])

    def test_seen_vs_new(self):
        self.assertTrue(self.refs["/api/login"]["seen"])
        self.assertFalse(self.refs["/api/admin/export"]["seen"], "code-only endpoint must be NEW")
        # "/api/users/" + id in code, /api/users/42 called by the crawl
        self.assertTrue(self.refs["/api/users/"]["seen"])

    def test_base_url_and_graphql(self):
        self.assertEqual(self.refs["https://api.example.com/v2"]["kind"], "baseURL")
        self.assertIn("graphql query GetCart", self.refs)
        self.assertIn("graphql mutation AddItem", self.refs)

    def test_static_assets_ignored(self):
        self.assertNotIn("/static/logo.png", self.refs)

    def test_sources_recorded(self):
        self.assertIn("https://www.example.com/ (inline)", self.refs["/api/inline-thing"]["sources"])
        self.assertIn("https://www.example.com/app.js", self.refs["/api/admin/export"]["sources"])


class ApiListing(unittest.TestCase):
    def test_id_folding_and_api_detection(self):
        self.assertEqual(har.template("/v1/users/123/orders/0f8fad5b-d9cb-469f-a165-70867728950e"),
                         "/v1/users/{id}/orders/{id}")
        self.assertTrue(har.is_api(ENTRIES[2]))
        self.assertFalse(har.is_api(ENTRIES[0]))


if __name__ == "__main__":
    unittest.main()
