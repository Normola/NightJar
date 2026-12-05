#!/usr/bin/env python3
"""List the API endpoints seen in a ZAP HAR export. Offline, stdlib only.

Usage:  python -I har_api_endpoints.py traffic.har [--all] [--from-js] [--json]

An entry counts as an API call when it has a JSON/XML/GraphQL/gRPC/protobuf
response or request body, an XHR/fetch marker header, or a path that looks
like an API (/api/, /v1/, /graphql, /rest/ ...). Path segments that look like
IDs (numbers, UUIDs, long hex/base64) are folded into {id} so one endpoint
shows up as one row.

--from-js also reads the JavaScript (and inline <script>) bodies captured in
the HAR and lists endpoints the code references: fetch(), axios, XHR .open(),
jQuery $.ajax/get/post, baseURL settings, API-looking path strings and GraphQL
operations. Each is marked SEEN if the crawl actually called it, or NEW if it
only exists in code (worth knowing, as it was never exercised). This is static
text analysis of already-downloaded files: nothing is fetched or executed.
"""
import argparse
import base64
import json
import re
import sys
from collections import defaultdict
from urllib.parse import urlsplit, parse_qsl

API_MIME = re.compile(r"json|xml|graphql|grpc|protobuf|x-ndjson|event-stream", re.I)
API_PATH = re.compile(r"/(api|apis|rest|graphql|gql|rpc|v\d+|odata|services?|ajax|_next/data|wp-json)(/|$)", re.I)
ID_SEG = re.compile(
    r"^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|[A-Za-z0-9_-]{24,})$",
    re.I,
)


def header(headers, name):
    name = name.lower()
    for h in headers or []:
        if h.get("name", "").lower() == name:
            return h.get("value", "")
    return ""


def template(path):
    return "/".join("{id}" if ID_SEG.match(s) else s for s in path.split("/")) or "/"


def is_api(entry):
    req, resp = entry["request"], entry.get("response", {})
    mime = (resp.get("content") or {}).get("mimeType", "") or header(resp.get("headers"), "content-type")
    req_mime = (req.get("postData") or {}).get("mimeType", "") or header(req.get("headers"), "content-type")
    if API_MIME.search(mime) or API_MIME.search(req_mime):
        return True
    if header(req.get("headers"), "x-requested-with").lower() == "xmlhttprequest":
        return True
    if "json" in header(req.get("headers"), "accept").lower():
        return True
    return bool(API_PATH.search(urlsplit(req["url"]).path))


# --- Static extraction from JavaScript --------------------------------------
Q = r"""(['"`])"""  # opening quote, matched again by \N backreference
JS_PATTERNS = [
    # (method hint or group index holding it, regex with a named group 'u')
    ("?", re.compile(r"\bfetch\s*\(\s*" + Q + r"(?P<u>.+?)\1")),
    ("axios", re.compile(r"\baxios\s*\.\s*(?P<m>get|post|put|patch|delete|head|options)\s*\(\s*" + Q + r"(?P<u>.+?)\2", re.I)),
    ("?", re.compile(r"\baxios\s*\(\s*\{[^}]*?\burl\s*:\s*" + Q + r"(?P<u>.+?)\1", re.S)),
    ("xhr", re.compile(r"\.open\s*\(\s*(['\"])(?P<m>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*" + Q.replace("(", "(?P<q>", 1) + r"(?P<u>.+?)(?P=q)", re.I)),
    ("jq", re.compile(r"\$\s*\.\s*(?P<m>get|post|getJSON|ajax)\s*\(\s*" + Q + r"(?P<u>.+?)\2", re.I)),
    ("base", re.compile(r"\bbase_?url\s*[:=]\s*" + Q + r"(?P<u>.+?)\1", re.I)),
    ("?", re.compile(Q + r"(?P<u>(?:https?:)?/{1,2}[^'\"`\s]*?/(?:api|apis|rest|graphql|gql|rpc|v\d+|odata|wp-json)(?:[/?][^'\"`\s]*)?)\1", re.I)),
    ("?", re.compile(Q + r"(?P<u>/(?:api|apis|rest|graphql|gql|rpc|v\d+|odata|wp-json)(?:[/?][^'\"`\s]*)?)\1", re.I)),
]
GQL_OP = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z_]\w*)\s*[({]")
STATIC_EXT = re.compile(r"\.(png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|map|mp4|webm|mp3)(\?|$)", re.I)
SCRIPT_TAG = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)


def body_text(resp):
    c = resp.get("content") or {}
    t = c.get("text") or ""
    if c.get("encoding") == "base64":
        try:
            t = base64.b64decode(t).decode("utf-8", "ignore")
        except Exception:
            return ""
    return t


def script_sources(entries):
    """(url, code) for every JS response and inline <script> in HTML."""
    for e in entries:
        resp = e.get("response", {})
        url = e["request"]["url"]
        mime = ((resp.get("content") or {}).get("mimeType", "") or header(resp.get("headers"), "content-type")).lower()
        path = urlsplit(url).path.lower()
        text = body_text(resp)
        if not text:
            continue
        if "javascript" in mime or "ecmascript" in mime or path.endswith((".js", ".mjs")):
            yield url, text
        elif "html" in mime:
            inline = "\n".join(SCRIPT_TAG.findall(text))
            if inline.strip():
                yield url + " (inline)", inline


def normalise_ref(u):
    u = re.sub(r"\$\{\s*([^}]*?)\s*\}", lambda m: "{" + (re.sub(r"\W+", "_", m.group(1)) or "var") + "}", u)
    u = u.strip()
    if not u or len(u) > 300 or re.search(r"\s", u) or STATIC_EXT.search(u):
        return None
    if not (u.startswith(("/", "http://", "https://", "//")) or "/" in u):
        return None
    return u


def js_endpoints(entries, seen_paths):
    refs = {}
    for src, code in script_sources(entries):
        for hint, rx in JS_PATTERNS:
            for m in rx.finditer(code):
                u = normalise_ref(m.group("u"))
                if not u:
                    continue
                method = (m.groupdict().get("m") or ("?" if hint in ("?", "base", "xhr", "jq", "axios") else hint)).upper()
                if method in ("GETJSON", "AJAX"):
                    method = "GET" if method == "GETJSON" else "?"
                kind = "baseURL" if hint == "base" else "call"
                key = (u, kind)
                r = refs.setdefault(key, {"methods": set(), "sources": set()})
                if method != "?":
                    r["methods"].add(method)
                r["sources"].add(src)
        for op, name in GQL_OP.findall(code):
            r = refs.setdefault((f"graphql {op} {name}", "graphql"), {"methods": set(), "sources": set()})
            r["sources"].add(src)

    # A string used as a base URL also matches the generic path patterns;
    # report it once, as a base URL.
    for (u, kind) in [k for k in refs if k[1] == "baseURL"]:
        dup = refs.pop((u, "call"), None)
        if dup:
            refs[(u, kind)]["sources"] |= dup["sources"]
            refs[(u, kind)]["methods"] |= dup["methods"]

    out = []
    for (u, kind), r in sorted(refs.items()):
        seen = None
        if kind == "call":
            p = urlsplit(u if not u.startswith("//") else "https:" + u).path or u
            p = re.sub(r"\{[^}]*\}", "{id}", template(p.split("?")[0]))
            seen = p in seen_paths or (p.endswith("/") and any(s.startswith(p) for s in seen_paths))
        out.append({"ref": u, "kind": kind, "methods": sorted(r["methods"]), "seen": seen,
                    "sources": sorted(r["sources"])})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("har")
    ap.add_argument("--all", action="store_true", help="list every endpoint, not just API-like ones")
    ap.add_argument("--from-js", action="store_true", help="also list endpoints referenced in captured JavaScript")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    a = ap.parse_args()

    with open(a.har, encoding="utf-8") as f:
        entries = json.load(f)["log"]["entries"]

    if a.from_js:
        seen_paths = {template(urlsplit(e["request"]["url"]).path) for e in entries}
        refs = js_endpoints(entries, seen_paths)
        if a.json:
            json.dump(refs, sys.stdout, indent=2)
            print()
            return
        print("Endpoints referenced in JavaScript (static analysis of captured files):")
        for r in refs:
            status = {True: "SEEN", False: "NEW ", None: "    "}[r["seen"]]
            meth = ",".join(r["methods"]) or "?"
            src = r["sources"][0] + (f" (+{len(r['sources']) - 1})" if len(r["sources"]) > 1 else "")
            print(f"  {status} {meth:7} {r['ref']}  [{r['kind']}]  <- {src}")
        new = sum(1 for r in refs if r["seen"] is False)
        print(f"\n{len(refs)} reference(s), {new} never called during the crawl (NEW)")
        return

    eps = defaultdict(lambda: {"count": 0, "statuses": set(), "mimes": set(), "params": set(), "body": set()})
    for e in entries:
        if not a.all and not is_api(e):
            continue
        req, resp = e["request"], e.get("response", {})
        u = urlsplit(req["url"])
        key = (req["method"], f"{u.scheme}://{u.netloc}", template(u.path))
        ep = eps[key]
        ep["count"] += 1
        ep["statuses"].add(resp.get("status"))
        mime = (resp.get("content") or {}).get("mimeType", "")
        if mime:
            ep["mimes"].add(mime.split(";")[0])
        ep["params"].update(k for k, _ in parse_qsl(u.query, keep_blank_values=True))
        pd = req.get("postData") or {}
        if pd.get("mimeType"):
            ep["body"].add(pd["mimeType"].split(";")[0])

    rows = sorted(eps.items(), key=lambda kv: (kv[0][1], kv[0][2], kv[0][0]))
    if a.json:
        json.dump(
            [
                {"method": m, "origin": o, "path": p, "count": v["count"],
                 "statuses": sorted(s for s in v["statuses"] if s is not None),
                 "responseTypes": sorted(v["mimes"]), "queryParams": sorted(v["params"]),
                 "requestBodyTypes": sorted(v["body"])}
                for (m, o, p), v in rows
            ],
            sys.stdout, indent=2,
        )
        print()
        return

    origin = None
    for (m, o, p), v in rows:
        if o != origin:
            origin = o
            print(f"\n{o}")
        extra = []
        if v["params"]:
            extra.append("?" + "&".join(sorted(v["params"])))
        if v["body"]:
            extra.append("body=" + ",".join(sorted(v["body"])))
        statuses = ",".join(str(s) for s in sorted(s for s in v["statuses"] if s is not None))
        print(f"  {m:7} {p}  [{statuses}] x{v['count']}  {' '.join(extra)}".rstrip())
    print(f"\n{len(rows)} endpoint(s)")


if __name__ == "__main__":
    main()
