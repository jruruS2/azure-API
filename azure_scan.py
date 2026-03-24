#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import csv
import json
import re
import sys
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag

import requests

KEYWORDS = [
    "AccountKey=",
    "SharedAccessKey=",
    "SharedAccessKeyName=",
    "SharedAccessSignature=",
    "DefaultEndpointsProtocol=",
    "AccountName=",
    "BlobEndpoint=",
    "QueueEndpoint=",
    "TableEndpoint=",
    "FileEndpoint=",
    "Endpoint=sb://",
    "EndpointSuffix=core.windows.net",
    "AZURE_CLIENT_SECRET",
    "AZURE_CLIENT_ID",
    "AZURE_TENANT_ID",
    "client_secret",
    "clientSecret",
    "tenant_id",
    "tenantId",
    "client_id",
    "clientId",
    "SecretUri=",
    "vault.azure.net",
    "blob.core.windows.net",
    "dfs.core.windows.net",
    "queue.core.windows.net",
    "table.core.windows.net",
    "file.core.windows.net",
    "servicebus.windows.net",
    "documents.azure.com",
    "search.windows.net",
    "openai.azure.com",
    "cognitiveservices.azure.com",
    "azconfig.io",
    "api-key",
    "subscription-key",
    "Ocp-Apim-Subscription-Key",
    "sig=",
    "sv=",
    "sp=",
    "se=",
    "sr=",
    "spr=",
    "st=",
    "si=",
    "skoid=",
    "sktid=",
    "skt=",
    "ske=",
    "sks=",
    "skv=",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "X-Amz-Signature",
    "X-Amz-Credential",
    "X-Amz-Security-Token",
    "x-amz-security-token",
    "amazonaws.com",
    "s3.amazonaws.com",
    "MINIO_ACCESS_KEY",
    "MINIO_SECRET_KEY",
    "R2_ACCESS_KEY_ID",
    "R2_SECRET_ACCESS_KEY",
    "access_token",
    "refresh_token",
    "id_token",
    "jwt",
    "bearer",
    "authorization",
    "secret",
    "secret_key",
    "private_key",
    "BEGIN PRIVATE KEY",
    "password",
    "connectionString",
    "connection_string",
    "appsettings.json",
    ".env",
    ".env.production",
    "window.__ENV__",
    "window.__INITIAL_STATE__",
    "__NEXT_DATA__",
    "__NUXT__",
    "runtimeConfig",
    "config.json",
    "settings.json",
]

REGEX_PATTERNS = {
    "azure_storage_conn_string": re.compile(
        r"DefaultEndpointsProtocol=.*?;AccountName=.*?;AccountKey=.*?(?:;|$)",
        re.IGNORECASE,
    ),
    "azure_service_bus_conn_string": re.compile(
        r"Endpoint=sb://.*?;SharedAccessKeyName=.*?;SharedAccessKey=.*?(?:;|$)",
        re.IGNORECASE,
    ),
    "aws_access_key_id": re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"),
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "bearer_token": re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    "jwt_like": re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9._-]+\.[A-Za-z0-9._-]+\b"),
    "azure_sas_url_bits": re.compile(
        r"(?:\?|&)(sv|sp|se|sr|sig|spr|st|si|skoid|sktid|skt|ske|sks|skv)=",
        re.IGNORECASE,
    ),
}

TEXT_TYPES = (
    "text/",
    "application/javascript",
    "application/x-javascript",
    "application/json",
    "application/xml",
    "application/xhtml+xml",
)

LINK_RE = re.compile(
    r"""(?:
        src=|href=|action=
    )["']([^"'#]+)["']""",
    re.IGNORECASE | re.VERBOSE,
)

URL_RE = re.compile(
    r"""https?://[^\s"'<>]+|/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+""",
    re.IGNORECASE,
)


def is_same_origin(base_url: str, target_url: str) -> bool:
    b = urlparse(base_url)
    t = urlparse(target_url)
    return (b.scheme, b.netloc) == (t.scheme, t.netloc)


def normalize_url(base_url: str, candidate: str) -> str | None:
    if not candidate:
        return None
    full = urljoin(base_url, candidate)
    full, _ = urldefrag(full)
    parsed = urlparse(full)
    if parsed.scheme not in ("http", "https"):
        return None
    return full


def should_fetch(url: str) -> bool:
    lower = url.lower()
    skip_ext = (
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".eot",
        ".mp4", ".mp3", ".avi", ".mov",
        ".zip", ".pdf", ".exe", ".dll", ".bin"
    )
    return not lower.endswith(skip_ext)


def snippet(text: str, start: int, end: int, size: int = 90) -> str:
    s = max(0, start - size)
    e = min(len(text), end + size)
    return re.sub(r"\s+", " ", text[s:e]).strip()


def extract_links(base_url: str, text: str) -> set[str]:
    found = set()

    for m in LINK_RE.finditer(text):
        u = normalize_url(base_url, m.group(1))
        if u:
            found.add(u)

    for m in URL_RE.finditer(text):
        raw = m.group(0)
        u = normalize_url(base_url, raw)
        if u:
            found.add(u)

    return found


def scan_text(url: str, source_type: str, text: str) -> list[dict]:
    findings = []

    for kw in KEYWORDS:
        start = 0
        while True:
            idx = text.find(kw, start)
            if idx == -1:
                break
            findings.append({
                "url": url,
                "source_type": source_type,
                "match_type": "keyword",
                "pattern": kw,
                "snippet": snippet(text, idx, idx + len(kw)),
            })
            start = idx + len(kw)

    for name, rx in REGEX_PATTERNS.items():
        for m in rx.finditer(text):
            findings.append({
                "url": url,
                "source_type": source_type,
                "match_type": "regex",
                "pattern": name,
                "snippet": snippet(text, m.start(), m.end()),
            })

    return findings


def fetch_text(session: requests.Session, url: str, timeout: int, verify: bool) -> tuple[str | None, str | None]:
    try:
        r = session.get(url, timeout=timeout, verify=verify, allow_redirects=True)
        ctype = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()

        if r.status_code >= 400:
            return None, f"HTTP {r.status_code}"

        if ctype.startswith(TEXT_TYPES) or not ctype:
            r.encoding = r.encoding or r.apparent_encoding or "utf-8"
            return r.text, None

        return None, f"Skipped content-type: {ctype}"
    except requests.RequestException as e:
        return None, f"Request error: {e}"


def main():
    parser = argparse.ArgumentParser(description="Scan same-origin pages/assets for cloud secret exposure keywords.")
    parser.add_argument("url", help="Start URL, e.g. https://target.example.com/")
    parser.add_argument("--max-pages", type=int, default=50, help="Maximum number of same-origin URLs to fetch")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP timeout in seconds")
    parser.add_argument("--cookie", action="append", default=[], help='Cookie pair, e.g. "SESSIONID=abc123"')
    parser.add_argument("--header", action="append", default=[], help='Custom header, e.g. "Authorization: Bearer xxx"')
    parser.add_argument("--out", default="scan_results.csv", help="Output CSV file")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS verification")
    args = parser.parse_args()

    start_url = args.url
    verify = not args.insecure

    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 SecretExposureScanner/1.0",
        "Accept": "*/*",
    })

    for item in args.cookie:
        if "=" in item:
            k, v = item.split("=", 1)
            session.cookies.set(k.strip(), v.strip())

    for item in args.header:
        if ":" in item:
            k, v = item.split(":", 1)
            session.headers[k.strip()] = v.strip()

    visited = set()
    q = deque([start_url])
    findings = []
    errors = []

    while q and len(visited) < args.max_pages:
        current = q.popleft()
        if current in visited:
            continue
        if not is_same_origin(start_url, current):
            continue
        if not should_fetch(current):
            continue

        visited.add(current)
        print(f"[+] Fetching: {current}")

        text, err = fetch_text(session, current, args.timeout, verify)
        if err:
            errors.append({"url": current, "error": err})
            print(f"    [-] {err}")
            continue

        current_findings = scan_text(current, "response", text)
        findings.extend(current_findings)

        for u in extract_links(current, text):
            if is_same_origin(start_url, u) and u not in visited:
                q.append(u)

    with open(args.out, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=["url", "source_type", "match_type", "pattern", "snippet"])
        writer.writeheader()
        writer.writerows(findings)

    json_out = args.out.rsplit(".", 1)[0] + ".json"
    with open(json_out, "w", encoding="utf-8") as f:
        json.dump({
            "start_url": start_url,
            "visited_count": len(visited),
            "findings_count": len(findings),
            "findings": findings,
            "errors": errors,
        }, f, ensure_ascii=False, indent=2)

    print()
    print(f"[+] Visited URLs : {len(visited)}")
    print(f"[+] Findings     : {len(findings)}")
    print(f"[+] CSV saved    : {args.out}")
    print(f"[+] JSON saved   : {json_out}")

    if findings:
        print("\n[!] Top findings:")
        for row in findings[:20]:
            print(f"- {row['pattern']} @ {row['url']}")
            print(f"  {row['snippet']}")
    else:
        print("\n[-] No obvious matches found.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        sys.exit(1)
