from __future__ import annotations

import hashlib
import html
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit

_FORBIDDEN_XML_DECL_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)
_MAX_ITEMS_PER_FETCH = 200
_MAX_SUMMARY_LEN = 2000
_MAX_TITLE_LEN = 500
_MAX_URL_LEN = 2048


class FeedParseError(ValueError):
    """Raised when a feed payload is unsafe (e.g., XXE/DOCTYPE) or unparseable."""


@dataclass(frozen=True)
class ParsedFeedItem:
    external_id: str | None
    canonical_url: str
    title: str
    summary: str | None
    raw_categories: list[str]
    published_at: datetime | None
    content_hash: str


class _PlainTextExtractor(HTMLParser):
    """Stdlib HTML-to-plain-text extractor that strips tags and skips script/style blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._chunks: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._chunks.append(data)

    def get_text(self) -> str:
        joined = " ".join(self._chunks)
        return re.sub(r"\s+", " ", joined).strip()


def strip_html_to_text(raw: str | None, *, max_length: int = _MAX_SUMMARY_LEN) -> str | None:
    if not raw:
        return None
    parser = _PlainTextExtractor()
    parser.feed(html.unescape(raw))
    parser.close()
    cleaned = parser.get_text()
    if not cleaned:
        return None
    return cleaned[:max_length]


def _safe_http_url(raw_url: str | None) -> str | None:
    if not raw_url:
        return None
    cleaned = raw_url.strip()
    if not cleaned or len(cleaned) > _MAX_URL_LEN:
        return None
    scheme = urlsplit(cleaned).scheme.lower()
    if scheme not in {"http", "https"}:
        return None
    return cleaned


def _parse_datetime(raw: str | None) -> datetime | None:
    """Return timezone-aware UTC datetime or None if missing/invalid (never fabricate)."""
    if not raw or not raw.strip():
        return None
    text = raw.strip()
    # Try ISO 8601 first
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        pass
    # Try RFC 2822 (RSS pubDate)
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except (TypeError, ValueError):
        return None


def _compute_content_hash(title: str, canonical_url: str, summary: str | None) -> str:
    payload = f"{title}\n{canonical_url}\n{summary or ''}".encode()
    return hashlib.sha256(payload).hexdigest()


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def _find_child_text(elem: ET.Element, name: str) -> str | None:
    for child in elem:
        if _local_tag(child.tag) == name and child.text:
            return child.text.strip()
    return None


def _extract_xml_prolog(text: str) -> str:
    """Return XML content before the first root element so CDATA HTML isn't falsely flagged."""
    match = re.search(r"<(?:\?|\!|[A-Za-z_])", text)
    if not match:
        return text
    idx = 0
    while idx < len(text):
        next_open = text.find("<", idx)
        if next_open == -1:
            return text
        if text.startswith("<?", next_open):
            end_pi = text.find("?>", next_open + 2)
            idx = end_pi + 2 if end_pi != -1 else len(text)
            continue
        if text.startswith("<!--", next_open):
            end_cmt = text.find("-->", next_open + 4)
            idx = end_cmt + 3 if end_cmt != -1 else len(text)
            continue
        if text.startswith("<!", next_open):
            return text[: min(len(text), next_open + 512)]
        return text[:next_open]
    return text


def _parse_xml_feed(text: str, source_url: str) -> list[ParsedFeedItem]:
    if text[:256].lstrip().lower().startswith(("<!doctype html", "<html")):
        raise FeedParseError("Endpoint returned HTML instead of RSS/Atom XML.")

    prolog = _extract_xml_prolog(text)
    if _FORBIDDEN_XML_DECL_RE.search(prolog):
        raise FeedParseError("Unsafe XML rejected: DOCTYPE and ENTITY declarations are forbidden.")

    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise FeedParseError(f"Invalid XML feed payload: {exc}") from None

    root_name = _local_tag(root.tag)
    if root_name == "rss" or root_name == "rdf":
        return _parse_rss(root, source_url)
    if root_name == "feed":
        return _parse_atom(root, source_url)
    raise FeedParseError(f"Unsupported XML root element: '{root_name}'.")


def _parse_rss(root: ET.Element, source_url: str) -> list[ParsedFeedItem]:
    items: list[ParsedFeedItem] = []
    for elem in root.iter():
        if _local_tag(elem.tag) != "item":
            continue
        if len(items) >= _MAX_ITEMS_PER_FETCH:
            break
        raw_title = strip_html_to_text(_find_child_text(elem, "title"), max_length=_MAX_TITLE_LEN)
        raw_link = _safe_http_url(_find_child_text(elem, "link"))
        guid = _find_child_text(elem, "guid")
        canonical = raw_link or _safe_http_url(guid) or _safe_http_url(source_url)
        if not raw_title or not canonical:
            continue
        raw_desc = _find_child_text(elem, "description") or _find_child_text(elem, "encoded")
        summary = strip_html_to_text(raw_desc)
        categories = [
            cat
            for c in elem
            if _local_tag(c.tag) == "category"
            and (cat := strip_html_to_text(c.text, max_length=64))
        ]
        pub = _parse_datetime(_find_child_text(elem, "pubdate") or _find_child_text(elem, "date"))
        items.append(
            ParsedFeedItem(
                external_id=guid[:512] if guid else None,
                canonical_url=canonical,
                title=raw_title,
                summary=summary,
                raw_categories=categories[:20],
                published_at=pub,
                content_hash=_compute_content_hash(raw_title, canonical, summary),
            )
        )
    return items


def _parse_atom(root: ET.Element, source_url: str) -> list[ParsedFeedItem]:
    items: list[ParsedFeedItem] = []
    for elem in root:
        if _local_tag(elem.tag) != "entry":
            continue
        if len(items) >= _MAX_ITEMS_PER_FETCH:
            break
        raw_title = strip_html_to_text(_find_child_text(elem, "title"), max_length=_MAX_TITLE_LEN)
        entry_id = _find_child_text(elem, "id")
        link_url: str | None = None
        for child in elem:
            if _local_tag(child.tag) == "link":
                href = _safe_http_url(child.attrib.get("href"))
                rel = child.attrib.get("rel", "alternate").lower()
                if href and (rel == "alternate" or link_url is None):
                    link_url = href
        canonical = link_url or _safe_http_url(entry_id) or _safe_http_url(source_url)
        if not raw_title or not canonical:
            continue
        raw_summary = _find_child_text(elem, "summary") or _find_child_text(elem, "content")
        summary = strip_html_to_text(raw_summary)
        categories = [
            term.strip()[:64]
            for c in elem
            if _local_tag(c.tag) == "category" and (term := c.attrib.get("term", "").strip())
        ]
        pub = _parse_datetime(
            _find_child_text(elem, "published") or _find_child_text(elem, "updated")
        )
        items.append(
            ParsedFeedItem(
                external_id=entry_id[:512] if entry_id else None,
                canonical_url=canonical,
                title=raw_title,
                summary=summary,
                raw_categories=categories[:20],
                published_at=pub,
                content_hash=_compute_content_hash(raw_title, canonical, summary),
            )
        )
    return items


def _parse_json_feed(text: str, source_url: str) -> list[ParsedFeedItem]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FeedParseError(f"Invalid JSON feed payload: {exc}") from None

    if not isinstance(data, dict):
        raise FeedParseError("JSON feed root must be an object.")

    items: list[ParsedFeedItem] = []

    # CISA KEV JSON schema
    if isinstance(data.get("vulnerabilities"), list):
        for vuln in data["vulnerabilities"][:_MAX_ITEMS_PER_FETCH]:
            if not isinstance(vuln, dict):
                continue
            cve = str(vuln.get("cveID") or "").strip()
            vuln_name = str(vuln.get("vulnerabilityName") or "").strip()
            title = strip_html_to_text(
                f"{cve}: {vuln_name}" if cve and vuln_name else (cve or vuln_name),
                max_length=_MAX_TITLE_LEN,
            )
            if not title:
                continue
            canonical = (
                _safe_http_url(f"https://nvd.nist.gov/vuln/detail/{cve}")
                if cve
                else _safe_http_url(source_url)
            )
            if not canonical:
                continue
            summary = strip_html_to_text(str(vuln.get("shortDescription") or ""))
            categories = [
                str(v).strip()[:64]
                for v in (vuln.get("vendorProject"), vuln.get("product"))
                if v and str(v).strip()
            ]
            pub = _parse_datetime(str(vuln.get("dateAdded") or ""))
            items.append(
                ParsedFeedItem(
                    external_id=cve[:512] if cve else None,
                    canonical_url=canonical,
                    title=title,
                    summary=summary,
                    raw_categories=categories,
                    published_at=pub,
                    content_hash=_compute_content_hash(title, canonical, summary),
                )
            )
        return items

    # JSON Feed 1.0/1.1 schema
    if isinstance(data.get("items"), list):
        for entry in data["items"][:_MAX_ITEMS_PER_FETCH]:
            if not isinstance(entry, dict):
                continue
            raw_title = strip_html_to_text(str(entry.get("title") or ""), max_length=_MAX_TITLE_LEN)
            canonical = _safe_http_url(str(entry.get("url") or "")) or _safe_http_url(source_url)
            if not raw_title or not canonical:
                continue
            raw_summary = (
                entry.get("summary") or entry.get("content_text") or entry.get("content_html")
            )
            summary = strip_html_to_text(str(raw_summary) if raw_summary else None)
            tags = entry.get("tags")
            categories = (
                [str(t).strip()[:64] for t in tags if str(t).strip()][:20]
                if isinstance(tags, list)
                else []
            )
            pub = _parse_datetime(
                str(entry.get("date_published") or entry.get("date_modified") or "")
            )
            ext_id = str(entry.get("id") or "").strip() or None
            items.append(
                ParsedFeedItem(
                    external_id=ext_id[:512] if ext_id else None,
                    canonical_url=canonical,
                    title=raw_title,
                    summary=summary,
                    raw_categories=categories,
                    published_at=pub,
                    content_hash=_compute_content_hash(raw_title, canonical, summary),
                )
            )
        return items

    raise FeedParseError("Unsupported JSON feed structure (expected 'vulnerabilities' or 'items').")



def _parse_certin_html(text: str, source_url: str) -> list[ParsedFeedItem]:
    """Parse CERT-In HTML advisory/vulnerability listing pages into ParsedFeedItem records."""
    from urllib.parse import urljoin

    link_re = re.compile(
        r'<a[^>]+href=["\']([^"\']*VLCODE=((?:CIAD|CIVN)-\d{4}-\d+)[^"\']*)["\'][^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )
    items: list[ParsedFeedItem] = []
    seen: set[str] = set()

    for raw_href, code, raw_label in link_re.findall(text):
        code_upper = code.strip().upper()
        if code_upper in seen:
            continue
        seen.add(code_upper)

        href_clean = re.sub(r"\s+", "", html.unescape(raw_href))
        canonical_url = urljoin(source_url, href_clean)[:_MAX_URL_LEN]
        label_clean = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html.unescape(raw_label))).strip()
        title = (label_clean or f"CERT-In Advisory {code_upper}")[:_MAX_TITLE_LEN]
        if code_upper not in title.upper():
            title = f"{code_upper}: {title}"[:_MAX_TITLE_LEN]

        content_hash = hashlib.sha256(f"{code_upper}|{canonical_url}|{title}".encode("utf-8")).hexdigest()
        items.append(
            ParsedFeedItem(
                external_id=code_upper,
                canonical_url=canonical_url,
                title=title,
                summary=f"Official CERT-In publication ({code_upper}) collected from {source_url}.",
                raw_categories=["cert_advisory", "india"],
                published_at=None,
                content_hash=content_hash,
            )
        )
        if len(items) >= _MAX_ITEMS_PER_FETCH:
            break

    if not items:
        raise FeedParseError("No CERT-In advisory links found in HTML response.")
    return items



def _make_content_hash(external_id: str | None, canonical_url: str, title: str) -> str:
    basis = f"{external_id or ''}|{canonical_url}|{title}".encode("utf-8", errors="replace")
    return hashlib.sha256(basis).hexdigest()


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _parse_nvd_v2_json(data: dict, source_url: str) -> list[ParsedFeedItem]:
    items: list[ParsedFeedItem] = []
    for entry in data.get("vulnerabilities", [])[:_MAX_ITEMS_PER_FETCH]:
        cve = entry.get("cve") if isinstance(entry, dict) else None
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "").strip()
        if not cve_id:
            continue
        desc = ""
        for d in cve.get("descriptions", []):
            if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
                desc = str(d["value"]).strip()
                break
        severity = "MEDIUM"
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            arr = metrics.get(key)
            if isinstance(arr, list) and arr and isinstance(arr[0], dict):
                cvss = arr[0].get("cvssData") or {}
                sev = cvss.get("baseSeverity") or arr[0].get("baseSeverity")
                if sev:
                    severity = str(sev).upper()
                    break
        canonical_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        title = f"{cve_id} [{severity}] - {desc[:110] or 'NVD Vulnerability'}"[:_MAX_TITLE_LEN]
        summary = (desc or f"NIST NVD record for {cve_id}")[:_MAX_SUMMARY_LEN]
        pub = _parse_iso_dt(cve.get("published") or cve.get("lastModified"))
        items.append(
            ParsedFeedItem(
                external_id=cve_id,
                canonical_url=canonical_url,
                title=title,
                summary=summary,
                raw_categories=["nvd", "cve", severity.lower()],
                published_at=pub,
                content_hash=_make_content_hash(cve_id, canonical_url, title),
            )
        )
    return items


def _parse_abusech_json(data: object, source_url: str) -> list[ParsedFeedItem]:
    items: list[ParsedFeedItem] = []
    rows = data if isinstance(data, list) else (data.get("data") or data.get("urls") or [] if isinstance(data, dict) else [])
    if not isinstance(rows, list):
        return items
    for row in rows[:_MAX_ITEMS_PER_FETCH]:
        if not isinstance(row, dict):
            continue
        ip = row.get("ip_address") or row.get("ioc") or row.get("url") or row.get("sha256_hash")
        if not ip:
            continue
        malware = str(row.get("malware") or row.get("malware_printable") or row.get("threat") or "Malware C2").strip()
        port = row.get("port")
        ext_id = f"abusech:{ip}:{port or ''}"
        defanged = str(ip).replace(".", "[.]").replace("http://", "hxxp://").replace("https://", "hxxps://")
        title = f"[{malware}] {defanged}" + (f":{port}" if port else "")
        summary = f"abuse.ch indicator {defanged} associated with {malware} (status: {row.get('status') or 'active'})."
        canonical_url = source_url.split("?")[0] + f"#{hashlib.sha1(ext_id.encode()).hexdigest()[:12]}"
        pub = _parse_iso_dt(row.get("last_online") or row.get("first_seen") or row.get("date_added"))
        items.append(
            ParsedFeedItem(
                external_id=ext_id,
                canonical_url=canonical_url[:_MAX_URL_LEN],
                title=title[:_MAX_TITLE_LEN],
                summary=summary[:_MAX_SUMMARY_LEN],
                raw_categories=["abuse.ch", "ioc", malware.lower()],
                published_at=pub,
                content_hash=_make_content_hash(ext_id, canonical_url, title),
            )
        )
    return items


def _parse_nvidia_html(text: str, source_url: str) -> list[ParsedFeedItem]:
    items: list[ParsedFeedItem] = []
    seen: set[str] = set()
    for match in re.finditer(r'href=[\x22\x27]([^\x22\x27]*(?:custhelp|security|bulletin|nvidia)[^\x22\x27]*)[\x22\x27][^>]*>(.*?)</a>', text, re.IGNORECASE | re.DOTALL):
        href, raw_label = match.group(1).strip(), re.sub(r"<[^>]+>", " ", match.group(2))
        label = html.unescape(re.sub(r"\s+", " ", raw_label)).strip()
        if len(label) < 12 or not any(k in label.lower() for k in ("security", "bulletin", "cve", "gpu", "driver", "jetson", "triton", "cuda")):
            continue
        if href.startswith("/"):
            href = "https://www.nvidia.com" + href
        if not href.startswith("http") or href in seen:
            continue
        seen.add(href)
        ext_id = hashlib.sha1(href.encode("utf-8")).hexdigest()[:16]
        items.append(
            ParsedFeedItem(
                external_id=f"nvidia:{ext_id}",
                canonical_url=href[:_MAX_URL_LEN],
                title=f"NVIDIA Security: {label}"[:_MAX_TITLE_LEN],
                summary=label[:_MAX_SUMMARY_LEN],
                raw_categories=["nvidia", "psirt", "vendor_advisory"],
                published_at=None,
                content_hash=_make_content_hash(ext_id, href, label),
            )
        )
        if len(items) >= _MAX_ITEMS_PER_FETCH:
            break
    if not items:
        raise FeedParseError("No NVIDIA security bulletin links found in HTML response.")
    return items


def parse_feed_payload(
    raw_bytes: bytes,
    *,
    source_url: str,
    source_type: str,
    content_type: str | None = None,
) -> list[ParsedFeedItem]:
    """Safely parse RSS 2.0, Atom 1.0, CISA KEV JSON, or JSON Feed payloads."""
    text = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
    if not text:
        raise FeedParseError("Feed response body is empty.")

    ct = (content_type or "").lower()
    if "text/html" in ct or "application/xhtml+xml" in ct:
        low_url = source_url.lower()
        if source_type == "advisory_feed" and "cert-in.org.in" in low_url:
            return _parse_certin_html(text, source_url)
        if source_type == "advisory_feed" and "nvidia.com" in low_url:
            return _parse_nvidia_html(text, source_url)
        raise FeedParseError("Endpoint returned HTML instead of RSS/Atom XML.")
    if source_type == "json_api" or "json" in ct or text.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise FeedParseError(f"Invalid JSON feed payload: {exc}") from exc
        if isinstance(parsed, dict) and isinstance(parsed.get("vulnerabilities"), list) and (
            not parsed["vulnerabilities"] or isinstance(parsed["vulnerabilities"][0], dict) and "cve" in parsed["vulnerabilities"][0]
        ):
            return _parse_nvd_v2_json(parsed, source_url)
        if isinstance(parsed, list) or (isinstance(parsed, dict) and ("abuse.ch" in source_url.lower())):
            abuse_items = _parse_abusech_json(parsed, source_url)
            if abuse_items:
                return abuse_items
        return _parse_json_feed(text, source_url)
    return _parse_xml_feed(text, source_url)
