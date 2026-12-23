from __future__ import annotations

import io
import ipaddress
import logging
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import urllib3

from .config import settings
from .database import Database, utc_now_iso

logger = logging.getLogger(__name__)

TRANCO_TOP1M_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_CACHE_FILENAME = "tranco_top100k.txt"
TRANCO_MAX_RANK = 100_000
TRANCO_TTL_SECONDS = 86_400  # 24 hours

# Common two-label public suffixes for registrable root extraction without external deps.
TWO_LABEL_TLDS: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "net.uk",
        "com.au",
        "net.au",
        "org.au",
        "gov.au",
        "co.jp",
        "or.jp",
        "ne.jp",
        "go.jp",
        "or.th",
        "go.th",
        "ac.th",
        "co.th",
        "co.nz",
        "net.nz",
        "org.nz",
        "govt.nz",
        "co.in",
        "net.in",
        "org.in",
        "gov.in",
        "com.br",
        "net.br",
        "org.br",
        "gov.br",
        "co.za",
        "org.za",
        "gov.za",
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "co.kr",
        "or.kr",
        "go.kr",
        "com.sg",
        "gov.sg",
        "com.mx",
        "gob.mx",
        "com.tr",
        "gov.tr",
        "eu.org",
    }
)

# Invalid TLDs / filename extensions that regex domain extractors frequently mistake for domains.
FILENAME_EXT_TLDS: frozenset[str] = frozenset(
    {
        "exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse",
        "wsf", "wsh", "sh", "bash", "zsh", "py", "pyc", "pyo", "rb", "pl", "go", "rs",
        "c", "h", "cpp", "hpp", "cs", "java", "class", "jar", "war", "json", "jsonl",
        "xml", "yml", "yaml", "toml", "ini", "cfg", "conf", "txt", "csv", "tsv", "log",
        "md", "rst", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "zip",
        "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab", "iso", "img", "dmg", "pkg",
        "msi", "msp", "msu", "elf", "bin", "dat", "tmp", "bak", "old", "pdb", "so",
        "dylib", "apk", "ipa", "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico",
        "html", "htm", "css", "php", "asp", "aspx", "jsp", "sql", "db", "sqlite", "pcap",
        "pcapng", "evtx", "etl", "reg", "lnk", "scr", "hta", "cpl", "ocx", "inf", "vhd",
        "vhdx", "ova", "ovf", "wasm", "woff", "woff2", "ttf", "otf", "mp3", "mp4", "wav",
        "avi", "mkv", "eml", "msg", "pst", "ost", "pem", "crt", "cer", "key", "pfx",
    }
)

# Empty / trivial hashes that are never meaningful malware indicators.
TRIVIAL_HASHES: frozenset[str] = frozenset(
    {
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA256 empty
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # SHA1 empty
        "d41d8cd98f00b204e9800998ecf8427e",  # MD5 empty
        "0" * 64,
        "0" * 40,
        "0" * 32,
    }
)

# Common public DNS resolvers (never treat as malicious IP IOCs).
CURATED_BENIGN_IPS: frozenset[str] = frozenset(
    {
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "4.2.2.1",
        "4.2.2.2",
        "127.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
    }
)

# Shared hosting / paste / repo / CDN platforms often abused to host specific malicious URLs.
# Bare domains are dropped, while URLs with non-trivial payload paths can be preserved.
ABUSED_HOSTING_DOMAINS: frozenset[str] = frozenset(
    {
        "github.com",
        "raw.githubusercontent.com",
        "gist.github.com",
        "gist.githubusercontent.com",
        "gitlab.com",
        "bitbucket.org",
        "pastebin.com",
        "paste.ee",
        "ghostbin.com",
        "discord.com",
        "discordapp.com",
        "cdn.discordapp.com",
        "media.discordapp.net",
        "telegram.org",
        "t.me",
        "dropbox.com",
        "dl.dropboxusercontent.com",
        "drive.google.com",
        "docs.google.com",
        "storage.googleapis.com",
        "onedrive.live.com",
        "1drv.ms",
        "sharepoint.com",
        "blob.core.windows.net",
        "amazonaws.com",
        "s3.amazonaws.com",
        "cloudfront.net",
        "azurewebsites.net",
        "workers.dev",
        "pages.dev",
        "trycloudflare.com",
        "ngrok.io",
        "ngrok-free.app",
        "duckdns.org",
        "no-ip.com",
        "mediafire.com",
        "mega.nz",
        "transfer.sh",
        "catbox.moe",
        "files.catbox.moe",
        "anonfiles.com",
        "ipfs.io",
        "notion.site",
        "netlify.app",
        "vercel.app",
        "glitch.me",
        "replit.app",
    }
)

# Security advisories, vendor docs, news sites, and CTI portals whose URLs frequently appear in blogs.
SECURITY_VENDOR_DOMAINS: frozenset[str] = frozenset(
    {
        "cisa.gov",
        "us-cert.gov",
        "nist.gov",
        "nvd.nist.gov",
        "mitre.org",
        "attack.mitre.org",
        "cve.org",
        "cveawg.mitre.org",
        "first.org",
        "capec.mitre.org",
        "cwe.mitre.org",
        "cert.europa.eu",
        "ncsc.gov.uk",
        "jpcert.or.jp",
        "virustotal.com",
        "shodan.io",
        "internetdb.shodan.io",
        "greynoise.io",
        "otx.alienvault.com",
        "abuseipdb.com",
        "crowdsec.net",
        "abuse.ch",
        "threatfox.abuse.ch",
        "urlhaus.abuse.ch",
        "bazaar.abuse.ch",
        "feodotracker.abuse.ch",
        "sslbl.abuse.ch",
        "spamhaus.org",
        "honeylabs.net",
        "malpedia.caad.fkie.fraunhofer.de",
        "misp-project.org",
        "apt.etda.or.th",
        "ransomware.live",
        "loldrivers.io",
        "lolrmm.io",
        "bleepingcomputer.com",
        "thehackernews.com",
        "krebsonsecurity.com",
        "thedfirreport.com",
        "mandiant.com",
        "cloudblog.withgoogle.com",
        "paloaltonetworks.com",
        "unit42.paloaltonetworks.com",
        "talosintelligence.com",
        "crowdstrike.com",
        "huntress.com",
        "jfrog.com",
        "sans.edu",
        "isc.sans.edu",
        "dshield.org",
        "redcanary.com",
        "checkpoint.com",
        "datadoghq.com",
        "snyk.io",
        "sonatype.com",
        "socket.dev",
        "zerodayinitiative.com",
        "malware-traffic-analysis.net",
        "any.run",
        "hybrid-analysis.com",
        "urlscan.io",
        "bazaar.abuse.ch",
        "hudsonrock.com",
        "vulncheck.com",
        "projectdiscovery.io",
    }
)

# High-value benign infrastructure, OS/dev platforms, and social domains.
CURATED_BENIGN_DOMAINS: frozenset[str] = SECURITY_VENDOR_DOMAINS | ABUSED_HOSTING_DOMAINS | frozenset(
    {
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "microsoft.com",
        "microsoftonline.com",
        "office.com",
        "office365.com",
        "windows.com",
        "windowsupdate.com",
        "live.com",
        "azure.com",
        "msn.com",
        "apple.com",
        "icloud.com",
        "amazon.com",
        "aws.amazon.com",
        "cloudflare.com",
        "cloudflare-dns.com",
        "akamai.com",
        "akamaized.net",
        "fastly.net",
        "mozilla.org",
        "mozilla.com",
        "ubuntu.com",
        "canonical.com",
        "redhat.com",
        "debian.org",
        "fedoraproject.org",
        "centos.org",
        "oracle.com",
        "cisco.com",
        "fortinet.com",
        "ivanti.com",
        "sonicwall.com",
        "broadcom.com",
        "vmware.com",
        "okta.com",
        "auth0.com",
        "pypi.org",
        "python.org",
        "npmjs.com",
        "npmjs.org",
        "nodejs.org",
        "docker.com",
        "docker.io",
        "kubernetes.io",
        "k8s.io",
        "apache.org",
        "openssl.org",
        "w3.org",
        "schema.org",
        "iana.org",
        "ietf.org",
        "rfc-editor.org",
        "wikipedia.org",
        "wikimedia.org",
        "archive.org",
        "youtube.com",
        "youtu.be",
        "x.com",
        "twitter.com",
        "t.co",
        "linkedin.com",
        "facebook.com",
        "instagram.com",
        "reddit.com",
        "medium.com",
        "substack.com",
        "wordpress.org",
        "wordpress.com",
        "example.com",
        "example.org",
        "example.net",
        "localhost",
        "local",
        "internal",
        "corp",
        "home.arpa",
        "invalid",
        "test",
    }
)

_SAFE_URL_PATH_HINTS: tuple[str, ...] = (
    "/blog/",
    "/post/",
    "/posts/",
    "/advisory/",
    "/advisories/",
    "/security/",
    "/docs/",
    "/documentation/",
    "/wiki/",
    "/help/",
    "/support/",
    "/kb/",
    "/article/",
    "/news/",
    "/releases/tag/",
    "/issues/",
    "/pull/",
)

_MALICIOUS_URL_PATH_HINTS: tuple[str, ...] = (
    "/raw/",
    "/raw.",
    "/attachments/",
    "/api/webhooks/",
    "/webhooks/",
    "/download",
    "/dl/",
    "/uc?",
    "/payload",
    "/stage",
    "/loader",
    "/drop",
    ".exe",
    ".dll",
    ".ps1",
    ".bat",
    ".sh",
    ".zip",
    ".rar",
    ".7z",
    ".msi",
    ".elf",
    ".apk",
    ".bin",
    ".hta",
    ".lnk",
    ".scr",
)

# RFC 5737 documentation / example CIDRs + CGNAT
_EXTRA_RESERVED_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "100.64.0.0/10",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
    )
)


def extract_root_domain(host: str) -> str:
    """Return registrable root domain (best-effort without PSL package)."""
    clean = (host or "").strip().lower().rstrip(".")
    if clean.startswith("[") and clean.endswith("]"):
        return clean
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in TWO_LABEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def _is_valid_ip_public(ip_str: str) -> tuple[bool, str | None]:
    if ip_str in CURATED_BENIGN_IPS:
        return False, "curated_benign_ip"
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, "invalid_ip"
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False, "private_or_bogon_ip"
    if isinstance(addr, ipaddress.IPv4Address):
        for net in _EXTRA_RESERVED_NETS:
            if addr in net:
                return False, "reserved_testnet_ip"
    return True, None


class BenignAllowlist:
    """Strict false-positive suppressor backed by curated lists, RFC bogon rules, and Tranco Top-100K."""

    def __init__(self, tranco_domains: set[str] | None = None, *, source_label: str = "curated") -> None:
        self.tranco_domains: frozenset[str] = frozenset(d.lower().strip(".") for d in (tranco_domains or set()) if d)
        self.source_label = source_label

    @property
    def domain_count(self) -> int:
        return len(CURATED_BENIGN_DOMAINS | self.tranco_domains)

    def _is_benign_domain_or_root(self, domain: str) -> tuple[bool, str | None]:
        d = domain.lower().strip(".")
        if not d:
            return True, "empty_domain"
        root = extract_root_domain(d)
        if d in CURATED_BENIGN_DOMAINS or root in CURATED_BENIGN_DOMAINS:
            return True, "curated_benign_domain"
        if d in self.tranco_domains or root in self.tranco_domains:
            return True, "tranco_top100k"
        return False, None

    def should_drop_ioc(
        self,
        ioc_type: str,
        value: str,
        *,
        vetted_url_feed: bool = False,
    ) -> tuple[bool, str | None]:
        """Return (True, reason) if the indicator should be strictly dropped as benign/invalid."""
        t = (ioc_type or "").lower().strip()
        v = (value or "").strip()
        if not v:
            return True, "empty_value"

        if t == "ip":
            ok, reason = _is_valid_ip_public(v)
            return (not ok), reason

        if t == "cidr":
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                return True, "invalid_cidr"
            if (
                net.is_private
                or net.is_loopback
                or net.is_link_local
                or net.is_multicast
                or net.is_reserved
                or net.is_unspecified
            ):
                return True, "private_or_bogon_cidr"
            if isinstance(net, ipaddress.IPv4Network):
                if net.prefixlen < 8:
                    return True, "cidr_too_broad"
                for reserved in _EXTRA_RESERVED_NETS:
                    if net.subnet_of(reserved):
                        return True, "reserved_testnet_cidr"
            return False, None

        if t in ("sha256", "sha1", "md5", "ja3"):
            vl = v.lower()
            expected_len = {"sha256": 64, "sha1": 40, "md5": 32, "ja3": 32}[t]
            if len(vl) != expected_len or not all(c in "0123456789abcdef" for c in vl):
                return True, "invalid_hash"
            if vl in TRIVIAL_HASHES:
                return True, "trivial_hash"
            return False, None

        if t == "domain":
            dl = v.lower().rstrip(".")
            # Strip trailing port if present
            if ":" in dl and dl.count(":") == 1:
                dl = dl.split(":", 1)[0]
            if "." not in dl or " " in dl or "/" in dl or dl.startswith(".") or ".." in dl:
                return True, "invalid_domain"
            # Reject raw IPv4 strings labeled as domain
            try:
                ipaddress.ip_address(dl)
                return True, "ip_not_domain"
            except ValueError:
                pass
            tld = dl.rsplit(".", 1)[-1]
            if tld in FILENAME_EXT_TLDS or len(tld) < 2 or not tld.isalpha():
                return True, "filename_or_invalid_tld"
            if dl.startswith(("www.", "mail.")) and len(dl.split(".")) == 2:
                return True, "incomplete_domain"
            is_benign, reason = self._is_benign_domain_or_root(dl)
            if is_benign:
                return True, reason
            return False, None

        if t == "url":
            try:
                parsed = urlparse(v)
            except Exception:
                return True, "invalid_url"
            if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
                return True, "unsupported_url_scheme"
            host = (parsed.hostname or "").lower().rstrip(".")
            if not host:
                return True, "missing_url_host"
            # Reject internal/bogon IP-literal URL hosts; allow valid public IP-literal URLs
            try:
                ipaddress.ip_address(host)
                ok, reason = _is_valid_ip_public(host)
                if not ok:
                    return True, reason
                return False, None
            except ValueError:
                pass

            root = extract_root_domain(host)
            path = (parsed.path or "").lower()

            # Always drop known security-vendor / advisory / news URLs (unless someone ran a vetted URL feed? No, advisories shouldn't be IOCs)
            if host in SECURITY_VENDOR_DOMAINS or root in SECURITY_VENDOR_DOMAINS:
                return True, "security_vendor_url"

            # Explicit URL threat feeds (OpenPhish, URLhaus, HoneyLabs, ThreatFox):
            # preserve specific malicious URLs even on compromised/Top-100K hosts, only dropping bare homepage URLs on curated domains.
            if vetted_url_feed:
                if (host in CURATED_BENIGN_DOMAINS or root in CURATED_BENIGN_DOMAINS) and path in ("", "/"):
                    return True, "bare_benign_homepage"
                return False, None

            # For blog-extracted / generic URLs:
            # Preserve specific URLs on abused hosting platforms ONLY if path looks like payload/raw/attachment (not /blog/ or /docs/ or /).
            if host in ABUSED_HOSTING_DOMAINS or root in ABUSED_HOSTING_DOMAINS:
                if path in ("", "/") or any(h in path for h in _SAFE_URL_PATH_HINTS):
                    return True, "benign_hosting_page"
                full_low = (path + ("?" + parsed.query.lower() if parsed.query else ""))
                if any(h in full_low for h in _MALICIOUS_URL_PATH_HINTS):
                    return False, None
                # Allow non-trivial raw/user-repo paths with >=2 segments on github/gitlab/discord/paste
                segments = [s for s in path.split("/") if s]
                if host in ("raw.githubusercontent.com", "gist.githubusercontent.com", "cdn.discordapp.com", "pastebin.com") and len(segments) >= 1:
                    return False, None
                return True, "unverified_shared_host_url"

            # Drop benign / Top-100K domains unless URL clearly targets a payload path
            is_benign, reason = self._is_benign_domain_or_root(host)
            if is_benign:
                full_low = (path + ("?" + parsed.query.lower() if parsed.query else ""))
                if any(h in path for h in _SAFE_URL_PATH_HINTS) or path in ("", "/"):
                    return True, reason
                if any(h in full_low for h in _MALICIOUS_URL_PATH_HINTS):
                    return False, None
                return True, reason

            return False, None

        return False, None


def _parse_tranco_zip(zip_bytes: bytes, max_rank: int = TRANCO_MAX_RANK) -> list[str]:
    domains: list[str] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        csv_names = [n for n in zf.namelist() if n.endswith(".csv")]
        if not csv_names:
            return []
        with zf.open(csv_names[0]) as fh:
            for raw_line in fh:
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if not line or "," not in line:
                    continue
                _, dom = line.split(",", 1)
                dom = dom.strip().lower().rstrip(".")
                if dom:
                    domains.append(dom)
                if len(domains) >= max_rank:
                    break
    return domains


def _tranco_cache_path(db: Database | None = None) -> Path:
    base_dir = db.db_path.parent if db is not None else settings.db_path.parent
    return base_dir / TRANCO_CACHE_FILENAME


def sync_tranco_allowlist(
    db: Database | None = None,
    http: urllib3.PoolManager | None = None,
    *,
    force: bool = False,
    max_rank: int = TRANCO_MAX_RANK,
) -> dict[str, Any]:
    """Download and cache the keyless Tranco Top-100K list (24h TTL)."""
    cache_file = _tranco_cache_path(db)
    if db is not None and not force:
        last_sync = db.get_meta("tranco_last_sync_at")
        if last_sync and cache_file.exists():
            try:
                last_dt = datetime.fromisoformat(last_sync.replace("Z", "+00:00"))
                if (datetime.now(timezone.utc) - last_dt).total_seconds() < TRANCO_TTL_SECONDS:
                    return {"ok": True, "cached": True, "path": str(cache_file)}
            except Exception:
                pass

    pool = http or urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=6.0, read=25.0),
        retries=False,
        headers={"User-Agent": settings.user_agent},
    )
    try:
        resp = pool.request("GET", TRANCO_TOP1M_ZIP_URL)
        if resp.status != 200 or not resp.data:
            return {"ok": False, "status_code": resp.status, "error": f"HTTP {resp.status}"}
        domains = _parse_tranco_zip(resp.data, max_rank=max_rank)
        if not domains:
            return {"ok": False, "error": "Tranco archive contained no CSV domains"}
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text("\n".join(domains) + "\n", encoding="utf-8")
        if db is not None:
            db.set_meta("tranco_last_sync_at", utc_now_iso())
            db.set_meta("tranco_domain_count", str(len(domains)))
        return {"ok": True, "cached": False, "count": len(domains), "path": str(cache_file)}
    except Exception as exc:
        logger.debug("Tranco allowlist sync unavailable: %s", exc)
        return {"ok": False, "error": str(exc)}


def load_cached_tranco_domains(db: Database | None = None) -> tuple[set[str], str]:
    cache_file = _tranco_cache_path(db)
    if cache_file.exists():
        try:
            text = cache_file.read_text(encoding="utf-8", errors="ignore")
            doms = {ln.strip().lower() for ln in text.splitlines() if ln.strip()}
            if doms:
                return doms, f"curated+tranco({len(doms)})"
        except Exception:
            pass
    return set(), "curated"


def get_allowlist(
    db: Database | None = None,
    *,
    auto_sync: bool = False,
    http: urllib3.PoolManager | None = None,
) -> BenignAllowlist:
    if auto_sync:
        sync_tranco_allowlist(db, http=http, force=False)
    doms, label = load_cached_tranco_domains(db)
    return BenignAllowlist(doms, source_label=label)
