#!/usr/bin/env python3
"""
geoserver-rce-triage: detection-only triage for GeoServer, November 2026.

GeoServer published nineteen advisories on 23 Nov 2026. The fixes
landed in 3.0.2, 2.28.6 and 2.27.7. Five of the flaws chain together
into unauthenticated remote code execution on a default install:

  1. CVE-2026-129244, Medium, 6.9: an overlong WFS stored query ID
     leaks the absolute data directory path in an error message.
  2. CVE-2026-129243, High, 8.8: service=x/WFS slips past the
     security rules, so anonymous users can create and delete
     stored queries. CISA KEV, exploited in the wild.
  3. CVE-2026-120705, High, 8.6: stored query text is parsed as
     XML with XInclude on, so a saved query can read
     security/config.xml and users.xml. CISA KEV, exploited in
     the wild.
  4. CVE-2026-129245, Critical, 9.2: remember-me cookies are
     signed with the stored password digest and a key that
     ships as "geoserver" by default. With the files from step 3,
     an attacker forges an admin cookie.
  5. CVE-2026-129242, High, 8.6: as admin, register an HSQLDB
     database as a JDBC user service. The driver deserializes
     a stored Java object when user properties are read.

Eye Security found a shorter route through the same file read,
using SQLite JDBC extension loading, CVE-2026-120704.

This tool never sends a payload, never submits a form, and never
POSTs. It does four safe things only:

  * grades a version string against the vendor fix table,
  * reads a version from a local install, from gs-main-*.jar,
  * makes two plain GETs to a live server, WFS GetCapabilities
    and /web/, to confirm GeoServer is there and WFS answers,
  * hunts a local data directory and an access log for the
    footprints published by watchTowr and the researchers.

Patching closes the hole, it does not undo a break-in. If you
find a planted stored query or an unexpected JDBC service,
treat the host as compromised, rotate admin passwords, remove
the unknown queries and services, and rotate anything the
GeoServer process could read.

Sources: GeoServer project advisories, 23 Nov 2026; GeoSolutions
write-up, 24 Nov 2026; Rapid7 / Jonah Burgess, 23 Nov 2026;
Eye Security, 24 Nov 2026; watchTowr, 25 Nov 2026; CISA KEV,
27 Nov 2026. Inspired by the public scanner from foxcornlab,
rebuilt here from the same public advisories and IOCs.
"""

import argparse
import gzip
import json
import os
import re
import sys
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

FIX_OCTOBER = {"3": (3, 0, 2), "2.28": (2, 28, 6), "2.27": (2, 27, 7)}
FIX_GEOTOOLS = {33: (33, 7, 0), 34: (34, 6, 0), 35: (35, 2, 0)}
DEFAULT_KEY = "geoserver"
POC_AGENT = "GeoServer-RCE-PoC"
POC_NAME = re.compile(r"gssec[0-9a-f]{24}", re.IGNORECASE)
VER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass
class Advisory:
    cve: str
    severity: str
    cvss: str | None
    summary: str
    component: str
    extension: str | None = None
    fixed: dict = field(default_factory=lambda: dict(FIX_OCTOBER))


def _oct(cve, severity, cvss, summary, component, extension=None):
    return Advisory(cve, severity, cvss, summary, component, extension)


ADVISORIES = [
    _oct("CVE-2026-129245", "Critical", "9.2",
         "Predictable remember-me key lets an attacker forge an admin cookie",
         "Core"),
    _oct("CVE-2026-129242", "High", "8.6",
         "Deserialization in JDBC user and role services, admin code execution",
         "Core"),
    _oct("CVE-2026-129243", "High", "8.8",
         "Security rules bypassed with a prefixed service name, such as x/WFS",
         "Core"),
    _oct("CVE-2026-120705", "High", "8.6",
         "Unauthenticated WFS GetFeatureById XML injection with XInclude",
         "Core"),
    _oct("CVE-2026-129293", "High", None,
         "Stored XSS through a style name in the style editor Layer Preview",
         "Core"),
    _oct("CVE-2026-120704", "High", None,
         "Remote code execution through SQLite JDBC extension loading",
         "Core"),
    _oct("CVE-2026-120701", "High", None,
         "Unauthenticated SSRF through WPS gs:DownloadMap",
         "WPS Download extension", "wps-download"),
    _oct("CVE-2026-120706", "High", "8.2",
         "Unauthenticated SSRF and file read through WPS inline VRT to native GDAL",
         "WPS extension", "wps"),
    _oct("CVE-2026-120710", "High", None,
         "Arbitrary file write through GeoWebCache FileRasterFilter ZIP update",
         "GeoWebCache", "geowebcache"),
    _oct("CVE-2026-120707", "High", None,
         "GeoFence source IP rules bypass through X-Forwarded-For",
         "GeoFence extension", "geofence"),
    _oct("CVE-2026-120708", "High", None,
         "ACL source IP rules bypass through X-Forwarded-For",
         "ACL plugin", "acl"),
    _oct("CVE-2026-129294", "High", None,
         "Unauthenticated style management in OGC API Styles",
         "Community module", "ogcapi-styles"),
    _oct("CVE-2026-120703", "High", None,
         "JWT Headers module trusts the roles header without validation",
         "Community module", "jwt-headers"),
    _oct("CVE-2026-129244", "Medium", "6.9",
         "WFS stored query error discloses the data directory path",
         "Core"),
    _oct("CVE-2026-129240", "Medium", None,
         "Local file probing through file:// schemaLocation in strict validation",
         "Core"),
    _oct("CVE-2026-120702", "Medium", None,
         "CSW DirectDownload served for layers where it is disabled",
         "CSW extension", "csw"),
    _oct("CVE-2026-120709", "Medium", None,
         "Unauthenticated SSRF and file read through the printing legend icon URL",
         "Printing extension", "printing"),
    Advisory("CVE-2025-53607", "High", None,
             "Unauthenticated XXE file read and SSRF through xsi:schemaLocation in OWS requests",
             "Core", None,
             {"3": (3, 0, 0), "2.28": (2, 28, 4), "2.27": (2, 27, 6)}),
    Advisory("CVE-2024-35233", "High", None,
             "ImageMosaic remote code execution through REST coverage store file upload",
             "Core", None,
             {"3": (3, 0, 0), "2.28": (2, 28, 5), "2.27": (2, 27, 6)}),
]

EXT_JARS = {
    "wps": ["gs-wps-"],
    "wps-download": ["gs-wps-download-"],
    "geowebcache": ["gs-gwc-", "gwc-"],
    "geofence": ["gs-geofence-"],
    "acl": ["gs-acl-"],
    "ogcapi-styles": ["gs-ogcapi-styles-"],
    "jwt-headers": ["gs-jwt-headers-", "gs-jwt-"],
    "csw": ["gs-csw-"],
    "printing": ["gs-printing-"],
}

ALL_EXTENSIONS = set(EXT_JARS)


# ---------------------------------------------------------------------------
# Version handling
# ---------------------------------------------------------------------------

def parse_gs_version(raw):
    """Return (version tuple or None, bare flag).

    GeoServer versions have three parts. "2.28" with no patch part
    is bare, it cannot be graded, because 2.28.5 is vulnerable and
    2.28.6 is fixed and the string does not say which one it is.
    """
    if raw is None:
        return None, False
    match = VER_RE.search(str(raw).strip())
    if not match:
        return None, False
    major, minor = int(match.group(1)), int(match.group(2))
    if match.group(3) is None:
        return None, True
    return (major, minor, int(match.group(3))), False


def parse_lib_version(raw):
    """Parse a two or three part library version, such as GeoTools 34.5."""
    if raw is None:
        return None
    match = VER_RE.search(str(raw).strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def show_version(version):
    return "unknown" if version is None else "%d.%d.%d" % version


def release_line(version):
    major, minor, _patch = version
    if major >= 3:
        return "3"
    if major == 2 and minor >= 28:
        return "2.28"
    if major == 2 and minor == 27:
        return "2.27"
    return "older"


def check_fixed(version, fixed_table, cve):
    """Grade one version against one fix table."""
    if version is None:
        return "UNKNOWN", "no version to grade"
    line = release_line(version)
    if line == "older":
        return ("VULNERABLE_NO_FIX",
                "GeoServer %s is below 2.27 and has no fix on its line for %s, "
                "move to a supported release" % (show_version(version), cve))
    fixed = fixed_table[line]
    if version >= fixed:
        note = ""
        if line == "2.27":
            note = " - 2.27 is end of life, treat 2.27.7 as a temporary bridge only"
        return ("PATCHED",
                "GeoServer %s is at or past the fixed release %s%s"
                % (show_version(version), show_version(fixed), note))
    return ("VULNERABLE",
            "GeoServer %s is below the fixed release %s for %s"
            % (show_version(version), show_version(fixed), cve))


def check_geotools(version):
    if version is None:
        return "UNKNOWN", "no GeoTools version to grade"
    major = version[0]
    if major < 33:
        return ("VULNERABLE_NO_FIX",
                "GeoTools %s is below 33 and has no fix on its line" % show_version(version))
    fixed = FIX_GEOTOOLS.get(major)
    if fixed is None:
        return "PATCHED", "GeoTools %s is past the fixed lines" % show_version(version)
    if version >= fixed:
        return ("PATCHED",
                "GeoTools %s is at or past the fixed release %s"
                % (show_version(version), show_version(fixed)))
    return ("VULNERABLE",
            "GeoTools %s is below the fixed release %s"
            % (show_version(version), show_version(fixed)))


def assess_all(version, extensions=None, geotools=None):
    """Grade every advisory for one version. Returns (overall, rows)."""
    extensions = set(extensions or [])
    rows = []
    overall = "PATCHED"
    for adv in ADVISORIES:
        if adv.extension and adv.extension not in extensions:
            rows.append({
                "cve": adv.cve, "severity": adv.severity, "score": adv.cvss,
                "title": adv.summary, "component": adv.component,
                "verdict": "NOT-EXPOSED",
                "detail": "%s not installed, so %s does not apply"
                          % (adv.component, adv.cve)})
            continue
        verdict, detail = check_fixed(version, adv.fixed, adv.cve)
        rows.append({
            "cve": adv.cve, "severity": adv.severity, "score": adv.cvss,
            "title": adv.summary, "component": adv.component,
            "verdict": verdict, "detail": detail})
        if verdict in ("VULNERABLE", "VULNERABLE_NO_FIX"):
            overall = "VULNERABLE"
        elif verdict == "UNKNOWN" and overall == "PATCHED":
            overall = "UNKNOWN"
    if geotools is not None:
        verdict, detail = check_geotools(geotools)
        rows.append({
            "cve": "CVE-2026-120705", "severity": "High", "score": "8.6",
            "title": "GeoTools gt-metadata component of the WFS GetFeatureById XML injection",
            "component": "GeoTools gt-metadata",
            "verdict": verdict, "detail": detail})
        if verdict in ("VULNERABLE", "VULNERABLE_NO_FIX"):
            overall = "VULNERABLE"
        elif verdict == "UNKNOWN" and overall == "PATCHED":
            overall = "UNKNOWN"
    if version is None:
        overall = "UNKNOWN"
    return overall, rows


# ---------------------------------------------------------------------------
# Live probe: two plain GETs only
# ---------------------------------------------------------------------------

def _get(url):
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "geoserver-rce-triage/1.0 (detection-only)")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(65536)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(65536)
        except Exception:
            body = b""
        return exc.code, body
    except Exception as exc:
        return None, ("error: %s" % exc).encode()


def probe_live(base):
    """Confirm a live GeoServer with read-only GETs.

    GeoServer does not disclose its version without admin auth, so
    this can only confirm presence and WFS exposure, never a clean
    verdict. Returns (verdict, detail, notes).
    """
    base = base.rstrip("/")
    notes = []
    wfs_url = base + "/ows?service=WFS&request=GetCapabilities"
    status, body = _get(wfs_url)
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    wfs_ok = False
    if status == 200 and ("WFS_Capabilities" in text or "Web Feature Service" in text
                          or "GeoServer" in text):
        wfs_ok = True
        notes.append("WFS GetCapabilities answers at %s, GeoServer present, WFS exposed" % wfs_url)
    elif status is not None:
        notes.append("WFS GetCapabilities at %s answered HTTP %s without a GeoServer marker"
                     % (wfs_url, status))
    else:
        notes.append("WFS GetCapabilities at %s did not answer (%s)"
                     % (wfs_url, text.strip()[:120]))
    web_url = base + "/web/"
    status, body = _get(web_url)
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    web_ok = False
    if status == 200 and "geoserver" in text.lower():
        web_ok = True
        notes.append("Admin web UI answers at %s (HTTP %s), keep it off the public internet"
                     % (web_url, status))
    elif status is not None:
        notes.append("Admin web UI at %s answered HTTP %s" % (web_url, status))
    else:
        notes.append("Admin web UI at %s did not answer (%s)"
                     % (web_url, text.strip()[:120]))
    if not wfs_ok and not web_ok:
        return "NOT-EXPOSED", "no GeoServer found at %s" % base, notes
    return ("UNKNOWN",
            "GeoServer found, but the version is not disclosed without authentication, "
            "grade it locally with --version or --local-dir", notes)


# ---------------------------------------------------------------------------
# Local install and data directory
# ---------------------------------------------------------------------------

def walk_files(root, limit=20000):
    root = Path(root)
    if not root.exists():
        return
    skip = {".git", ".svn", "node_modules", "__pycache__"}
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for name in filenames:
            count += 1
            if count > limit:
                return
            yield Path(dirpath) / name


def version_from_install(root):
    jars = [p for p in walk_files(root)
            if p.name.startswith("gs-main-") and p.name.endswith(".jar")]
    if not jars:
        return None, ["no gs-main-*.jar found under %s" % root]
    jars.sort(key=lambda p: str(p))
    match = re.search(r"gs-main-(\d+\.\d+\.\d+)", jars[0].name)
    if not match:
        return None, ["gs-main jar %s carries no parseable version" % jars[0].name]
    version, _bare = parse_gs_version(match.group(1))
    return version, ["version %s read from %s" % (match.group(1), jars[0])]


def extensions_from_install(root):
    found = set()
    for path in walk_files(root):
        if path.suffix != ".jar":
            continue
        if "web-inf" not in [p.lower() for p in path.parts]:
            continue
        name = path.name.lower()
        for gate, prefixes in EXT_JARS.items():
            if any(name.startswith(prefix) for prefix in prefixes):
                found.add(gate)
    return found


def check_remember_me(data_dir):
    """Check whether security/config.xml still holds the default key.

    The key value itself is never printed. Only whether it is still
    the default is reported, because a custom key is a secret.
    """
    config = Path(data_dir) / "security" / "config.xml"
    if not config.is_file():
        return None, ["no security/config.xml under %s" % data_dir]
    try:
        tree = ET.parse(config)
    except ET.ParseError as exc:
        return None, ["security/config.xml does not parse as XML (%s)" % exc]
    values = []
    for elem in tree.getroot().iter():
        tag = elem.tag.split("}")[-1].lower()
        if "rememberme" in tag or "remember-me" in tag:
            if elem.text and elem.text.strip():
                values.append(elem.text.strip())
            for child in elem.iter():
                if child is not elem and child.text and child.text.strip():
                    values.append(child.text.strip())
    if not values:
        return None, ["security/config.xml has no remember-me key stored in it "
                      "(post-fix layout, or a custom configuration)"]
    if any(v == DEFAULT_KEY for v in values):
        return ("DEFAULT-REMEMBERME-KEY",
                ["security/config.xml still stores the default remember-me key, "
                 "any file disclosure of the data directory hands an attacker "
                 "the key for CVE-2026-129245, rotate admin passwords and upgrade"])
    return None, ["security/config.xml stores a custom remember-me key (value not shown), "
                  "rotate admin passwords if the data directory was ever exposed"]


def hunt_queries(data_dir):
    data_dir = Path(data_dir)
    hits = []
    checked = 0
    dirs = [data_dir / "wfs" / "query"]
    workspaces = data_dir / "workspaces"
    if workspaces.is_dir():
        for ws in workspaces.iterdir():
            if ws.is_dir():
                dirs.append(ws / "wfs" / "query")
    for qdir in dirs:
        if not qdir.is_dir():
            continue
        for path in sorted(qdir.rglob("*.xml")):
            if not path.is_file():
                continue
            checked += 1
            try:
                content = path.read_text(errors="replace")
            except OSError:
                continue
            low = content.lower()
            reasons = []
            if "xi:include" in low:
                reasons.append("contains xi:include")
            if "file:///" in low:
                reasons.append("contains file:/// reference")
            if "users.xml" in low or "config.xml" in low:
                reasons.append("references users.xml or config.xml")
            if POC_NAME.search(path.stem):
                reasons.append("name matches the public PoC naming pattern gssec + 24 hex chars")
            if reasons:
                hits.append({"file": str(path), "reason": "; ".join(reasons)})
    note = "checked %d stored quer%s under %s" % (checked, "y" if checked == 1 else "ies", data_dir)
    return hits, [note]


def hunt_jdbc(data_dir):
    data_dir = Path(data_dir)
    hits = []
    checked = 0
    for sub in ("security/usergroup", "security/role"):
        base = data_dir / sub
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.xml")):
            if not path.is_file():
                continue
            checked += 1
            try:
                content = path.read_text(errors="replace")
            except OSError:
                continue
            low = content.lower()
            reasons = []
            if "hsqldb" in low:
                reasons.append("references HSQLDB")
            if "sqlite" in low:
                reasons.append("references SQLite")
            if "enable_load_extension" in low:
                reasons.append("enables SQLite extension loading")
            if "jdbc:" in low:
                reasons.append("configures a JDBC URL")
            if reasons:
                hits.append({"file": str(path), "reason": "; ".join(reasons)})
    note = "checked %d JDBC user/role service config%s under %s" % (
        checked, "s" if checked != 1 else "", data_dir)
    return hits, [note]


def hunt_data_dir(data_dir):
    findings = []
    notes = []
    key, key_notes = check_remember_me(data_dir)
    notes.extend(key_notes)
    if key:
        findings.append({"kind": key,
                         "file": str(Path(data_dir) / "security" / "config.xml"),
                         "reason": "default remember-me key still stored"})
    qhits, qnotes = hunt_queries(data_dir)
    notes.extend(qnotes)
    for hit in qhits:
        findings.append({"kind": "SUSPICIOUS-STORED-QUERY", **hit})
    jhits, jnotes = hunt_jdbc(data_dir)
    notes.extend(jnotes)
    for hit in jhits:
        findings.append({"kind": "SUSPICIOUS-JDBC-SERVICE", **hit})
    return findings, notes


def locate_data_dir(root):
    root = Path(root)
    if (root / "security" / "config.xml").is_file():
        return root
    for path in walk_files(root):
        if path.name == "config.xml" and path.parent.name == "security":
            return path.parent.parent
    return None


def inspect_local(path):
    root = Path(path)
    notes = []
    if not root.exists():
        return None, set(), [], ["local path %s does not exist" % path]
    version, vnotes = version_from_install(root)
    notes.extend(vnotes)
    extensions = extensions_from_install(root)
    if extensions:
        notes.append("extensions detected from WEB-INF/lib: %s" % ", ".join(sorted(extensions)))
    else:
        notes.append("no extension jars detected in WEB-INF/lib "
                     "(extension CVEs grade NOT-EXPOSED unless flagged)")
    data_dir = locate_data_dir(root)
    if data_dir is None:
        notes.append("no GeoServer data directory found under %s" % path)
        return version, extensions, [], notes
    if data_dir != root:
        notes.append("data directory found at %s" % data_dir)
    findings, hnotes = hunt_data_dir(data_dir)
    notes.extend(hnotes)
    return version, extensions, findings, notes


# ---------------------------------------------------------------------------
# Access log hunting
# ---------------------------------------------------------------------------

LOG_PATTERNS = [
    (re.compile(r"service=[^&\s]*(/|%2f)[^&\s]*wfs", re.IGNORECASE),
     "prefixed service name (x/WFS bypass probe, CVE-2026-129243)"),
    (re.compile(r"request=(CreateStoredQuery|DescribeStoredQueries|DropStoredQuery)",
                re.IGNORECASE),
     "stored-query create/describe/drop call"),
    (re.compile(r"GetFeatureById[^\"\s]*(%27|%3C|xi:include|['<])", re.IGNORECASE),
     "GetFeatureById request carrying quote, angle bracket or xi:include (CVE-2026-120705)"),
    (re.compile(re.escape(POC_AGENT)),
     "public PoC User-Agent GeoServer-RCE-PoC"),
    (re.compile(r"gssec[0-9a-f]{24}", re.IGNORECASE),
     "stored query named gssec + 24 hex chars (public PoC naming)"),
    (re.compile(r"File name too long", re.IGNORECASE),
     "overlong stored-query error response (CVE-2026-129244)"),
    (re.compile(r"\"(PUT|POST)\s+[^\"\s]*/geoserver/rest/(resource|security)", re.IGNORECASE),
     "REST resource/security write after a forged admin session (CVE-2026-129242)"),
]


def _open_log(path):
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def scan_log(path):
    target = Path(path)
    if not target.exists():
        return [], ["access log %s does not exist" % path]
    hits = []
    lines = 0
    try:
        handle = _open_log(target)
    except OSError as exc:
        return [], ["cannot open access log %s (%s)" % (path, exc)]
    with handle:
        for line in handle:
            lines += 1
            stripped = line.strip()
            if not stripped:
                continue
            matched = False
            for pattern, label in LOG_PATTERNS:
                if pattern.search(stripped):
                    hits.append({"line": stripped[:500], "pattern": label})
                    matched = True
                    break
            if matched:
                pass
            elif len(stripped) > 4000 and ("/ows" in stripped or "/wfs" in stripped):
                hits.append({"line": stripped[:500],
                             "pattern": "overlong OWS/WFS request line (>4000 chars, CVE-2026-129244)"})
            if len(hits) >= 100:
                break
    notes = ["scanned %d lines of %s, %d matching line%s"
             % (lines, path, len(hits), "s" if len(hits) != 1 else "")]
    if len(hits) >= 100:
        notes.append("hit cap reached (100), refine the search")
    return hits, notes


# ---------------------------------------------------------------------------
# One entry, for single and fleet runs
# ---------------------------------------------------------------------------

def grade_entry(entry, global_extensions=None):
    result = {"host": entry.get("host") or entry.get("url") or
              entry.get("local_dir") or entry.get("version") or "?"}
    notes = []
    findings = []
    extensions = set(entry.get("extensions") or [])
    if global_extensions:
        extensions |= set(global_extensions)
    version = None
    geotools = None
    if entry.get("geotools_version"):
        geotools = parse_lib_version(entry["geotools_version"])
        if geotools is None:
            notes.append("geotools_version %r is not parseable" % entry["geotools_version"])
    if "version" in entry:
        version, bare = parse_gs_version(entry["version"])
        if version is None:
            notes.append("version %r is not parseable%s"
                         % (entry["version"],
                            " (bare version, patch level unknown)" if bare else ""))
        verdict, rows = assess_all(version, extensions, geotools)
        result["verdict"] = verdict
        result["rows"] = rows
    elif "url" in entry:
        verdict, detail, url_notes = probe_live(entry["url"])
        result["verdict"] = verdict
        result["detail"] = detail
        notes.extend(url_notes)
    elif "local_dir" in entry:
        version, detected, local_findings, local_notes = inspect_local(entry["local_dir"])
        extensions |= detected
        findings.extend(local_findings)
        notes.extend(local_notes)
        verdict, rows = assess_all(version, extensions, geotools)
        result["verdict"] = verdict
        result["rows"] = rows
    else:
        return dict(result, verdict="UNKNOWN",
                    detail="entry has no version, url or local_dir", notes=notes)
    if version is not None:
        result["version"] = show_version(version)
    result["notes"] = notes
    if entry.get("access_log"):
        hits, log_notes = scan_log(entry["access_log"])
        notes.extend(log_notes)
        if hits:
            findings.extend({"kind": "ACCESS-LOG-HIT", **hit} for hit in hits)
            if result.get("verdict") == "PATCHED":
                result["verdict"] = "VULNERABLE"
                notes.append("access log shows exploitation footprints even though the "
                             "version is patched, patching does not undo a break-in")
    if entry.get("ioc_dir"):
        ioc_findings, ioc_notes = hunt_data_dir(entry["ioc_dir"])
        findings.extend(ioc_findings)
        notes.extend(ioc_notes)
    if findings:
        result["findings"] = findings
        if result.get("verdict") == "PATCHED":
            result["verdict"] = "VULNERABLE"
            notes.append("local footprints found even though the version is patched, "
                         "hunt, because the actor was in before the patch existed")
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="Detection-only triage for the GeoServer November 2026 "
                    "security batch (CVE-2026-129245 and eighteen more). "
                    "Never sends payloads or POSTs.")
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--version", metavar="VERSION",
                       help="grade a version string, e.g. 2.28.5")
    group.add_argument("--version-file", metavar="FILE",
                       help="read the version from a file (a version string, or a gs-main-*.jar filename)")
    group.add_argument("--url", metavar="URL",
                       help="GeoServer root URL, e.g. https://host/geoserver (two plain GETs only)")
    group.add_argument("--local-dir", metavar="DIR",
                       help="local GeoServer install and/or data directory")
    group.add_argument("--inventory-json", metavar="FILE",
                       help="grade a fleet from a JSON list of entries")
    group.add_argument("--list", action="store_true",
                       help="print the CVE table and exit")
    parser.add_argument("--geotools-version", metavar="VERSION",
                        help="also grade an embedded GeoTools gt-metadata version")
    parser.add_argument("--access-log", metavar="PATH",
                        help="hunt an access log for the chain footprints")
    parser.add_argument("--ioc-dir", metavar="PATH",
                        help="hunt a GeoServer data directory for planted stored queries, "
                             "the default remember-me key and unexpected JDBC services")
    for flag, help_text in [
        ("--wps", "the WPS extension is installed"),
        ("--wps-download", "the WPS Download extension is installed"),
        ("--geowebcache", "GeoWebCache is installed"),
        ("--geofence", "the GeoFence extension is installed"),
        ("--acl", "the ACL plugin is installed"),
        ("--ogcapi-styles", "the OGC API Styles community module is installed"),
        ("--jwt-headers", "the JWT Headers community module is installed"),
        ("--csw", "the CSW extension is installed"),
        ("--printing", "the printing extension is installed"),
    ]:
        parser.add_argument(flag, action="store_true", help=help_text)
    parser.add_argument("--all-extensions", action="store_true",
                        help="grade every extension CVE as applicable")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    return parser


def extensions_from_args(args):
    extensions = set()
    for gate in ("wps", "wps-download", "geowebcache", "geofence", "acl",
                 "ogcapi-styles", "jwt-headers", "csw", "printing"):
        if getattr(args, gate.replace("-", "_")):
            extensions.add(gate)
    if args.all_extensions:
        extensions |= set(ALL_EXTENSIONS)
    return extensions


def print_human(result):
    print("host: %s" % result.get("host", "?"))
    if "version" in result:
        print("version: %s" % result["version"])
    print("verdict: %s" % result["verdict"])
    if "detail" in result:
        print("detail: %s" % result["detail"])
    for row in result.get("rows", []):
        score = " (CVSS %s)" % row["score"] if row.get("score") else ""
        print("  %s [%s%s] %s - %s"
              % (row["cve"], row["severity"], score, row["verdict"], row["title"]))
        print("      %s" % row["detail"])
    for note in result.get("notes", []):
        print("note: %s" % note)
    for finding in result.get("findings", []):
        print("finding [%s]: %s - %s"
              % (finding.get("kind", "?"), finding.get("file", finding.get("line", "?")),
                 finding.get("reason", finding.get("pattern", ""))))


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    extensions = extensions_from_args(args)
    geotools = None
    if args.geotools_version:
        geotools = parse_lib_version(args.geotools_version)
        if geotools is None:
            print("geotools_version %r is not parseable" % args.geotools_version,
                  file=sys.stderr)
            return 3
    if args.list:
        print("GeoServer November 2026 batch - fixed in 3.0.2 / 2.28.6 / 2.27.7 unless noted")
        for adv in ADVISORIES:
            score = " (CVSS %s)" % adv.cvss if adv.cvss else ""
            fixed = ", ".join("%s %s" % (line, show_version(ver))
                              for line, ver in adv.fixed.items())
            print("  %s [%s%s] %s - %s (fixed: %s)"
                  % (adv.cve, adv.severity, score, adv.component, adv.summary, fixed))
        print("GeoTools gt-metadata (CVE-2026-120705): fixed in 33.7 / 34.6 / 35.2")
        return 0
    results = []
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print("cannot read inventory %s (%s)" % (args.inventory_json, exc), file=sys.stderr)
            return 3
        if not isinstance(entries, list):
            print("inventory %s is not a JSON list" % args.inventory_json, file=sys.stderr)
            return 3
        for entry in entries:
            results.append(grade_entry(entry, extensions))
    else:
        entry = {}
        if args.version:
            entry["version"] = args.version
        elif args.version_file:
            try:
                entry["version"] = Path(args.version_file).read_text().strip()
            except OSError as exc:
                print("cannot read version file %s (%s)" % (args.version_file, exc), file=sys.stderr)
                return 3
        elif args.url:
            entry["url"] = args.url
        elif args.local_dir:
            entry["local_dir"] = args.local_dir
        else:
            parser.print_usage(sys.stderr)
            print("give one of --version, --version-file, --url, --local-dir, "
                  "--inventory-json or --list", file=sys.stderr)
            return 3
        if args.geotools_version:
            entry["geotools_version"] = args.geotools_version
        if args.access_log:
            entry["access_log"] = args.access_log
        if args.ioc_dir:
            entry["ioc_dir"] = args.ioc_dir
        results.append(grade_entry(entry, extensions))
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for result in results:
            print_human(result)
            print()
    verdicts = [r["verdict"] for r in results]
    if "VULNERABLE" in verdicts:
        return 1
    if "UNKNOWN" in verdicts:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
