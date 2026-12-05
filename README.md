# geoserver-rce-triage

Detection-only triage for the GeoServer November 2026 security batch.

On 23 Nov 2026, GeoServer published nineteen advisories for flaws fixed in `3.0.2`, `2.28.6` and `2.27.7`. Five of them chain into unauthenticated remote code execution on a default install. watchTowr reported in-the-wild exploitation on 25 Nov 2026, and CISA added `CVE-2026-120705` and `CVE-2026-129243` to its Known Exploited Vulnerabilities catalog on 27 Nov 2026, due 30 Nov 2026.

This scanner grades your version against the vendor fix table, reads the version from a local install, checks whether a live server answers WFS at all with two plain GETs, and hunts your data directory and access logs for the footprints the researchers published. Nothing here sends a payload, submits a form, or POSTs anything.

## What it checks

The five-step chain, in the order the attack uses it:

- `CVE-2026-129244`, Medium, CVSS 6.9: a WFS stored query with an overlong ID makes the error message print the absolute data directory path. Harmless alone, it tells the attacker where to point the next requests.
- `CVE-2026-129243`, High, CVSS 8.8: sending `service=x/WFS` reaches the WFS service while the security check compares rules against the string `x/WFS`, finds none, and lets anonymous users create and delete stored queries. CISA KEV, exploited in the wild.
- `CVE-2026-120705`, High, CVSS 8.6: stored query text is parsed back into XML with XInclude enabled, so a saved query can pull in `security/config.xml` and `users.xml`. The built-in `GetFeatureById` query has the same injection in a single request. CISA KEV, exploited in the wild.
- `CVE-2026-129245`, Critical, reported CVSS 9.2: GeoServer signs remember-me cookies with the stored password digest and a key that ships with the default value `geoserver`. With the digest and the key from the previous step, an attacker forges an administrator cookie without cracking anything.
- `CVE-2026-129242`, High, reported CVSS 8.6: as administrator, upload an HSQLDB database and register it as a JDBC user service, the driver deserializes a stored Java object when GeoServer reads user properties.

Eye Security independently found a shorter chain through the same file-read step that reaches code execution through SQLite JDBC extension loading (`CVE-2026-120704`, High).

The same releases fix twelve more advisories, graded here too:

- Core: `CVE-2026-129293` stored XSS through a style name (High), `CVE-2026-129240` local file probing through `file:// schemaLocation` (Medium)
- WPS Download: `CVE-2026-120701` unauthenticated SSRF through `gs:DownloadMap` (High)
- WPS: `CVE-2026-120706` unauthenticated SSRF and file read through inline VRT to native GDAL (High, reported CVSS 8.2)
- GeoWebCache: `CVE-2026-120710` arbitrary file write through FileRasterFilter ZIP update (High)
- GeoFence: `CVE-2026-120707` source IP rules bypass through X-Forwarded-For (High)
- ACL plugin: `CVE-2026-120708` source IP rules bypass through X-Forwarded-For (High)
- OGC API Styles community module: `CVE-2026-129294` unauthenticated style management (High)
- JWT Headers community module: `CVE-2026-120703` roles header trusted without validation (High)
- CSW: `CVE-2026-120702` DirectDownload served for layers where it is disabled (Medium)
- Printing: `CVE-2026-120709` unauthenticated SSRF and file read through the printing legend icon URL (Medium)

Two further issues fixed in earlier releases were published the same day, and are graded against their own fix tables:

- `CVE-2025-53607` (High): unauthenticated XXE file read and SSRF through `xsi:schemaLocation` in OWS requests, fixed `3.0.0` / `2.28.4` / `2.27.6`
- `CVE-2024-35233` (High): ImageMosaic remote code execution through REST coverage store file upload, fixed `3.0.0` / `2.28.5` / `2.27.6`

Fixed versions, per the project advisories:

| Release line | Fix |
| --- | --- |
| `3.0.x` | `3.0.2` |
| `2.28.x` | `2.28.6` |
| `2.27.x` | `2.27.7` (end of life, a temporary bridge only) |
| `2.26.x` and earlier | No fix on the line, move to a supported release |

`GeoTools gt-metadata` ships inside the same releases. Check it with `--geotools-version` (fixed `33.7` / `34.6` / `35.2`).

## Usage

```
# grade a version string
python3 geoserver_rce_triage.py --version "2.28.5"
python3 geoserver_rce_triage.py --version "3.0.2"

# grade an embedded GeoTools version too
python3 geoserver_rce_triage.py --version "2.28.6" --geotools-version "34.5"

# a local install: version from gs-main-*.jar, extensions from WEB-INF/lib,
# data directory hunts for planted stored queries, the default
# remember-me key and unexpected JDBC services
python3 geoserver_rce_triage.py --local-dir /opt/geoserver

# a live server: two plain GETs only, WFS GetCapabilities and /web/
python3 geoserver_rce_triage.py --url https://maps.example.com/geoserver

# hunt an access log for the chain footprints
python3 geoserver_rce_triage.py --version "2.28.5" --access-log /var/log/nginx/access.log

# hunt a data directory without grading a version
python3 geoserver_rce_triage.py --ioc-dir /opt/geoserver_data --version "2.28.5"

# a whole fleet at once
python3 geoserver_rce_triage.py --inventory-json fleet.json

# machine output / the fixed-version table
python3 geoserver_rce_triage.py --version "2.28.5" --json
python3 geoserver_rce_triage.py --list
```

`--url` GETs `/ows?service=WFS&request=GetCapabilities` and `/web/` and nothing else. `--access-log` greps for prefixed service names (`service=x/WFS`), stored-query create/describe/drop calls, `GetFeatureById` requests carrying a quote, angle bracket or `xi:include`, the public proof of concept User-Agent and stored-query naming pattern, overlong OWS request lines, and REST resource/security writes. `--local-dir` and `--ioc-dir` read `security/config.xml` for the remember-me key (the value is never printed, only whether it is still the default `geoserver`), walk `wfs/query` and `workspaces/*/wfs/query` for stored queries containing `xi:include`, `file:///` or references to `users.xml` / `config.xml`, and check `security/usergroup` and `security/role` configs for unexpected JDBC services (`HSQLDB`, `SQLite`, `enable_load_extension`).

Exit codes: `0` patched / no hits, `1` vulnerable or hits found, `2` unknown, `3` usage error.

## Traps

- The August-patch trap. `3.0.1`, `2.28.5` and `2.27.6` fixed the August zero-day but are inside the vulnerable range for the November batch. Patching in August does not cover you.
- The split-fix trap. `CVE-2025-53607` and `CVE-2024-35233` were fixed earlier, so a `3.0.0` or `2.28.5` box grades `PATCHED` for those two while staying `VULNERABLE` to the November batch. Each CVE is graded against its own table, and the overall verdict is the worst of them.
- The `2.27` end-of-life trap. `2.27.7` closes the holes, but the series is end of life. Use it as a bridge to a supported series, not a destination.
- The below-`2.27` trap. `2.26.x` and earlier have no fix on their line at all. A version number there grades `VULNERABLE_NO_FIX`, not merely old.
- The bare-version trap. GeoServer versions are three numbers. `2.28` with no patch number grades `UNKNOWN`, because `2.28.5` is vulnerable and `2.28.6` is fixed and the string does not say which it is.
- The version-hiding trap. GeoServer does not disclose its version without authentication. The About page and `/rest/about/version.json` both need admin credentials. `--url` can only confirm a GeoServer is there and WFS answers, it never calls a version clean. Grade the version locally with `--version` or `--local-dir`.
- The extension trap. The `WPS`, `GeoWebCache`, `CSW`, printing, `GeoFence`, `ACL`, `JWT Headers` and `OGC API Styles` entries only apply if the component is installed. `--local-dir` detects them from `WEB-INF/lib` jar names. With `--version` alone they grade `NOT-EXPOSED` unless you pass the matching flag (`--wps`, `--geowebcache`, `--csw`, `--printing`, `--geofence`, `--acl`, `--jwt-headers`, `--ogcapi-styles`, `--wps-download`, or `--all-extensions`). The five-step chain itself needs no extension, it works on a plain install.
- The patch-is-not-enough trap. Patching closes the hole, it does not undo a break-in. watchTowr saw attackers creating stored queries, checking them and deleting them right away. If you find a planted stored query or an unexpected JDBC service, treat the host as compromised: change every GeoServer admin password, delete the unknown queries and services, and rotate whatever the GeoServer process could read. A clean log proves nothing on its own.
- The remember-me trap. The fix takes the key out of the data directory: each node generates a random key at startup, so remember-me cookies stop working after the upgrade unless you set a shared `GEOSERVER_REMEMBERME_KEY` on every cluster node. And changing the key does not help if the same file disclosure also reveals the new one, rotate the admin passwords.
- The CVSS decimal trap. NVD had published no records for these CVEs at the time of writing, so the scores shown here are the project advisory figures as reported (`9.2` for `CVE-2026-129245`, `8.8` for `CVE-2026-129243`, `8.6` for `CVE-2026-120705` and `CVE-2026-129242`, `6.9` for `CVE-2026-129244`, `8.2` for `CVE-2026-120706`). The rest are listed by the project's severity word only. None of that changes any verdict, the fix table is the same either way.

## Tests

```
python3 -m unittest discover -s tests -v
```

Tests cover version parsing (including the bare-version and GeoTools two-number cases), grading on every release line (including the August-patch, split-fix and below-`2.27` traps), extension gating, mock-server `--url` probes, synthetic install and data-directory fixtures (default key, planted stored queries, JDBC services), access-log patterns (including gzipped logs), inventory mode, and CLI exit codes.

## Sources

- GeoServer project, "GeoServer Security Update, November 2026" (23 Nov 2026, primary source for the nineteen advisories, the fixed releases `3.0.2` / `2.28.6` / `2.27.7`, and the chain order)
- `GHSA-hgm3-wq4h-8vvq` (`CVE-2026-129245`), `GHSA-rv5g-g2r9-58rj` (`CVE-2026-129243`), `GHSA-39mw-5chv-jh47` (`CVE-2026-120705`), `GHSA-4v26-c537-jvxc` (`CVE-2026-129244`), `GHSA-9wf2-fcgq-vxhq` (`CVE-2026-129242`), `GHSA-wc3v-48j7-xf57` (`CVE-2026-120704`)
- GeoSolutions Group, "GeoServer security update: the November 2026 advisories, and what to do with them" (24 Nov 2026)
- Jonah Burgess (CryptoCat), Rapid7, reported the chain 2 Aug 2026, published the write-up and proof of concept 23 Nov 2026
- Eye Security, "Unauthenticated remote code execution vulnerability in GeoServer" (24 Nov 2026, primary source for the shorter SQLite chain, `CVE-2026-120704`)
- watchTowr, 25 Nov 2026, first in-the-wild exploitation report against its honeypot network
- The Hacker News, "Hackers Exploit Two GeoServer Flaws as Researchers Warn of Unauthenticated RCE Chains" (25 Nov 2026)
- CISA Known Exploited Vulnerabilities catalog (27 Nov 2026, added `CVE-2026-120705` and `CVE-2026-129243`, due 30 Nov 2026)

## Related work

A public nuclei template exists for one step of the chain only (`CVE-2026-129243`, the `x/WFS` bypass probe, published 25 Nov 2026). It creates a stored query on the target to test it, state-changing probe traffic this tool deliberately never sends.

## Thanks to

Inspired by the public scanner from foxcornlab, rebuilt here from the same public advisories and IOCs. Use this only on systems you own or are authorised to test, and only for detection and triage.

## License

MIT, see `LICENSE`.
