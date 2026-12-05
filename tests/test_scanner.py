import gzip
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import geoserver_rce_triage as gs


class VersionTests(unittest.TestCase):
    def test_parse_full(self):
        version, bare = gs.parse_gs_version("2.28.5")
        self.assertEqual(version, (2, 28, 5))
        self.assertFalse(bare)

    def test_parse_bare(self):
        version, bare = gs.parse_gs_version("2.28")
        self.assertIsNone(version)
        self.assertTrue(bare)

    def test_parse_bad(self):
        version, bare = gs.parse_gs_version("not-a-version")
        self.assertIsNone(version)
        self.assertFalse(bare)

    def test_parse_geotools_two_part(self):
        self.assertEqual(gs.parse_lib_version("34.5"), (34, 5, 0))

    def test_patched(self):
        verdict, _detail = gs.check_fixed((3, 0, 2), gs.FIX_OCTOBER, "CVE-2026-129245")
        self.assertEqual(verdict, "PATCHED")

    def test_vulnerable_august_patch(self):
        # 2.28.5 fixed the August zero-day, still vulnerable in November.
        verdict, _detail = gs.check_fixed((2, 28, 5), gs.FIX_OCTOBER, "CVE-2026-129245")
        self.assertEqual(verdict, "VULNERABLE")

    def test_below_227_no_fix(self):
        verdict, _detail = gs.check_fixed((2, 26, 2), gs.FIX_OCTOBER, "CVE-2026-129245")
        self.assertEqual(verdict, "VULNERABLE_NO_FIX")

    def test_split_fix(self):
        # CVE-2024-35233 was fixed in 2.28.5, CVE-2026-129245 was not.
        overall, rows = gs.assess_all((2, 28, 5))
        by_cve = {r["cve"]: r["verdict"] for r in rows}
        self.assertEqual(by_cve["CVE-2024-35233"], "PATCHED")
        self.assertEqual(by_cve["CVE-2026-129245"], "VULNERABLE")
        self.assertEqual(overall, "VULNERABLE")

    def test_geotools(self):
        self.assertEqual(gs.check_geotools((34, 5, 0))[0], "VULNERABLE")
        self.assertEqual(gs.check_geotools((34, 6, 0))[0], "PATCHED")

    def test_extension_gating(self):
        _overall, rows = gs.assess_all((2, 28, 5))
        by_cve = {r["cve"]: r["verdict"] for r in rows}
        self.assertEqual(by_cve["CVE-2026-120706"], "NOT-EXPOSED")
        _overall, rows = gs.assess_all((2, 28, 5), extensions={"wps"})
        by_cve = {r["cve"]: r["verdict"] for r in rows}
        self.assertEqual(by_cve["CVE-2026-120706"], "VULNERABLE")

    def test_count(self):
        self.assertEqual(len(gs.ADVISORIES), 19)


class LocalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        lib = self.root / "webapps" / "geoserver" / "WEB-INF" / "lib"
        lib.mkdir(parents=True)
        (lib / "gs-main-2.28.5.jar").touch()
        (lib / "gs-wps-2.28.5.jar").touch()
        data = self.root / "data"
        (data / "security").mkdir(parents=True)
        (data / "security" / "config.xml").write_text(
            "<config><rememberMeService><key>geoserver</key></rememberMeService></config>")
        qdir = data / "wfs" / "query"
        qdir.mkdir(parents=True)
        (qdir / "bad.xml").write_text("<query><xi:include href='users.xml'/></query>")
        ug = data / "security" / "usergroup"
        ug.mkdir(parents=True)
        (ug / "jdbc.xml").write_text("<service>jdbc:hsqldb:file:/tmp/x</service>")

    def tearDown(self):
        self.tmp.cleanup()

    def test_install_version_and_extensions(self):
        version, _notes = gs.version_from_install(self.root)
        self.assertEqual(version, (2, 28, 5))
        self.assertIn("wps", gs.extensions_from_install(self.root))

    def test_data_dir_hunts(self):
        findings, _notes = gs.hunt_data_dir(self.root / "data")
        kinds = [f["kind"] for f in findings]
        self.assertIn("DEFAULT-REMEMBERME-KEY", kinds)
        self.assertIn("SUSPICIOUS-STORED-QUERY", kinds)
        self.assertIn("SUSPICIOUS-JDBC-SERVICE", kinds)

    def test_inspect_local(self):
        version, extensions, findings, _notes = gs.inspect_local(self.root)
        self.assertEqual(version, (2, 28, 5))
        self.assertIn("wps", extensions)
        self.assertTrue(findings)


class LogTests(unittest.TestCase):
    def test_log_patterns(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".log") as f:
            f.write('10.0.0.1 - - [25/Nov/2026] "GET /geoserver/ows?service=x/WFS&request=GetCapabilities HTTP/1.1" 200\n')
            f.write('10.0.0.2 - - [25/Nov/2026] "GET /geoserver/ows?request=CreateStoredQuery HTTP/1.1" 200 "GeoServer-RCE-PoC"\n')
            path = f.name
        try:
            hits, _notes = gs.scan_log(path)
            self.assertEqual(len(hits), 2)
        finally:
            os.unlink(path)

    def test_gz_log(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".log.gz") as f:
            path = f.name
        with gzip.open(path, "wt") as gz:
            gz.write('x "GET /geoserver/ows?service=x/WFS HTTP/1.1"\n')
        try:
            hits, _notes = gs.scan_log(path)
            self.assertEqual(len(hits), 1)
        finally:
            os.unlink(path)


class UrlTests(unittest.TestCase):
    def test_probe_mock(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if "GetCapabilities" in self.path:
                    body = b"<WFS_Capabilities>GeoServer</WFS_Capabilities>"
                else:
                    body = b"<html>GeoServer</html>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = "http://127.0.0.1:%d/geoserver" % server.server_address[1]
            verdict, _detail, notes = gs.probe_live(base)
            self.assertEqual(verdict, "UNKNOWN")
            self.assertTrue(notes)
        finally:
            server.shutdown()
            server.server_close()


class CliTests(unittest.TestCase):
    def test_main_vulnerable_exit_1(self):
        self.assertEqual(gs.main(["--version", "2.28.5"]), 1)

    def test_main_patched_exit_0(self):
        self.assertEqual(gs.main(["--version", "3.0.2"]), 0)

    def test_main_unknown_exit_2(self):
        self.assertEqual(gs.main(["--version", "2.28"]), 2)

    def test_main_list_exit_0(self):
        self.assertEqual(gs.main(["--list"]), 0)

    def test_main_no_args_exit_3(self):
        self.assertEqual(gs.main([]), 3)

    def test_inventory(self):
        entries = [{"host": "a", "version": "2.28.5"}, {"host": "b", "version": "3.0.2"}]
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json") as f:
            json.dump(entries, f)
            path = f.name
        try:
            self.assertEqual(gs.main(["--inventory-json", path]), 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
