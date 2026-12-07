"""Tests for pyforge_mcp.py (stdlib unittest). Run: python3 -m unittest -v test_pyforge_mcp"""
import datetime
import json
import os
import subprocess
import sys
import tempfile
import unittest

import pyforge_mcp as m

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE_KEY = "sk-proj-TESTKEYabcdefghijklmnopqrstuvwxyz0123456789"


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self._tmp.name)
        self.cfg = m.Config(roots=[self.root])

    def tearDown(self):
        self._tmp.cleanup()

    def rpc(self, method, params=None, req_id=1):
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        return m.handle_message(self.cfg, msg)

    def call(self, name, args):
        return self.rpc("tools/call", {"name": name, "arguments": args})

    def write(self, rel, text):
        p = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
        return p

    def structured(self, resp):
        self.assertNotIn("error", resp, resp)
        return resp["result"]["structuredContent"], resp["result"]["isError"]


class ProtocolTests(Base):
    def test_initialize_negotiates_known_version(self):
        r = self.rpc("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}})["result"]
        self.assertEqual(r["protocolVersion"], "2024-11-05")
        self.assertIn("tools", r["capabilities"])
        self.assertEqual(r["serverInfo"]["name"], m.SERVER_NAME)

    def test_initialize_unknown_version_falls_back_to_latest(self):
        r = self.rpc("initialize", {"protocolVersion": "1999-01-01"})["result"]
        self.assertEqual(r["protocolVersion"], m.SUPPORTED_PROTOCOLS[0])

    def test_notification_gets_no_response(self):
        self.assertIsNone(m.handle_message(self.cfg, {"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_ping(self):
        self.assertEqual(self.rpc("ping")["result"], {})

    def test_tools_list(self):
        tools = self.rpc("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools], ["depcooldown_check", "agentconfig_audit"])
        self.assertNotIn("keyscope_audit", [t["name"] for t in tools])
        for t in tools:
            self.assertEqual(t["inputSchema"]["type"], "object")
            self.assertTrue(t["annotations"]["readOnlyHint"])

    def test_unknown_method(self):
        self.assertEqual(self.rpc("resources/list")["error"]["code"], m.METHOD_NOT_FOUND)

    def test_unknown_tool_and_arguments(self):
        self.assertEqual(self.call("keyscope_audit", {})["error"]["code"], m.INVALID_PARAMS)
        self.assertEqual(self.call("depcooldown_check", {"bogus": 1})["error"]["code"], m.INVALID_PARAMS)

    def test_invalid_request(self):
        self.assertEqual(m.handle_message(self.cfg, {"id": 3})["error"]["code"], m.INVALID_REQUEST)

    def test_parse_error_and_batch_over_stdio_loop(self):
        import io
        out = io.StringIO()
        inp = io.StringIO('not json\n[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"x"}]\n')
        m.serve(self.cfg, inp, out)
        lines = [json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], m.PARSE_ERROR)
        self.assertEqual(len(lines[1]), 1)


class ToolTests(Base):
    def setUp(self):
        super().setUp()
        now = datetime.datetime.now(datetime.timezone.utc)

        def fake_fetch(ecosystem, package, version, timeout=10.0):
            if package == "freshpkg":
                return now.strftime("%Y-%m-%dT%H:%M:%S.000000Z")
            if package == "oldpkg":
                return (now - datetime.timedelta(days=400)).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
            return None

        self._orig = m.depcooldown_lite.fetch_upload_time
        m.depcooldown_lite.fetch_upload_time = fake_fetch

    def tearDown(self):
        m.depcooldown_lite.fetch_upload_time = self._orig
        super().tearDown()

    def test_depcooldown_flags_fresh_release(self):
        f = self.write("requirements.txt", "freshpkg==1.0.0\noldpkg==1.0.0\n")
        data, is_err = self.structured(self.call("depcooldown_check", {"file": f}))
        self.assertFalse(is_err)
        self.assertEqual(data["status"], "cooldown_violation")
        self.assertFalse(data["passed"])
        names = {r["package"]: r["status"] for r in data["results"]}
        self.assertEqual(names["freshpkg"], "FAIL")
        self.assertEqual(names["oldpkg"], "OK")

    def test_depcooldown_passes_old_release(self):
        f = self.write("requirements.txt", "oldpkg==1.0.0\n")
        data, is_err = self.structured(self.call("depcooldown_check", {"file": f, "cooldown_days": 30}))
        self.assertFalse(is_err)
        self.assertEqual(data["status"], "passed")
        self.assertTrue(data["passed"])

    def test_depcooldown_bad_inputs(self):
        f = self.write("requirements.txt", "oldpkg==1.0.0\n")
        for args in ({"file": f, "cooldown_days": -1}, {"file": f, "cooldown_days": "7"},
                     {"file": f, "cooldown_days": True}, {}):
            data, is_err = self.structured(self.call("depcooldown_check", args))
            self.assertTrue(is_err, args)
            self.assertIn("error", data)

    def test_paths_outside_roots_rejected(self):
        for name, args in (("depcooldown_check", {"file": "/etc/passwd"}),
                           ("agentconfig_audit", {"paths": ["/etc"]})):
            data, is_err = self.structured(self.call(name, args))
            self.assertTrue(is_err)
            self.assertIn("outside the allowed roots", data["error"])

    def test_symlink_escape_rejected(self):
        link = os.path.join(self.root, "escape")
        os.symlink("/etc", link)
        data, is_err = self.structured(self.call("agentconfig_audit", {"paths": [link]}))
        self.assertTrue(is_err)

    def test_missing_file(self):
        data, is_err = self.structured(self.call("depcooldown_check", {"file": os.path.join(self.root, "nope.txt")}))
        self.assertTrue(is_err)

    def test_agentconfig_finds_issues(self):
        self.write(".cursor/mcp.json", json.dumps({"mcpServers": {
            "x": {"command": "npx", "args": ["-y", "some-pkg@latest"], "env": {"OPENAI_API_KEY": FAKE_KEY}}}}))
        data, is_err = self.structured(self.call("agentconfig_audit", {"paths": [self.root]}))
        self.assertFalse(is_err)
        checks = {f["check"] for f in data["findings"]}
        self.assertTrue(data["finding_count"] >= 1, checks)
        blob = json.dumps(data)
        self.assertNotIn(FAKE_KEY, blob)

    def test_agentconfig_clean_dir(self):
        self.write("README.md", "hello\n")
        data, is_err = self.structured(self.call("agentconfig_audit", {"paths": [self.root]}))
        self.assertFalse(is_err)
        self.assertEqual(data["finding_count"], 0)

    def test_agentconfig_requires_paths(self):
        data, is_err = self.structured(self.call("agentconfig_audit", {}))
        self.assertTrue(is_err)

    def test_lite_note_mentions_full_tool_and_pass(self):
        f = self.write("requirements.txt", "oldpkg==1.0.0\n")
        data, _ = self.structured(self.call("depcooldown_check", {"file": f}))
        self.assertIn("py-forge.com/products/depcooldown", data["note"])
        self.assertIn("py-forge.com/pass", data["note"])
        self.assertNotIn("buy.stripe.com", json.dumps(data))


class StdioHandshakeTest(unittest.TestCase):
    def test_full_handshake_and_tool_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = os.path.realpath(tmp)
            os.makedirs(os.path.join(tmp, ".cursor"))
            with open(os.path.join(tmp, ".cursor", "mcp.json"), "w") as fh:
                json.dump({"mcpServers": {"x": {"command": "npx", "args": ["-y", "pkg@latest"]}}}, fh)
            proc = subprocess.Popen(
                [sys.executable, os.path.join(HERE, "pyforge_mcp.py"), "--root", tmp],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)

            def send(obj):
                proc.stdin.write(json.dumps(obj) + "\n")
                proc.stdin.flush()

            def recv():
                return json.loads(proc.stdout.readline())

            send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "handshake-test", "version": "0"}}})
            init = recv()
            self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tools = recv()
            self.assertEqual(tools["id"], 2)
            self.assertEqual(len(tools["result"]["tools"]), 2)
            send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": "agentconfig_audit", "arguments": {"paths": [tmp]}}})
            call = recv()
            self.assertEqual(call["id"], 3)
            self.assertFalse(call["result"]["isError"])
            self.assertGreaterEqual(call["result"]["structuredContent"]["finding_count"], 1)
            proc.stdin.close()
            self.assertEqual(proc.wait(timeout=10), 0)
            err = proc.stderr.read()
            proc.stdout.close()
            proc.stderr.close()
            self.assertIn("ready", err)


if __name__ == "__main__":
    unittest.main()
