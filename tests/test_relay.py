"""Relay tests, with a fake `claude` binary."""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

RELAY = Path(__file__).resolve().parent.parent / "relay" / "claude_relay.py"
TOKEN = "t" * 32
PORT = 18787
FAKE = """#!/usr/bin/env python3
import json, os, sys
sys.stdin.read()
seen = {"args": sys.argv[1:], "env": sorted(os.environ), "files": os.listdir(".")}
print(json.dumps({"structured_output": seen, "usage": {"input_tokens": 1, "output_tokens": 2}}))
"""
BODY = {
    "model": "claude-opus-5-6", "system": "s", "messages": [{"role": "user", "content": "hello"}],
    "output_config": {"format": {"type": "json_schema", "schema": {"type": "object"}}},
}


def call(body, token=TOKEN):
    request = urllib.request.Request(f"http://127.0.0.1:{PORT}/v1/messages", json.dumps(body).encode(), {"x-api-key": token})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, json.load(exc)


class RelayTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        fake = Path(self.tmp.name) / "claude"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        env = {"PATH": os.environ["PATH"], "RELAY_TOKEN": TOKEN, "RELAY_ALLOWED_IPS": "127.0.0.1", "RELAY_BIND": "127.0.0.1",
               "RELAY_PORT": str(PORT), "RELAY_MAX_PER_HOUR": "2", "CLAUDE_BIN": str(fake), "ANTHROPIC_API_KEY": "stray"}
        self.process = subprocess.Popen([sys.executable, str(RELAY)], env=env, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=1)
            except urllib.error.HTTPError as exc:
                exc.close()
                return
            except OSError:
                time.sleep(0.1)
        self.fail("the relay did not start")

    def tearDown(self):
        self.process.kill()
        self.process.wait()
        self.tmp.cleanup()

    def test_claude_runs_without_tools_or_secrets(self):
        status, answer = call(BODY)
        self.assertEqual((status, answer["stop_reason"]), (200, "end_turn"))
        seen = json.loads(answer["content"][0]["text"])
        self.assertEqual(seen["args"][seen["args"].index("--tools") + 1], "")
        self.assertIn("--strict-mcp-config", seen["args"])
        self.assertEqual(seen["files"], [])
        self.assertFalse({"RELAY_TOKEN", "ANTHROPIC_API_KEY"} & set(seen["env"]))

    def test_bad_requests_are_refused(self):
        self.assertEqual(call(BODY, token="wrong")[0], 401)
        self.assertEqual(call({**BODY, "model": "other"})[0], 400)
        self.assertEqual(call({**BODY, "messages": []})[0], 400)

    def test_hourly_limit(self):
        call(BODY)
        call(BODY)
        status, answer = call(BODY)
        self.assertEqual((status, answer["error"]["type"]), (200, "rate_limit_error"))


if __name__ == "__main__":
    unittest.main()
