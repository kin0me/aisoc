#!/usr/bin/env python3
"""Relay between n8n and Claude Code.

Accepts a request in the format of the Anthropic Messages API (POST /v1/messages), runs it
with `claude -p`, and answers in the same format. n8n can switch between the relay and the
real API by changing a URL and a credential.

The data to analyze may come from an attacker, so Claude Code runs without tools, without
customizations, in an empty directory and with a minimal environment.

Environment (see claude-relay.env.example):
  RELAY_TOKEN              token expected in the x-api-key header (required, 32+ characters)
  RELAY_ALLOWED_IPS        client IPs, comma-separated (required)
  CLAUDE_CODE_OAUTH_TOKEN  token created by `claude setup-token`
  RELAY_BIND               listen address (default 0.0.0.0)
  RELAY_PORT               listen port (default 8787)
  RELAY_MAX_PER_HOUR       cap on Claude calls per hour (default 10)
  RELAY_MODELS             allowed models, comma-separated
  CLAUDE_BIN               path to Claude Code (default: claude)
"""
import collections
import hmac
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def env_set(name, default=""):
    return {v.strip() for v in os.environ.get(name, default).split(",") if v.strip()}


TOKEN = os.environ.get("RELAY_TOKEN", "")
ALLOWED_IPS = env_set("RELAY_ALLOWED_IPS")
MAX_PER_HOUR = int(os.environ.get("RELAY_MAX_PER_HOUR", "10"))
MODELS = env_set("RELAY_MODELS", "claude-opus-5-6")
CLAUDE_BIN = os.environ.get("CLAUDE_BIN", "claude")
EFFORTS = {"low", "medium", "high", "xhigh", "max"}
MAX_BODY = 1_000_000
# n8n gives up after 300 s: waiting for the lock plus the analysis must fit in that window.
QUEUE_TIMEOUT = 40
CLAUDE_TIMEOUT = 240

one_at_a_time = threading.Lock()
calls = collections.deque()


def log(message):
    print(message, file=sys.stderr, flush=True)


def error(message, kind="api_error"):
    return {"type": "error", "error": {"type": kind, "message": message}}


def parse_request(body):
    """Extract and validate the only fields that are used. Raises ValueError otherwise."""
    if not isinstance(body, dict):
        raise ValueError("JSON object expected")
    model = body.get("model")
    if model not in MODELS:
        raise ValueError("model not allowed by the relay")
    system = body.get("system")
    if not isinstance(system, str) or not system:
        raise ValueError("system: text expected")
    messages = body.get("messages")
    if (not isinstance(messages, list) or len(messages) != 1 or not isinstance(messages[0], dict)
            or messages[0].get("role") != "user" or not isinstance(messages[0].get("content"), str)):
        raise ValueError("messages: a single user message in plain text expected")
    output = body.get("output_config")
    if not isinstance(output, dict) or not isinstance(output.get("format"), dict):
        raise ValueError("output_config.format expected")
    schema = output["format"].get("schema")
    if output["format"].get("type") != "json_schema" or not isinstance(schema, dict):
        raise ValueError("output_config.format: json_schema expected")
    effort = output.get("effort", "medium")
    if effort not in EFFORTS:
        raise ValueError("invalid effort")
    return model, system, messages[0]["content"], schema, effort


def child_env():
    """Minimal environment: neither the relay token nor a stray API key is passed on."""
    env = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "LANG", "CLAUDE_CODE_OAUTH_TOKEN") if k in os.environ}
    env["DISABLE_AUTOUPDATER"] = "1"
    env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
    return env


def run_claude(model, system, prompt, schema, effort):
    cmd = [
        CLAUDE_BIN, "-p",
        "--output-format", "json",
        "--json-schema", json.dumps(schema, ensure_ascii=False),
        "--model", model,
        "--effort", effort,
        "--system-prompt", system,
        "--tools", "",
        "--strict-mcp-config",
        "--safe-mode",
        "--disable-slash-commands",
        "--no-session-persistence",
        "--max-turns", "5",
    ]
    with tempfile.TemporaryDirectory(prefix="claude-relay-") as cwd:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                cwd=cwd, env=child_env(), start_new_session=True)
        try:
            out, err = proc.communicate(prompt.encode("utf-8"), timeout=CLAUDE_TIMEOUT)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            return error(f"Claude Code did not answer within {CLAUDE_TIMEOUT} s", "timeout_error")
    try:
        result = json.loads(out)
        if not isinstance(result, dict):
            raise ValueError
    except ValueError:
        detail = err.decode("utf-8", "replace").strip()[:300]
        return error(f"Claude Code: unreadable output (exit code {proc.returncode}) {detail}")

    usage = result.get("usage") or {}
    response = {
        "type": "message",
        "role": "assistant",
        "model": next(iter(result.get("modelUsage") or {}), model),
        "stop_reason": "end_turn",
        "content": [],
        "usage": {
            "input_tokens": sum(usage.get(k) or 0 for k in
                                ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")),
            "output_tokens": usage.get("output_tokens") or 0,
        },
    }
    if result.get("stop_reason") == "refusal":
        response["stop_reason"] = "refusal"
        return response
    structured = result.get("structured_output")
    if result.get("is_error") or not isinstance(structured, dict):
        detail = str(result.get("result") or result.get("subtype") or "answer without structured data")
        return error("Claude Code: " + detail[:300])
    response["content"] = [{"type": "text", "text": json.dumps(structured, ensure_ascii=False)}]
    return response


class Handler(BaseHTTPRequestHandler):
    server_version = "claude-relay"
    sys_version = ""
    timeout = 30

    def reply(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)
        self.close_connection = True

    def log_message(self, fmt, *args):
        log(f"{self.client_address[0]} {fmt % args}")

    def allowed(self):
        if self.client_address[0] not in ALLOWED_IPS:
            self.reply(403, error("IP not allowed", "permission_error"))
            return False
        given = self.headers.get("x-api-key", "").encode("utf-8", "replace")
        if not hmac.compare_digest(given, TOKEN.encode("utf-8")):
            self.reply(401, error("invalid token", "authentication_error"))
            return False
        return True

    def do_GET(self):
        if not self.allowed():
            return
        if self.path == "/health":
            self.reply(200, {"status": "ok"})
        else:
            self.reply(404, error("unknown path", "not_found_error"))

    def do_POST(self):
        if not self.allowed():
            return
        if self.path != "/v1/messages":
            self.reply(404, error("unknown path", "not_found_error"))
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 < length <= MAX_BODY:
            self.reply(413, error("request size refused", "request_too_large"))
            return
        try:
            request = parse_request(json.loads(self.rfile.read(length)))
        except ValueError as exc:
            self.reply(400, error(str(exc), "invalid_request_error"))
            return

        if not one_at_a_time.acquire(timeout=QUEUE_TIMEOUT):
            self.reply(503, error("another analysis is running", "overloaded_error"))
            return
        try:
            now = time.time()
            while calls and now - calls[0] > 3600:
                calls.popleft()
            # Failed analyses answer 200 with an "error" field: n8n shows it in the report
            # instead of retrying a call that would use more quota.
            if len(calls) >= MAX_PER_HOUR:
                self.reply(200, error(f"relay limit reached ({MAX_PER_HOUR} calls per hour)", "rate_limit_error"))
                return
            calls.append(now)
            try:
                response = run_claude(*request)
            except OSError as exc:
                response = error(f"Claude Code could not start: {exc.strerror}")
            if "error" in response:
                log("failed: " + response["error"]["message"])
            else:
                log(f"analysis done in {time.time() - now:.0f} s, {response['usage']}")
            self.reply(200, response)
        finally:
            one_at_a_time.release()


def main():
    if len(TOKEN) < 32:
        sys.exit("RELAY_TOKEN is missing or too short (32+ characters)")
    if not ALLOWED_IPS:
        sys.exit("RELAY_ALLOWED_IPS is empty")
    address = (os.environ.get("RELAY_BIND", "0.0.0.0"), int(os.environ.get("RELAY_PORT", "8787")))
    log(f"listening on {address[0]}:{address[1]}, allowed clients: {', '.join(sorted(ALLOWED_IPS))}")
    ThreadingHTTPServer(address, Handler).serve_forever()


if __name__ == "__main__":
    main()
