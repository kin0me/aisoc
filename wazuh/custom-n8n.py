#!/usr/bin/env python3
# Wazuh -> n8n integration.
#
# wazuh-integratord calls it through /var/ossec/integrations/custom-n8n (a copy of the
# "slack" launcher shipped with Wazuh), with these arguments:
#   1: JSON file of the alert
#   2: <api_key> from ossec.conf, sent as the X-SOC-Token header
#   3: <hook_url> from ossec.conf, the production URL of the n8n webhook
# The token is never written here: it stays in ossec.conf on the manager.
# Standard library only, because it runs on the Python embedded in Wazuh.

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

LOG_FILE = "/var/ossec/logs/integrations.log"
TIMEOUT = 10


def log(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S") + " custom-n8n: " + msg + "\n"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line)
    except OSError:
        sys.stderr.write(line)


def main(argv):
    if len(argv) < 4:
        log("missing arguments (alert file, api_key, hook_url)")
        return 2
    alert_file, token, hook_url = argv[1], argv[2], argv[3]
    try:
        with open(alert_file) as f:
            alert = json.load(f)
    except (OSError, ValueError) as e:
        log("cannot read the alert: %s" % e)
        return 1

    req = urllib.request.Request(
        hook_url,
        data=json.dumps(alert).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "X-SOC-Token": token},
    )
    # Self-signed certificate in front of n8n: install the CA on the manager, or set
    # N8N_INSECURE_TLS=1 in the environment of wazuh-integratord.
    ctx = None
    if hook_url.startswith("https://") and os.environ.get("N8N_INSECURE_TLS") == "1":
        ctx = ssl._create_unverified_context()

    for attempt in (1, 2, 3):
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
                if 200 <= resp.status < 300:
                    return 0
                log("HTTP %s (attempt %d)" % (resp.status, attempt))
        except urllib.error.HTTPError as e:
            log("HTTP %s (attempt %d): %s" % (e.code, attempt, e.reason))
            if e.code in (401, 403, 404):
                return 1  # wrong token or URL: retrying is pointless
        except (urllib.error.URLError, OSError) as e:
            log("cannot send (attempt %d): %s" % (attempt, e))
        time.sleep(2 * attempt)
    log("giving up on alert %s (rule %s)" % (alert.get("id", "?"), alert.get("rule", {}).get("id", "?")))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
