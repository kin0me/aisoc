## AI SOC: triage and response
Wazuh → webhook → dedup → enrichment (AbuseIPDB, VirusTotal, 24 h of Wazuh history) → Claude → response policy → actions (sub-workflow "AI SOC - Actions") → email report → human approval form when needed.

**Settings:** *Configuration* node. **Hard guardrails:** *Validate action* node of the sub-workflow.

**After import:** pick the "SOC - ..." credentials, and select "AI SOC - Actions" in the 5 *Run action* nodes.
