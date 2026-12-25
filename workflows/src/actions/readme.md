## AI SOC: actions
Runs **one** response action per call: `block_ip`, `unblock_ip`, `quarantine_host`, `release_quarantine`, `host_block_ip`, `disable_user`, `block_domain`, `list_expired`.

Input: `{ action: { type, target, agent_id? }, context }`. Output: `{ type, target, status, detail }`.

The guardrails in *Validate action* apply to every caller. Do not add a public trigger to this workflow.
