# Profiles

`daemon.toml` accepts a `profile` key with three presets:

| Profile            | No UI | Timeout | Window | Incoming, no rule |
|--------------------|-------|---------|--------|-------------------|
| relaxed            | Deny  | Deny    | 60s    | Reject            |
| balanced (default) | Deny  | Deny    | 30s    | Deny              |
| strict             | Deny  | Deny    | 15s    | Deny              |

No profile permits a connection on its own: a prompt you were shown and did not
answer must not become an allow, and with nobody subscribed to ask an unmatched
remote flow is denied too. The profiles differ in how long a prompt waits, and
in what an incoming connection gets that no rule allows and nobody is asked
about, while [incoming connections](incoming.md) are filtered: a refusal the
other machine sees, or silence. "No UI" and "Timeout" are about outgoing
connections. Setting either to `"Allow"` lets nobody in. How long a program
stays quiet after "Block for now" or an unanswered prompt is a setting of its
own, `[prompts] quiet_secs`, and is the same in every profile. Every profile
therefore needs the starter rules from [First run](first-run.md#first-run)
before enforcement goes on.

A profile is a base, not a lock: any field you set under
`[default_policy]` overrides just that field. The profile, every
`[default_policy]` field and `[prompts] quiet_secs` hot-reload on `SIGHUP`,
so you can retune the policy without dropping a packet.
