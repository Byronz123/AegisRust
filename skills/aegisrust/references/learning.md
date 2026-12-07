# Learning loop

The model is not retrained. The system learns through a **journal**: an append-only,
SHA-256 hash-chained JSON-lines file (`journal_path` in the config). On start the server
replays it to rebuild memory. Every policy decision, consumed approval token, incident,
evidence item, outcome, lesson and human verdict is one entry.

## What the memory gives you

* **Recall**: `intel_lookup` shows whether an indicator was seen before, in which incidents,
  how often it was confirmed, and whether a human cleared it.
* **Escalation for repeat offenders**: `suggested_ttl_secs` doubles with each confirmed incident,
  up to the policy maximum.
* **Protection from known false positives**: the server refuses to block or quarantine an
  indicator a human marked as false positive.
* **Lessons**: `intel_recent_lessons` returns what earlier sessions learned.
* **Replay safety**: consumed approval tokens are re-loaded after a restart.
* **Trust**: `audit_verify_chain` detects edits or deleted lines; a broken chain stops the server.

## Anti-poisoning design

An attacker's best move against a learning defender is to teach it that the attacker is safe.
So the memory is **asymmetric**:

| Change | Who may make it |
|---|---|
| Record incident, evidence, confirmed outcome, lesson | agent |
| Declare a false positive (lowers trust) | human with an `aegis-approve` token |
| Edit or delete history | nobody (the chain breaks) |

## Writing good lessons

A lesson is an instruction for the next agent, not a diary entry.

Good:
* "UNION SELECT on /item?id from a single IP preceded the pg_sleep query by 2 minutes: block at the first log finding."
* "198.51.100.0/24 nightly 02:00 full-table reads are the backup job (human confirmed); check the time before alerting."

Bad:
* "Be careful with SQL injection."
* "The attacker was blocked." (that is an outcome, not a lesson)

## Operating notes

* Set `journal_path` in production. Without it, memory and the audit trail vanish on restart.
* Keep the journal on durable storage, mode `0600`, owned by the service user.
* Copy the `head` hash from `audit_verify_chain` to an external system now and then: it lets you
  detect truncation of the newest entries, which a hash chain alone cannot.
