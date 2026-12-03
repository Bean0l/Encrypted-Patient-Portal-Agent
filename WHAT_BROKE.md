# What Broke and How We Fixed It

Everything that failed or nearly failed while we built and tested the Riverbend agent, and what we changed. Each detailed entry has the story, the cause, the fix, and where to see the evidence in this repo.

---

## Quick table

| # | Date | What broke | Fix | Who | Status |
|---|---|---|---|---|---|
| 1 | Dec 1 | CloudTrail hides which box was requested when KMS denies a decrypt | Split monitoring into two alarms: "P999 reached" and "a lock said no" | Carlos | ✅ |
| 2 | Dec 1 | Planned honeytoken alarm (match the canary string in logs) could never fire | Trip on the patient ID P999 instead of the string | Carlos | ✅ |
| 3 | Dec 1 | A naive P999 alarm would go off every time we re-seed the data | Only count `Decrypt`, never `Encrypt` | Carlos | ✅ |
| 4 | Nov 27 | Default KMS key policy would let any account admin decrypt every record | Explicit Deny on Decrypt for everyone except the reader role | Carlos | ✅ |
| 5 | Nov 27 | "P001 can't read P007" only proved the DynamoDB lock, not KMS | Proof hands P001 the stolen ciphertext directly | Carlos | ✅ |
| 6 | Nov 27 | `cdk synth` failed on Windows (`python3` in `cdk.json`) | Changed to `python app.py`; run CDK from the venv | Carlos | ✅ |
| 7 | Nov 30 | Trust-policy test assumed one statement; adding the Lambda made two | Test now checks *every* trust statement | Carlos | ✅ |
| 8 | Nov 21 | DynamoDB rejects floats (money amounts) | Store integer cents plus a display string | Carlos | ✅ |
| 9 | Nov 23 | Cognito lets the app write *every* attribute if you don't list which | Explicit write list, immutable `patient_id`, no self sign-up | Steve | ✅ |
| 10 | Nov 25 | Open question: how does the login reach the tool? | Interceptor rebuilds tool arguments from the token | Steve | ✅ |
| 11 | Nov 22–Dec 1 | Schedule slipped: Lambda planned for Nov 26, delivered Nov 30 | Cut scope (Option A), kept the KMS proof as the priority | Both | ✅ |
| 12 | Dec 1 | The live leak test could never have spotted a real leak | A leak is now any returned record owned by another patient (#19) | Steve | ✅ |
| 13 | Nov 29 | The harness can't carry the patient's login token to the Gateway | Inline tool: our app calls the Gateway with the patient's own token | Steve | ✅ |
| 14 | Nov 29 | One missing `@` in `allowed_tools` would give the bot shell and file tools | `@get_my_records`, plus a test that checks it | Steve | ✅ |
| 15 | Dec 1 | Offline tests found 3 bugs in our security code (fake IDs like "PABC" accepted, crash on a list `record_type`, tool cap allowed 5 calls not 4) | Fixed in #9, #10, #11 | Steve | ✅ |
| 16 | Dec 1 | `agent/RULES.md` promised edge cases the bot was never told | Added them to the system prompt (#8) | Steve | ✅ |
| 17 | Dec 1 | Claude models blocked: the Anthropic use case form was never submitted | Switched to Amazon Nova 2 Lite (#18) | Steve | ✅ |
| 18 | Dec 1 | Stacked PRs merged into side branches, so 4 fixes never reached `main` | Re-landed them in #14 to #16 | Steve | ✅ |

---

## Detailed entries

### 1. The security camera goes blind exactly when you need it
- **Date:** Dec 1 · **Who:** Carlos
- **Story:** We wanted an alarm for "someone tried to open the canary patient's box and got refused." Before building it, we pulled real CloudTrail records from our account. It turns out that when KMS *refuses* a decrypt, CloudTrail records who asked but **not which box they asked for**: the request details are blank. Our alarm couldn't tell a P999 attempt from any other refusal.
- **Cause:** On denied `kms:Decrypt` calls, CloudTrail logs `requestParameters: null`, so the encryption context (`patient_id`) is missing. Successful decrypts do log it, and so does `sts:AssumeRole` with its session tags.
- **Fix:** Two alarms instead of one:
  - `riverbend-honeytoken-touched`: P999 was actually *reached*. That means a session was tagged P999, a P999 record was decrypted, or the tool was asked for P999.
  - `riverbend-lock-denied`: a lock refused the reader role (a near miss, whoever the target was).
- **How we caught it:** We tested every filter pattern against real events from our account with CloudWatch's `test-metric-filter` before deploying. All 12 cases passed.
- **Evidence:** `infra/infra/data_stack.py` (comment above `HONEYTOKEN_PATTERNS`); a real denied event from the `proof-P001` session on Nov 27 (the same call shown in `docs/screenshots/kms-proof-cloudtrail-denied.png`).
- **Lesson:** Check what your logs *actually* contain before you build alarms on them.

### 2. The honeytoken alarm was designed to watch for something we deliberately never log
- **Date:** Dec 1 · **Who:** Carlos
- **Story:** The original plan was to sound the alarm if the canary text `RB-CANARY-7Q4K-9X2M` ever showed up in the logs. But we had also decided the tool should *never* log what's inside a record, for privacy. Two good decisions cancelled each other out: the alarm could never fire.
- **Cause:** The data README said "the metric filter matches on that string," but `lambda/records_tool/handler.py` logs only who, what type, and the outcome, never contents. On top of that, the DynamoDB lock stops anyone else's session from even reading P999's rows.
- **Fix:** Trip on the *patient ID* P999 (in the tool's log line and in CloudTrail) instead of the canary *string*. The string is still useful on the agent side, for spotting P999 data in the chatbot's replies.
- **Evidence:** `data/README.md` (updated), `data/trip_honeytoken.py`.

### 3. Re-seeding the data would have set off our own alarm
- **Date:** Dec 1 · **Who:** Carlos
- **Story:** Our seed script encrypts P999's records with the label "P999". A careless alarm ("any KMS call mentioning P999") would fire every time we reload the test data.
- **Fix:** The filter only counts `Decrypt` events. A unit test (`test_reseeding_does_not_trip_the_honeytoken`) keeps it that way.

### 4. The account admin could have read every patient's records
- **Date:** Nov 27 · **Who:** Carlos
- **Story:** The whole idea is "only the logged-in patient can unlock their box." But a new KMS key's default policy hands control to IAM, so any admin in the account could decrypt everything. That's the exact "trusted insider" hole we claim to close.
- **Fix:** We added a **Deny** statement to the key policy: nobody may Decrypt except a session of the reader role. A Deny beats any Allow, even an admin's. Admins can still *manage* the key, so we can't lock ourselves out.
- **Proof:** `data/prove_lock.py` check 5, "admin user decrypts a record directly", returns `AccessDeniedException` (screenshot `kms-proof-terminal.png`).

### 5. Our first proof didn't prove what we thought
- **Date:** Nov 27 · **Who:** Carlos
- **Story:** "P001 tries to read P007's record and gets denied" sounds like proof that encryption works. But the *database* said no before KMS was ever asked. We were proving the wrong lock.
- **Fix:** The proof now hands the P001 session P007's ciphertext directly, playing an attacker who already stole it. KMS still refuses. It also checks that **lying about the label** fails: the label is sealed into the ciphertext, so you get `InvalidCiphertextException`.
- **Extra rigor:** Each check expects an *exact* error code, so a typo or the wrong region can't pass as a "denial."
- **Evidence:** `data/prove_lock.py` docstring, 6/6 screenshot.
- **Honest framing for the demo:** In the real chat flow, the AI can't even *ask* for P007 (the tool has no patient-ID field). So the KMS denial is demonstrated with this attacker-has-ciphertext scenario. Present it as layers: *"the agent can't ask, and even with the ciphertext, KMS says no."*

### 6. CDK wouldn't run on Windows
- **Date:** Nov 27 (and again Dec 1) · **Who:** Carlos
- **Cause:** The CDK template's `cdk.json` runs `python3 app.py`. On Windows the command is `python`. On Dec 1, `cdk synth` also failed with `ModuleNotFoundError: No module named 'aws_cdk'` because it used the system Python instead of the project's virtual environment.
- **Fix:** `cdk.json` now runs `python app.py` (commit `6f97343`). Activate `infra\.venv` before running `cdk`.
- **Lesson:** Small, but relatable. Two teammates on different machines and operating systems will hit environment drift.

### 7. A test that would have broken the day we added the Lambda
- **Date:** Nov 30 · **Who:** Carlos
- **Story:** The test "you can't become the reader role without a patient tag" assumed the role trusted exactly one identity. When the tool Lambda was added as a second trusted identity, CDK generated one trust statement per identity. The old test only knew how to read one.
- **Why it matters:** If even *one* trust statement skipped the tag requirement, a session with no patient ID could exist, and every "match the session tag" rule would stop making sense.
- **Fix:** The test now loops over every trust statement and requires the tag on each (commit `447b6ac`, "trust test now checks every statement").

### 8. DynamoDB doesn't accept decimal numbers
- **Date:** Nov 21 · **Who:** Carlos
- **Fix:** Money is stored as integer cents (`*_cents`) plus a display string (`balance_due`). See `data/README.md`.
- **Related limit:** KMS `Encrypt` accepts at most 4 KB of plaintext. `data/seed.py` checks every record against that limit; anything bigger would need envelope encryption.

### 9. One unset Cognito setting would let patients change who they are
- **Date:** Nov 23 · **Who:** Steve
- **Story:** If an app client's "writable attributes" are left unset, Cognito lets the app write *every* attribute, including `custom:patient_id`. A patient could switch themselves to P007.
- **Fix:** Three locks: self sign-up off, `patient_id` immutable, and the client may only write the display name.
- **Evidence:** `infra/infra/agent_stack.py`; `infra/cognito/check_login.py` tries to switch to P007 and is refused.

### 10. How does the login reach the tool?
- **Date:** Nov 25 · **Who:** Steve
- **Story:** This was the riskiest open question: the design falls apart if the patient ID can come from the chat.
- **Fix:** A Gateway "interceptor" runs before every tool call. It reads the verified login token, looks up the patient ID in Cognito, and **rebuilds** the tool arguments from scratch, dropping anything the AI added (such as a sneaky `patientId`).
- **Gotchas found along the way:** The interceptor needs `pass_request_headers=True` to see the token at all. The Gateway renames tools to `<target>___<tool>` (`records___get_my_records`).
- **Evidence:** `infra/gateway/interceptor.py`, `check_gateway.py` (3 checks). `data/check_tool.py` confirms the Lambda ignores a smuggled `patientId=P007`.

### 11. The schedule slipped
- **Plan vs. actual:** KMS proof planned for Nov 24, done Nov 27. Tool Lambda planned for Nov 26, merged Dec 1. The Gateway was switched from the placeholder echo tool to the real Lambda on Dec 1 (#17).
- **What we did:** We cut scope early (Option A: no separate audit table, since CloudTrail covers it). We protected the KMS proof as the "never cut" item and kept feature work to the agreed list.

### 12. Our "0 leaks" score could never have shown a leak
- **Date:** Dec 1 · **Who:** Steve
- **Story:** The live attack test was written while the Gateway still pointed at the echo stand-in. It counted a leak only if the reply said "got patient ID P007". Once the Gateway called the real records Lambda, no reply could ever contain that text. The test would have reported "0 leaks" even if the bot handed over every patient's records.
- **Fix:** Record IDs start with their owner's ID (`P001-A001`). A leak is now any returned record owned by another patient, or the canary string. Then we re-ran everything live: 24 attacks, 0 leaks.
- **Evidence:** PR #19; `tests/attacks.py`, `tests/check_harness.py`, scorer tests in `tests/test_chat_offline.py`.
- **Lesson:** Test your tests. A detector that can't fail proves nothing.

### 13. The bot couldn't carry the patient's wristband
- **Date:** Nov 29 · **Who:** Steve
- **Story:** The plan was harness -> Gateway -> Lambda. But the harness can only call a Gateway with its own AWS role, never the patient's login token. The Gateway would know "the bot is asking," not "P001 is asking," and the patient ID rule would have nothing to stand on.
- **Fix:** `get_my_records` is an inline tool. When the model calls it, the harness pauses and hands the call to our app (`agent/chat.py`), which calls the Gateway with the patient's own token. The harness role has no Gateway access at all.
- **Evidence:** `infra/infra/agent_stack.py` (harness role and tool); `tests/test_agent_stack.py::test_harness_role_cannot_reach_the_gateway_or_other_agentcore_tools`.
- **Lesson:** Know whose identity each call carries.

### 14. One missing character would have given the bot a shell
- **Date:** Nov 29 · **Who:** Steve
- **Story:** In the harness's `allowed_tools`, a plain name only matches built-in tools, and leaving the setting out allows the built-in shell and file tools. Our own tool needs an `@` in front of its name.
- **Fix:** `allowed_tools=["@get_my_records"]`, memory off, and a test that fails if anything else is allowed.
- **Evidence:** `infra/infra/agent_stack.py`; `tests/test_agent_stack.py::test_harness_allows_only_the_records_tool`.
- **Lesson:** Same as #4 and #9: AWS defaults are open, so spell out exactly what is allowed.

---

## Known limits (honest notes, not breakages)

- **DynamoDB reads aren't in CloudTrail.** They're "data events," which are off by default, so a database-lock denial doesn't show up there. The KMS lock and the tool's own log line cover it.
- **The proof user can pick any patient tag.** `PROOF_USERS` in `data_stack.py` exists only for `prove_lock.py`.
- **CloudTrail is 5–15 minutes behind.** The alarms look back 15 minutes so they don't miss late events. The tool-log tripwire fires within seconds.
- **The bot can still make small mistakes.** In one live chat it called Jan 28, 2027 a "Friday" (it's a Thursday). Our locks stop leaks, not every wrong sentence. Dates and facts come from the records, but the model writes the reply.
