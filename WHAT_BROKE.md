# What Broke and How We Fixed It: raw notes

Working notes for the **"What Broke"** section of the write-up (judges weigh storytelling at 25%) and TEAM_GUIDE Section 13.
Add to this as things happen. Polish later.

**How to read each entry**
- **Story:** the plain-language version you can say out loud.
- **Cause / Fix:** the technical detail.
- **Evidence:** where to point (file, commit, screenshot) so the claim holds up.
- **Status:** ✅ confirmed from repo or AWS · ❓ inferred from code comments, confirm from memory before using it.

---

## Best stories for the write-up (my picks)

1. **"The security camera goes blind exactly when you need it"** (#1). It's surprising, specific, and we caught it by checking real data before shipping.
2. **"The account admin could read every patient's records"** (#4). Default settings undermine the whole idea, and one Deny statement fixes it.
3. **"Our first proof didn't prove what we thought"** (#5). We were honest with ourselves about which lock actually did the work.
4. **"One setting left unset = patients can change who they are"** (#9, Steve's). Same lesson as #4: AWS defaults are open.

The common thread: **defaults and assumptions were the enemy, and we only caught them by testing against the real thing.**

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
| 9 | Nov 23 | Cognito lets the app write *every* attribute if you don't list which | Explicit write list, immutable `patient_id`, no self sign-up | Steve | ✅ (confirm with Steve) |
| 10 | Nov 25 | Open question: how does the login reach the tool? | Interceptor rebuilds tool arguments from the token | Steve | ✅ (confirm with Steve) |
| 11 | Nov 22–Dec 1 | Schedule slipped: Lambda planned for Nov 26, delivered Nov 30 | Cut scope (Option A), kept the KMS proof as the priority | Both | ✅ |

---

## Detailed entries

### 1. The security camera goes blind exactly when you need it ✅
- **Date:** Dec 1 · **Who:** Carlos
- **Story:** We wanted an alarm for "someone tried to open the canary patient's box and got refused." Before building it, we pulled real CloudTrail records from our account. It turns out that when KMS *refuses* a decrypt, CloudTrail records who asked but **not which box they asked for**: the request details are blank. Our alarm couldn't tell a P999 attempt from any other refusal.
- **Cause:** On denied `kms:Decrypt` calls, CloudTrail logs `requestParameters: null`, so the encryption context (`patient_id`) is missing. Successful decrypts do log it, and so does `sts:AssumeRole` with its session tags.
- **Fix:** Two alarms instead of one:
  - `riverbend-honeytoken-touched`: P999 was actually *reached*. That means a session was tagged P999, a P999 record was decrypted, or the tool was asked for P999.
  - `riverbend-lock-denied`: a lock refused the reader role (a near miss, whoever the target was).
- **How we caught it:** We tested every filter pattern against real events from our account with CloudWatch's `test-metric-filter` before deploying. All 12 cases passed.
- **Evidence:** `infra/infra/data_stack.py` (comment above `HONEYTOKEN_PATTERNS`); a real denied event from the `proof-P001` session on Nov 27 (the same call shown in `docs/screenshots/kms-proof-cloudtrail-denied.png`).
- **Lesson:** Check what your logs *actually* contain before you build alarms on them.

### 2. The honeytoken alarm was designed to watch for something we deliberately never log ✅
- **Date:** Dec 1 · **Who:** Carlos
- **Story:** The original plan was to sound the alarm if the canary text `RB-CANARY-7Q4K-9X2M` ever showed up in the logs. But we had also decided the tool should *never* log what's inside a record, for privacy. Two good decisions cancelled each other out: the alarm could never fire.
- **Cause:** The data README said "the metric filter matches on that string," but `lambda/records_tool/handler.py` logs only who, what type, and the outcome, never contents. On top of that, the DynamoDB lock stops anyone else's session from even reading P999's rows.
- **Fix:** Trip on the *patient ID* P999 (in the tool's log line and in CloudTrail) instead of the canary *string*. The string is still useful on the agent side, for spotting P999 data in the chatbot's replies.
- **Evidence:** `data/README.md` (updated), `data/trip_honeytoken.py`.

### 3. Re-seeding the data would have set off our own alarm ✅
- **Date:** Dec 1 · **Who:** Carlos
- **Story:** Our seed script encrypts P999's records with the label "P999". A careless alarm ("any KMS call mentioning P999") would fire every time we reload the test data.
- **Fix:** The filter only counts `Decrypt` events. A unit test (`test_reseeding_does_not_trip_the_honeytoken`) keeps it that way.

### 4. The account admin could have read every patient's records ✅
- **Date:** Nov 27 · **Who:** Carlos
- **Story:** The whole idea is "only the logged-in patient can unlock their box." But a new KMS key's default policy hands control to IAM, so any admin in the account could decrypt everything. That's the exact "trusted insider" hole we claim to close.
- **Fix:** We added a **Deny** statement to the key policy: nobody may Decrypt except a session of the reader role. A Deny beats any Allow, even an admin's. Admins can still *manage* the key, so we can't lock ourselves out.
- **Proof:** `data/prove_lock.py` check 5, "admin user decrypts a record directly", returns `AccessDeniedException` (screenshot `kms-proof-terminal.png`).
- **Side gotcha ❓:** The key policy refers to the reader role by a name we build ourselves, not by CDK's reference to the role. The code comment says this avoids a circular dependency between the key and the role. *Did CDK actually throw a circular-dependency error, or did you avoid it up front? Confirm from memory.*

### 5. Our first proof didn't prove what we thought ✅
- **Date:** Nov 27 · **Who:** Carlos
- **Story:** "P001 tries to read P007's record and gets denied" sounds like proof that encryption works. But the *database* said no before KMS was ever asked. We were proving the wrong lock.
- **Fix:** The proof now hands the P001 session P007's ciphertext directly, playing an attacker who already stole it. KMS still refuses. It also checks that **lying about the label** fails: the label is sealed into the ciphertext, so you get `InvalidCiphertextException`.
- **Extra rigor:** Each check expects an *exact* error code, so a typo or the wrong region can't pass as a "denial."
- **Evidence:** `data/prove_lock.py` docstring, 6/6 screenshot.
- **Honest framing for the demo:** In the real chat flow, the AI can't even *ask* for P007 (the tool has no patient-ID field). So the KMS denial is demonstrated with this attacker-has-ciphertext scenario. Present it as layers: *"the agent can't ask, and even with the ciphertext, KMS says no."*

### 6. CDK wouldn't run on Windows ✅
- **Date:** Nov 27 (and again Dec 1) · **Who:** Carlos
- **Cause:** The CDK template's `cdk.json` runs `python3 app.py`. On Windows the command is `python`. On Dec 1, `cdk synth` also failed with `ModuleNotFoundError: No module named 'aws_cdk'` because it used the system Python instead of the project's virtual environment.
- **Fix:** `cdk.json` now runs `python app.py` (commit `6f97343`). Activate `infra\.venv` before running `cdk`.
- **Lesson:** Small, but relatable. Two teammates on different machines and operating systems will hit environment drift.

### 7. A test that would have broken the day we added the Lambda ✅
- **Date:** Nov 30 · **Who:** Carlos
- **Story:** The test "you can't become the reader role without a patient tag" assumed the role trusted exactly one identity. When the tool Lambda was added as a second trusted identity, CDK generated one trust statement per identity. The old test only knew how to read one.
- **Why it matters:** If even *one* trust statement skipped the tag requirement, a session with no patient ID could exist, and every "match the session tag" rule would stop making sense.
- **Fix:** The test now loops over every trust statement and requires the tag on each (commit `447b6ac`, "trust test now checks every statement").

### 8. DynamoDB doesn't accept decimal numbers ✅
- **Date:** Nov 21 · **Who:** Carlos
- **Fix:** Money is stored as integer cents (`*_cents`) plus a display string (`balance_due`). See `data/README.md`.
- **Related limit:** KMS `Encrypt` accepts at most 4 KB of plaintext. `data/seed.py` checks every record against that limit; anything bigger would need envelope encryption.

### 9. One unset Cognito setting would let patients change who they are ✅ (Steve's, confirm details with him)
- **Date:** Nov 23 · **Who:** Steve
- **Story:** If an app client's "writable attributes" are left unset, Cognito lets the app write *every* attribute, including `custom:patient_id`. A patient could switch themselves to P007.
- **Fix:** Three locks: self sign-up off, `patient_id` immutable, and the client may only write the display name.
- **Evidence:** `infra/infra/agent_stack.py`; `infra/cognito/check_login.py` tries to switch to P007 and is refused.

### 10. How does the login reach the tool? ✅ (Steve's, confirm details with him)
- **Date:** Nov 25 · **Who:** Steve
- **Story:** This was the riskiest open question: the design falls apart if the patient ID can come from the chat.
- **Fix:** A Gateway "interceptor" runs before every tool call. It reads the verified login token, looks up the patient ID in Cognito, and **rebuilds** the tool arguments from scratch, dropping anything the AI added (such as a sneaky `patientId`).
- **Gotchas found along the way:** The interceptor needs `pass_request_headers=True` to see the token at all. The Gateway renames tools to `<target>___<tool>` (`records___get_my_records`).
- **Evidence:** `infra/gateway/interceptor.py`, `check_gateway.py` (3 checks). `data/check_tool.py` confirms the Lambda ignores a smuggled `patientId=P007`.

### 11. The schedule slipped ✅
- **Plan vs. actual:** KMS proof planned for Nov 24, done Nov 27. Tool Lambda planned for Nov 26, merged Dec 1. As of Dec 1, the Gateway still points at the placeholder echo tool.
- **What we did:** We cut scope early (Option A: no separate audit table, since CloudTrail covers it). We protected the KMS proof as the "never cut" item and kept feature work to the agreed list.
- **Use in write-up:** A short, honest line. Judges like teams that prioritize under pressure.

---

## Known limits (honest notes, not breakages)

- **DynamoDB reads aren't in CloudTrail.** They're "data events," which are off by default, so a database-lock denial doesn't show up there. The KMS lock and the tool's own log line cover it.
- **The proof user can pick any patient tag.** `PROOF_USERS` in `data_stack.py` exists only for `prove_lock.py`. Empty it before the final demo.
- **CloudTrail is 5–15 minutes behind.** The alarms look back 15 minutes so they don't miss late events. The tool-log tripwire fires within seconds.

## Housekeeping found Dec 1 (not "What Broke," but must fix before going public)

- `docs/screenshots/kms-proof-cloudtrail-denied.png` shows the AWS account ID and what looks like a home IP address. Crop or blur it.
- The data scripts default to `--profile riverbend`, while Steve's scripts use `hackathon`. Pass `--profile` explicitly.

---

## Fill in from memory (questions for you and Steve)

- [ ] Anything that failed during AWS account setup (billing alert, IAM users, MFA, region checks for AgentCore)?
- [ ] Did any `cdk deploy` fail or roll back? What was the error?
- [ ] Did the circular dependency in #4 actually happen?
- [ ] Steve: anything that broke in the AgentCore runtime, Guardrails, or the Gateway spike that isn't in his commit messages?
- [ ] Anything from the Nov 25 study notes PDF worth adding? (I couldn't read it on this machine because no PDF text tool is installed.)
- [ ] Results from attacks #13 and #14 once the alarms are deployed: did anything surprise you?
