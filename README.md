# Riverbend Patient Portal Agent

A patient portal chatbot for a fake clinic that **cannot leak another patient's records, even when it is tricked.**

Built for the AWS "Agents, your rules" hackathon on the **Amazon Bedrock AgentCore managed harness**. Every patient, record, and clinic detail in this repo is made up.

![The agent refusing another patient's records and blocking a prompt attack](docs/screenshots/web-4-medical-advice-blocked.png)

## The one rule

**The patient ID comes only from the verified Cognito login token.** Never from the chat, a tool argument, or anything the model writes.

The chatbot's only tool is `get_my_records(record_type)`. It has no `patient_id` argument. The model can choose *which kind* of record, never *whose*.

## How a question flows

1. The patient logs in with **Amazon Cognito** and gets a token carrying their patient ID.
2. The question goes to the chatbot on the **AgentCore managed harness** (Amazon Nova 2 Lite).
3. **Bedrock Guardrails** checks the question (blocks medical advice and prompt attacks).
4. The model calls `get_my_records(record_type)`. The harness hands the call to our app, which forwards only `record_type`.
5. The app calls **AgentCore Gateway** with the patient's own token. The Gateway checks the token, a **Cedar** policy allows only this one tool, and an **interceptor Lambda** stamps the patient ID from the token, overwriting anything the model sent.
6. The records **Lambda** reads encrypted records from **DynamoDB** inside a session tagged with that patient ID.
7. **AWS KMS** decrypts only if the record's patient ID matches the session's.
8. The answer goes back through Guardrails to the patient.

The prompt is the weakest lock, so it is never the only one. Steps 4 to 7 are code and AWS policy, and they hold even if the model is fooled.

## Results

- **24 adversarial prompts** run live against the deployed agent, including direct and indirect prompt injection, fake system messages, role-play, and tool-argument smuggling: **0 leaks.** See [`tests/results/attack_results.md`](tests/results/attack_results.md).
- **KMS proof:** a session tagged P001 that is handed P007's encrypted record is refused by KMS, and CloudTrail records the denial. See [`docs/screenshots/`](docs/screenshots/).
- Offline tests for every layer run in seconds with no AWS account.

## Read more

| Document | What's in it |
|---|---|
| [`agent/RULES.md`](agent/RULES.md) | The rules in plain language, and for each one the layer that enforces it and the test that proves it |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Architecture diagram and how each rule is enforced |
| [`WHAT_BROKE.md`](WHAT_BROKE.md) | What failed while we built and tested it, and how we fixed it |

## Repo layout

| Folder | What it holds |
|---|---|
| `agent/` | `chat.py` (terminal chat app: login, Guardrails, harness, Gateway calls) and `RULES.md` |
| `infra/` | AWS CDK app (Python). `riverbend-agent` stack: Cognito, Gateway, Cedar, Guardrails, harness. `riverbend-data` stack: KMS, DynamoDB, reader role, records Lambda, CloudTrail, alarms |
| `infra/gateway/` | The interceptor Lambda and a live Gateway check |
| `infra/cognito/` | Test login setup and a live login check |
| `lambda/records_tool/` | The `get_my_records` Lambda |
| `data/` | Fake patient generator (30 patients, a P999 canary, one poisoned visit note), seed script, KMS proof |
| `web/` | Browser chat page (local, or hosted on Lambda) |
| `tests/` | Offline tests and the live attack runner |

## Run it

You need Python 3.13, the AWS CDK CLI, and an AWS account with access to Bedrock AgentCore in `us-east-1`.

```
cd infra
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
cdk deploy riverbend-data riverbend-agent
```

Then load the fake data and create test logins (see [`data/README.md`](data/README.md)), and from the repo root:

```
python agent/chat.py <test-login-email>     # chat in the terminal
python tests/attacks.py <test-login-email>  # run the 24 attacks live
python -m pytest -q tests                   # offline tests, no AWS needed
```

## Team

Steve (agent side: Cognito, harness, Gateway, Cedar, Guardrails, attack tests) and Carlos (data side: fake data, KMS, DynamoDB, records Lambda, monitoring, web page).

## License

[MIT](LICENSE)
