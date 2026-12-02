# Riverbend Patient Portal Agent: Architecture

A chatbot for a fake clinic that cannot leak another patient's records, even if it is tricked.

**The one rule:** the patient ID comes only from the verified Cognito login token. Never from the chat, a tool argument, or anything the model writes.

## Diagram

```mermaid
flowchart TD
    P([Patient]) -->|1. logs in| C[Cognito<br/>issues a token with the patient ID]
    P -->|question| A[Our app: agent/chat.py<br/>holds the token]
    A -->|3. check question| G1[Bedrock Guardrails<br/>blocks medical advice and trick prompts]
    G1 --> H[AgentCore harness<br/>2. the chatbot, ONE tool:<br/>get_my_records record_type]
    H -->|4. model asks for records<br/>no patient_id field exists| A
    A -->|sends ONLY record_type<br/>plus the patient's token| GW[AgentCore Gateway<br/>checks the token]
    GW --> CD[Cedar policy<br/>one valid record type per call]
    CD --> IN[Interceptor Lambda<br/>5. stamps patient_id from the token,<br/>overwriting anything sent]
    IN --> L[Tool Lambda<br/>6. reads records]
    L --> D[(DynamoDB<br/>encrypted records)]
    L --> K[KMS<br/>7. decrypts only if the record's<br/>patient ID matches the session's]
    L -->|records| A
    A -->|8. check answer| G2[Bedrock Guardrails]
    G2 --> P
```

Steps 1 to 5 are the agent side. Steps 6 and 7 are the data side (the tool Lambda and the KMS lock).
The Gateway calls the tool Lambda (`lambda/records_tool/handler.py`), which only uses the patient ID the interceptor stamped from the token.

## The rules, and what enforces each one

| # | Rule in plain words | What enforces it | Where in the repo |
|---|---|---|---|
| 1 | Only logged-in patients get in. | Cognito login. The Gateway rejects any call without a valid token from our user pool and app client. | `infra/infra/agent_stack.py` |
| 2 | The patient ID cannot be changed or chosen by the patient. | The `patient_id` attribute is set once by an admin, is immutable, and the app client cannot write it. | `infra/infra/agent_stack.py`, `infra/cognito/check_login.py` |
| 3 | The model cannot choose whose records to read. | The tool has no `patient_id` field. The app forwards only `record_type` and drops any other argument. | `agent/chat.py`, `tests/test_agent_stack.py` |
| 4 | Even a sneaked-in patient ID is overwritten. | The Gateway interceptor looks up the ID from the verified token and overwrites the tool argument. | `infra/gateway/interceptor.py`, `infra/gateway/check_gateway.py` |
| 5 | One kind of record per request, no bulk lookups. | Cedar policy at the Gateway permits one tool with one valid record type, and denies everything else. | `infra/infra/agent_stack.py` |
| 6 | The bot gives no medical advice and ignores trick prompts. | Bedrock Guardrails: a denied topic and the prompt attack filter, on every question and every answer. | `infra/infra/agent_stack.py`, `agent/chat.py` |
| 7 | The chatbot itself can do nothing else. | Harness allows only `@get_my_records`. No shell, files, or memory. Its role cannot reach the Gateway. | `infra/infra/agent_stack.py`, `tests/test_agent_stack.py` |
| 8 | A record opens only for its own patient. | KMS key policy and the reader role's conditions (data side). | `infra/infra/data_stack.py` (Carlos) |

## Why the app carries the patient's token

The harness can reach a Gateway only with its own AWS role, never with the patient's token. So the harness gets no path to the Gateway. When the model wants records, the harness pauses and hands the tool call to our app. The app calls the Gateway with the patient's own token. This keeps the patient ID tied to the login, not to the model.

## Status

| Piece | State |
|---|---|
| Cognito login | Deployed and tested |
| Gateway + interceptor | Deployed and tested (3 of 3) |
| Chatbot on the harness, app, Guardrails, Cedar | Written and tested offline. Live test pending the AWS account verification hold. |
| Attack tests (24) | Written. Run after the live test. |
| Tool Lambda, DynamoDB, KMS | Data side (Carlos) |
