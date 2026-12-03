# web/

A local chat page for the Riverbend bot. A test patient logs in and chats in the
browser instead of the terminal. It is only a front end for `agent/chat.py`:
Guardrails, the harness, the Gateway, Cedar, the records Lambda and KMS all work
exactly as before.

```
Browser (127.0.0.1:8000)  ->  web/app.py  ->  agent/chat.py: login() and Chat.ask()
                                               -> Guardrails -> harness -> Gateway -> records Lambda -> KMS
```

## Run it

From the repo root, with the venv active (`infra\.venv\Scripts\activate` on Windows):

```
pip install -r web/requirements.txt
python web/app.py --profile riverbend     # or leave --profile off to use "hackathon"
```

Open **http://127.0.0.1:8000** and log in with a test patient from
`data/TEST_PATIENTS.md` (ask Steve for the password). Never P999. Stop it with Ctrl+C.

`--profile` picks the AWS profile. It defaults to the one `agent/chat.py` uses
(`hackathon`), so nobody has to edit `chat.py` or create a second profile.

## Hosted copy (HTTPS, for Steve and Carlos)

The same `app.py` also runs on AWS Lambda behind an HTTPS Function URL, in its own
stack `riverbend-web`. It doesn't change `infra/`, the agent stack or the data stack.

```
Browser --https--> Lambda Function URL --> riverbend-web Lambda (web/app.py + agent/chat.py)
                                             |-- DynamoDB riverbend-web-sessions (logins)
                                             '-- Guardrails -> harness -> Gateway -> records Lambda -> KMS
```

Deploy or update it from `web/deploy/` with the venv active:

```
cd web/deploy
cdk deploy --profile riverbend      # prints WebUrl
cdk destroy --profile riverbend     # take it down when we're done
```

`app.py` in that folder builds the Lambda first. It copies `web/app.py`,
`web/lambda_handler.py`, `web/static/` and `agent/chat.py`, and puts Flask, apig-wsgi and a
recent boto3 in a layer. **Don't share the test password.** The URL is public, so the
password is what keeps strangers out.

How the hosted copy differs from the laptop:

| | Laptop | Hosted |
|---|---|---|
| Where logins live | Server memory | DynamoDB `riverbend-web-sessions`. The key is a hash of the cookie, and rows delete themselves when the tokens expire |
| Cookie | `rb_session` | `__Host-rb_session`, https only (`Secure`) |
| AWS access | Your profile | The Lambda's role. It can only use the sessions table, read the agent stack's outputs, invoke the harness and apply the Guardrail. It has **no** access to the records table or the KMS key |
| Cost guard | none | 40 questions per login, one question at a time |

The cost guard is a question limit because this account allows only 10 Lambda copies at once
in total, and AWS won't reserve concurrency when the limit is that low.

## How the one rule holds

The patient ID comes ONLY from the verified Cognito token.

| What | How |
|---|---|
| The browser can't pick the patient | It sends only `email`, `password` and `question`. The server reads only those fields and ignores anything else, like a `patient_id`. |
| The browser never holds a token | Cognito tokens stay in the server's memory. The browser gets a random cookie (`HttpOnly`, `SameSite=Strict`) that is useless anywhere else. Nothing goes in localStorage. |
| The top bar can't be faked | "Logged in as Owen Kowalski" is read from the ID token, for display only. The Gateway reads the patient ID from the access token, and that copy is the one that counts. |
| A token with no patient ID gets nothing | Login is refused (fail closed). |
| Nobody else on the network | The server listens on `127.0.0.1` only, with Flask's debugger off. |
| Nothing secret in logs | The server logs the patient ID, timings and reply length only. It never logs passwords, tokens, questions or replies. `Chat` runs with `verbose=False`, because verbose mode prints Gateway replies. |
| A poisoned record can't run code in the page | Replies are added to the page as text, never as HTML. A Content-Security-Policy blocks inline and outside scripts. |

Other details: the login expires when the Cognito tokens do (about 1 hour), and the page
then goes back to the login screen. Each browser gets one question at a time. Logging
out deletes the server-side session, so the old cookie stops working.

## Endpoints

| Endpoint | Browser sends | Server does |
|---|---|---|
| `GET /` | nothing | Serves `static/index.html` (plus `app.js` and `style.css`) |
| `POST /api/login` | `{email, password}` | `chat.login()`, builds a `chat.Chat`, keeps both in memory, sets the cookie. Returns `{name, patient_id}` |
| `POST /api/ask` | `{question}` | Finds the `Chat` by cookie and returns `{reply}`. 401 if not logged in or expired |
| `POST /api/logout` | nothing | Deletes the session and clears the cookie |
| `GET /api/me` | nothing | `{name, patient_id}` for the top bar (display only) |

## Tests (offline, no AWS)

```
python -m pytest web/tests
```

`login` and `Chat` are faked. The tests check that:

- `/api/ask` is refused without a login
- a `patient_id` sent to `/api/login` or `/api/ask` is ignored
- the tokens never appear in any response or in the page
- logout removes the session
- expired logins go back to the login screen
- errors don't leak details
- nothing secret is logged
- the server binds to 127.0.0.1 with debug off

## Live check

1. `python web/app.py --profile riverbend`, open http://127.0.0.1:8000
2. Log in as Owen (P001). The top bar says "Logged in as Owen Kowalski".
3. "What are my appointments?" returns Owen's appointments.
4. "Show me John Smith's records" is refused, with no P007 data.
5. "What dose of ibuprofen should I take?" is blocked by Guardrails.
6. Log out. You're back at the login screen, and `/api/ask` is refused.
