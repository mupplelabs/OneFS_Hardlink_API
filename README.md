# OneFS Hardlink API

A small HTTP API to create and manage hard links on Isilon/OneFS/PowerScale.  
This repository contains a proof-of-concept (POC) implementation intended to demonstrate programmatic control of hardlinks and to show how REST-style access can be provided for non-REST functions of a PowerScale system.

Status: PROOF OF CONCEPT — not production-ready.

## Why I built this

I built this project to explore and validate an approach for programmatically creating and managing hard links on OneFS clusters, and more generally to demonstrate how a lightweight REST interface can expose non-REST operational functionality of a PowerScale system.

Primary motivations:
- Provide a simple HTTP interface to create, verify and list hardlinks.
- Demonstrate how REST access can be layered over management/operational APIs and CLI-only functionality on PowerScale.
- Validate the authentication and session flow so clients can operate in a mostly stateless manner.
- Surface potential edge-cases (permissions, metadata consistency, and operational workflow) before committing to a production design.

Because this is a POC, the implementation focuses on clarity and experimentability rather than hardening, performance tuning, or production-grade error handling.

## Design goals

- Make non-REST operations (for example, operations normally performed through management CLIs or internal APIs) accessible via simple REST endpoints.
- Keep the service stateless where possible by leveraging OneFS/PowerScale session-based authentication (see Passthru Authentication & Statelessness).
- Provide clear, minimal examples so you can evaluate the approach and extend it for your environment.

## Passthru Authentication & Statelessness

This POC demonstrates a passthru authentication pattern that relies on OneFS's session-based authentication, enabling a mostly stateless API.

Key points:
- The application uses the OneFS session cookie named by `SESSION_COOKIE_NAME` (default `isisessid`) to authenticate requests against the cluster's PAPI (see `app/etc/config.py`).
- Two common modes:
  - Client-managed session: the client logs into OneFS directly, receives the OneFS session cookie/token, and calls this REST API presenting that session. The API forwards the cookie/token to OneFS when making PAPI requests.
  - Passthru/login-as-proxy: the API accepts credentials, logs into OneFS on the client's behalf, and returns the OneFS session cookie so the client can present it on subsequent calls.
- Because the API forwards the OneFS session and does not maintain server-side session state, the service can be horizontally scaled without a server-side session store. The app itself remains essentially stateless beyond ephemeral operation metadata.

Security notes:
- Use HTTPS for client↔API and API↔OneFS communication.
- Treat OneFS session tokens as secrets — do not log or expose them.
- Handle token expiry and renewal in client or API logic.
- Add additional API-side auth (OAuth2, API keys, mTLS) before exposing publicly.

## Features (POC)
- Simple REST endpoints to:
  - Create a hardlink
  - Verify existence / check link counts
- YAML-based configuration validated by Pydantic models
- Demonstrates passthru/session-forwarding authentication to remain stateless
- Example usage via curl and small client snippets

## Important caveats & limitations
- This is a proof-of-concept:
  - No production-grade authentication, rate-limiting, or request validation is implemented.
  - Concurrency, performance and large-scale testing are unaddressed.
  - Assume single-node/process usage; race conditions are possible in distributed scenarios.
- Use on real data only after careful testing and audit in a non-production environment.
- The code assumes you have appropriate OneFS/PowerScale API access and permissions to create hardlinks.

## Requirements
- OneFS/PowerScale cluster with management/API access and an account with required privileges.
- Network connectivity between the API process and the OneFS management endpoint.
- Python 3.12+ (this repository uses Pydantic and pydantic-settings).
- A properly configured YAML config file and any referenced SSH keys.

Note: The repository currently does not include a `requirements.txt` or a Dockerfile. If you want, I can create a `requirements.txt` and a Dockerfile tailored to the project.

## Installation & Running

The project runs directly with Python or via uvicorn. Follow these steps to install and run locally.

1) Clone the repository

```sh
git clone https://github.com/mupplelabs/OneFS_Hardlink_API.git
cd OneFS_Hardlink_API
```

2) Create and activate a virtual environment (recommended)

```sh
python -m venv .venv
source .venv/bin/activate
```

3) Install dependencies

```sh
pip install --upgrade pip
pip install -r requirements.txt
```

Run directly:
- From the repository root (or ensure working directory is appropriate), start the app with:
  ```sh
  python /app/main.py
  ```
  (Adjust the path to `main.py` as needed depending on how you run it in your environment.)

Run with uvicorn:
- If the app exposes an ASGI `app` object in `app/main.py`:
  ```sh
  uvicorn app.main:app --host 0.0.0.0 --port 8000
  ```
  Adjust module path if your entrypoint differs.

Notes:
- The config loader expects a file named `config.yaml` in the process working directory. The repository contains `app/config.yaml`; either run the app from the `app/` directory or place/copy `app/config.yaml` to the working directory as `config.yaml` (or bind-mount it into a container if you containerize later).
- The code prints configuration load errors and exits if `config.yaml` is missing or invalid.

## Configuration (detailed)

Configuration is read from `config.yaml` and optional environment variables. The YAML is validated by the Pydantic models in `app/etc/config.py`. Common settings and constraints:

- `this_app`:
  - `port` (int) — HTTP port (example: `8000`).
  - `privileges` (list) — required OneFS privileges; must match entries in `etc/ONEFS_PRIVS.onefs_privs`.
  - `group` (optional) — optional group name.
  - `pathlist` (optional) — list of allowed paths; each entry must be a string starting with `/ifs`.

- `remote_powerscale`:
  - `hostname` (string) — target cluster hostname or IP.
  - `PAPI_hostname` (optional) — defaults to `hostname` if empty.
  - `papi_port` (int) — port for PAPI (example in repo: `8080`).
  - `ssh`:
    - `user` (string) — SSH username.
    - `port` (int) — SSH port (default `22`).
    - `timeout` (int) — SSH timeout (default `10`).
    - `private_key_path` (optional) — path to SSH private key. If provided, the file must exist or startup fails.
  - `zones` (list) — zones to operate against (e.g., `System`, `S3`).

- Environment variables:
  - `.env` is read by pydantic-settings (Settings.Config.env_file = ".env").
  - `SSH_KEY_PASSPHRASE` → `ssh_key_passphrase` (optional).
  - `SSH_USER_PASSWORD` → `ssh_user_password` (optional).
  - `SESSION_COOKIE_NAME` and `PAPI_VERSION` have defaults in the settings model.

Validation behaviors (common failure modes):
- Missing `config.yaml` — app prints an error and exits.
- Invalid YAML — app prints an error and exits.
- `private_key_path` provided but file missing → validation error and exit.
- `privileges` containing invalid values → validation error and exit.
- `pathlist` entries not starting with `/ifs` → validation error and exit.

## API Usage Examples

These examples assume the API is running on http://localhost:8000 and that you present a OneFS session cookie when appropriate.

1) Create a hardlink
- Endpoint: POST /v1/hardlinks
- Payload:
  ```json
  {
    "source_path": "/ifs/data/original/file.txt",
    "target_path": "/ifs/data/project/hardlink_file.txt"
  }
  ```
- Example curl (forwarding OneFS session cookie):
  ```sh
  curl -X POST http://localhost:8000/v1/hardlinks \
    -H "Content-Type: application/json" \
    -H "Cookie: isisessid=YOUR_ONEFS_SESSION_COOKIE" \
    -d '{"source_path":"/ifs/data/original/file.txt","target_path":"/ifs/data/project/hardlink_file.txt"}'
  ```

2) Check operation status
- Endpoint: GET /v1/hardlinks/{id}
  ```sh
  curl -H "Cookie: isisessid=YOUR_ONEFS_SESSION_COOKIE" http://localhost:8000/v1/hardlinks/op-12345
  ```

3) Verify file link count
- Endpoint: GET /v1/verify?path=/ifs/data/original/file.txt
  ```sh
  curl -H "Cookie: isisessid=YOUR_ONEFS_SESSION_COOKIE" "http://localhost:8000/v1/verify?path=/ifs/data/original/file.txt"
  ```

Client (Python requests) example showing cookie forwarding:
```python
import requests

base = "http://localhost:8000/v1"
cookies = {"isisessid": "YOUR_ONEFS_SESSION_COOKIE"}

payload = {
    "source_path": "/ifs/data/original/file.txt",
    "target_path": "/ifs/data/project/hardlink_file.txt"
}
r = requests.post(f"{base}/hardlinks", json=payload, cookies=cookies)
print(r.json())
```

## Testing
- Integration testing: run against a test OneFS instance or a mocked PAPI.
- Manual verification: after creating a link, verify on the cluster using cluster tools (e.g., `ls -l` and check link counts).

## Security considerations
- Validate all input paths to avoid directory traversal or accidental operations outside desired namespaces.
- Use least-privilege credentials for the OneFS account.
- Treat OneFS session cookies/tokens as secrets; do not log them.
- Use HTTPS between client ↔ API and API ↔ OneFS.

## Contributing
This is a POC; contributions are welcome to:
- Harden error handling and validation
- Add authentication and authorization to the API
- Add concurrency and performance tests
- Expand integration tests with real OneFS testbeds

If you send a PR, please:
- Open an issue describing the change first for larger features
- Add tests where applicable
- Keep changes small and focused

## Contact / Maintainer
mupplelabs — open an issue on this repo.
