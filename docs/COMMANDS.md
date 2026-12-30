# Commands and the local API

## Commands

| Command | What it does |
| --- | --- |
| `heimdalld run --config PATH` | The daemon (what `heimdall.service` starts) |
| `heimdalld scan --config PATH` | Scan once, print findings, exit 1 on any |
| `heimdalld scan-files [--state F] PATH...` | ClamAV scan of files or folders, as the calling user |
| `heimdalld pkgscan queue\|run\|list` | ClamAV over the files of each package pacman installs or upgrades (the hook queues, `heimdall-pkgscan.service` scans; [IMMUNITY.md](IMMUNITY.md)) |
| `heimdalld trust init\|status\|mode\|sign\|forget\|restore\|verify\|watch` | The signed list of the agents' behaviour files |
| `heimdalld contain status\|now\|emergency\|evidence\|release` | Containment |
| `heimdalld immunity hold\|release\|release-if-proven\|add\|confirm\|list\|forget\|check\|inventory\|take-limbo` | Quarantine and immunity |
| `heimdalld immunity rule list\|show\|draft\|test\|approve\|reject` | YARA rules for held samples, owner-approved; checked by a lint and, with `heimdall-yara-check-git`, by YARA-X ([IMMUNITY.md](IMMUNITY.md)) |
| `heimdalld grant status\|approve\|deny\|tier\|revoke\|off` | The one gate for an AI agent asking for more ([GRANTS.md](GRANTS.md)) |
| `heimdalld mesh id\|init\|list\|enroll\|forget` | Alerts shared with your other computers, off by default ([MESH.md](MESH.md)) |
| `heimdalld kernel-check [--all]` | Known holes per installed kernel |
| `heimdalld maintenance on\|off\|status` | Maintenance windows |
| `heimdalld origin IP...` | Where addresses belong (offline) |
| `heimdalld intel-check`, `heimdalld ipdb-check` | Validate downloaded lists before they are used |

Most changes need root (sudo): the keys, the samples and the locks are root's.

## The local API

Loopback only (`api_addr`, default `127.0.0.1:8930`); it refuses to bind anything else. Every endpoint but `/healthz`
answers only root, Heimdall's account, the accounts in `api_users` (default `sarina`) and the members of `api_groups`
(default `wheel`); the caller's account is read from the kernel, so clients send no token.

| Endpoint | Description |
| --- | --- |
| `GET /healthz` | liveness |
| `GET /v1/alerts?n=50` | the most recent alerts, newest first (max 500); each with its plain-words `explain` and, where its detector has them, ATT&CK tags (`attack`, names in `explain.attack`: [ATTACK.md](ATTACK.md)) |
| `GET /v1/audit` | what is open now: package and kernel holes, hardening gaps |
| `GET /v1/quarantine` | what Heimdall holds, with each file's report |
| `POST /v1/quarantine/requests` | asks for the release of a held file; root releases it only if it can prove the file was there before ([CONTRACTS.md](CONTRACTS.md)) |
| `POST /v1/review` | governance: `{"kind","session_id","text"}` → `{"decision":"allow"\|"deny","reasons":[...]}` |
| `GET /v1/incidents` | related alerts grouped into incidents, newest first |
| `POST /v1/requests`, `GET /v1/requests` | an AI agent asks for a hand-off or a higher access tier; only the owner decides (`heimdalld grant`) |
| `POST /v1/rules/drafts`, `GET /v1/rules/drafts` | YARA rule drafts for held samples; tested and approved by root |
