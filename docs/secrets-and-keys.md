# Secrets and keys

Every name the system reads, where it lives, what it may do, who creates it, how to rotate it and how to check it works
without printing it. No value appears here, in the repository, in an issue or in a chat. The data sources registry
(`data/data_sources.json`) names the secret of each source the same way, by name and location only.

Principles: one place per secret (the system that uses it holds it, and nothing copies it); the smallest scope the
provider offers; checks that report a status, never the value. The collector's API keys are the one
exception: Neon has no page for entering a function's variables, so each key is entered once as an environment secret
of `collector-production` on GitHub and copied into the function by the Collector keys workflow (below). Both stores
are readable only by Sean and by jobs on `main`; deleting the GitHub copy after a successful install is allowed and
leaves the function's copy in place (add the secret again to rotate).

## Neon function variables (function `ti`, project square-breeze-55687399, branch br-summer-scene-b8t048y2)

Set with an environment-only deploy (`deploy_function`, `environment` as a JSON map; Neon merges it into the existing
variables, so name only what changes). `get_function` lists the names, never the values. The API keys marked
"Collector keys" below are installed, rotated and removed by the Collector keys workflow from GitHub, which checks each
value against its own service before writing it and lands the write between scheduled runs.

| Name | Purpose | Least-privilege scope | Created by | Rotate | Check without printing |
| --- | --- | --- | --- | --- | --- |
| `DATABASE_URL` | Postgres connection for the collector (role `ti_app`) | Role `ti_app`: DML on schema `ti` only, no DDL | Sean (Neon Console, role and password) | `reset_postgres_role_password` for `ti_app`, then an environment-only deploy with the new URL, between trigger minutes | `/api/admin?op=status` answers with `db_bytes`; a job run is ok |
| `TI_BUCKET` | Bucket name (`ti-docs`) | Not a secret; a name | Sean | n/a | `op=status` |
| `TI_CODE_SHA256` | Pin: the only collector bundle the loader runs | Not a secret; a hash | The deploy (by hand or the auto-deploy workflow) | Changes with every deploy | `op=status` version; `x-ti-bundle` header |
| `TI_CODE_SHA256_PREV` | Pin of the previous bundle, for the loader's fallback | Not a secret; a hash | The deploy | Changes with every deploy | `code/by-sha/<hash>.mjs` exists |
| `FIRMS_MAP_KEY` | NASA FIRMS area API | A FIRMS MAP_KEY (free, per account) | Sean (firms.modaps.eosdis.nasa.gov, request a MAP_KEY) | Request a new MAP_KEY, deploy it, then let the old one lapse | `/api/admin?op=probe&target=firms_status` (the probe redacts the key) |
| `CLOQ_API_KEY` | cl0q data API (higher limits) | Read-only API key | Sean (cl0q account) | New key in cl0q, deploy it, revoke the old one | `/api/enrich?type=asn&q=13335` shows the cl0q analyzer ok |
| `SEC_USER_AGENT` | Contact string for SEC fair access; also identifies the cables job to Overpass and Wikidata | Not a credential; a name and an email address | Sean | Change when the contact changes | Health feed `sec_edgar` ok; the cables run detail shows requests answered |
| `ABUSECH_AUTH_KEY` | abuse.ch ThreatFox, URLhaus, MalwareBazaar, YARAify (not-for-profit use) | One Auth-Key from auth.abuse.ch | Sean (auth.abuse.ch) | New key in auth.abuse.ch, deploy it, revoke the old one | Health feeds `threatfox` and `urlhaus` ok (a refused key shows HTTP 401 or `unknown_auth_key`) |
| `TAVILY_API_KEY`, `BRAVE_API_KEY`, `SEARXNG_URL`, `JINA_API_KEY` (optional) | Extra web search and page-reading providers for agentic reports; without them the agent searches Bing News, Google News and DuckDuckGo for free | Tavily (1,000 searches a month free), Brave Search API (2,000 a month free), a SearXNG instance's address, a Jina Reader key | Sean, if wanted | Set with `neon functions deploy ti --env NAME=value` (the variables merge) | A report's progress lists the provider among those tried |
| `HACKERONE_API_USERNAME`, `HACKERONE_API_TOKEN` (optional) | HackerOne Hacktivity for the open-source disclosure watch (`osswatch`): documented access at 600 reads a minute, 100 reports a page, and the API's weakness list for CWE ids. Without them the job reads Hacktivity anonymously | A personal hacker API token (read-only use; the job only reads `/v1/hackers/hacktivity` and `/v1/hackers/programs/{handle}/weaknesses`) | Sean (hackerone.com, Settings > API token: the identifier is the username, the value the token); Collector keys from the environment secrets of the same names | Generate a new token, update both secrets, run Collector keys with `update_existing`, then revoke the old token | The `osswatch` run detail and the document say `hacktivity_auth: API token`; health feed `hackerone` ok |
| `GITHUB_TOKEN` (optional) | GitHub REST API for the disclosure watch's daily OSS-Fuzz project list, at 5,000 requests an hour instead of the 60 an hour the function's address shares with the Unit 42 and Gen Threat Labs listings (which read without a token) | A fine-grained personal access token with no repository access and no permissions (public data only) | Sean (github.com, Settings > Developer settings > Fine-grained tokens); Collector keys from the environment secret `KTI_GITHUB_TOKEN` (GitHub reserves names beginning `GITHUB_`) | New token, update the secret, run Collector keys with `update_existing`, delete the old one | Health feed `github_api` ok; the OSS-Fuzz source row in the `osswatch` document has no note |
| `CLOUDFLARE_RADAR_TOKEN` | Cloudflare Radar API for the `radar` job: Outage Center annotations, traffic anomalies, BGP hijack and route leak events, attack target locations. Without it the job publishes a "not configured" document and makes no request | A Cloudflare API token with the single permission Account > Radar > Read (no zone, DNS or account-settings access) | Sean (dash.cloudflare.com, My Profile > API Tokens > Create Custom Token); Collector keys from the environment secret of the same name | New token, update the secret, run Collector keys with `update_existing`, then delete the old token in Cloudflare | Collector keys reports the check `valid`; health feed `cloudflare_radar` ok; the `radar` document says `configured: true` |
| `GFW_API_TOKEN` | Global Fishing Watch API v3 for the `gfw` job: AIS vessel presence, SAR detections, AIS gap and loitering events at the chokepoints and in the theaters' seas. Non-commercial use only (CC BY-NC 4.0); the token must never reach a web page | The API access token GFW issues per registered user (read-only by design; 50,000 requests a day) | Sean (globalfishingwatch.org/our-apis/tokens, after registering and accepting the terms); Collector keys from the environment secret of the same name | New token on the GFW tokens page, update the secret, run Collector keys with `update_existing`, then delete the old token there | Collector keys reports the check `valid`; health feed `gfw` ok; the `gfw` document says `configured: true` |
| `TI_KEY` (optional, unset) | Operator override header `x-ti-key` | Full operator access to the collector | Only if Sean decides to set it | Replace the value; it is compared in constant time | `op=status` with the header |
| `AWS_ENDPOINT_URL_S3`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` | Branch object storage | Injected by Neon for the branch | Neon (managed) | Rotate the branch's storage credential in the Neon Console | Any job publishing a document |

## GitHub (repository skilfoy/kti-dashboard)

| Name | Where | Purpose | Least-privilege scope | Created by | Rotate | Check without printing |
| --- | --- | --- | --- | --- | --- | --- |
| `VERCEL_TOKEN` | Repository secret | Site workflow deploys; the auto-deploy finds the commit's deployment | A Vercel access token scoped to team skilfoys-projects | Sean (Vercel, Account settings, Tokens) | New token, update the secret, delete the old token | The Site workflow's deploy step succeeds |
| `NEON_API_KEY` | Environment secret of `collector-production` (PR #7) | Read function `ti`, environment-only deploys, loader code deploy | A project-scoped key for square-breeze-55687399 (needs an organization admin; a personal key is the fallback) | Sean (Neon Console, API keys) | New key, update the secret, revoke the old key | A `dry_run` of Collector auto-deploy reaches the `old` step |
| `NEON_STORAGE_KEY_ID`, `NEON_STORAGE_SECRET` | Environment secrets of `collector-production` | Read the bundle and `code/by-sha/`, sign the upload URL, restore on rollback | A branch credential with `storage:read` and `storage:write` | Sean (Neon project Settings, Credentials) | Create a new credential, update both secrets, revoke the old credential | A `dry_run` shows OLD confirmed |
| `VERCEL_AUTOMATION_BYPASS_SECRET` | Environment secret of `collector-production` | Reach `/api/admin` on the deployment's `*.vercel.app` URL | Protection Bypass for Automation of project threat-feeds (Hobby supports it) | Sean (Vercel project Settings, Deployment Protection) | Regenerate in Vercel (the old value stops working), update the secret | A `dry_run` shows the `service` step with the code hash |
| `HACKERONE_API_USERNAME`, `HACKERONE_API_TOKEN`, `KTI_GITHUB_TOKEN`, `GFW_API_TOKEN`, `CLOUDFLARE_RADAR_TOKEN` | Environment secrets of `collector-production` | Entry point for the collector's API keys; the Collector keys workflow (`.github/workflows/collector-keys.yml`) copies each into the Neon function (`KTI_GITHUB_TOKEN` as `GITHUB_TOKEN`) | As in the Neon table above | Sean (repository Settings > Environments > collector-production > Add environment secret) | Update the secret, run Collector keys with `update_existing` | The workflow's run summary: added, replaced, kept, and each key's check against its own service |
| `ABUSECH_AUTH_KEY`, `FIRMS_MAP_KEY`, `OPENROUTER_API_KEY`, `CLOQ_API_KEY`, `TAVILY_API_KEY`, `BRAVE_API_KEY`, `JINA_API_KEY` (optional) | Environment secrets of `collector-production` | Rotation of keys installed by hand before 3.15.0, and the optional report-agent providers, through the same workflow | As in the Neon table above | Sean, only when rotating | Update or add the secret, run Collector keys with `update_existing` | As above |
| `GITHUB_TOKEN` | Issued per workflow run | Issues and pull-request comments | Each workflow declares its own permissions (`issues: write` for the alert workflow) | GitHub | Automatic | n/a |

Restrict the `collector-production` environment's deployment branches to `main`, so no other branch can read its secrets.

## Vercel

None. The service reads the collector with its Vercel OIDC token, which the collector verifies against Vercel's
published keys; no shared secret exists on either side.

## Rotation and incident checklist

When a value may have leaked (pasted in a chat, an issue, a log, a commit, or a laptop lost):

1. **Revoke first.** Disable the exposed value at its provider before anything else: abuse.ch, FIRMS, cl0q,
   Neon (API key, storage credential, role password), Vercel (token, bypass secret). A revoked value is harmless even
   if copies exist.
2. **Replace.** Create the new value with the same least-privilege scope and put it where it lives (Neon environment-only
   deploy, between trigger minutes; or the GitHub environment secret). For a key the Collector keys workflow manages,
   update its secret on `collector-production` and run the workflow with `update_existing`; to take a key out of the
   function, run it with `remove` naming the variable.
3. **Verify.** Use the check in the tables above; never print the value to confirm it.
4. **Clean up.** If the value reached a commit, rotate it anyway (history keeps it); remove it from the issue or log; note
   the incident in the KTI work tracker with the time, the name (not the value) and what was revoked.
5. **Review.** Check the provider's usage logs for the window between exposure and revocation where they exist (abuse.ch,
   Neon audit log, Vercel activity).

Routine rotation: yearly for API keys and tokens, and whenever someone with access leaves. Hashes, names and the contact
string are not secrets and need no rotation.
