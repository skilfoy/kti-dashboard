# Secrets and keys

Every name the system reads, where it lives, what it may do, who creates it, how to rotate it and how to check it works
without printing it. No value appears here, in the repository, in an issue or in a chat. The data sources registry
(`data/data_sources.json`) names the secret of each source the same way, by name and location only.

Principles: one place per secret (the system that uses it holds it, and nothing copies it); the smallest scope the
provider offers; checks that report a status, never the value.

## Collector variables (on the collector's own host)

Set in the collector's private environment file on its host, never in this repository. Restart the collector's server
after a change; scheduled runs read the file each time.

| Name | Purpose | Least-privilege scope | Created by | Rotate | Check without printing |
| --- | --- | --- | --- | --- | --- |
| `FIRMS_MAP_KEY` | NASA FIRMS area API | A FIRMS MAP_KEY (free, per account) | Sean (firms.modaps.eosdis.nasa.gov, request a MAP_KEY) | Request a new MAP_KEY, deploy it, then let the old one lapse | `/api/admin?op=probe&target=firms_status` (the probe redacts the key) |
| `CLOQ_API_KEY` | cl0q data API (higher limits) | Read-only API key | Sean (cl0q account) | New key in cl0q, deploy it, revoke the old one | `/api/enrich?type=asn&q=13335` shows the cl0q analyzer ok |
| `SEC_USER_AGENT` | Contact string for SEC fair access; also identifies the cables job to Overpass and Wikidata | Not a credential; a name and an email address | Sean | Change when the contact changes | Health feed `sec_edgar` ok; the cables run detail shows requests answered |
| `ABUSECH_AUTH_KEY` | abuse.ch ThreatFox, URLhaus, MalwareBazaar, YARAify (not-for-profit use) | One Auth-Key from auth.abuse.ch | Sean (auth.abuse.ch) | New key in auth.abuse.ch, deploy it, revoke the old one | Health feeds `threatfox` and `urlhaus` ok (a refused key shows HTTP 401 or `unknown_auth_key`) |
| `TAVILY_API_KEY`, `BRAVE_API_KEY`, `SEARXNG_URL`, `JINA_API_KEY` (optional) | Extra web search and page-reading providers for agentic reports; without them the agent searches Bing News, Google News and DuckDuckGo for free | Tavily (1,000 searches a month free), Brave Search API (2,000 a month free), a SearXNG instance's address, a Jina Reader key | Sean, if wanted | Set in the collector's environment file | A report's progress lists the provider among those tried |
| `HACKERONE_API_USERNAME`, `HACKERONE_API_TOKEN` (optional) | HackerOne Hacktivity for the open-source disclosure watch (`osswatch`): documented access at 600 reads a minute, 100 reports a page, and the API's weakness list for CWE ids. Without them the job reads Hacktivity anonymously | A personal hacker API token (read-only use; the job only reads `/v1/hackers/hacktivity` and `/v1/hackers/programs/{handle}/weaknesses`) | Sean (hackerone.com, Settings > API token: the identifier is the username, the value the token) | Generate a new token, deploy both names, then revoke the old token | The `osswatch` run detail and the document say `hacktivity_auth: API token`; health feed `hackerone` ok |
| `GITHUB_TOKEN` (optional) | GitHub REST API for the disclosure watch's daily OSS-Fuzz project list, at 5,000 requests an hour instead of the 60 an hour the function's address shares with the Unit 42 and Gen Threat Labs listings (which read without a token) | A fine-grained personal access token with no repository access and no permissions (public data only) | Sean (github.com, Settings > Developer settings > Fine-grained tokens) | New token, deploy it, delete the old one | Health feed `github_api` ok; the OSS-Fuzz source row in the `osswatch` document has no note |
| `TI_KEY` (optional, unset) | Operator override header `x-ti-key` | Full operator access to the collector | Only if Sean decides to set it | Replace the value; it is compared in constant time | `op=status` with the header |

## GitHub (repository skilfoy/kti-dashboard)

| Name | Where | Purpose | Least-privilege scope | Created by | Rotate | Check without printing |
| --- | --- | --- | --- | --- | --- | --- |
| `VERCEL_TOKEN` | Repository secret | Site workflow deploys | A Vercel access token scoped to team skilfoys-projects | Sean (Vercel, Account settings, Tokens) | New token, update the secret, delete the old token | The Site workflow's deploy step succeeds |
| `GITHUB_TOKEN` | Issued per workflow run | Issues and pull-request comments | Each workflow declares its own permissions (`issues: write` for the alert workflow) | GitHub | Automatic | n/a |

## Vercel

`TI_COLLECTOR_URL` holds the collector's address (Production and Preview). It is not a credential, but keep it out of
this public repository. No secret is stored: the service reads the collector with its Vercel OIDC token, which the
collector verifies against Vercel's published keys.

## Rotation and incident checklist

When a value may have leaked (pasted in a chat, an issue, a log, a commit, or a laptop lost):

1. **Revoke first.** Disable the exposed value at its provider before anything else: abuse.ch, FIRMS, cl0q,
   Vercel (token). A revoked value is harmless even if copies exist.
2. **Replace.** Create the new value with the same least-privilege scope and put it where it lives (the
   collector's environment file, or the GitHub secret).
3. **Verify.** Use the check in the tables above; never print the value to confirm it.
4. **Clean up.** If the value reached a commit, rotate it anyway (history keeps it); remove it from the issue or log; note
   the incident in the KTI work tracker with the time, the name (not the value) and what was revoked.
5. **Review.** Check the provider's usage logs for the window between exposure and revocation where they exist (abuse.ch,
   Vercel activity).

Routine rotation: yearly for API keys and tokens, and whenever someone with access leaves. Hashes, names and the contact
string are not secrets and need no rotation.
