# Collector keys

The collector (Neon function `ti`) reads its API keys from its own environment variables, and Neon offers no console
page for entering them. The Collector keys workflow closes that gap: each key is entered once as an environment secret
of `collector-production` on GitHub, and the workflow installs it in the function.

- Workflow: `.github/workflows/collector-keys.yml` (Actions > Collector keys > Run workflow), and daily at 06:41 UTC.
- Script: `.github/scripts/collector_keys.mjs`; offline test `test/keys_test.mjs`.
- Secrets it reads besides the keys: `NEON_API_KEY`, `VERCEL_TOKEN`, `VERCEL_AUTOMATION_BYPASS_SECRET` (all already in
  `collector-production` for the collector auto-deploy).

## What a run does

1. Lists the variable names the function holds (the Neon API never returns values).
2. Plans the change. A key the function lacks is added. A key it already holds is replaced only when the run is started
   with `update_existing` (rotation). Names given in `remove` are deleted (revocation). A secret that is not set changes
   nothing. The scheduled daily run only adds missing keys, so a secret entered without a manual run is installed
   within a day.
3. Checks each value about to be written with one authenticated read at its own service: HackerOne's own-reports list,
   GitHub's rate limit (a token raises the core limit above 60), Global Fishing Watch vessel search, a Radar outage
   query, a ThreatFox query, FIRMS key status and OpenRouter key status. A value the service refuses (HTTP 401 or 403,
   or a body naming the key invalid) is not written and the run fails, naming the key. Any other answer (a timeout, a
   5xx) writes the key and reports it as unverified, so an outage at the service cannot hold a good key back.
4. Waits for the same quiet moment the collector auto-deploy uses: 7 to 12 minutes after a trigger minute (:04, :19,
   :34, :49) with no job lease held, so the function restarts between scheduled runs.
5. Writes all changes in one environment-only deploy. Neon keeps every variable the deploy does not name.
6. Verifies that the new deployment completed, still lists every name it listed before (except removals), lists every
   written name, and no longer lists the removed ones.

The run summary lists what was added, replaced, kept, removed, not given and malformed, with each check's result. No
value is printed: GitHub masks the secrets in logs, and the script writes names only.

## Keys it manages

| GitHub environment secret | Function variable | Used by | Check |
| --- | --- | --- | --- |
| `HACKERONE_API_USERNAME` | same | `osswatch` (Hacktivity) | with its token: `/v1/hackers/me/reports` |
| `HACKERONE_API_TOKEN` | same | `osswatch` | as above |
| `KTI_GITHUB_TOKEN` | `GITHUB_TOKEN` | `osswatch` (OSS-Fuzz project list) | `/rate_limit` core limit above 60 |
| `GFW_API_TOKEN` | same | `gfw` | GFW vessel search |
| `CLOUDFLARE_RADAR_TOKEN` | same | `radar` | Radar outage annotations |
| `ABUSECH_AUTH_KEY` | same | ThreatFox, URLhaus | ThreatFox `get_iocs` |
| `FIRMS_MAP_KEY` | same | `fires` | FIRMS `mapkey_status` |
| `OPENROUTER_API_KEY` | same | triage, translation | OpenRouter `/api/v1/key` |
| `CLOQ_API_KEY` | same | enrichment | none (written as unverified) |
| `TAVILY_API_KEY`, `BRAVE_API_KEY`, `JINA_API_KEY` (optional) | same | agentic reports: extra search and page reading | one search or one page read with the key |

`KTI_GITHUB_TOKEN` carries a different name on GitHub because GitHub refuses secret names that begin with `GITHUB_`.
The workflow never writes or removes `DATABASE_URL`, `TI_BUCKET`, `TI_CODE_SHA256`, `TI_CODE_SHA256_PREV` or
`SEC_USER_AGENT`.

## Creating each key

Never paste a value into a chat, an issue, a commit or a file; it goes from the provider's page straight into the GitHub
secret form.

| Key | Where to create it | Settings | Secret name(s) |
| --- | --- | --- | --- |
| HackerOne | hackerone.com > profile icon > Settings > API Token > Create API Token | Identifier: letters, numbers, hyphens or underscores (for example `kti-collector`); the token is shown once | `HACKERONE_API_USERNAME` (the identifier), `HACKERONE_API_TOKEN` (the token) |
| GitHub | github.com > profile icon > Settings > Developer settings > Personal access tokens > Fine-grained tokens > Generate new token | Repository access: Public repositories (read-only); no permissions; expiry one year | `KTI_GITHUB_TOKEN` |
| Global Fishing Watch | Register at globalfishingwatch.org/our-apis/tokens/signup, then create a token at globalfishingwatch.org/our-apis/tokens | Describe the use as non-commercial research and display on a free public site; accept the terms | `GFW_API_TOKEN` |
| Cloudflare Radar | dash.cloudflare.com > profile icon > My Profile > API Tokens > Create Token > Create Custom Token | Permissions: Account, Radar, Read (nothing else); Account Resources: your account | `CLOUDFLARE_RADAR_TOKEN` |

Each secret: github.com/skilfoy/kti-dashboard > Settings > Environments > `collector-production` > Environment secrets >
Add environment secret, the name exactly as in the table, the value pasted, then Add secret. Then Actions > Collector
keys > Run workflow (branch `main`, boxes unticked).

## Rotating and revoking

- Rotate: update the secret on `collector-production`, run Collector keys with `update_existing` ticked, then revoke the
  old value at its provider.
- Revoke: revoke the value at its provider first, then run Collector keys with `remove` naming the variable (for
  example `CLOUDFLARE_RADAR_TOKEN`) and delete the GitHub secret.
- The GitHub copy may be deleted after a successful install; the function keeps its copy. Add it again to rotate.

## Failure

A failed run changes nothing it has not verified: refused keys are left out, and a deploy that lost a variable fails the
run with the names it lost. Re-running is safe. If a deploy did lose a variable, the incident checklist in
`docs/secrets-and-keys.md` applies, and the lost key is reinstalled by running the workflow with its secret set.
