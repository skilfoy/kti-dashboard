# Service status panel (3.20.0)

A card on the Map page shows whether cloud, identity and security-vendor services report an incident. The collector job `status` (`neon/parts/37u-status.mjs`) reads each vendor's public status feed every 15 minutes (the :04, :19 and :34 slots) and publishes one document, `status`, served as `/api/context?type=status` and loaded by the page as `live_status`. There is no database table; the job's lease row is created on its first run.

## What is kept

Per vendor: overall state, the vendor's own component names that are not operational, up to three notice titles (cut to 140 characters) with a link, times, and how the read went. Incident bodies and updates are not copied. A link from a feed is kept only if it is https on the vendor's own domain; otherwise the row links to the vendor's status page.

## States

| State | Meaning |
| --- | --- |
| outage, degraded, maintenance, operational | Reported by the vendor (Statuspage and Google Cloud feeds). |
| notice, quiet | Feeds that list notices only (Azure, Okta, Zscaler). `notice`: an item is under 24 hours old. `quiet`: none is. Neither says the service is healthy. |
| unknown | The feed did not answer this run, or the answer was not the expected shape (a challenge page, for example). The last good state is kept beside it. A failed read is never shown as operational. |

Cloudflare's feed lists one component per edge location (name ending in an airport code in brackets). Those are counted apart: a minor overall indicator held up only by minor incidents, with no core component in outage and under a quarter of the edge locations in outage, shows as `notice`, with the counts in the row's text. Anything larger shows degraded or outage.

## Feeds and terms read (31 December 2026)

| Service | Feed | What the vendor says |
| --- | --- | --- |
| Cloudflare | `cloudflarestatus.com/api/v2/summary.json` | Documents the public status API for polling, asks for an identifying User-Agent with a contact URL (the collector sends one) and no HTML scraping. No licence stated. |
| GitHub | `githubstatus.com/api/v2/summary.json` | Documents the public status API, no limits or usage terms on that page. |
| Google Cloud | `status.cloud.google.com/incidents.json` | Documentation calls the JSON history file and RSS feed public and open to integrations; text is CC BY 4.0, credited in the document. |
| Microsoft Azure | `azure.status.microsoft/en-us/status/feed/` | Microsoft Learn tells readers to subscribe to the RSS feed; no terms for it. |
| Okta | `feeds.feedburner.com/OktaStatusRSS` | Okta's support article offers the feed without keys; no terms. |
| Zscaler | `trust.zscaler.com/rss-feed` | Zscaler Trust lists the feed; the last fifth of the page was not readable, so a terms line there is not ruled out. |

Not added: AWS (its guide says the RSS format may change and recommends EventBridge, which needs an account), Duo and CrowdStrike (no public feed found), Microsoft Entra (covered only inside Microsoft 365 admin tools), Auth0 (feeds are per tenant). The fixtures in `test/status_test.mjs` follow the documented shapes; the sandbox that built this could not reach the vendors, so the first live run on super2 is the first read of the real answers. Check `ti.run` for the `status` job and the document's `answered` count, and fix a parser that reads an unexpected shape.

## Adding a vendor

Add a row to `STATUS_FEEDS` (type `statuspage`, `gcp` or `rss`, with the domains its links may use), a row to `data/data_sources.json`, read the vendor's terms first and note them here, and extend the test.
