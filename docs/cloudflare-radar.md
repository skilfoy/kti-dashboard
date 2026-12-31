# Cloudflare Radar: routing and traffic anomalies

Collector job `radar`, hourly at :34 UTC, running on the local collector on super2. Published as the document `radar`
(`/api/context?type=radar`, dataset `live_radar`) and shown on the Map page in the card "Routing and traffic anomalies,
7 days". It needs `CLOUDFLARE_RADAR_TOKEN` (a free Cloudflare API token with Account > Radar > Read) in the collector's
`.env.local`; without it the job publishes a document with `configured: false` and makes no request.

## What it answers

Where the internet broke or bent in the last week as seen from one of the largest edge networks: disruptions with a
stated cause, traffic that departed from its pattern for a country or a network, routes announced by a network that does
not own the prefix, and the largest route leaks of the week. It sits beside IODA's outage events.

## Reads (Radar API, `https://api.cloudflare.com/client/v4/radar/`)

| Read | Endpoint and parameters |
| --- | --- |
| Outages | `annotations/outages?dateRange=7d&limit=100` |
| Traffic anomalies | `traffic_anomalies?dateRange=7d&limit=100` |
| BGP hijacks | `bgp/hijacks/events?dateRange=7d&minConfidence=8&per_page=100&sortBy=TIME` (the newest 100; a week holds about 250) |
| BGP route leaks | `bgp/leaks/events?dateRange=7d&per_page=50&sortBy=PREFIXES` (the largest 50 of over 1,000) |
| Attack targets | `attacks/layer7/top/locations/target` and `attacks/layer3/...`, `limit=15` |

Events go to `ti.disruption` beside IODA's rows (sources `cf_outage`, `cf_anomaly`, `cf_hijack`, `cf_leak`), keyed by
Radar's own id and start time, so a later run updates an event that ended.

## Terms

Data from the Radar API is CC BY-NC 4.0: attribution to Cloudflare Radar, non-commercial use. The card credits Cloudflare
Radar and links to it. Any commercial use needs Cloudflare's permission (radar@cloudflare.com).

## Reading it

- A hijack event is routing evidence. Radar's confidence says how sure it is that the origin was wrong, not why; many
  events are misconfigurations or route optimisers.
- An unverified anomaly has not been reviewed by Cloudflare; a verified one has.
- The attack target shares describe attacks Cloudflare mitigated for its own customers, a large but not neutral sample.
- A week with no outage row means the Outage Center annotated none in that week.
