# Cloudflare Radar: routing and traffic anomalies

Added in 3.15.0. Collector job `radar` (`neon/parts/37s-radar.mjs`), hourly at :34 UTC. Published as the document
`radar` (`/api/context?type=radar`, dataset `live_radar`) and shown on the Map page in the card "Routing and traffic
anomalies, 7 days". Needs `CLOUDFLARE_RADAR_TOKEN` in the function (installed by the Collector keys workflow,
`docs/collector-keys.md`); without it the job publishes a document with `configured: false` and makes no request, and
the health check leaves the `cloudflare_radar` feed out.

## What it answers

Where the internet broke or bent in the last week as seen from one of the largest edge networks: disruptions with a
stated cause, traffic that departed from its pattern for a country or a network, routes announced by a network that does
not own the prefix, and the largest route leaks of the week. It sits beside IODA's outage events,
which measure reachability from BGP, active probing and a darknet telescope; Radar adds Cloudflare's traffic view, a
cause where the Outage Center has one, and routing events IODA does not report.

## Reads (Radar API, `https://api.cloudflare.com/client/v4/radar/`)

| Read | Endpoint and parameters | Kept |
| --- | --- | --- |
| Outages | `annotations/outages?dateRange=7d&limit=100` | id, start and end, locations, networks, cause, type, scope, description, linked report |
| Traffic anomalies | `traffic_anomalies?dateRange=7d&limit=100` | uuid, start and end, type (LOCATION or AS), status (VERIFIED or UNVERIFIED), location or network and its country |
| BGP hijacks | `bgp/hijacks/events?dateRange=7d&minConfidence=8&per_page=100&sortBy=TIME` | hijacking network, victim networks and their countries, up to 10 prefixes, confidence, tags, duration, message count |
| BGP route leaks | `bgp/leaks/events?dateRange=7d&per_page=50&sortBy=PREFIXES` | leaking network, AS path segment, prefixes, peers, origins, type |
| Attack targets | `attacks/layer7/top/locations/target` and `attacks/layer3/top/locations/target`, `dateRange=7d&limit=15` | location and its share of mitigated attack traffic |

Radar scores a hijack's confidence from 1 to 10; 8 and above is its high band, and only those are read. Leaks are read
largest first (by prefixes) because a week holds hundreds of small ones.

## Storage

Events go to `ti.disruption` beside IODA's rows, with sources `cf_outage`, `cf_anomaly`, `cf_hijack` and `cf_leak`, keyed
by Radar's own id and start time, so a later run updates an event that ended instead of adding a second row. The
cyber-physical job (`37n-cyphys.mjs`) keeps reading IODA rows only. The retention job prunes all sources after 90 days.

## Terms

Data from the Radar API is CC BY-NC 4.0 (radar.cloudflare.com/about; developers.cloudflare.com/radar): attribution to
Cloudflare Radar, non-commercial use. The card and the document credit Cloudflare Radar and link to it. KTI is a free
public site; any commercial use of these rows needs Cloudflare's permission (radar@cloudflare.com).

## Reading it

- A hijack event is routing evidence. Radar's confidence describes how sure it is that the origin was wrong, not why;
  many events are misconfigurations or route optimisers.
- An unverified anomaly has not been reviewed by Cloudflare; a verified one has.
- The attack target shares describe attacks Cloudflare mitigated for its own customers, a large but not neutral sample.

## Checks

- Health feed `cloudflare_radar` (an outage query with the token), joined to the health check while the token is set.
- `op=probe&target=radar_outages` and `op=probe&target=radar_hijacks` show the raw answers with the token in a header.
- A refused token fails the run with the remedy in the error ("check that CLOUDFLARE_RADAR_TOKEN is current and carries
  Account > Radar > Read"), which the collector alert turns into an issue.
- Offline test: `test/radar_gfw_test.mjs`.
