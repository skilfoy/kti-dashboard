# Global Fishing Watch: vessel activity at the chokepoints

Collector job `gfw`, every second hour at :34 UTC (01:34, 03:34 ...), running on the local collector on super2. Each of
the 18 areas (eight oil-transit chokepoints and ten theater seas) is read once a day, one request at a time. Published as
the document `gfw` (`/api/context?type=gfw`, dataset `live_gfw`) and shown on the Theaters page. It needs `GFW_API_TOKEN`
(a free Global Fishing Watch API token) in the collector's `.env.local`; without it the job publishes a document with
`configured: false` and makes no request.

## What it answers

Whether the number of ships in a strait or sea changed, whether more of what radar sees is not broadcasting AIS, and where
ships loitered. AIS is broadcast by the ship and can be switched off, so a fall in AIS presence can mean fewer ships or
fewer ships broadcasting; the SAR dark share beside it helps tell the two apart.

## Reads (GFW API v3, 8 requests per area)

- AIS presence (4Wings report, `public-global-presence`, grouped by flag): all vessels, and cargo and carriers, fishing and
  passenger by vessel type. The last 7 days held against the 28 before. GFW has no tanker class, so there is no tanker
  figure.
- SAR detections (`public-global-sar-presence`): all, and those matched to no AIS broadcast (dark share).
- Events: loitering, and AIS gaps GFW classes as likely intentional disabling, over 14 days.
- GFW allows one concurrent report per token, so reads go one at a time, a refused (429) request is retried after the
  wait GFW names, and an area is marked complete only when all of its reads answered; a part that failed keeps its last
  good figure and is read again at the next run.
- AIS presence runs about four days behind and SAR about five (GFW's stated lag); each area names the last day it holds.

## Known quiet part

GFW's gap dataset returned no event inside any of these areas in a direct check on 31 December 2026 (raw counts were 0
for seven of the eight chokepoints, with or without the intentional filter), so the gap table is empty. The job fills it if
GFW ever reports one.

## Terms

CC BY-NC 4.0, non-commercial use only (GFW API Terms of Use); 50,000 requests a day and 1,500,000 a month per user, of
which this job uses about 150 a day. Any page that shows the data must say "Powered by Global Fishing Watch." linked to
https://globalfishingwatch.org. The token is personal and is not shared. Registration is for organisations that support
the sustainable use of ocean resources, and GFW may revoke access.
