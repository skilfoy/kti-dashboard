# Global Fishing Watch: vessel activity at the chokepoints

Added in 3.15.0. Collector job `gfw` (`neon/parts/37t-gfw.mjs`), every second hour at :34 UTC (01:34, 03:34 ...), each
area refreshed once a day. Published as the document `gfw` (`/api/context?type=gfw`, dataset `live_gfw`) and shown on the
Theaters page in the card "Vessel activity at the chokepoints and in the theaters' seas", and as a "Vessel activity" line
in each maritime theater's detail. Needs `GFW_API_TOKEN` in the function (installed by the Collector keys workflow,
`docs/collector-keys.md`); without it the job publishes a document with `configured: false` and makes no request, and
the health check leaves the `gfw` feed out.

## What it answers

Is traffic through a chokepoint or a theater's sea falling or rising against its recent pattern, by vessel type, and is
more of it going dark? The maritime security card already says what MARAD, NGA and UKMTO publish; this card measures the
ships themselves.

## Areas

The eight oil-transit chokepoints of `pipeline/authored_chokepoints.py` (Hormuz, Bab el-Mandeb, Suez and its approaches,
Malacca with the Singapore Strait, the Danish Straits, the Turkish Straits, the Panama Canal approaches and the Cape of
Good Hope), each as a box around the passage and its approaches, and the ten theater sea boxes of `SEA_BOX`
(`37b-sea.mjs`): Taiwan Strait, South China Sea, the waters around Korea, the Persian Gulf and Gulf of Oman, the Red Sea,
the Gulf of Aden and Arabian Sea, the Black Sea, the eastern Mediterranean, the Baltic and the Caribbean off Venezuela.

## Reads (GFW API v3, five a day per area, 90 a day in all against a limit of 50,000)

| Read | Request | Kept |
| --- | --- | --- |
| AIS vessel presence | `POST 4wings/report`, `public-global-presence:latest`, daily, grouped by vessel type, aggregated over the area polygon, six weeks back | vessel-hours and vessels per day and type |
| SAR detections | `POST 4wings/report`, `public-global-sar-presence:latest`, daily, six weeks back | detections per day |
| SAR dark detections | as above with `matched='false'` | detections matched to no AIS broadcast |
| AIS gaps | `POST events`, `public-global-gaps-events:latest`, 14 days, `gapIntentionalDisabling: true` | count, and the newest 20 with vessel name, flag, type, position, hours off and distance moved |
| Loitering | `POST events`, `public-global-loitering-events:latest`, 14 days | count, and the newest 5 |

## Method

- **Windows.** GFW publishes AIS presence about four days behind and SAR about five. Each series' recent window is the
  7 days ending on the last day it holds, and its base is the 28 days before; the card shows that last day as
  "Through". Changes are daily means, recent against base.
- **Vessel-hours** count one position per vessel per hour (GFW's presence definition), so a ship anchored for a day
  counts 24 and a transit counts its hours in the box.
- **Dark share** is SAR detections matched to no AIS broadcast over all SAR detections in the six weeks. Sentinel-1
  passes over an area are days apart, so the share is steadier than a 7-day count; SAR covers industrial vessels near
  coasts best.
- **AIS gaps** are the gap events GFW classes as likely intentional disabling of the transponder.
- **Rotation.** Each run reads the areas whose last read is more than 20 hours old, oldest first, two at a time, within
  150 seconds. A read that fails keeps the area's last good figures, says which part failed, and is retried next run.

## Terms

GFW API Terms of Use: non-commercial use only under CC BY-NC 4.0, and "Powered by Global Fishing Watch." linked to
https://globalfishingwatch.org on every page or visual that uses the data; the card and the theater line carry it. The
token is personal to the account that registered it and stays in the collector; no page or document carries it. KTI is a
free public site; any commercial use of these figures needs GFW's agreement.

## Reading it

AIS is broadcast by the ship and can be switched off or spoofed. A fall in AIS presence can be fewer ships or fewer ships
broadcasting, which is why the dark share and the gaps sit beside it. GFW qualifies its event classes as apparent rather
than certain, and so does this card.

## Checks

- Health feed `gfw` (a vessel search with the token), joined to the health check while the token is set.
- `op=probe&target=gfw_presence` and `op=probe&target=gfw_gaps` show the raw answers for the first area.
- When an answer parses to nothing, the area's note names the keys it received, so a change in GFW's response shape
  shows on the page and in the document.
- A refused token fails the run, which the collector alert turns into an issue.
- Offline test: `test/radar_gfw_test.mjs`.
