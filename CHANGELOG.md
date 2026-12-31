# Changelog

## 3.20.1 (31 December 2026)

- **Malware hosts: named hosts now count, and "new" matches "listed".** The layer kept only URLs whose host is a bare address, 10 of the newest 1,000 malicious links, so it listed 6 hosts. It also said "119 new": that count included hosts kept for 3 hours after a thin feed answer (flagged stale), which the "listed" figure leaves out.
  - URLhaus's online URLs on named hosts are now looked up by name through a public DNS-over-HTTPS resolver (the name only: nothing is fetched from the host). A lookup is kept for 6 hours, a name that did not answer for 2, and at most 150 names are asked per run.
  - Hosts of shared services (code and file hosts, cloud storage, link shorteners, dynamic DNS) are never looked up, since their address is the service's, not the attacker's.
  - "New" now counts only hosts the feed listed in that run; kept stale hosts are counted apart as "stale". The run detail records how many named hosts there were, how many took an address and how many names were asked.
- **Vendor advisories: the full 14 days.** The list stopped at 900 rows, which covered about 12 days. It now holds up to 4,000, and the document states the days its rows reach (`covers_days`) and whether it was cut (`truncated`). The note above the table says both. The exploited-vulnerability watchlist draws on the same, longer list.
- **Internet outages: limit raised.** A week held 394 events against a limit of 400. The limit is now 2,000, and the document says when it cut (`truncated`).
- **ThreatFox: three days, not one.** The live indicator table read only the last day, so it covered the hours since midnight UTC. It now reads 3 days, keeps up to 2,000 rows, and states the span it holds (`newest`, `oldest`, `covers_hours`) and whether it was cut. The map layer still reads one day. The page's table and dataset take the newest 1,500.

## 3.20.0 (31 December 2026)

- **Service status card on the Map page.** A new card shows whether Cloudflare, GitHub, Google Cloud, Microsoft Azure, Okta and Zscaler report an incident, read every 15 minutes from each vendor's own public status feed: state, affected components and up to three notice titles with links to the vendor's status page.
  - **States are worded, not coloured.** Cloudflare, GitHub and Google Cloud report a state (operational, degraded, outage, maintenance). Azure, Okta and Zscaler publish notices only, so their rows say "notice" (an item under 24 hours old) or "quiet", which does not say the service is healthy. A feed that does not answer is "unknown" with its last good state beside it, never "operational".
  - **Terms.** The vendors' pages and API documentation were read first (docs/service-status.md). None states a licence or bars reading the feed; Cloudflare asks for an identifying User-Agent, which the collector sends, and Google's text is CC BY 4.0, credited. Only titles and links are kept, cut to 140 characters. AWS, Duo, CrowdStrike, Microsoft Entra and Auth0 are not added, with the reasons in the same file.
  - **Lease row created on first use.** A job with no lease row now creates it, so a new job no longer waits for a hand-run schema statement.
- Collector 2026-12-31.2.

## 3.19.0 (31 December 2026)

- **Every panel shows how old its data is, and a failed refresh keeps the last good copy.** A small mark in each card's heading says when this page last fetched its live sources or when the site build wrote its files ("Fetched 4 min ago", "Built 3 h ago"), and turns amber when the data is late (a live copy over an hour old, or a built file past its limit). A panel that mixes sources shows its oldest.
  - **Last good copy.** When a refresh fails, the rows already on the page stay, the mark turns red and reads "Last good copy, 14 min old", and its tooltip names the failed source and the error. The next good answer clears it. Before, a failed refresh blanked the panel. A first load that fails, or a run for new filters, still shows "Failed to load". The copy lives in the page only: a reload while the service is down starts empty.
  - The header's refresh note counts the sources showing a kept copy.
- **One time range for every map layer, and a layer finder.** The Map page has a "Time range" row (1 h, 6 h, 24 h, 7 days, 30 days, All; All by default, remembered in the browser). Each layer is cut on its own record's time: listed hosts by when their source last saw them, conflict arcs and the conflict-event overlay by hour, outages by their end (ongoing ones stay), thermal anomalies by detection time, reported attacks by attack date (given by day). Records with no time stay, and attribution arcs, cables, country shading and theaters have none to cut. A layer whose source holds less than the range shows all it has.
  - "Find a layer" narrows every layer button by name, what it shows or a keyword; Enter switches the one left, Escape clears.
- **Age comes from the collector's own record.** A live panel's mark reads "Collector stored 12 min ago", taken from the collector's last ok run of the job that stores it, so a stopped collector reads as old data even though the page just fetched an answer ("Fetched" stands in only when the health answer is missing). Late means over three of the job's usual intervals, and never under an hour. The tooltip gives both times. The health answer's job rows now carry `last_ok`.
- **Footer coverage line.** "Collector: 940 of 955 source feeds answering at its last check (…); 33 of 35 jobs on schedule (…). Checked 4 min ago", from the health answer, with a warning when its own check is over 90 minutes old.
- **Generated reports name their newest source.** "newest source 3 h old when written, 8 h old now", and how many sources carry no date.
- **A last good copy survives a reload.** Each live panel's newest good answer is kept in the browser (IndexedDB, at most every five minutes, used up to a week); a reload while the service is down shows it, marked "Last good copy".
- **The collector refuses a collapsed snapshot.** A snapshot (ransomware claims, reported attacks, EPSS, ThreatFox) under a fifth of its feed's baseline, once seven days of runs exist, is not stored: the earlier copy stays with its own time, and the run records the refusal. The threat-map layers and the blogs document already had such guards.
- Collector 2026-12-31.1.

## 3.18.1 (31 December 2026)

- **Theaters page: one loitering table, not two.** The Global Fishing Watch card showed a second, empty "Loitering events, 14 days" table under the first, from a doubled block in the page.
- **Theaters page: no sideways scroll on phones.** The Global Fishing Watch credit link in a theater's "Vessel activity" line could not wrap, which pushed the page 3 pixels wider than a 390-pixel screen. It now wraps, and rows in these lists may shrink below their longest word.
- **Radar card wording.** The note said Radar scores hijacks 8 to 10 out of 10; its confidence scores run higher (up to 12 in the week's data), so it now says 8 or higher.

## 3.18.0 (31 December 2026)

- **Cloudflare Radar on the Map page.** A new card, "Routing and traffic anomalies, 7 days", shows what Cloudflare Radar saw from its network: outages its Outage Center annotated, traffic anomalies for a location or a network, high-confidence BGP origin hijacks, the largest route leaks, and the locations most targeted by the attacks Cloudflare mitigated.
  - **Source.** A collector job reads the Radar API hourly at :34 with a free token. The data is CC BY-NC 4.0 with attribution to Cloudflare Radar, non-commercial use.
  - **Limits of the read.** A week holds about 250 high-confidence hijacks and over 1,000 route leaks. The card shows the newest 100 hijacks and the largest 50 leaks. A week with no outage row means the Outage Center annotated none.
  - **Reading it.** A hijack is routing evidence, not a statement of intent: many are misconfigurations. Unverified anomalies have not been reviewed by Cloudflare.
- **Global Fishing Watch on the Theaters page.** A new card, "Vessel activity at the chokepoints and in the theaters' seas", covers the eight oil-transit chokepoints and ten theater seas: vessels a day and the change in vessel-hours over the last 7 days against the 28 before, for all vessels and for cargo and carrier, fishing and passenger vessels; the share of radar-detected vessels that broadcast no AIS; and loitering events. Each maritime theater's detail gains a line with the same figures.
  - **Source.** A collector job reads the Global Fishing Watch API every second hour, each area once a day, one request at a time, with a free token. The data is CC BY-NC 4.0, non-commercial use, and every page that shows it says "Powered by Global Fishing Watch." AIS presence runs about four days behind and radar detections about five.
  - **What it does not have.** GFW has no tanker class, so there is no tanker figure. Its gap dataset returned no event inside any of these areas in a direct check, so the AIS gap table is empty until it reports one.
- Both jobs publish a "not connected" document and make no request until their token is saved.

## 3.17.4 (30 December 2026)

- **UKMTO warnings with no place name no longer count for the Red Sea.** UKMTO's own feed titles most warnings only "UKMTO WARNING", so each took the feed's default region, and seven of them made up 7 of the Red Sea's 12 listed attacks with no evidence. They are now listed under "Location not given" and left out of every theater's counts. At least one was about the Strait of Hormuz. They may repeat an attack listed beside them, and the table's note says so.
- Collector 2026-12-30.4.

## 3.17.3 (30 December 2026)

- **"Leak-site claims, 7 days" counts a full week.** ransomware.live's newest-claims list returns only 100 rows, about four days, so the tile could never pass 100. The live set is now that list plus ransomware.live's month lists (current and previous month, since a claim is filed under its attack month), cut to 8 days of discovery, with duplicates removed and victim names still dropped. Checked on 30 December: the month lists carry 313 claims for 23 to 27 December, the days the collector did not run.
  - If a month list does not answer, the count falls back to the newest 100 and the tile says "partial: since <date>" instead of passing it off as a week.
  - The by-group, sector and country tables built from the live set now cover the same week.

## 3.17.2 (30 December 2026)

- **Reported ship attacks: fewer wrong merges and wrong entries.** The first live run showed different Strait of Hormuz attacks merged into one row and some stories that are not attacks on ships.
  - Place names (strait, Hormuz, Black Sea, Yemen and the like) no longer count as words in common, and a group keeps only its first headline's words, so it no longer widens as it grows.
  - A headline is listed as a ship attack only if it names a ship, crew or UKMTO, and not a refinery, probe, test, price or policy story.
  - UKMTO warnings are one row each, keyed by their link, so several on one day stay apart.
  - A read of every row on live data (30 December) also dropped auctions, groundings, oil-price and war roundups, record and statistics stories and policy statements from the attack list, and stopped aggregate stories joining single-attack groups.
- Collector 2026-12-30.3.

## 3.17.1 (30 December 2026)

- **A title that comes back is a new entry.** The collector stored one entry per title and publisher for as long as it kept the first one, so later items with the same title were taken for copies and lost.
  - **What was missed.** In one read of 907 feeds on 30 December, 153 entries still in their feeds had been lost this way: 20 from CERT-Bund, 13 from CISA, 10 from HKCERT, and all seven UKMTO warnings of 29 and 30 December, because UKMTO titles every warning "UKMTO WARNING".
  - **The new rule.** The same title from the same publisher counts as a copy only when both were published within 24 hours. For UKMTO, which sends several warnings a day, only within the same minute. A story read directly and through Google News is still stored once.
  - **Pages without a headline.** Items that Google News lists as "- Publisher" stay stored once.
- Collector 2026-12-30.2.

## 3.17.0 (30 December 2026)

- **Reported ship attacks on the Theaters page.** A new table under "Maritime security sources" lists attacks on ships reported in the maritime trade press and by UKMTO over 14 days, with date, theater, the headline and its link, how many reports cover it and who reported it.
  - **Reported, not confirmed.** The table says so. No official source answers the collector today (MARAD and UKMTO refuse it, NGA's site is down), so a headline is the evidence. The Joint Maritime Information Center advisories are not used: MSCIO's terms bar republishing its content, and UKMTO's PDFs sit behind a Cloudflare challenge that the collector does not try to pass.
  - **One attack, one row.** Headlines in the same theater within two days that share two distinctive words are grouped, so several outlets covering one attack count once. The theater counts and the maritime row on each theater now count incidents, not headlines.
  - **Headlines missed before.** "Hit", "projectile" and "struck by" now count as incident wording, so a headline such as "Car Carrier Hit and Damaged Off Fujairah by Projectile" is no longer left out.
  - **UKMTO warnings.** UKMTO's feed gives every warning the same headline. They were collapsed into one; each day's warning now stays its own row.
- Collector 2026-12-30.1.

## 3.16.3 (30 December 2026)

- **The header shows when the theaters were really assessed.** It said "Reassessed daily, 06:45 CT" while all 17 assessments dated from 22 December. It now reads the newest last-reviewed date from the theaters and how many theaters carry it, so it stays right whenever the reassessment runs again.

## 3.16.2 (29 December 2026)

- **Machine-built datasets refresh again.** About 30 datasets, CISA KEV, early warning, ATT&CK, ransomware groups and ICS advisories among them, had stood still since 7 December.
  - **Cause.** CVSS-BT moved `cvss-bt.csv` from its repository to its releases page, so the first download step failed and every build that needs it was skipped. The build now reads the latest release.
  - **Weakness base rates.** The CVE List's daily archive now carries its own day in its name. The build asks for that name first, then the earlier one.
- **A failed rebuild no longer goes unseen.**
  - The new "Feeds watch" workflow reads the public site three times a day. It keeps one issue open while a machine-built dataset is more than 48 hours old or a rebuild step has not worked for 24 hours.
  - One failed step no longer discards the steps that worked. The workflow saves the datasets after a partial failure, and a failed step's datasets are put back as they stood.
  - Each dataset's "updated" time is now its own, not the whole build's.

## 3.16.1 (29 December 2026)

- **Thermal anomalies no longer empty at midnight UTC.** The collector asked NASA FIRMS for one day, which its API defines as today's UTC date, while the page says 24 hours. The layer read 0 on every run between 00:00 and 03:00 UTC over the 30 days checked. It now asks for two dates and keeps the last 24 hours.
  - Daily counts per area also gain passes that NASA publishes after midnight, so yesterday's total can rise slightly against older days.
  - The health page's volume row is now `firms_24h`, with a baseline of its own.
- Collector 2026-12-29.1.

## 3.16.0 (29 December 2026)

- **Neon removed.** The collector, its database and its documents run on the owner's own machine, and the Neon project is deleted.
  - **Address.** `lib/store.js` no longer carries a default collector address. It reads `TI_COLLECTOR_URL` from Vercel; without it the service sends no collector request and answers from its live fallbacks.
  - **Deploys.** The "Collector auto-deploy" and "Collector deploy" workflows are gone, with their script, the Neon loader, the deploy plan and their tests. No workflow deploys the collector.
  - **Operator endpoint.** `op=push`, which uploaded code to the Neon bucket, is removed from `/api/admin`.
  - **Docs.** The README, runbook and secrets list describe the self-hosted collector. The collector's source stays in `neon/`.

## 3.14.0 (29 November 2026)

- **Weakness base rates by product family.** The Vulnerabilities page now gives the exploitation rate of each weakness in each kind of product. It covers CVEs published in the 36 months that end 90 days before the build, so every CVE counted has had at least 90 days for exploitation evidence to appear.
  - **Source.** Every CVE List V5 record, from the CVE Program's daily midnight archive (`pipeline/fetch_cvelist.py`, about 670 MB, 430,000 records), joined to the CVSS-BT signals and the KEV catalog the build already reads. No new outside source.
  - **Families.** `pipeline/families.py` holds one taxonomy for every vulnerability row. The five edge-device classes come first, unchanged, then fourteen more families: small web applications, WordPress, AI and machine learning software, browsers, desktop and office applications, developer and CI/CD tools, virtualization and cloud, industrial and OT, IoT and peripherals, chipsets and firmware, mobile platforms, operating systems, enterprise applications, and open-source projects. `build_data.py` now imports its edge rules from there.
  - **Rates.** For each family and CWE the page shows CVEs, share, exploited (CISA KEV or VulnCheck KEV), a Wilson 95% interval, lift over the family's rate, and weaponized and PoC rates. Each has an All families row.
  - **Per CVE.** The KEV and early-warning tables gain Family, CWE and Base rate columns. The base is the CVE's first CWE in its family when that cell holds 30 CVEs, else across all families.
  - **First build, 22 November.** 153,492 CVEs in the window, 1.5% exploited. Network edge: 3.4% overall, 33% for authentication bypass by an alternate path (CWE-288, 42 CVEs). Small web applications: 0.07%.
  - **Datasets.** `weakness_rates`, `weakness_families`, `weakness_cve`. Method: docs/weakness-base-rates.md.
- **Open-source disclosure watch.** A new collector job, `osswatch`, runs every three hours at :04. It lists flaws in widely deployed open-source projects disclosed in the last 30 days and sets each against its CVE record.
  - **Sources.** OSV.dev's export: GitHub-reviewed advisories and fourteen other ecosystems' databases, among them OSS-Fuzz. The oss-security list. HackerOne Hacktivity reports to open-source programs. Each is read where it publishes.
  - **Reach.** A package is widely deployed when ecosyste.ms marks it critical or ranks it in the top 1% of its registry by usage. A project is when it is in OSS-Fuzz.
  - **CVE record.** CVE Services answers for each disclosure's first CVE id: no id, reserved with no record, incomplete (missing CVSS, a CWE or affected versions) or complete. An incomplete record is asked about again every six hours. Lead is the days from disclosure to the record's publication.
  - **Bug-bounty weaknesses.** Hacktivity disclosures are also counted by weakness and shown beside each CWE in the base rates card. Counts only.
  - **Content kept.** Titles, links, dates, identifiers and counts only; no report text or AI summary is kept.
  - **First live runs.** Three runs cleared the 30-day backlog in 13 to 17 seconds each. They found 524 disclosures in widely deployed projects, 86 of them ahead of a complete record. Of the 470 with a record, 33 had it published a day or more after the disclosure, with a median of 9.3 days.
  - **Keys.** None needed. `HACKERONE_API_USERNAME` and `HACKERONE_API_TOKEN` give documented Hacktivity access and the API's weakness list; `GITHUB_TOKEN` lifts the GitHub limit for the OSS-Fuzz list (docs/secrets-and-keys.md).
  - **Collector changes.** New health probes: `osv`, `cve_services`, `ecosystems`, `oss_security`, `hackerone`. New tables `ti.osw_item`, `ti.osw_seen` and `ti.pkg_reach`, and lease row `osswatch`.
  - **Registry.** Six new source rows. GitHub Security Advisories moves from "not implemented" to live, read through OSV.dev. Method: docs/oss-disclosure-watch.md.
- **Site workflow.** A machine-built dataset the catalog names but the restored feeds lack now forces a feed rebuild, on every event, so a commit that adds a dataset builds it before the site is assembled.
- Collector 2026-11-29.1.

## 3.13.4 (22 November 2026)

- Triage gets a second worker: a scheduled Claude session on the owner's subscription, for the titles the free models have no requests left for. It takes the oldest titles, the ones closest to leaving the 30-day label window, while the free models take the newest. It needs no key of its own. It reads the open batch from `ti.kv` through the owner's Neon connector and leaves its labels there as inbox rows. It never writes `ti.triage`.
- Every triage run now drains that inbox first. Each label passes the same checks as a model answer: an id from the batch, a vector and theater from the closed lists, actors that occur in the title, and a reason without links. A label that fails is dropped and counted. The run then opens the next batch of 600 stories. One batch is open at a time and lapses after three hours, so a session that stops half way leaves its remaining stories to the next. Stored labels carry the model `claude-subscription:<model id>`.
- The session's prompt is `pipeline/TRIAGE_WORKER_PROMPT.md`.
- Collector 2026-11-22.5.

## 3.13.3 (22 November 2026)

- Triage labels every title instead of only the last day's. 3.10.6 sent only titles of the last 24 hours, so most world news aged out unlabelled. The labelling window is now 30 days, the life of a label, and nothing ages out while it is stored. High-yield kinds still go first, and within each tier the newest titles go first, so the backlog takes the spare capacity.
- Throughput, from about 1,700 titles a day to a capacity of about 28,000, 560 requests of 50 (intake is 18,000 to 23,000):
  - 50 titles a request instead of 25.
  - Up to four requests at once.
  - The job in every quarter hour on a credited account. The free tier still runs at :49 only.
  - A request cap of 560 (was 600). Translation takes 420 since 3.11.0, so the two together stay 20 under OpenRouter's 1,000 a day.
  - A non-reasoning model first: `google/gemma-4-26b-a4b-it:free` answered 25 labels with 1,248 tokens in 26 s, against 8,200 to 9,700 tokens and 46 to 53 s for the reasoning models. Then Nemotron 3.5 Super, then the free router.
  - Answers get up to 16,000 tokens.
  - A run takes at most its share of the day's remaining requests, so the budget lasts until midnight UTC.
- The day's request budget is spent in one statement, so parallel requests cannot both spend the same request.
- The gold-set evaluation now re-runs when the model list changes, so the new lineup's accuracy is measured against the promotion thresholds.
- Maritime: a failed run keeps every source's answer in its record, including the status and error of each NGA daily memorandum fetch. The error message used to be cut at 600 characters, before the memoranda.
- Collector 2026-11-22.4.

## 3.13.2 (22 November 2026)

- Translation takes the account's spare share. Since 3.12.2 its daily allowance of 420 requests is all that bounds it, at roughly 11,000 titles a day against an inflow of about 8,800 and a backlog near 15,500.
  - **Allowance.** It rises to 600 requests a day.
  - **Shared limit.** A request is granted only while every job's use today, from the triage, reports, Sigma and threatcasting budgets in kv, stays under 950. That keeps the account inside OpenRouter's free tier of about 1,000 requests a day.
  - **Recent use.** On 19 to 21 November the other jobs used about 120 to 145 requests a day between them, against caps that add up to 858.
- Collector 2026-11-22.3.

## 3.13.1 (22 November 2026)

- Press-reported maritime incidents, precision after the first live run, which kept 54 entries from 967. Market notes, sanctions stories, defence packages and a carrier deployment had passed on wording in their summaries, and one Black Sea story had been placed in the Red Sea by its summary.
  - **Headline wording.** The incident words must now appear in the headline. The list adds fire, burning, sinking, struck, explosion, shots, abandoned and incident.
  - **Exclusions.** Headlines about sanctions, pledges, transfers, packages, deliveries, exports, charts, weekly or market reports, drills, exercises and court cases are left out.
  - **Placement.** The headline's own place names come before the summary's.
  - **Evaluation.** On the same 967 entries, 49 are kept; on review each reports an attack, strike, mine, boarding, fire, sinking or official notice.
  - **Wording.** The site calls these counts press reports, one outlet's headline each, so one incident can count more than once.
- Collector 2026-11-22.2.

## 3.13.0 (22 November 2026)

- Maritime incidents reported in the press keep the maritime document current when the official sources do not answer. Since 21 November 2026 none of the four official sources has answered the collector: MARAD and UKMTO refuse cloud addresses (HTTP 403), and NGA's API and daily memoranda answer HTTP 503. Until now the job failed every hour and the site held its last document.
  - **Source.** The maritime job reads 14 days of entries the source network already collects: the maritime trade press (Maritime Executive, gCaptain, Lloyd's List, Safety4Sea, Splash, Seatrade, USNI News, Naval News and others) and UKMTO's own feed, which answers where UKMTO's API does not. No new outside request is made.
  - **Selection.** An entry is kept when its title or summary reports a security incident: an attack, a boarding, piracy, a seizure, drones, missiles, mines, GNSS interference, a suspicious approach, or a JMIC, UKMTO or ReCAAP notice. Headlines that use those words for other things are left out, such as weapons programmes, market and insurance stories, meetings and cyber attacks.
  - **Placement and counting.** Each kept entry is placed in a theater by the advisory wording rules, then by port and place names, then by the feed's theater, and counted once per headline.
  - **Display.** The document gains a `PRESS` source row, `press_7d` and `press_14d` per theater, press rows with the publisher, and `degraded` when no official source is current. The theater context line and the Theaters page note report press counts apart from official advisories, incidents and warnings.
  - **Warning indicators.** These still read only the official notices, so press reports never stand in for them.
- Collector 2026-11-22.1.

## 3.12.2 (21 November 2026)

- Translation asks each model for the least reasoning it allows. The first 3.12.1 run's diagnostics showed the cause of the empty answers: with low effort, reasoning models spent 3,500 to 12,000 output tokens on 40 headlines whose answer needs about 1,200, and two came back empty with finish reason `length`.
  - The model catalogue's reasoning controls are now kept in kv `report:models`: whether a model takes the parameter, whether reasoning is mandatory, its efforts, and whether it takes a token cap.
  - Translation turns reasoning off where a model allows it. Otherwise it asks for the lowest effort the model lists, or caps reasoning at 1,024 tokens where the model takes a cap.
  - A model that refuses the setting with HTTP 400 is asked once more with its default.
  - Reports, Sigma and threatcasting keep their own settings.
- Collector 2026-11-21.4.

## 3.12.1 (21 November 2026)

- Translation yield. In the first runs of 3.11.0, half of the translation requests were wasted: six of twelve at 21:37 UTC came back from four models as "no JSON object in the answer".
  - **Answer shapes.** The reader takes the JSON object asked for, a bare JSON array, or numbered lines in the request's own layout. An answer cut short keeps the entries it completed.
  - **Token allowance.** Requests allow 12,000 tokens, as triage does, because reasoning tokens count against the allowance.
  - **Lines left out.** A line the answer left out waits for the next run and counts no failure. Only a line that fails the checks counts toward the two-failure limit.
  - **Model order.** Each model's record of readable answers, decaying 3% a run, sets the order in which a run tries the models (kv `translate:models`; the top six appear in `translate:status`). A 429, or a timeout the run's own deadline forced, counts nothing.
  - **Diagnostics.** Each request records its finish reason, answer length and output tokens.
- Collector 2026-11-21.3.

## 3.12.0 (21 November 2026)

- Threatcasting gains an 18-month horizon beside the six-month one (advancement plan B69: "6-month, 18-month, and longer horizons"). Each theater at ThreatCon 4 or above now holds two sets of three futures.
  - **Prompt.** For 18 months the model builds each future on structural drivers: force posture, alliances, sanctions and trade, economic strain, technology and infrastructure, and succession. Milestones may span quarters.
  - **Redrafting.** An 18-month set is redrafted when the theater's level or trend changes, or after 21 days. A six-month set still follows indicator states too, and is refreshed after 7 days. Six-month sets go first when both are due.
  - **Allowance.** The daily allowance rises from 8 to 12 sets.
  - **Theaters page.** The "Futures and signposts" card gains a horizon selector.
  - **Data.** The document carries one reading per theater and horizon, the signpost index names the horizon, and `ti.foresight` gains `horizon`, default 6, so existing sets read as six-month ones.
- Collector 2026-11-21.2.

## 3.11.0 (21 November 2026)

- **The problem.** Translation covered the cyber press but very little of the theater press. In the 24 hours to 21 November, 1,695 of 1,703 non-English cyber entries were translated against 1,527 of 8,766 theater and geopolitical entries. The registry rebuild had added Persian, Arabic and Russian press: 2,326 Persian entries a day, most from six Iranian outlets. The job, one batch at a time within its 120-second run, managed about 110 titles an hour.
- **Parallel batches.** Each round now sends up to three batches of 40 at once, each starting on a different free model so one provider's rate limit meets one batch. A run makes up to three rounds.
- **The :49 slot.** The job now runs there too, between sources and triage.
- **Allowance.** The daily allowance rises from 200 to 420 requests and is taken in one SQL statement per request, so parallel batches cannot overspend it. OpenRouter's credited free tier allows 1,000 requests a day; triage used 65 and reports 10 of theirs on 21 November.
- **Queue order.** Cyber categories, then theater and geopolitical press from theaters at ThreatCon 4 or above (by the feed's region, read from the site's theaters), then the rest of that press, then everything else.
- Collector 2026-11-21.1.

## 3.10.6 (20 November 2026)

- Triage backlog: on 20 November the source network stored about 23,000 titles a day (15,500 of them world-news "geopolitics" entries from 293 sources) and triage labelled about 2,500, so the 72-hour waiting count passed 56,000 and kept growing. Three changes bound it.
- Headlines are labelled only within 24 hours of publication (`TRIAGE.LABEL_WINDOW_H`). Older ones age out unlabelled, so the queue is at most a day's intake. Advisories keep the 72-hour window: they are few, vendors date them by day, and 95% of them were relevant.
- High-yield kinds go first (`TRIAGE_TIER1`: advisories, topic-cyber, government, research, cyber-news, topic-theater, blogs, each 41% to 95% relevance 2 or higher over the last 72 hours). Vulnerability, defense, geopolitics, think-tank, maritime and community titles (2% to 25%) take what capacity is left.
- On a credited OpenRouter account triage also runs at :19 and :34, after translation, for about 360 of the 600 daily requests. On the free tier those two runs are held, because its 45-request day allows one request an hour.
- The run record gains `waiting_tier1` and `label_window_h`.
- Collector 2026-11-20.7.

## 3.10.5 (20 November 2026)

- Maritime: NGA's Maritime Safety Information portal has answered every API request with HTTP 503 and a maintenance page since November, and MARAD and UKMTO still refuse the collector, so every maritime run since 3 November failed with "no source answered". While the broadcast-warning API does not answer, the job now reads the same warnings from NGA's daily memoranda: one plain-text file per area (NAVAREA IV and XII, HYDROLANT, HYDROPAC, HYDROARC), linked from the maintenance page. The memoranda go through the same categories, positions, theaters and staleness check as the API. A file that is not plain text, such as the maintenance page, is not read as warnings. The NAVWARN source record names the memoranda read and the API's status.
- Triage: `particle-ai/particle-1:free` no longer leads the model list. In the 48 hours to 20 November it failed 43 of 102 requests, 25 of them at the 75-second deadline. ERNIE 5.5 Flash and Nemotron 3.5 Super now lead, with the free router last.
- Triage: the labelling budget now bounds the run. A batch or a plain retry is sent only when a full request deadline still fits inside the 200-second labelling budget, and the credited tier's verifier only when its request fits inside 240 seconds. Before this, the budget only gated the start of a batch, and runs reached 344 seconds and delayed the :49 jobs after them. A run that stops for time records `time_budget_spent`.
- Collector 2026-11-20.6.

## 3.10.4 (20 November 2026)

- Map: a Submarine cables layer, off by default. It draws the collector's weekly OpenStreetMap snapshot of submarine cables and landing stations (`/api/context?type=cables&format=geojson`), which the page reads only the first time the layer is switched on.
- Cables sit beneath every other layer as thin lines in their own colour, with landing stations as hollow points. Hovering a cable names it and shows its OSM operator and, where one Wikidata item matched by exact name, the owners, length and service or inception year. Clicking it highlights the whole cable and links the OpenStreetMap way and the Wikidata item.
- Every view of the layer says that coverage is partial, and the chip, tooltip and legend carry "© OpenStreetMap contributors" (ODbL), with the legend linking OSM's copyright page.
- The layer draws on the flat map only. With the globe on, its HUD row says so.
- No collector or service change.

## 3.10.3 (20 November 2026)

- Translation: an HTTP 429 now passes the batch to the next free model instead of ending the run. Two of the first four runs met a 429 on the first model and translated nothing more. The run stops on a 429 only when every model answers one, and on 401 or 402 at once. Up to four models are tried a batch.
- Collector 2026-11-20.5.

## 3.10.2 (20 November 2026)

- Translation timing, from the first live run. That run translated 80 of 80 titles cleanly, and the translated source produced 5 mentions. But it ran 285 seconds against a 110-second budget, because three models were each tried for up to 65 seconds on the third batch. It also counted those timeouts as failures against 40 titles.
  - Each request now gets what is left of the run (at most 75 seconds), and none starts with less than 20 seconds left. Requests ask for low reasoning effort and a 6,000-token answer.
  - A batch counts a failure against its titles only when a model answered and nothing readable came back. Timeouts, refusals and the run's own deadline count nothing. The 40 miscounted titles were reset.
- `orChat` takes request overrides.
- Collector 2026-11-20.4.

## 3.10.1 (20 November 2026)

- Source registry rebuild, from the first rebuild with the native-language sources (863 to 919 feeds):
  - **Language services.** The three-feeds-a-host cap had dropped 13 BBC World Service and DW language services as "fourth feed of one host", and with them the existing BBC News (World) feed. Those hosts now count each language service as its own publication, and the cap never drops a core feed.
  - **Transient failures.** A feed the last registry kept that meets only a transient failure (no answer, HTTP 429 or a 5xx) is carried over for one rebuild and marked `carried`. The rebuild had dropped r/netsec, r/blueteamsec and r/threatintel on a 429.
  - **Branch names.** Rebuild branches carry the time, so a second rebuild on one day does not collide with the first.

## 3.10.0 (20 November 2026)

- **Language per entry.** Every entry now carries the language of its own title and summary (`detectLang`, 37q-translate.mjs), identified by script and, for Latin text, by function words and particular letters. It covers 26 languages and falls back to the feed's tag. Previously the tag was the feed's, from five scripts: Japanese was stored as zh, Ukrainian as ru, Urdu as ar, and German, French, Spanish, Hebrew and Hindi query feeds as en. `pipeline/feeds_build.py` uses the same rules for feed tags, and `test/fixtures/lang_samples.json` keeps the two in step.
- **Title translation.** The new `translate` job runs in every slot that reads sources, between `sources` and `entities`. It translates non-English titles of the last 48 hours, cyber first, in batches of 40 on the reports' free models, with 200 requests a day. A translation is stored in `ti.item.title_en` only when:
  - each line is answered once;
  - the text is mostly Latin letters;
  - the length is plausible;
  - CVE ids and long numbers are kept;
  - it differs from a non-Latin source.

  A title that fails twice is left untranslated.
- **Uses of the English titles:**
  - the entities job reads them as a third source, and entry documents carry the English title;
  - triage labels the English title;
  - search matches it through `item_tsv_en`, and the Search page leads with the translation, marked, with the original beside it;
  - the Sources page gives the day's languages and the translated share.
- **New sources in their own language** (validated by the registry rebuild):
  - 5 national CERTs and agencies (JPCERT/CC, CERT Polska, BSI, INCIBE-CERT, NCSC-NL);
  - 15 security outlets;
  - 23 theater press feeds (BBC World Service and DW language services, Yonhap, NHK, Liberty Times, Ynet), each with its theater;
  - 9 more cyber queries on Google News;
  - 21 Google News theater queries in the theaters' own languages (`gnews_topics_theater_lang`).
  - Core feed rows may carry a theater id.
- Collector 2026-11-20.3. Schema: `ti.item` gains `title_en`, `tr_model`, `tr_at` and `tr_fail`, with the indexes `item_tr`, `item_tr_pending` and `item_tsv_en`, and the lease row `translate`.

## 3.9.0 (20 November 2026)

- Threatcasting. The new `foresight` job runs in the :04 slot and drafts one theater at ThreatCon 4 or above at a time, at most eight sets a day. It writes three futures over six months: escalation, continuation and de-escalation (Suryavanshi ch10).
- Each future follows Vanatta and Johnson's threatcasting frame:
  - a threatcast: person, place, activity, the adversary's view, enabling conditions and effects;
  - a backcast of three to six milestones from the horizon to now;
  - preparedness actions for any reader in the sector;
  - cited items;
  - signposts: indicators of the theater with the state the future expects, plus up to three proposed indicators that are never added automatically.
- The inputs are the site's theaters, indicators and items, with bucket copies as the fallback.
- A set is accepted only through deterministic checks:
  - one future of each kind;
  - signposts that belong to the theater and fit the future's direction;
  - escalation and de-escalation futures that pull apart;
  - three or more signposts per future;
  - cited items drawn from those supplied;
  - no first person, no reader's organisation, and no probability.
- A failing set gets one repair round. A set that still fails is kept as rejected, with the reasons.
- A theater is redrafted when its level or indicator states change (at most daily), or after 7 days.
- The reading counts the signposts the analyst's current indicator states meet. A future leads only with two met and a 0.2 margin. The reading is never a forecast.
- Watch W-4B (kind `signpost`, PIR-4) opens a change alert when a signpost indicator's state moves. The alert names the futures whose signpost the new state meets.
- The Theaters page gains a "Futures and signposts" card for the selected theater, showing the measured proposal beside each signpost where the warning rules measure it. The card is published as the `live_foresight` dataset and at `/api/foresight`.
- Collector 2026-11-20.2. Schema: `ti.foresight`, lease row `foresight`.

## 3.8.1 (20 November 2026)

- Sigma drafts, from the first four live attempts:
  - A repair answer that drops rules no longer erases them. Accepted rules stay accepted, and rejected rules keep their reasons plus "dropped by the model in the repair round". The outcome now follows the final record: two attempts had been stored as rejected with no rules.
  - Backslashes that a model doubled in a Windows path are folded once before the checks and the YAML. A UNC prefix and Sigma's wildcard escapes are left alone.
  - The specificity check now knows platform artefacts that name the runtime, never the threat: JVM crash logs (hs_err_pid), interpreter and server processes, and bare system folders and common discovery commands.
  - The Defense card's count reads "1 subject".
- Collector 2026-11-20.1.

## 3.8.0 (19 November 2026)

- Sigma detection drafts. The new `sigma` job runs in the :34 slot and drafts at most one subject an hour and six a day. A subject is a malware family, tool, actor, campaign, extortion brand or CVE that three or more publishers named in 14 days, with a research entry. A free hosted model writes up to three rules from up to five of the subject's entry pages.
- A rule is accepted only through deterministic checks:
  - a Sigma taxonomy log source and its fields, with plain modifiers and no regular expressions or keyword lists;
  - a condition that parses, uses every selection and needs a positive match;
  - every detection value printed in the cited pages, and one of them specific to the threat;
  - ATT&CK technique ids that exist in v20, and cited sources.
- A failing rule goes back to the model once with the failures. A rule that still fails is kept as rejected, with the reasons.
- The collector writes the YAML: status experimental, an unreviewed-draft author line, a deterministic id and the cited pages as references. The offline test parses every draft with pySigma 2.1.0 and runs its core validators.
- A Defense page card lists the drafts and marks techniques that no public Sigma rule covers. It shows the YAML of a selected rule and the checker's reasons for a rejected one. The card is published as the `live_sigma` dataset.
- `/api/sigma` serves the attempts and rules as JSON, or every accepted draft as one YAML file (`?format=yaml`, `?id=`, `?subject=`).
- `fetchPage` takes a character limit.
- Collector 2026-11-19.14. Schema: `ti.sigma`, lease row `sigma`.

## 3.7.0 (19 November 2026)

- Cyber-physical coincidences. The new `cyphys` job runs hourly at :49 and reads three signals per country over 72 hours, each against its own baseline:
  - an IODA outage at warning or critical level lasting an hour or more;
  - GDELT material conflict in the last day at a z score of 2 or more over the country's 30 days;
  - collected entries naming the country beside a threat actor, extortion group or malware, from three or more publishers and at least twice the country's usual rate.
- Two elevated signals at once make a coincidence. State-attributed actors named in the window are listed under their attributed country, so the attacker side and the target side stay apart. The signals are shown side by side and never combined into a cause.
- A Map page card lists the countries with an elevated signal, coincidences first, as the `live_cyphys` dataset.
- PIR-4 gets its first watch: W-4A turns a coincidence into a change alert.
- Collector 2026-11-19.13. Lease row `cyphys`.

## 3.6.0 (19 November 2026)

- Track record. The new `score` job (hourly) measures the platform's accuracy from its own store and keeps each measure as a daily series (`ti.score`), so the record cannot be restated after the fact:
  - KEV foresight: how many of the CVEs CISA listed since the collection began were named by an entry on an earlier day, and the median lead in days.
  - Pre-KEV surge alerts (W-2B) and the advisory tier's KEV watchlist: the share whose CVE KEV listed afterwards, once 30 days old.
  - The triage tier's vector and theater accuracy against the analyst's labels.
  - The share of feeds answering and of collector runs succeeding.
- A Track record card now opens the Method page. It puts these beside the analyst record already kept there (scored forecasts and mean Brier, lead precision, citations confirmed by an independent fetch), with each measure's value now, 7 and 30 days ago. It is published as the `live_scorecard` dataset.
- Collector 2026-11-19.12. Schema: `ti.score`, lease row `score`.

## 3.5.1 (19 November 2026)

- The first live watch run, at 21:23 UTC, opened 33 alerts across 7 of the 12 watches:
  - 7 KEV additions, one of which the collection had named 5 days before KEV;
  - 18 CVE surges outside KEV;
  - Operation Endgame's Gootloader takedown, the Conti arrests and Scattered Spider sentencing (W-7A);
  - LIMINAL PANDA and CyberAv3ngers against telecom and water (W-5A).
- The alerts' latest-entry lists reached the job as Postgres array text and were stored as a string. They are now built with `to_jsonb`, and the next run rewrites them.
- Collector 2026-11-19.11.

## 3.5.0 (19 November 2026)

- Standing watches. `data/watches.json` turns the PIRs' elements of information into 12 watches over the entity graph and CISA KEV:
  - PIR-1: state-attributed or criminal actors named with financial-sector words; new actor names.
  - PIR-2: KEV additions, with how many days earlier the collection named the CVE; CVEs outside KEV reported by three or more publishers in 72 hours.
  - PIR-3: extortion groups with financial victims; surges.
  - PIR-5: state actors named with critical infrastructure, or by government and CERT publications.
  - PIR-6: identity-abuse techniques, alone and with actors.
  - PIR-7: takedowns, arrests, indictments and sanctions.
- The collector's new `watch` job runs after `entities` in every slot. It keeps one change alert per watch and subject (`ti.alert`); new entries update an open alert, and a subject quiet for 14 days opens a new one. First-seen and surge wait for the 14-day baseline.
- Alerts appear in a Change alerts card on the Requirements page, at `/api/alerts` (JSON and Atom, by PIR), in the `live_alerts` dataset and in a TAXII "KTI change alerts" collection.
- A visitor's watchlist. "Watch" on an entity card keeps up to 25 entities in that browser and shows what changed since the last visit: entries, first co-mentions, KEV additions for watched vendors and products, and alerts. `/api/watch?ids=` gives the same as JSON or Atom, so a feed reader follows a list without an account. Nothing about a visitor is stored.
- PIR wording no longer assumes an organization behind the platform. "our payment, banking and settlement infrastructure", "our third parties", "our operations", "our screening obligations" and the estate and inventory gaps now speak to the financial sector and to the reader.
- Collector 2026-11-19.10. Schema: `ti.alert`, lease row `watch`.

## 3.4.6 (19 November 2026)

- 3.4.4's attestation rule had not taken effect. The daily word list was cached by gazetteer hash only, so the job kept using the list 3.4.3 measured: 27 ambiguous words where the new rule gives several hundred. The cache is now keyed by matcher rules too. MATCH_V 5 re-derives every mention under the fresh list.
- Collector 2026-11-19.9.

## 3.4.5 (19 November 2026)

- Graph page, checked in a browser on live data:
  - The co-mentioned table and the neighbourhood graph showed counts where names belong, because the entity card's `n` carried both. Co-mentions now report `entries` for the count.
  - The network layouts drifted outside their frame. They are now held toward the centre and fitted to the frame once they settle.
- ATT&CK tools with plain names ("route", "ftp", "Net", "Expand", "Tor") need a cue. A tool's single word stands alone only with an internal capital or a digit ("PsExec", "AdFind"). Gazetteer rules 4.
- Collector 2026-11-19.8.

## 3.4.4 (19 November 2026)

- Third precision pass, sampling the matched titles behind each top entity. Turla matched on "East Asia Summit" because "cybercrime" sat nearby. Milan's alias "James" matched a James Bond story because the summary said "actor". Industroyer's alias "Crash" matched "Hackers Remotely Crash Servers". "Land Rover" became the ATT&CK malware Rover, and a political column became the Frankenstein campaign.
- A single word now stands alone only when the collection attests it as a cyber name: two or more cyber-feed entries, and general news at most a tenth as often. Every other single word needs a cue.
- A cue-only name needs its cue next to it ("Play ransomware", "gang Qilin"), not within three words.
- "actor" and "cybercrime" are no longer cues.
- A name that is itself a kind of thing ("Wiper", "Loader", "Backdoor") never matches alone.
- Matcher rules 4.
- Collector 2026-11-19.7.

## 3.4.3 (19 November 2026)

- Second precision pass, on the re-derived mentions. Single-word aliases still led the false matches: Turla's ATT&CK aliases "Krypton" and "Summit", Cleaver's "Alibaba", Broomstick's "Oyster", TargetCompany's "Fargo", Milan's "James", Industroyer's "Crash", and Malpedia and leak-site names such as "Jason", "Glasses", "Rover", "Payload", "Dark" and "Beast".
- A single word now stands alone only when it is the name ATT&CK gives the object ("Turla", "Akira", "Qilin") or a KEV vendor's name. Every other single-word alias or family name needs a cue word beside it (gazetteer rules 3).
- A word counts as common in general news from 12 entries (was 40), or from 3 at twice its cyber-news rate (was 4) (matcher rules 3).
- Rising and new wait until the collection has run 14 days. On 19 November, two days after the source network started, 100 entities "rose" against an empty baseline. The Graph page says when the lists start. The rise score uses the days the baseline covers.
- Collector 2026-11-19.6.

## 3.4.2 (19 November 2026)

- Precision, from the first complete pass over the 67,830 stored entries. The most-named list held clear false matches, all from everyday words that MISP and Malpedia carry as aliases: Derusbi's "PHOTO" (94 entries), DONOT matching the words "do not" (73), Sea Turtle's "SILICON" (57), Earth Lusca's "Chromium" (78), the leak-site group "Global" (54), Broomstick's "Clean Up" (34), the "CALENDAR" family (34) and Qilin's "Agenda".
- Gazetteer rules (version 2):
  - An all-caps or camel-case word is still a word, so it is counted only capitalized, and only beside a cue when common.
  - A name made only of everyday words, or of four letters or fewer, needs a cue word.
  - A KEV vendor or product name outranks another entity's alias.
- Matcher rules (version 2):
  - A name of letters only matches as many words as it has.
  - Cue words are typed. Threat names need a threat word (ransomware, gang, hackers, APT, backdoor). Vendors need a vulnerability word (flaw, patch, zero-day, CVE). Generic words (security, cyber, attack, campaign, operation) no longer vouch.
- A change of either rules version re-derives every mention. Entries in the store are read again; older entry documents are matched again on their titles.
- Collector 2026-11-19.5.

## 3.4.1 (19 November 2026)

- The entities job's first live run read 876,000 rows in 95 seconds (251 MB of query results, 174 MB sent) and stored 1,375 mentions. The sources job stamps each insert with one `now()`, so up to 9,196 entries share a seen_at to the microsecond. The watermark kept a millisecond copy, which sorts before all of them, so the job reread the same 3,000 entries until its budget ran out. The job was paused (lease held) at 15:27 UTC. The watermark now keeps seen_at as text at full precision, and a batch that does not move it stops the run.
- Collector 2026-11-19.4.

## 3.4.0 (19 November 2026)

- Entity graph. A gazetteer built daily in the site build (`pipeline/build_gazetteer.py`, published at `/data/entity_gazetteer.json`) holds about 7,900 entities with 11,100 names: ATT&CK groups, software and campaigns, MISP threat actors, Malpedia families (new source: the MISP galaxy Malpedia cluster, CC BY-SA 4.0), leak-site extortion groups, KEV vendors, products and CVEs, with 5,700 curated relationships. Same-thing entries collapse: a MISP actor into the ATT&CK group it cites or whose alias it bears, a leak-site group into the ATT&CK group or Malpedia family of its name.
- The collector's new `entities` job (every slot, after the sources job) reads each collected entry and advisory once and stores the entities it names (`ti.mention`, with the entry in `ti.mdoc`, both kept 400 days). Matching is deterministic: multi-word and digit names in any case, single words only capitalized and, when common in general news (measured daily over the collection), beside a cue word; product names beside their vendor; countries only beside another entity.
- `/api/graph` serves the summary (rising and new entities, the most named per type, the strongest co-mentions by entries times normalized PMI, curated relationships), an entity's card, the entries two entities share, and name lookup. The new Graph page (tab 8) draws the co-mention network and each entity's neighbourhood; search hits list the entities they name. TAXII 2.1 gains an entity graph collection with curated and observed (co-mention) relationships kept apart.
- Removed the Oracle A1 launcher (`ocia1`, `37j-oci.mjs` and its data sources row) after Sean dropped Oracle on 19 November; the hosting decision is deferred and documented in the work tracker.
- Collector auto-deploy: a lease held more than 20 minutes ahead is an operator's pause and no longer holds the switch, and the gdelt run and `op=status` are each asked again for up to two minutes after the pin. The first two 3.4.0 deploys rolled back because a warm instance still answered on the old bundle (once the status, once the run).
- Collector 2026-11-19.3. Schema: `ti.entity`, `ti.erel`, `ti.mdoc`, `ti.mention`, keyset indexes on `ti.item` and `ti.advisory`, lease row `entities`.

## 3.3.0 (19 November 2026)

- Retired the sample organizational estate at Sean's instruction: the platform is a public piece and has no client or organization behind it. Removed the Residual risk page and its calculations, the `assets`, `controls` and `exposure_darkweb` datasets (sample rows on documentation IP space and invented coverage figures), the AutoRecon and darknet-mcp-server ingests, the live exposure monitor (`/api/exposure`, `live_exposure`) with its HIBP and GreyNoise health probes, method rules A3b, B8 and B9, and follow-ons FP-002 and FP-007. Defense page and method wording that assumed an organization's own rule inventory, visibility or estate now speaks to any defender. The tabs renumber from 7 (Actors).
- Carry-forward datasets are now verticals, osint_tools, indicator_rules and chokepoints.
- Collector 2026-11-19.2 (health probes only).

## 3.2.2 (19 November 2026)

- The Neon console showed the project at 98.2% of its 5 GB monthly transfer while `data_transfer_bytes` read 3.23 GB. The allowance is shared by Postgres, object storage and Functions, and Function egress (what the function sends out, SQL request bodies included) is not in `data_transfer_bytes`. The runs' own `db.sent_kb` showed the sources job sending about 4.2 MB a run (19 MB an hour): every entry of every feed it read, summaries included, with ON CONFLICT dropping the ones already stored. The sources job was paused (its lease held) with Sean's approval on 19 November at 03:10 UTC.
- The sources job now sends 12 characters of each entry's fingerprint, gets back the ones not stored, and inserts only those. Its result reports `entries` (read) and `new_entries` (sent).
- Collector 2026-11-19.1.

## 3.2.1 (18 November 2026)

- Measured after 3.2.0 (20:33 to 23:23 UTC): bucket reads 2.1 MB an hour (atlas 0.97, bundle 0.54, triage mirror 0.53, the A1 retrier's settings and bootstrap 0.05), query results 2.35 MB an hour (triage 0.86, of which one six-hourly full mirror refresh was 1.8 MB; sources 0.47; GDELT 0.43; infra 0.31). The meter rose about 5.9 MB an hour against the 6.2 MB an hour that 5 GB allows for the rest of November.
- GDELT reads the world atlas only when a file arrives to be parsed (half the runs on 18 November found none), and concurrent callers share one atlas read. The triage mirror's full refresh is daily instead of six-hourly; the row count check and the verifier overlay already keep the mirror exact between refreshes.
- Expected: about 0.7 MB an hour less, so about 5.2 MB an hour, and November near 4.7 GB.
- Collector 2026-11-18.6.

## 3.2.0 (18 November 2026)

- Transfer, storage side. Neon's transfer meter counts object storage reads as well as query results. The bucket's GET log for 07:08 to 17:24 UTC on 18 November held 86 MB, about three quarters of the meter's rise over those hours: the world atlas (28.7 MB, 38 reads at 756 KB), the code bundle (23.6 MB, 60 cold starts), the bundle's kept copy (14.9 MB, read back on every cold start to check it was there), the triage mirror (14.8 MB) and the triage evaluation set (2.6 MB). The 3.0.4 mirror had moved the triage window's reads from Postgres to the bucket at a third of the size, so it still saved transfer, though less than its note claimed.
- The loader reads the bundle from a gzipped copy (`code/collector.mjs.gz`, 135 KB for 400 KB) when that copy holds the pinned source, and from the plain object otherwise; it keeps its fallback copy gzipped and checks for it with HEAD. Reference files (the atlas, the evaluation set, the link list, the source registry) are read from gzipped copies first (`refGet`; the atlas is 229 KB gzipped). The triage window's mirror is kept in memory by the instance that wrote it, so a triage run reads the object once instead of twice. `op=push` takes `gz=1` to upload a gzipped copy.
- Transfer, Postgres side. Each run's `db` record put the triage evaluation first among query results (232 KB an hour) although the evaluation is complete and makes no request. A complete evaluation under the current prompt now returns on its stored summary and reads the gold set again once a day. The sources job (126 KB a run), infra (184 KB) and GDELT (92 KB) read what their work needs; they leave Neon with the database move.
- Expected effect: bucket reads from about 8.6 MB an hour to about 2.5 MB, query results from about 2.4 MB an hour to about 2.1 MB, and the meter from about 11.5 MB an hour to about 5 MB. At that rate November ends near 4.4 GB of the 5 GB allowance.
- Collector 2026-11-18.5; loader redeployed.

## 3.1.1 (18 November 2026)

- Transfer accounting both ways: each run records the bytes it sent with its queries (`db.sent_kb`) beside the bytes it read (`db.kb`), to reconcile the jobs' share against Neon's meter.
- The A1 launcher shows its public key again whenever Oracle rejects its signature, so a lost or replaced key can be registered without a redeploy.
- Collector 2026-11-18.4.

## 3.1.0 (18 November 2026)

- Database on Oracle Cloud, groundwork. Neon transfer kept running at about 11 MB an hour after 3.0.4 and 3.0.5, which reaches the Free plan's 5 GB around 25 to 27 November. The database moves to an Always Free Oracle Ampere A1 server (10 TB of outbound transfer a month). `ops/oracle/` holds the server bootstrap (Postgres 17 on the local socket, SearXNG, Caddy with automatic HTTPS, nightly dumps, host hardening), the SQL gateway that answers Neon's SQL-over-HTTP contract so the collector changes only its URL and credential (tested with the collector's client against Postgres: types, JSON, transactions, rollback on error), and the migration tool.
- The collector reads `TI_SQL_URL` and `TI_SQL_TOKEN` when set, and otherwise uses Neon. Each run records the query-result bytes it read (`db.kb`), which makes the transfer budget measurable per job.
- Chicago had no free A1 capacity in any availability domain on 18 November, and the tenancy's limit for AMD micros is zero. The new `ocia1` job asks for the A1 server in every slot until a launch succeeds, then returns at once. It signs Oracle API requests with a key it generates itself, whose private half never leaves the bucket.
- Collector 2026-11-18.3.

## 3.0.5 (18 November 2026)

- Search fallback, second pass. Live, the 3.0.4 fallback for "Optimizely security incident November 2026 malicious code supply chain attack" matched 1,672 entries and ranked generic supply chain stories first, because every word under the 3 percent line counted alike. The fallback now requires the rarest name in the query (a capitalised word: Optimizely, Bybit), or the rarest word when the query names none, and ranks entries that also carry the other distinctive words first: 114 Optimizely entries.
- Report breadth. A report subject of two or more words with fewer than 15 entries that carry every word ("Optimizely breach": 6) adds the entries that carry its name after them, so the evidence and the further-reporting list reach the subject's full coverage (114 entries). Live on 3.0.4, Google News links resolved through the article endpoint: four of five pages read where none had been.
- Collector 2026-11-18.2.

## 3.0.4 (18 November 2026)

- Postgres transfer. The Free plan allows 5 GB a month of data returned through the Neon proxy and suspends compute past it; on 18 November the project had used 2.97 GB with 13 days left. pg_stat_statements (now enabled) put the triage window first: two full reads of the 72-hour window an hour (the stored stories new titles join, then the published list), about 1.4 MB, and the hourly evaluation run read it again. The window now lives as a gzipped mirror in the bucket; a run reads only the rows labelled since, the verified rows and a count, and falls back to a full read every six hours, on a count mismatch, or when the mirror is missing. The fires job returned all 9,400 prior cells to judge novelty; it now returns only the prior cells today's detections touch. Search runs its four statements in one round trip.
- Search. A query of three or more words that no entry carries in full falls back to its distinctive words (those in at most 3 percent of the window's entries), all of them, then any of them, and the page says so. An agent query such as "Optimizely security incident November 2026 malicious code supply chain attack" had returned nothing.
- Reports. All five types ran on Optimizely after 3.0.3 (technical 127 s and 9 sources, brief 101 s and 7, executive 68 s and 19, summary 68 s and 6, practitioner 138 s and 15), but the summary's revision round added no citation although 108 platform entries from 102 publishers covered the subject. The revision now names the uncited sources from publishers the draft does not cite, and a report closes with "Further reporting in the collection": up to 15 entries that matched the subject search, one per uncited publisher, listed as coverage the model did not check fact by fact. Google News links are decoded to the publisher's URL (the id itself for older links, Google News's article endpoint for current ones) before the Bing title search, which had missed four of four links in one run.
- Collector 2026-11-18.1.

## 3.0.3 (17 November 2026)

- Report reliability. A technical deep-dive on Optimizely failed when three free models in turn ran past the 110-second deadline with a context swollen by full pages. The agent now keeps its working context under 90,000 characters (older tool results cut to their opening 1,200 characters, pages read to 7,000), gives a model that misses its deadline or is rate-limited one more try on half that context, writes the report without tools once two models have failed, reasons at low effort in tool rounds and medium effort for the writing, and allows 150 seconds a tool round, 240 for the writing and nine minutes in all. A failed report shows its error and a Retry button.
- Collector 2026-11-17.9.

## 3.0.2 (17 November 2026)

- Corroboration depth for agentic reports: a draft citing fewer than eight distinct sources (or all of them, when fewer were seen) goes back to the model once to corroborate each key fact from the listed sources; the revision is kept when it cites more. The first practitioner report (Optimizely, retail SOC direction) started at once and finished in 144 seconds but cited 4 sources.
- Collector 2026-11-17.8.

## 3.0.1 (17 November 2026)

- First production runs of 3.0: the sources job read 520 feeds in 150 seconds with none failing (19 healed: 17 through Google News, 2 through discovery) and stored 15,190 entries; the store held 21,835 entries from 1,891 publishers. A search for Optimizely returns 77 entries from 72 publishers. The first agentic report (an intelligence brief on the Optimizely script hijacking) took about three minutes on nvidia/nemotron-3-ultra-550b-a55b:free.
- Reports start the moment they are queued; the upload trigger and the scheduled job remain as fallbacks (the first report waited 11 minutes for them).
- The report agent resolves Google News links to the publisher's page before reading them, and names the publisher of every web result.
- TAXII 2.1 paths answer with the trailing slash the specification uses.
- Collector 2026-11-17.7.

## 3.0.0 (17 November 2026)

- Source network. 863 validated feeds replace the 44 news feeds and the 6-hourly blog reading: 417 research and CTI blogs, 60 security news outlets, 25 CERTs and agencies, 12 vulnerability sources, 198 regional and world news feeds, 14 think tanks, maritime, defense and community feeds, and 116 Google News query feeds (cyber topics in English and 28 other language and country editions, two queries a theater). The registry (`data/feeds.json`) merges a curated core with four open lists; `pipeline/feeds_build.py` validated all 2,048 candidates and kept those with an entry in the last 180 days. Feeds are read every 20 minutes, hourly or every four hours by volume, with conditional requests. A failing feed heals itself through its stored alternate, a feed found on the publisher's pages, or a Google News site: feed; 27 core outlets that refuse cloud requests (among them Dawn, Pakistan Today, The News International, the Associated Press of Pakistan, Addis Standard, The Reporter, Borkena, The EastAfrican, ReliefWeb, Cybernews, ISW and SC Media) are read that way, which restores Pakistani and Ethiopian press. A weekly workflow rebuilds, validates and ships the registry.
- Search. One search box on every page and a Search & reports page: full text over everything collected in 45 days (title and publisher summary), the advisories, and the platform's own judgments, evidence items, theaters, ATT&CK groups and warning indicators, with the machine-triage label on each hit, one row per story with its other carriers, a day histogram and filters. On 17 November the collector held 12 reports of the Optimizely script hijacking from 12 publishers within hours, which no page could surface; the search finds them.
- Agentic reports. From any search: an intelligence brief, executive summary, technical deep-dive, technical summary or practitioner report, with an optional direction of the reader's own. A free reasoning model on OpenRouter (chosen at run time from the free models with tools and a 200k-token or larger context, handing over to the next on failure) starts from the platform's collected reporting and corroborates it with tool calls the collector answers: platform search, web search (Bing News, Google News and DuckDuckGo free; Tavily, Brave or SearXNG when configured) and page reading. Every claim cites a numbered source the agent was given; the source list is built by the code. Reports have their own links, a library and Markdown download; limits per address and per day keep it free.
- Detection coverage by judgment (Defense page): each judgment's ATT&CK technique scope (its vector's techniques, the techniques of the ATT&CK groups it names, techniques it cites) against the SigmaHQ rule index, with stable and high-severity counts and the techniques without a Sigma rule.
- TAXII 2.1 read-only server at `/taxii2/`: key judgments, advisories and agentic reports as STIX 2.1, with added_after polling, paging and manifests.
- Triage capacity for the larger network: a 400-title pool and up to eight labelling requests a run.
- Collector 2026-11-17.6.

## 2.8.1 (17 November 2026)

- The four candidate outlets refused the collector too (Borkena answers a challenge page, The Reporter Ethiopia 304, The News International and the Associated Press of Pakistan 403) and leave the list, which holds 44 outlets that answer. The collector notes every outlet tried and refused so none is retried. Pakistani press comes from The Express Tribune; Ethiopian press has no feed that accepts cloud requests, so the Horn of Africa reads two Somali outlets and the international wires.
- Collector 2026-11-17.5.

## 2.8.0 (17 November 2026)

- One lead per story across hours. A title that is the same story as one already labelled in the 72-hour window takes that story's label and joins it, with no model request; hourly feeds carry a story for hours after its first title. Stories labelled in different runs merge in the triage document when they carry the same theater label and the titles share at least four words and 70 percent of the shorter title's words (the three Kyiv bridge strikes headlines of 17 November, from Deutsche Welle and France 24, now read as one lead with its other carriers).
- Ethiopian and Pakistani press: Addis Standard and Pakistan Today refused the collector (HTTP 403). Two candidates each now take their place, Borkena and The Reporter for Ethiopia, The News International and the Associated Press of Pakistan; the first run shows which answer, and those that refuse leave the list.
- Collector 2026-11-17.4.

## 2.7.2 (17 November 2026)

- Infra job: four runs between 08:40 and 10:12 UTC on 17 November failed with "ON CONFLICT DO UPDATE command cannot affect row a second time" when a feed listed one address in two spellings (IPv6 in upper and lower case reads as one inet). Both upserts now keep one row per key. Collector 2026-11-17.3.
- Four panels threw or misread on live data while every offline check passed, because list and record cells arrive from the runtime as JSON text: the Sources page's advisory table and machine triage card, and the Method page's STIX export. The triage card and the Theaters page read the evaluation record as text, so the site kept the model's labels and the theater leads hidden after the evaluation passed on 16 November. All now read cells through `TI.list` and `TI.obj`.
- The Site workflow gains a browser check on the production service's current answers (`test/save_live.mjs`), so page code that throws on real data shapes fails the check before it reaches the public site.
- Theaters page: the leads table takes the full page width. Sources page: the news table names each theater beside its id.

## 2.7.1 (17 November 2026)

- Theater news, first production run: 43 of 46 feeds answered with 959 titles of the last 72 hours. Three refused the collector and are replaced: ReliefWeb (HTTP 406) by UN News, The EastAfrican (404) by Addis Standard, which adds Ethiopian press to the Horn of Africa, and Dawn (403) by Pakistan Today, which keeps Pakistani press beside The Hindu for South Asia.
- Runbook: after a function deploy, a warm instance of the previous deployment can answer for a few minutes; confirm the version with a run that includes a job the previous version also has.
- Collector 2026-11-17.2.

## 2.7.0 (17 November 2026)

- Theater news. A new hourly collector job reads 46 news feeds for titles, links and publication times: both parties' press where a theater has two (Ukrinform and Meduza, the Jerusalem Post and Middle East Eye, Dawn and The Hindu, Yonhap and NK News, Radio Tamazuj and Dabanga), regional outlets for the theaters that international wires cover thinly (the Horn of Africa, Sudan, the Sahel, Central Asia, Afghanistan and Pakistan, the Balkans and NATO's eastern flank), and maritime and defense trade press. The Sources page lists each outlet, what it answered and its titles of the last 72 hours. The triage tier reads the titles with the blogs and advisories, taking each kind in turn so none crowds out the others.
- Leads by theater. The machine tier's evaluation passed on 16 November at 749 of 1,007 gold items (theater accuracy 0.924, vector accuracy 0.787, false vector rate 0.01), so the site now shows its theater and vector labels, and the Theaters page lists the selected theater's leads of relevance 2 or more with the outlets that also carried the story and the second model's verdict. The table hides itself whenever a prompt or model change sends the tier back to evaluation. The daily run starts each theater's review from these leads.
- Citation repair queue. `pipeline/citation_queue.py` orders the cited pages the citation check found gone, not carrying their item, or carrying it only in part behind a ranked judgment, and gives each its repair: the publisher's new address or an archived copy, the dated article for a page that changes after it is cited (live prices, daily bulletins, briefs), or the page that carries the claim. The daily run repairs up to five a run and never deletes an item to clear the queue. Items computed from a dataset ("Feed data") are reported as `derived` and leave the mismatch count.
- Monitoring that tracks the running code. Every job run records the collector version it ran under; the failure count that opens an alert counts failures under the running version only (all failures stay in `failed_24h_all`), so a fault a deploy has fixed stops raising an alert at the deploy. The alert workflow measures a job's silence from the health record's own time, so a record written before a late scheduled run no longer makes hourly jobs read as silent. These two rules account for the open alerts on lists, leak sites, link health and advisories.
- GreyNoise leaves the documented gaps. Its keyless lookup refused cloud egress on and off from 3 to 9 November and has passed all 341 checks since 10 November; a failing streak is now a finding like any other feed's. The key stays optional.
- Blogs: 23 CTI blogs whose feed address discovery missed (among them Proofpoint, Fortinet, NCSC UK, Google Cloud threat intelligence, ESET, Wiz and Volexity) now carry their feed address directly.
- Collector 2026-11-17.1.

## 2.6.0 (16 November 2026)

- Competing hypotheses rated across the evidence base: all 370 evidence rows of the seven ranked judgments now carry a rating against each stated alternative (ledger R-0032). Every judgment holds against its tested alternatives. Four alternatives are marked as ones little evidence bears on, which names where collection is thin: a US clearance of Hormuz by force (KJ-02), law-enforcement pressure cutting extortion (KJ-04), enforcement reducing North Korean placements (KJ-05) and eviction of the PRC actor from carriers (KJ-07).
- The model request cap follows the OpenRouter account. A credited account (1,000 free-model requests a day) gets a cap of 600, up to three labelling requests a run and up to eight evaluation batches a run; an account on the free tier keeps 45 and one.
- Ten more advisory feeds, each confirmed live: Sophos, GitLab, Chrome releases, Zero Day Initiative, JPCERT/CC, Japan Vulnerability Notes, CERT-Bund (BSI), CERT-FR alerts and advisories, NCSC-NL. Twenty-four in all. An entry a feed lists twice, or a page two feeds carry, is stored once (the first deploy of this release failed on a duplicate and the loader fell back to the previous bundle, as designed).
- Calibration by likelihood term on Method, and a print or save-as-PDF button on the Brief.

## 2.5.0 (16 November 2026)

- Labelling has first call on the day's model requests. The verifier and the evaluation spend only what is left above labelling's reserve for the remaining hours; on 16 November the shared budget ran out by 15:00 UTC and nine hourly runs labelled nothing.
- Actor ledger. Names the triage tier kept over 30 days, with stories, publishers and the latest headline, matched in the browser to MITRE ATT&CK groups by name or alias and to the ranked judgments that name them.
- Corroboration by judgment on Method: publishers and source categories behind each ranked judgment's supporting items, with a flag when support leans on one origin.
- Advisories as STIX 2.1 on Method: vulnerability objects by CVE, labelled when KEV lists them, and one report per advisory.
- Seven days in review on the Brief: level and trend moves, judgment and indicator changes, items added by theater, outcomes recorded and lead use.
- The validator warns for each ranked judgment whose evidence still lacks ratings against its alternatives, so the daily run sees the backlog.

## 2.4.0 (15 November 2026)

- KEV watchlist. Advisory CVEs that KEV does not list are ranked by a fixed weighted score over EPSS percentile, edge-device publisher, exploitation wording, publisher count and the vendor's share of KEV additions. First scores are kept and the ranking is scored against what KEV lists afterwards (NDCG and top-decile capture); the first figures appear after a week of tracking.
- Verifier. A second free-model request re-labels relevance 3 stories; disagreement lowers the story to 2. It can lower a label and never raise one.
- Competing hypotheses. Evidence rows can rate their item against each alternative a judgment states (`ach`), the validator checks the ratings, and Method publishes the matrix per ranked judgment. The daily run fills the ratings as it reviews each judgment.
- Lead watch tightened. Generic phrases ("Extortion Group", "North Korean", agency and vendor names) no longer count as actors, in the collector and in the watch; a relevance 3 lead that carries a ranked judgment's theater is raised.

## 2.3.0 (15 November 2026)

The machine tier in production, measured, and wired to the analyst run.

- Machine triage live on free models. Requests ask for low reasoning effort with a 12,000-token allowance after the first production run returned empty answers from reasoning models; an empty answer records its finish reason.
- Story clustering. New titles are grouped into stories (shared words, or a shared CVE identifier) before triage, one request covers up to 25 stories, and a story's label is stored for every publisher that carried it. The lead list shows one row per story with the other publishers.
- KEV marks on leads. CVE identifiers are read from the advisory feed and from the title, and matched to the KEV catalog the advisory job last read.
- Intraday lead watch. Twice an hour, without a model, one GitHub issue (`lead-watch`) stays open while a relevance 3 lead names a KEV CVE or an actor a ranked judgment names. The daily run opens those leads first. No level moves between analyst runs.
- Lead feedback (`leads.json`). The analyst run records what it did with every lead it opened: used, duplicate, rejected or wrong. Method publishes the tier's precision from that record.
- Triage evaluation on the schedule: one batch an hour at :19 until the 1,007 analyst-labelled items are scored.
- Six more advisory feeds, each confirmed live: Canadian Centre for Cyber Security, NCSC (UK) reports, MS-ISAC, Splunk, Tenable, AWS security bulletins. Fourteen in all.

## 2.2.0 (14 November 2026)

Proof for the citations, a wider collection surface, and a machine reading tier that runs through the day without spending the analyst model.

### Analytic integrity
- Citation verification. `pipeline/verify_citations.py` fetches every cited page without a model and classes the result: the item's stored excerpt found on the page, the title's figures and names found, a weak match, a mismatch, a page that needs a browser, a publisher that refuses automated requests, or a page that is gone. The Site workflow runs it on every build, keeps its state between runs, and rechecks each page every 45 days. Method publishes the result per item and in aggregate.
- Excerpts. From I-1126 each item carries `excerpt`, 60 to 400 characters copied from the fetched page, and `fetched_at`. The excerpt stays in the repository; the site publishes only whether one exists. A new item whose page is gone or whose excerpt is absent from the page fails the build.
- `main` is protected. The daily run opens a pull request, the `site` check validates, verifies citations and tests it, and only a passing check merges.
- Marking moved from TLP:AMBER to TLP:GREEN on the page, the STIX export and the judgments: the site surfaces public data through public interfaces. PAP:AMBER stays.

### Collection
- Vendor and CERT advisories (`psirt` job, every three hours): Fortinet, Palo Alto Networks, Cisco, SonicWall, Ivanti, Microsoft MSRC, CISA and CERT-EU, each from its own feed, with CVE identifiers extracted and cross-referenced with CISA KEV. Served at `/api/context?type=psirt` and shown on Sources.
- Machine triage (`triage` job, hourly): a free hosted model labels the titles the blogs and advisory jobs collected (relevance, vector, theater, actors) under closed lists and deterministic rule checks, inside a daily request budget. Output is a lead list marked "Machine triage, unreviewed" at `/api/context?type=triage`; the tier writes no judgment, ThreatCon or evidence item. It ships dark and makes no request until `OPENROUTER_API_KEY` is set in the collector's environment.
- Triage evaluation (`triageeval`, on demand): the tier's labels are scored against the analyst's own on the 1,007 evidence items (`lib/triage-gold.json`). The site hides the model's vector and theater labels until the full set clears the published thresholds.
- Probes: the Wikidata check accepts a ranged answer, blocklist.de is asked for one kilobyte, and the NGA broadcast-warning gap covers the HTTP 503 it now returns.
- `collector-deploy.yml` pins its actions to commit hashes.

### Fixes
- The collector test's GDELT fixture follows the clock. Pinned to 17 October, it left the 30-day recheck window on 14 November and would have failed every later deploy.
- The validate and verify steps of the Site workflow run under `pipefail`; `tee` had been masking a failing validator's exit code.

## 2.1.0 (13 November 2026)

A review of the whole platform (site, service, collector, pipeline, data, workflows, tracker and the scheduled reassessment) and the upgrade that came out of it. Findings and the backlog they opened are in the Notion page "KTI platform review, 13 November 2026".

### Analytic integrity
- Change log. `data/authored/history.json` records one event whenever a theater's ThreatCon level or trend, a judgment's title, likelihood, severity, status, rank or horizon, a warning indicator's state, or a vector's level or trend moves. The validator writes it and `--check` refuses a build whose tracked values differ from it. Backfilled from Git to 30 October 2026 by `pipeline/backfill_history.py` (151 baseline rows, 5 changes across runs R-0012 to R-0024).
- Judgment horizons. Every live judgment carries `horizon`, the date by which it is scored. A reassessment fails while a horizon has passed without an outcome and a new horizon.
- Forecast record. `data/authored/outcomes.json` holds one row per passed horizon with the outcome and the cited items behind it; the validator derives the Brier score. KJ-01 and KJ-02 were scored for their 3 November horizon (both held) and re-issued with new horizons; their titles no longer read "through the midterms" ten days after the midterms.
- Review cadence. `review_by` is derived from `last_reviewed` and the level (CRITICAL and HIGH 2 days, ELEVATED 4, GUARDED and NORMAL 7). A reassessment fails while a theater is past it, a ranked judgment has gone 7 days without review, or a requirement has gone 35.
- Currency rules fail the reassessment and print as warnings under `--check`, so an overdue review never blocks a feed deploy.
- More validator rules: item lane and date precision, no future publication date, a headline-only item at credibility 3 or lower, ICD-203 likelihood terms, judgment status, a 3,500-character cap on a theater's basis, and the remaining writing rules that a pattern can catch ("X is not Y. It is Z.", "x becomes y when z", negative-then-positive pairs, more than two em dashes in a field). Checks per run rose from about 48,000 to about 125,000.
- Data corrections: I-066 (a headline-only item) regraded from credibility 2 to 3; I-725 date precision normalised; the basis of T-RSY, T-HRM, T-UKR and T-SDN cut from as much as 6,958 characters of accumulated daily entries to the standing rationale plus the newest developments.

### Site
- Brief leads with "Since the last reassessment": the latest run's logged changes, the net change in cited items, the last ThreatCon level change on record and the changes of the previous 14 days.
- Judgment cards show the date each is scored by. Theater detail shows when the current level and trend took effect.
- Method gains the forecast record (outcomes, Brier score, open horizons) and the full change log.
- `/feed.json`: a JSON Feed with one entry per run and the changes it logged.
- Security headers on every response: a content security policy that keeps scripts, styles, fonts and connections to this origin and forbids framing, `nosniff`, a referrer policy, a permissions policy and a cross-origin opener policy.
- Tabs follow the WAI-ARIA pattern (one tab stop, arrow keys, Home and End, `aria-controls`). In-page links open the page they point into. A print stylesheet turns the open page into a handout.
- The STIX export carries each judgment's horizon.

### Operations
- The operator host (`threat-feeds-skilfoys-projects.vercel.app`) stopped following production deploys on 2 November and served that day's build and service code for eleven days; runs R-0013 to R-0024 read it and recorded stale catalog versions in the ledger. The workflow now points it at every deployment, and the runbook reads site data from the public host.
- The smoke test fails when the public site serves a commit other than the one just deployed, when the security headers are missing, or when the change feed is absent.
- "Reassessment watch" (`.github/workflows/reassessment-watch.yml`): twice a day, without a model, one issue stays open while the ledger holds no daily reassessment from the last 25 hours or a review is overdue.
- "Collector alerts" no longer raises the maritime job for failing with "no source answered": all four of its sources are documented gaps, and that failure restates them. A silent job or another error still raises it.
- Site and watch workflows pin their actions to commit hashes. `collector-deploy.yml` is left on tags until the next collector change, because editing it starts a run that waits at the production approval gate.

### Not changed
- The collector (`neon/`), the service routes (`api/`, `lib/`), verticals, controls, assets, exposure, OSINT toolkit, indicator rules and chokepoints.
- The TLP:AMBER and PAP:AMBER markings, by the owner's standing choice.
