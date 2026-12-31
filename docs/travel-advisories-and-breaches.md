# Travel advisories and the public breach list

Two keyless collector jobs, each published as a document the site reads through `/api/context`.

## Travel advisories (U.S. State Department)

Job `advisories`, every six hours at :19 UTC (03, 09, 15 and 21), document `advisories`, dataset `live_advisories`,
shown on the Map page in the card "Travel advisories".

- **Read.** `https://cadataapi.state.gov/api/TravelAdvisories` (JSON array of `Title`, `Link`, `Category`, `Summary`,
  `Published`, `Updated`). If it fails or returns nothing readable, the job reads the RSS feed
  `https://travel.state.gov/_res/rss/TAsTWs.xml` (same titles, links, dates and a country tag per item).
- **Row.** One per country: `cc` (two-letter code from the feed's country tag, null when it has none), `country`,
  `level` 1 to 4 with `level_text`, `published_at`, `updated_at`, a plain-text `summary` (600 characters), `link`, and
  `prev_level` and `level_changed_at` when the level differs from the previous document's. A title with no level 1 to 4
  (a worldwide caution) is not a country row.
- **Guard.** Fewer than 100 country rows is a partial answer: the job fails and the last good document stays.
- **Terms.** A U.S. government work, public domain. The card names the Department and links to its page.
- **Reading it.** The level is the Department's advice to U.S. travellers and follows U.S. policy and the risk to U.S.
  citizens; it is not a measure of conditions in the country and it can lag events. It is not an input of the country
  scores (3.19.0); country pages can show it beside them from `live_advisories`, matching on `cc`.

## Public breach list (Have I Been Pwned)

Job `breaches`, daily at 04:19 UTC, document `breaches`, dataset `live_breaches`, shown on the Ransomware page in the
card "Public breach list".

- **Read.** `https://haveibeenpwned.com/api/v3/breaches` with no key (the account-search endpoints need a paid key and
  are not used). The read declares the collector and the public data-sources page as its user-agent, with no personal
  contact.
- **Document.** Counts (breaches, accounts, added in 30 and 90 days, with passwords exposed, sensitive ones left
  unlisted, fabricated and spam ones excluded), the newest 200 breaches added in the last 90 days (`recent`), the 25
  largest on the list (`largest`) and the data classes most often exposed in the window (`class`).
- **Left out.** Fabricated breaches, spam lists and sensitive breaches (the ones HIBP withholds from public search) are
  not listed; the document counts the sensitive ones. Retired breaches stay in the totals and are marked.
- **Guard.** Fewer than 300 breaches is a partial answer: the job fails and the last good document stays.
- **Terms.** CC BY 4.0: the credit "Have I Been Pwned" with a link to haveibeenpwned.com is required. The document
  carries `attribution` and `attribution_url`, and the card prints and links the credit.
- **Reading it.** An account is an address, not a person. A breach date is when it happened; HIBP often loads it long
  after, so "added" is when this list learned of it.

## Installing on the local collector

1. Lease rows: a job with no row now creates it on first use (3.20.0), and they are in `neon/schema.sql`; applying
   `INSERT INTO ti.lease (job) VALUES ('advisories'), ('breaches') ON CONFLICT DO NOTHING;` by hand is harmless.
2. Install the built `collector.mjs`. Nothing else is needed: no key, no environment variable.
3. After the first runs check `ti.run` for `advisories` and `breaches` and read the documents' `count`. The sandbox this
   was written in could not reach either host, so the field names are from the published formats and the first run on
   super2 is the real test.
