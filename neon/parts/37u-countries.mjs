// ---------------------------------------------------------------- country scores (3.18.0)
// One score per country from 0 to 100 and four parts, each built only from what the collector holds, each shown beside
// the number it came from. There are no hand-set baselines: a part is the country's place among the countries that show
// the signal in the last 24 hours, so a country that is always busy stays high and a quiet one rises only when it is
// busier than most. How unusual the day is for the country itself is shown apart, as a z score against its own
// 28 days, and is not part of the score.
//   conflict    GDELT material-conflict events in 24 hours (ti.gdelt_country)
//   reporting   stories of relevance 2 or 3 in the machine triage that name the country (ti.triage joined to ti.mention),
//               counted once per story, with the publishers carrying them
//   disruption  the larger of two places: IODA outage hours at warning or critical level, and thermal detections over the
//               last two UTC days in the fire-watch areas (ti.fire_cell)
//   cyber       distinct publishers naming the country beside a threat entity (actor, extortion group, malware, tool)
// The score is the mean of the parts whose source answered in the window. Leak-site victims by country, sanctions and
// travel advisories are not inputs: the collector does not keep the first two per country and advisories are not built.
// The score is a ranking of what the collection saw, not a forecast, and says nothing about a country's stability.
// Every run stores each country's score (ti.country_score), so the 24-hour change and the 7-day line are the collector's
// own earlier readings and cannot be restated.
export const COUNTRY = { HOURS: 24, BASE_DAYS: 28, KEEP_DAYS: 45, MIN_PEERS: 10, HEADLINES: 5, ROWS: 120, SERIES_STEP_H: 6, SERIES_DAYS: 7, DELTA_WINDOW_H: [21, 27],
  PARTS: ['conflict', 'reporting', 'disruption', 'cyber'] };

// A value's place among the countries that show the signal: the share of them it beats, ties counted half. The
// denominator is never below MIN_PEERS, so a country alone in a thin signal does not read as 100.
export function placeOf(value, all, minPeers = COUNTRY.MIN_PEERS) {
  const v = Number(value);
  if (!(v > 0)) return 0;
  const pos = all.map(Number).filter((x) => x > 0);
  let below = 0, tie = 0;
  for (const x of pos) { if (x < v) below++; else if (x === v) tie++; }
  return Math.round(((below + tie / 2) / Math.max(pos.length, minPeers)) * 1000) / 10;
}
export const scoreOf = (parts) => {
  const live = COUNTRY.PARTS.map((p) => parts[p]).filter((p) => p && p.ok);
  return live.length ? Math.round((live.reduce((s, p) => s + p.place, 0) / live.length) * 10) / 10 : null;
};
const zOf = (last, mu, sd) => (last == null || mu == null ? null : Math.round(((Number(last) - Number(mu)) / Math.max(Number(sd) || 0, Math.sqrt(Math.max(Number(mu), 1)))) * 10) / 10);

export async function jobCountries() {
  const t0 = Date.now(), H = COUNTRY.HOURS;
  await sqlTx([
    [`CREATE TABLE IF NOT EXISTS ti.country_score (cc text NOT NULL, at timestamptz NOT NULL, score real NOT NULL, parts jsonb NOT NULL DEFAULT '{}'::jsonb, PRIMARY KEY (cc, at))`],
    [`CREATE INDEX IF NOT EXISTS country_score_at ON ti.country_score (at)`],
  ]);
  const [conf, confBase, rep, heads, out, fire, fireBase, cyb, srcs] = await sqlTx([
    [`SELECT iso2 AS cc, sum(m)::real AS last24 FROM ti.gdelt_country WHERE slot > now() - make_interval(hours => $1::int) GROUP BY 1 HAVING sum(m) > 0`, [H]],
    [`WITH d AS (SELECT iso2, date_trunc('day', slot) AS dd, sum(m)::real AS m FROM ti.gdelt_country WHERE slot > now() - make_interval(days => $1::int) AND slot <= now() - make_interval(hours => $2::int) GROUP BY 1, 2)
      SELECT iso2 AS cc, avg(m)::real AS mu, stddev_samp(m)::real AS sd, count(*)::int AS days FROM d GROUP BY 1`, [COUNTRY.BASE_DAYS, H]],
    [`SELECT substr(m.eid, 9) AS cc, count(DISTINCT COALESCE(t.cluster, t.link))::int AS stories, count(DISTINCT t.source)::int AS publishers
      FROM ti.mention m JOIN ti.triage t ON t.link = m.link
      WHERE m.eid LIKE 'country:%' AND m.published > now() - make_interval(hours => $1::int) AND t.relevance >= 2 GROUP BY 1`, [H]],
    [`WITH sc AS (SELECT COALESCE(cluster, link) AS story, count(DISTINCT source)::int AS n, (array_agg(DISTINCT source) FILTER (WHERE source IS NOT NULL))[1:12] AS names
        FROM ti.triage WHERE COALESCE(published, at) > now() - interval '4 days' GROUP BY 1),
      x AS (SELECT substr(m.eid, 9) AS cc, COALESCE(t.cluster, t.link) AS story, t.link, t.title, t.source, t.relevance, t.theater, t.published,
          row_number() OVER (PARTITION BY substr(m.eid, 9), COALESCE(t.cluster, t.link) ORDER BY t.relevance DESC, t.published DESC) AS one
        FROM ti.mention m JOIN ti.triage t ON t.link = m.link
        WHERE m.eid LIKE 'country:%' AND m.published > now() - make_interval(hours => $1::int) AND t.relevance >= 2),
      y AS (SELECT x.*, row_number() OVER (PARTITION BY cc ORDER BY relevance DESC, published DESC NULLS LAST) AS rk FROM x WHERE one = 1)
      SELECT y.cc, y.link, y.title, y.source, y.relevance, y.theater, y.published, coalesce(sc.n, 1) AS n_sources, coalesce(to_jsonb(sc.names), '[]'::jsonb) AS carriers
      FROM y LEFT JOIN sc ON sc.story = y.story WHERE y.rk <= $2 ORDER BY y.cc, y.rk`, [H, COUNTRY.HEADLINES]],
    [`SELECT cc, round(max(EXTRACT(epoch FROM (least(coalesce(end_at, now()), now()) - greatest(start_at, now() - make_interval(hours => $1::int)))) / 3600)::numeric, 1)::real AS hours, count(*)::int AS events
      FROM ti.disruption WHERE source = 'ioda' AND level IN ('warning', 'critical') AND coalesce(end_at, now()) > now() - make_interval(hours => $1::int) AND cc IS NOT NULL GROUP BY 1`, [H]],
    [`SELECT cc, sum(n)::int AS n2 FROM ti.fire_cell WHERE day >= (now() AT TIME ZONE 'UTC')::date - 1 AND cc IS NOT NULL GROUP BY 1`],
    [`SELECT cc, (sum(n)::real / greatest(count(DISTINCT day), 1))::real * 2 AS mu2, count(DISTINCT day)::int AS days FROM ti.fire_cell
      WHERE day >= (now() AT TIME ZONE 'UTC')::date - $1::int AND day < (now() AT TIME ZONE 'UTC')::date - 1 AND cc IS NOT NULL GROUP BY 1`, [COUNTRY.BASE_DAYS]],
    [`SELECT substr(c.eid, 9) AS cc, count(DISTINCT c.host)::int AS publishers, count(DISTINCT c.link)::int AS n
      FROM ti.mention c JOIN ti.mention t ON t.link = c.link AND t.eid NOT LIKE 'country:%' AND t.eid NOT LIKE 'cve:%' JOIN ti.entity e ON e.id = t.eid AND e.t IN ('actor', 'extortion', 'malware', 'tool')
      WHERE c.eid LIKE 'country:%' AND c.published > now() - make_interval(hours => $1::int) GROUP BY 1`, [H]],
    // Which sources answered in the window at all: a part whose source is silent is left out of every score, not scored as zero.
    [`SELECT (SELECT count(*) FROM ti.gdelt_country WHERE slot > now() - make_interval(hours => $1::int))::int AS gdelt,
      (SELECT count(*) FROM ti.triage WHERE at > now() - make_interval(hours => $1::int))::int AS triage,
      (SELECT count(*) FROM ti.mention WHERE published > now() - make_interval(hours => $1::int))::int AS mention,
      (SELECT count(*) FROM ti.disruption WHERE source = 'ioda' AND last_obs > now() - interval '12 hours')::int AS ioda,
      (SELECT count(*) FROM ti.fire_cell WHERE day >= (now() AT TIME ZONE 'UTC')::date - 1)::int AS fire`, [H]],
  ]);
  const ok = { conflict: srcs[0].gdelt > 0, reporting: srcs[0].triage > 0 && srcs[0].mention > 0, disruption: srcs[0].ioda > 0 || srcs[0].fire > 0, cyber: srcs[0].mention > 0 };
  const by = new Map(), row = (cc) => by.get(cc) || by.set(cc, { cc, raw: {} }).get(cc);
  const base = new Map(confBase.map((b) => [b.cc, b]));
  for (const c of conf) { const b = base.get(c.cc); Object.assign(row(c.cc).raw, { conflict_24h: c.last24, conflict_z: b && b.days >= 7 ? zOf(c.last24, b.mu, b.sd) : null }); }
  for (const r of rep) Object.assign(row(r.cc).raw, { stories: r.stories, publishers: r.publishers });
  for (const o of out) Object.assign(row(o.cc).raw, { outage_hours: Number(o.hours) || 0, outage_events: o.events });
  const fb = new Map(fireBase.map((b) => [b.cc, b]));
  for (const f of fire) { const b = fb.get(f.cc); Object.assign(row(f.cc).raw, { thermal_2d: f.n2, thermal_ratio: b && b.days >= 7 && b.mu2 > 0 ? Math.round((f.n2 / b.mu2) * 10) / 10 : null }); }
  for (const c of cyb) Object.assign(row(c.cc).raw, { cyber_publishers: c.publishers, cyber_entries: c.n });
  const col = (k) => [...by.values()].map((r) => r.raw[k] || 0);
  const all = { conflict: col('conflict_24h'), stories: col('stories'), outage: col('outage_hours'), thermal: col('thermal_2d'), cyber: col('cyber_publishers') };
  const names = new Map(); for (const [cc, ns] of CA_NAMES) names.set(cc, ns[0]);
  const scored = [];
  for (const r of by.values()) {
    const x = r.raw;
    const parts = {
      conflict: { ok: ok.conflict, place: ok.conflict ? placeOf(x.conflict_24h, all.conflict) : null, value: x.conflict_24h || 0, z: x.conflict_z == null ? null : x.conflict_z },
      reporting: { ok: ok.reporting, place: ok.reporting ? placeOf(x.stories, all.stories) : null, value: x.stories || 0, publishers: x.publishers || 0 },
      disruption: { ok: ok.disruption, place: ok.disruption ? Math.max(placeOf(x.outage_hours, all.outage), placeOf(x.thermal_2d, all.thermal)) : null, outage_hours: x.outage_hours || 0, outage_events: x.outage_events || 0, thermal_2d: x.thermal_2d || 0, thermal_ratio: x.thermal_ratio == null ? null : x.thermal_ratio },
      cyber: { ok: ok.cyber, place: ok.cyber ? placeOf(x.cyber_publishers, all.cyber) : null, value: x.cyber_publishers || 0, entries: x.cyber_entries || 0 },
    };
    const score = scoreOf(parts);
    if (score != null && score > 0) scored.push({ cc: r.cc, name: names.get(r.cc) || r.cc, score, parts });
  }
  scored.sort((a, b) => b.score - a.score || (b.parts.conflict.value - a.parts.conflict.value) || a.cc.localeCompare(b.cc));
  scored.forEach((s, i) => { s.rank = i + 1; });
  const at = new Date().toISOString();
  // Store this reading, then read back the one nearest 24 hours ago and the 7-day line.
  if (scored.length) await sql(`INSERT INTO ti.country_score (cc, at, score, parts) SELECT cc, $2::timestamptz, score, parts FROM jsonb_to_recordset($1::jsonb) AS x(cc text, score real, parts jsonb) ON CONFLICT (cc, at) DO NOTHING`, [scored.map(({ cc, score, parts }) => ({ cc, score, parts })), at]);
  const [prev, hist] = await sqlTx([
    [`SELECT DISTINCT ON (cc) cc, score, at FROM ti.country_score WHERE at BETWEEN now() - make_interval(hours => $2::int) AND now() - make_interval(hours => $1::int) ORDER BY cc, abs(EXTRACT(epoch FROM (at - (now() - interval '24 hours'))))`, [COUNTRY.DELTA_WINDOW_H[0], COUNTRY.DELTA_WINDOW_H[1]]],
    [`SELECT cc, to_char(date_trunc('hour', at) - make_interval(hours => (EXTRACT(hour FROM at)::int % $2::int)), 'YYYY-MM-DD"T"HH24":00Z"') AS t, round(avg(score)::numeric, 1)::real AS s
      FROM ti.country_score WHERE at > now() - make_interval(days => $1::int) AND cc IN (SELECT jsonb_array_elements_text($3::jsonb)) GROUP BY 1, 2 ORDER BY 1, 2`, [COUNTRY.SERIES_DAYS, COUNTRY.SERIES_STEP_H, scored.slice(0, COUNTRY.ROWS).map((s) => s.cc)]],
  ]);
  const before = new Map(prev.map((p) => [p.cc, p.score])), series = new Map();
  for (const h of hist) (series.get(h.cc) || series.set(h.cc, []).get(h.cc)).push([h.t, h.s]);
  const hl = new Map();
  for (const h of heads) (hl.get(h.cc) || hl.set(h.cc, []).get(h.cc)).push({ title: h.title, link: h.link, source: h.source, relevance: h.relevance, theater: h.theater, published: h.published, n_sources: h.n_sources, carriers: h.carriers || [] });
  const haveBefore = prev.length > 0;
  const rows = scored.slice(0, COUNTRY.ROWS).map((s) => ({ kind: 'country', cc: s.cc, name: s.name, rank: s.rank, score: s.score,
    delta_24h: before.has(s.cc) ? Math.round((s.score - before.get(s.cc)) * 10) / 10 : (haveBefore ? s.score : null),
    conflict: s.parts.conflict.place, reporting: s.parts.reporting.place, disruption: s.parts.disruption.place, cyber: s.parts.cyber.place,
    parts: s.parts, headlines: hl.get(s.cc) || [], series: series.get(s.cc) || [] }));
  await sql(`INSERT INTO ti.kv (k, v, at) VALUES ('countries:latest', $1::jsonb, now()) ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v, at = now()`, [{ at, countries: scored.length, ok }]);
  const doc = {
    source: 'KTI country scores from GDELT, the machine triage, IODA, fire-watch cells and the entity graph', generated: at, served_from: 'store', hours: H,
    thresholds: { ...COUNTRY, PARTS: undefined }, parts_ok: ok,
    method: `Each part is the country's place among the countries that show the signal in the last ${H} hours: the share of them it exceeds, ties half, over at least ${COUNTRY.MIN_PEERS} countries so a lone country is not read as 100. Parts: conflict (GDELT material-conflict events), reporting (stories of relevance 2 or 3 naming the country, once per story), disruption (the larger place of IODA outage hours at warning or critical level and thermal detections over two UTC days in the fire-watch areas) and cyber (publishers naming the country beside a threat entity). The score is the mean of the parts whose source answered in the window; a part whose source is silent is left out, never counted as zero. No baseline is set by hand. The z score and ratio shown beside a part compare the day with the country's own ${COUNTRY.BASE_DAYS} days and are not in the score. The 24-hour change compares with this collector's own reading 21 to 27 hours earlier and stays empty until it has one. Leak-site victims by country, sanctions and travel advisories are not inputs. The score ranks what the collection saw; it is not a forecast and not a measure of stability.`,
    countries: scored.length, count: rows.length, rows,
  };
  return { countries: scored.length, parts_ok: ok, published: await putDoc('countries', doc), ms: Date.now() - t0 };
}
