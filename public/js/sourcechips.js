/* Source chips (3.18.0): how many publishers carry a headline, whether a wire service is among them, whether any is
   state-linked, and the registry's Admiralty reliability for the publisher that led the story. Everything is read from
   names the page already holds: the collector's list of carriers per story and the authored source registry
   (data/authored/sources.json). Outlets the registry does not grade show "not graded"; nothing is guessed.
   A state-linked mark says who funds or controls an outlet. It is not a statement about whether a story is true. */
(() => {
  const norm = (s) => String(s || '').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '')
    .replace(/\([^)]*\)/g, ' ').replace(/\b(the|news|online|daily|live updates|liveblog)\b/g, ' ').replace(/[^a-z0-9]+/g, '');
  // Wire services: outlets whose copy other publishers carry. Written as publishers write them; norm() squashes both sides.
  const WIRE = ['Associated Press', 'AP', 'Reuters', 'AFP', 'Agence France-Presse', 'Bloomberg', 'UPI', 'United Press International', 'dpa', 'Kyodo', 'Kyodo News', 'ANSA', 'EFE', 'Agencia EFE', 'PTI',
    'Press Trust of India', 'IANS', 'ANI', 'Yonhap', 'Yonhap News Agency', 'Bernama', 'TASS', 'Xinhua', 'Xinhua News Agency', 'Anadolu Agency', 'Anadolu', 'RIA Novosti', 'Interfax', 'WAM', 'SPA',
    'Saudi Press Agency', 'KUNA', 'QNA', 'MENA', 'WAFA', 'SANA', 'IRNA', 'KCNA', 'VNA', 'BELTA', 'Central News Agency', 'Lusa', 'Tanjug', 'PAP', 'CTK', 'MTI', 'TT', 'NTB', 'Ritzau'];
  // Outlets a government funds or controls (editorial control, not only public funding), by the usual lists of state media.
  // Public broadcasters with an editorial charter (BBC, DW, France 24, NHK, ABC Australia) are left out.
  const STATE = ['RT', 'Russia Today', 'Sputnik', 'TASS', 'RIA Novosti', 'Rossiya Segodnya', 'Ruptly', 'Izvestia', 'Rossiyskaya Gazeta', 'Xinhua', 'Xinhua News Agency', 'CGTN', 'CCTV', 'China Daily', 'Global Times',
    "People's Daily", 'China News Service', 'Press TV', 'PressTV', 'IRNA', 'Tasnim', 'Tasnim News Agency', 'Fars', 'Fars News Agency', 'Mehr', 'Mehr News Agency', 'Al-Alam', 'IRIB', 'KCNA', 'SANA',
    'Syrian Arab News Agency', 'Al-Manar', 'Al Mayadeen', 'Al-Masirah', 'Anadolu Agency', 'Anadolu', 'TRT World', 'TRT', 'BELTA', 'Prensa Latina', 'teleSUR', 'Vietnam News Agency', 'VNA', 'WAM',
    'Emirates News Agency', 'SPA', 'Saudi Press Agency', 'QNA', 'Qatar News Agency', 'KUNA', 'MENA', 'WAFA', 'Cubadebate', 'Granma'];
  const WIRE_SET = new Set(WIRE.map(norm)), STATE_SET = new Set(STATE.map(norm));
  const STATE_TYPE = /\bstate\b|pro-government/i;
  const WIRE_TYPE = /\(wire\)|news agency/i;
  const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase().replace(/^www\./, ''); } catch { return ''; } };
  const GRADE = { A: 'completely reliable', B: 'usually reliable', C: 'fairly reliable', D: 'not usually reliable', E: 'unreliable', F: 'cannot be judged' };

  let reg = null, regFor = null;
  // Registry indexes by squashed name and by host, built once per dataset load.
  function registry() {
    const rows = TI.ready('sources') ? TI.rows('sources') : null;
    if (!rows) return null;
    if (reg && regFor === rows) return reg;
    const byName = new Map(), byHost = new Map();
    for (const r of rows) {
      const k = norm(r.name);
      if (k && !byName.has(k)) byName.set(k, r);
      const hs = hostOf(r.url);
      if (hs && !byHost.has(hs) && !/^(github\.com|news\.google\.com|gdeltproject\.org)$/.test(hs)) byHost.set(hs, r);
    }
    reg = { byName, byHost }; regFor = rows;
    return reg;
  }
  const lookup = (name, link) => {
    const R = registry();
    if (!R) return null;
    return R.byName.get(norm(name)) || (link ? R.byHost.get(hostOf(link)) : null) || null;
  };
  // What is known about one publisher: wire, state-linked, and the registry row if it grades the outlet.
  function profile(name, link) {
    const k = norm(name), row = lookup(name, link);
    const ot = row ? String(row.owner_type || '') : '';
    return { name: String(name || ''), wire: WIRE_SET.has(k) || WIRE_TYPE.test(ot), state: STATE_SET.has(k) || STATE_TYPE.test(ot), grade: row && GRADE[row.reliability] ? row.reliability : null, row };
  }
  // The chip for one headline: carriers is the list of publishers (the lead first), n the full count if the list is cut.
  function chip(carriers, n, link) {
    const list = TI.list(carriers).map((x) => String(x)).filter(Boolean);
    const count = Math.max(Number(n) || 0, list.length, 1);
    const ps = list.map((x, i) => profile(x, i === 0 ? link : ''));
    const wire = ps.filter((p) => p.wire).length, state = ps.filter((p) => p.state).length;
    const bits = [];
    if (count === 1) bits.push('single publisher');
    if (wire) bits.push(wire === 1 ? 'wire copy' : `${wire} wires`);
    if (state) bits.push(state === 1 ? 'state-linked' : `${state} state-linked`);
    const lead = ps[0] || null;
    return { count, single: count === 1, wire, state, marks: bits.join(' · '), text: [count === 1 ? '1 source' : `${count} sources`, ...bits.filter((x) => x !== 'single publisher')].join(' · '), lead, grade: lead ? lead.grade : null,
      gradeText: lead && lead.grade ? `${lead.grade}: ${GRADE[lead.grade]}` : (registry() ? 'not graded' : ''),
      // single-publisher stories graded below C, and any story only state-linked outlets carry, deserve a second look
      flag: (count === 1 && (!lead || !lead.grade || lead.grade > 'C')) || (state > 0 && state === ps.length) };
  }
  TI.chips = { norm, profile, chip, GRADE, WIRE: WIRE_SET, STATE: STATE_SET };
})();
