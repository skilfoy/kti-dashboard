// Source chips (public/js/sourcechips.js): wire and state-linked marks, registry grades, single-publisher flags.
//   node test/sourcechips_test.js
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');
const ROOT = path.resolve(__dirname, '..');
const rows = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/authored/sources.json'), 'utf8'));
let ready = true;
const TI = { ready: () => ready, rows: () => rows, list: (v) => (Array.isArray(v) ? v : v ? String(v).split(',') : []) };
vm.runInNewContext(fs.readFileSync(path.join(ROOT, 'public/js/sourcechips.js'), 'utf8'), { TI, URL, console });
const C = TI.chips.chip;
let n = 0;
const ok = (c, m) => { assert.ok(c, m); n++; };

const solo = C(['Bloomberg'], 1, 'https://www.bloomberg.com/x');
ok(solo.single && solo.wire === 1 && !solo.state && solo.marks === 'single publisher · wire copy' && solo.grade === 'B' && /usably|usually reliable/.test(solo.gradeText), 'a graded wire outlet alone: ' + JSON.stringify(solo));
const many = C(['Reuters', 'NPR', 'The Washington Post', 'TASS'], 7, '');
ok(many.count === 7 && !many.single && many.wire === 2 && many.state === 1 && many.text === '7 sources · 2 wires · state-controlled · publicly funded', 'seven carriers: two wires, one state-controlled (TASS), one publicly funded (NPR): ' + many.text);
ok(!many.flag, 'a story carried by several outlets, not only state-controlled ones, is not flagged');
const st = C(['RT', 'Sputnik News'], 2, '');
ok(st.state === 2 && st.flag, 'a story carried only by state-controlled outlets is flagged');
const pb = C(['BBC News', 'Deutsche Welle', 'France 24'], 3, '');
ok(pb.pub === 3 && pb.state === 0 && !pb.flag && pb.marks === '3 publicly funded', 'BBC, DW and France 24 are publicly funded, not state-controlled, and not flagged: ' + pb.marks);
const aj = C(['Al Jazeera'], 1, '');
ok(aj.state === 1 && aj.pub === 0, 'Al Jazeera is state-controlled by State Media Monitor\'s classification');
const hz = TI.chips.profile('Al Mayadeen', ''), mn = TI.chips.profile('Al-Manar', '');
ok(!hz.state && !hz.pub && !mn.state && !mn.pub, 'Hezbollah-owned outlets are party outlets and carry neither mark');
const unk = C(['Some Blog'], 1, 'https://example.test/a');
ok(unk.single && unk.grade === null && unk.gradeText === 'not graded' && unk.flag, 'an outlet the registry does not grade shows "not graded" and a single-publisher flag');
const cut = C(['Reuters'], 40, '');
ok(cut.count === 40, 'the full count wins over the cut list of carriers');
ok(C([], 0, '').count === 1 && C(null, null, '').count === 1, 'no carriers counts as one');
ok(TI.chips.norm('The Washington Post (syndicated)') === TI.chips.norm('Washington Post'), 'names squash the article, brackets and case');
// By registry owner type: a row described as state media is state-linked even if the built-in list lacks the name.
const row = rows.find((r) => /^State media/i.test(r.owner_type));
ok(row && TI.chips.profile(row.name, '').state, 'a registry row typed state media is state-controlled: ' + (row && row.name));
const tw = rows.find((r) => /Taiwan state-funded/.test(r.owner_type));
ok(tw && TI.chips.profile(tw.name, '').pub && !TI.chips.profile(tw.name, '').state, 'a registry row typed state-funded is publicly funded: ' + (tw && tw.name));
ready = false;
ok(C(['Bloomberg'], 1, '').gradeText === '', 'before the registry loads there is no grade text');
console.log(`source chips: ${n} checks passed`);
