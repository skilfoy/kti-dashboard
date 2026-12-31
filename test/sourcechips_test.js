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
ok(many.count === 7 && !many.single && many.wire === 2 && many.state === 1 && many.text === '7 sources · 2 wires · state-linked', 'seven carriers with wires and one state-linked: ' + many.text);
ok(!many.flag, 'a story carried by several outlets, not only state-linked ones, is not flagged');
const st = C(['RT', 'Sputnik News'], 2, '');
ok(st.state === 2 && st.flag, 'a story carried only by state-linked outlets is flagged');
const unk = C(['Some Blog'], 1, 'https://example.test/a');
ok(unk.single && unk.grade === null && unk.gradeText === 'not graded' && unk.flag, 'an outlet the registry does not grade shows "not graded" and a single-publisher flag');
const cut = C(['Reuters'], 40, '');
ok(cut.count === 40, 'the full count wins over the cut list of carriers');
ok(C([], 0, '').count === 1 && C(null, null, '').count === 1, 'no carriers counts as one');
ok(TI.chips.norm('The Washington Post (syndicated)') === TI.chips.norm('Washington Post'), 'names squash the article, brackets and case');
// By registry owner type: a row described as state media is state-linked even if the built-in list lacks the name.
const row = rows.find((r) => /^State media/i.test(r.owner_type));
ok(row && TI.chips.profile(row.name, '').state, 'a registry row typed state media is state-linked: ' + (row && row.name));
ready = false;
ok(C(['Bloomberg'], 1, '').gradeText === '', 'before the registry loads there is no grade text');
console.log(`source chips: ${n} checks passed`);
