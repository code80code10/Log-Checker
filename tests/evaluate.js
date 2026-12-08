'use strict';
const fs = require('fs');
const path = require('path');
const Engine = require('../js/engine.js');

const dir = path.join(__dirname, 'corpus');
const labels = JSON.parse(fs.readFileSync(path.join(dir, 'labels.json'), 'utf8'));
const e = Engine.create({ year: 2026 });
const t0 = process.hrtime.bigint();
let nlines = 0;
for (const f of ['access.log', 'auth.log']) for (const line of fs.readFileSync(path.join(dir, f), 'utf8').split('\n')) { e.addLine(line); nlines++; }
const rep = e.finish();
const ms = Number(process.hrtime.bigint() - t0) / 1e6;

const alerts = rep.findings.filter((f) => f.severity === 'high' || f.severity === 'medium');
const kinds = { brute: ['brute'], spray: ['spray'], dist: ['dist'], scan: ['scan', 'scantool'], scantool: ['scantool'], exposure: ['exposure'], sqli: ['sqli'], traversal: ['traversal'], xss: ['xss'], rce: ['rce'] };

const matchedAlerts = new Set();
const rows = [];
let tp = 0;
for (const lb of labels.attacks) {
  const f = rep.findings.find((x) => (lb.type === 'dist' ? x.type === 'dist' && x.user === lb.user : (x.ip === lb.ip && kinds[lb.type].includes(x.type))) && x.severity !== 'info' && x.severity !== 'low');
  let status = 'ПРОПУЩЕНА', extra = '';
  if (f) {
    matchedAlerts.add(f.id);
    status = 'найдена'; tp++;
    if (lb.mustBeHigh) { if (f.severity === 'high') extra = ' (уровень high ✓)'; else { status = 'найдена, но уровень занижен'; extra = ' (' + f.severity + ')'; } }
  }
  rows.push({ lb, status, extra });
}

const falseAlerts = alerts.filter((f) => !matchedAlerts.has(f.id));
const fp = falseAlerts.length;
const recall = tp / labels.attacks.length, precision = alerts.length ? (alerts.length - fp) / alerts.length : 1;

const L = [];
L.push('# Результат проверки на размеченном наборе', '');
L.push(`Строк: ${nlines}. Время работы: ${ms.toFixed(0)} мс. Найдено всего: ${rep.findings.length} (из них тревог high/medium: ${alerts.length}).`, '');
L.push('| Атака в наборе | Результат |', '|---|---|');
for (const r of rows) L.push(`| ${r.lb.note} | ${r.status}${r.extra} |`);
L.push('', `**Полнота (recall): ${tp} из ${labels.attacks.length} = ${(recall * 100).toFixed(0)}%**`);
L.push(`**Точность (precision): ${alerts.length - fp} из ${alerts.length} тревог настоящие = ${(precision * 100).toFixed(0)}%**`, '');
L.push('## Безобидные случаи (тревоги быть не должно)', '', '| Случай | Что показал детектор |', '|---|---|');
for (const b of labels.benign) {
  const fs_ = rep.findings.filter((x) => x.ip === b.ip);
  const worst = fs_.length ? fs_.map((x) => x.severity + ': ' + x.title).join('; ') : 'ничего (верно)';
  const bad = fs_.some((x) => x.severity === 'high' || x.severity === 'medium');
  L.push(`| ${b.why} | ${worst}${bad ? '  ← ЛОЖНАЯ ТРЕВОГА' : ''} |`);
}
if (falseAlerts.length) { L.push('', '## Все ложные тревоги', ''); for (const f of falseAlerts) L.push(`- ${f.severity} ${f.type} ${f.ip}: ${f.title}`); }
const misses = rows.filter((r) => r.status !== 'найдена');
if (misses.length) { L.push('', '## Что пропущено'); for (const r of misses) L.push(`- ${r.lb.note}: ${r.status}`); }
const text = L.join('\n') + '\n';
fs.writeFileSync(path.join(__dirname, 'REPORT.md'), text);
console.log(text);
process.exitCode = 0;
