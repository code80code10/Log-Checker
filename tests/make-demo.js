'use strict';
const fs = require('fs'), path = require('path');
const src = path.join(__dirname, 'corpus'), out = path.join(__dirname, '..', 'data');
const lines = fs.readFileSync(path.join(src, 'access.log'), 'utf8').split('\n').filter(Boolean);
let n = 0;
const keep = lines.filter((l) => { const o = +l.split('.')[0]; if (o < 80 || o > 95) return true; return ++n % 14 === 0; });
fs.writeFileSync(path.join(out, 'demo-access.log'), keep.join('\n') + '\n');
fs.copyFileSync(path.join(src, 'auth.log'), path.join(out, 'demo-auth.log'));
console.log('demo-access.log:', keep.length, 'строк; demo-auth.log скопирован');
