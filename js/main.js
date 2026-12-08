(function () {
  'use strict';

  const $ = (s) => document.querySelector(s);
  const MAX_BYTES = 500 * 1024 * 1024;
  const PAGE_SIZE = 30;
  const SEV = { high: 'серьёзно', medium: 'подозрительно', low: 'мелочь', info: 'к сведению' };
  const CATS = [
    { name: 'Подбор паролей', types: ['brute', 'spray', 'dist'] },
    { name: 'Сканирование', types: ['scan', 'scantool'] },
    { name: 'Атаки через адрес', types: ['sqli', 'traversal', 'xss', 'rce'] },
    { name: 'Открытые секреты', types: ['exposure'] },
  ];

  let files = [];
  let report = null;
  let worker = null;
  let busy = false;
  let cat = -1;
  let limit = PAGE_SIZE;

  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v != null && v !== false) el.setAttribute(k, v);
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : String(kid));
    return el;
  }

  const p2 = (n) => String(n).padStart(2, '0');
  const fmt = (t) => {
    const d = new Date(t);
    return p2(d.getUTCDate()) + '.' + p2(d.getUTCMonth() + 1) + ' ' + p2(d.getUTCHours()) + ':' + p2(d.getUTCMinutes());
  };
  const fmtRange = (a, b) => (b - a < 60000 ? fmt(a) : fmt(a) + ' – ' + fmt(b));
  const plural = (n, one, few, many) => {
    const m = n % 100;
    const k = n % 10;
    if (m > 10 && m < 20) return many;
    if (k === 1) return one;
    return k >= 2 && k <= 4 ? few : many;
  };
  const isAlert = (f) => f.severity === 'high' || f.severity === 'medium';
  const say = (text) => { $('#status-line').textContent = text; };

  function setBusy(on) {
    busy = on;
    $('#run-btn').disabled = on || !files.length;
    $('#demo-btn').disabled = on;
    $('#run-btn').textContent = on ? 'Ищу…' : 'Найти атаки';
  }

  function setFiles(list, label) {
    files = list;
    $('#file-label').textContent = label || (list.length === 1 ? list[0].name : list.length ? list.length + ' файла(ов)' : 'Выбрать журнал');
    $('#run-btn').disabled = busy || !list.length;
  }

  function run() {
    if (busy || !files.length) return;
    const big = files.find((f) => f.size > MAX_BYTES);
    if (big) {
      say('Файл «' + big.name + '» больше 500 МБ. Возьми его часть, например: tail -n 2000000 access.log > part.log');
      return;
    }
    setBusy(true);
    $('#bar').style.width = '0%';
    say('Читаю…');
    try {
      worker = new Worker('js/worker.js');
    } catch (e) {
      setBusy(false);
      say('Браузер не запустил фоновый поток. Открой страницу через http:// или https://, а не как файл.');
      return;
    }
    worker.onmessage = (ev) => {
      const m = ev.data;
      if (m.type === 'progress') {
        $('#bar').style.width = m.share == null ? '60%' : Math.round(m.share * 100) + '%';
        say('Прочитано строк: ' + m.lines.toLocaleString('ru-RU'));
      } else if (m.type === 'done') {
        worker.terminate();
        worker = null;
        report = m.report;
        cat = -1;
        limit = PAGE_SIZE;
        $('#bar').style.width = '100%';
        say('Готово.');
        setBusy(false);
        render();
      } else if (m.type === 'error') {
        worker.terminate();
        worker = null;
        setBusy(false);
        say('Не получилось прочитать файл: ' + m.message);
      }
    };
    worker.onerror = () => {
      setBusy(false);
      say('Фоновый поток упал. Открой страницу через http:// или https://.');
    };
    worker.postMessage({ files, year: new Date().getFullYear() });
  }

  function render() {
    const s = report.stats;
    const alerts = report.findings.filter(isAlert);
    const high = alerts.filter((f) => f.severity === 'high').length;
    const medium = alerts.length - high;
    $('#result').hidden = false;

    const printable = s.skippedSamples.filter((x) => /^[\x20-\x7e\u0400-\u04ff]+$/.test(x));
    const errorLog = printable.length > 0 && printable.every((x) => /^\[\w{3} \w{3} +\d+ [\d:]+ \d{4}\]/.test(x));
    let key, title, text;
    if (!s.events) {
      key = 'medium';
      title = 'Не нашли знакомых строк';
      text = 'Поддерживаются журналы nginx/Apache (формат combined) и SSH (auth.log, secure).' + (errorLog ? ' Похоже, это журнал ошибок Apache (error.log). Нужен журнал запросов: access.log.' : printable.length ? ' Вот как выглядят первые непонятные строки: ' + printable.join(' | ') : ' Похоже, это не текстовый журнал.');
    } else if (high) {
      key = 'high';
      title = 'Найдено серьёзных атак: ' + high;
      text = medium ? 'И ещё подозрительных: ' + medium + '. Начни с первых в списке.' : 'Начни с первых в списке.';
    } else if (medium) {
      key = 'medium';
      title = 'Есть подозрительная активность: ' + medium;
      text = 'Серьёзных признаков взлома не видно, но эти адреса стоит проверить.';
    } else {
      key = 'low';
      title = 'Явных атак не найдено';
      text = 'Это не значит, что их точно нет: страница ловит только известные признаки.';
    }
    $('#res-summary').replaceChildren(h('div', { class: 'verdict v-' + key }, h('div', { class: 'num' }, String(alerts.length)), h('div', {}, h('h3', {}, title), h('p', {}, text))));

    $('#res-cats').replaceChildren(...CATS.map((c, i) => {
      const n = alerts.filter((f) => c.types.includes(f.type)).length;
      const tile = h('button', { class: 'tile', type: 'button', 'aria-pressed': cat === i ? 'true' : 'false', disabled: n ? null : '' }, h('b', {}, String(n)), h('span', {}, c.name));
      tile.addEventListener('click', () => { cat = cat === i ? -1 : i; limit = PAGE_SIZE; render(); });
      return tile;
    }));

    renderList();
    $('#res-stats').textContent = s.events
      ? 'Период: ' + fmt(s.from) + ' – ' + fmt(s.to) + ' (время как в журнале). Строк: ' + s.lines.toLocaleString('ru-RU') + ', учтено событий: ' + s.events.toLocaleString('ru-RU') + (s.skipped ? ', пропущено: ' + s.skipped.toLocaleString('ru-RU') + ' (не вход по SSH и не запросы к сайту)' : '') + '.' + (s.truncated ? ' Журнал очень большой, часть данных не учтена.' : '')
      : '';
  }

  function renderList() {
    const shown = report.findings.filter((f) => isAlert(f) && (cat < 0 || CATS[cat].types.includes(f.type)));
    $('#res-list').replaceChildren(...shown.slice(0, limit).map(item));
    const more = $('#more-btn');
    more.hidden = shown.length <= limit;
    more.textContent = 'Показать все (' + shown.length + ')';
  }

  function item(f) {
    const who = f.user ? 'Аккаунт: ' + f.user + ' · ' + f.ip : 'Адрес: ' + f.ip;
    const when = fmtRange(f.from, f.to) + ' · ' + f.count.toLocaleString('ru-RU') + ' ' + plural(f.count, 'запрос', 'запроса', 'запросов');
    const body = h('div', { class: 'body' },
      f.details.length ? h('ul', {}, f.details.map((d) => h('li', {}, d))) : null,
      f.notes.map((n) => h('p', { class: 'note' }, n)),
      f.samples.length ? h('div', { class: 'samples' }, f.samples.join('\n')) : null,
      h('p', { class: 'fix' }, h('b', {}, 'Что делать: '), f.advice),
      h('p', { class: 'mitre' }, 'MITRE ATT&CK: ' + f.mitre.id + ' · ' + f.mitre.name));
    return h('li', { class: 'sev-' + f.severity },
      h('details', { open: f.severity === 'high' ? '' : null },
        h('summary', {}, h('span', { class: 'chip' }, SEV[f.severity]), h('div', { class: 'ttl' }, f.title, h('span', {}, who), h('span', {}, when))),
        body));
  }

  async function loadDemo() {
    if (busy) return;
    say('Загружаю пример…');
    try {
      const names = ['demo-access.log', 'demo-auth.log'];
      const loaded = await Promise.all(names.map(async (n) => {
        const r = await fetch('data/' + n);
        if (!r.ok) throw new Error(n);
        return new File([await r.blob()], n);
      }));
      setFiles(loaded, 'Учебный пример (2 файла)');
      run();
    } catch (e) {
      say('Не удалось загрузить пример. Открой страницу через http://localhost или с GitHub Pages.');
    }
  }

  $('#file-input').addEventListener('change', (ev) => setFiles([...ev.target.files]));
  $('#run-btn').addEventListener('click', run);
  $('#demo-btn').addEventListener('click', loadDemo);
  $('#more-btn').addEventListener('click', () => { limit = Infinity; renderList(); });
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => {
    e.preventDefault();
    if (e.dataTransfer && e.dataTransfer.files.length) setFiles([...e.dataTransfer.files]);
  });
  window.LogDetectorPage = { run, loadDemo, setFiles };
})();
