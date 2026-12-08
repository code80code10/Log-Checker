(function (root) {
  'use strict';

  const DEFAULTS = {
    bruteWindowSec: 60,
    bruteThreshold: 8,
    sprayUsers: 5,
    distWindowSec: 600,
    distFails: 15,
    distIps: 5,
    scanWindowSec: 60,
    scanThreshold: 25,
    sensitiveProbes: 3,
    maxEvents: 3000000,
    year: new Date().getFullYear(),
  };

  const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
  const IP_RE = /^[0-9a-f:.]{2,45}$/i;

  const wall = (y, mo, d, h, mi, s) => Date.UTC(y, mo, d, h, mi, s);

  function decodeOnce(s) {
    return s
      .replace(/%u([0-9a-f]{4})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/%([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\x([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/&#(\d{1,5});/g, (m, d) => String.fromCharCode(+d));
  }
  function normalize(raw) {
    let s = String(raw);
    for (let i = 0; i < 4; i++) {
      const d = decodeOnce(s);
      if (d === s) break;
      s = d;
    }
    return s.normalize('NFKC').toLowerCase()
      .replace(/\/\*!\d*/g, ' ')
      .replace(/\/\*.*?\*\//g, ' ')
      .replace(/\*\//g, ' ')
      .replace(/\+/g, ' ')
      .replace(/[\s ]+/g, ' ');
  }

  const SIGNATURES = {
    sqli: [
      [/union (?:all )?select .{0,80}(?:from|null|\d\s*,|@@|concat|group_concat|information_schema)/, 3],
      [/union (?:all )?select/, 1],
      [/['"`)]\s*(?:or|and)\s+['"(]?\w+['"]?\s*(?:=|like|>|<)/, 2],
      [/\b(?:or|and)\s+\d+\s*=\s*\d+/, 2],
      [/\b(?:sleep|benchmark|pg_sleep)\s*\(\s*\d/, 3],
      [/waitfor delay/, 3],
      [/information_schema|sysobjects|pg_catalog|sqlite_master/, 2],
      [/(?:extractvalue|updatexml|load_file|group_concat|concat_ws)\s*\(|into outfile/, 2],
      [/;\s*(?:drop|insert|update|delete|truncate|alter|exec(?:ute)?|xp_cmdshell)\b/, 3],
      [/['"]\s*(?:--|#)/, 2],
      [/\bselect\b.{0,40}\bfrom\b/, 1],
    ],
    traversal: [
      [/(?:\.\.[\/\\;]){2,}/, 3],
      [/\.\.[\/\\]/, 1],
      [/\/etc\/(?:passwd|shadow|hosts)|\/proc\/self|\bboot\.ini\b|\bwin\.ini\b|c:[\/\\]windows/, 3],
      [/\u0000/, 2],
    ],
    xss: [
      [/<\s*script\b/, 3],
      [/<\s*(?:img|svg|iframe|body|details|input)\b[^>]*\bon\w+\s*=/, 3],
      [/\bon(?:error|load|mouseover|focus|click)\s*=/, 2],
      [/javascript:/, 2],
      [/document\.cookie/, 2],
      [/\balert\s*\(/, 1],
    ],
    rce: [
      [/\$\{(?:jndi|\$\{|env:|lower:|upper:)/, 4],
      [/(?:;|\||&&|`|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|ping)\b/, 3],
      [/\/bin\/(?:ba)?sh|cmd\.exe|powershell(?:\.exe)?\s+-/, 3],
      [/(?:^|[?&=\/])(?:eval|system|exec|passthru|shell_exec|assert)\s*\(/, 2],
      [/(?:wget|curl)\s+(?:-\S+\s+)*https?:/, 3],
      [/auto_prepend_file|allow_url_include/, 3],
    ],
  };

  const CLASS_ORDER = ['rce', 'sqli', 'xss', 'traversal'];
  const CLASS_TITLE = { sqli: 'Попытка SQL-инъекции', traversal: 'Попытка прочитать чужие файлы (обход путей)', xss: 'Попытка внедрить скрипт (XSS)', rce: 'Попытка выполнить команды на сервере' };

  const TOOL_UA = /sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wfuzz|ffuf|hydra|acunetix|nessus|openvas|wpscan|burp|havij|metasploit/i;
  const BOT_UA = /googlebot|bingbot|yandex(?:bot|images)|duckduckbot|baiduspider|applebot|slurp|petalbot|ahrefsbot|semrushbot|mj12bot|facebookexternalhit/i;

  const SENSITIVE = /\/\.env\b|\/\.git(?:\/|$)|\/\.svn\b|\/\.htaccess|\/\.htpasswd|\/\.ds_store|\/\.aws\b|\/wp-login\.php|\/wp-admin|\/xmlrpc\.php|\/phpmyadmin|\/pma\/|\/adminer|\/cgi-bin\/|\/vendor\/phpunit|\/actuator|\/server-status|\/(?:config|configuration|settings|database)\.(?:php|json|yml|yaml|ini|bak)|\/(?:backup|db|dump|database|site)\.(?:zip|sql|tar\.gz|tgz|bak)|\/id_rsa|\/boaform|\/manager\/html|\/solr\/|\/owa\/|\/login\.action/;

  const SECRET = /\.env\b|\.git|\.aws|\.htpasswd|config|database|backup|dump|\.sql|id_rsa|\.bak/;
  const LOGIN_PATH = /\/(?:wp-login\.php|xmlrpc\.php|login|signin|sign-in|auth|admin\/login|user\/login|account\/login)(?:[\/?.]|$)/i;

  const MITRE = {
    brute: { id: 'T1110.001', name: 'Brute Force: Password Guessing' },
    spray: { id: 'T1110.003', name: 'Brute Force: Password Spraying' },
    dist: { id: 'T1110', name: 'Brute Force' },
    scan: { id: 'T1595.003', name: 'Active Scanning: Wordlist Scanning' },
    scantool: { id: 'T1595.002', name: 'Active Scanning: Vulnerability Scanning' },
    sqli: { id: 'T1190', name: 'Exploit Public-Facing Application' },
    traversal: { id: 'T1190', name: 'Exploit Public-Facing Application' },
    xss: { id: 'T1190', name: 'Exploit Public-Facing Application' },
    rce: { id: 'T1190', name: 'Exploit Public-Facing Application' },
    exposure: { id: 'T1190', name: 'Exploit Public-Facing Application' },
  };

  const ADVICE = {
    brute: 'Отключи вход по паролю и оставь только ключи SSH (PasswordAuthentication no). Поставь fail2ban или аналог, чтобы адрес блокировался после нескольких ошибок. Заблокируй этот адрес в файрволе.',
    spray: 'Атакующий пробует популярные пароли сразу на многих аккаунтах. Проверь, нет ли у кого-то простого пароля, включи двухфакторную защиту и блокировку после нескольких ошибок.',
    dist: 'Перебор идёт с разных адресов на один аккаунт, поэтому блокировка по IP не поможет. Ограничь число попыток на аккаунт, включи ключи или 2FA, при сомнениях смени пароль этого аккаунта.',
    scan: 'Это разведка: ищут, что у тебя установлено и что забыли закрыть. Убери из публичного доступа лишнее (.env, .git, админки), закрой админку по IP, заблокируй адрес.',
    sqli: 'Проверь, что запросы к базе параметризованы, а не склеены из строк. Посмотри в журнале, какие статусы сервер ответил на эти запросы. Фильтр (WAF) включи как дополнительный слой.',
    traversal: 'Проверь, что имена файлов из адреса не используются напрямую для чтения с диска, и что веб-сервер не может читать за пределами папки сайта.',
    xss: 'Проверь, что всё, что вводит пользователь, экранируется при выводе на страницу. Включи заголовок Content-Security-Policy.',
    rce: 'Это попытка выполнить команды на сервере. Обнови программы (Log4j, PHP и т.д.), проверь, нет ли на сервере чужих процессов и файлов. Если на такой запрос ответили 200, считай сервер потенциально взломанным.',
    exposure: 'Файл доступен из интернета: считай, что его содержимое (пароли, ключи) уже прочитано. Закрой доступ и смени все секреты из него.',
  };
  const COMPROMISE_ADVICE = 'ВАЖНО: после ошибок был успешный вход. Срочно смени пароль и ключи этого аккаунта, посмотри, что он делал на сервере (последние команды, новые ключи SSH, задания cron).';

  const COMBINED = /^(\S+) \S+ (\S+) \[(\d{1,2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) [+-]\d{4}\] "((?:[^"\\]|\\.)*)" (\d{3}) (\S+)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;

  const SYSLOG = /^(?:([A-Za-z]{3})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})|(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?) \S+ sshd(?:-session)?(?:\[\d+\])?: (.*)$/;
  const SSH_FAIL = /^Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port \d+/;
  const SSH_OK = /^Accepted (\S+) for (\S+) from (\S+) port \d+/;

  function create(userOptions) {
    const o = Object.assign({}, DEFAULTS, userOptions || {});
    const st = { lines: 0, events: 0, web: 0, ssh: 0, skipped: 0, skippedSamples: [], from: Infinity, to: -Infinity, truncated: false };
    const fails = new Map();
    const oks = new Map();
    const webs = new Map();
    let stored = 0, prevMonth = -1, yearShift = 0;

    const push = (map, ip, t, u) => {
      let r = map.get(ip);
      if (!r) map.set(ip, (r = { t: [], u: [] }));
      if (r.t.length < 200000) { r.t.push(t); r.u.push(u); stored++; }
    };
    const webOf = (ip, t) => {
      let w = webs.get(ip);
      if (!w) webs.set(ip, (w = { total: 0, bot: false, tool: '', first: t, last: t, e4t: [], e4p: [], sens: [], inj: [], uaSample: '' }));
      return w;
    };
    const tick = (t) => {
      if (t < st.from) st.from = t;
      if (t > st.to) st.to = t;
      st.events++;
    };

    function addLine(line) {
      if (!line) return;
      st.lines++;
      if (line.length > 20000) line = line.slice(0, 20000);
      let m;
      if (line.charCodeAt(0) !== 32 && (m = COMBINED.exec(line))) return addWeb(m);
      if ((m = SYSLOG.exec(line))) return addSsh(m);
      st.skipped++;
      if (st.skippedSamples.length < 3) st.skippedSamples.push(line.slice(0, 120));
    }

    function addWeb(m) {
      const ip = m[1];
      if (!IP_RE.test(ip)) { st.skipped++; return; }
      const mon = MONTHS[m[4].toLowerCase()];
      if (mon === undefined) { st.skipped++; return; }
      const t = wall(+m[5], mon, +m[3], +m[6], +m[7], +m[8]);
      const req = m[9], status = +m[10], ref = m[12] || '', ua = m[13] || '';
      const sp = req.indexOf(' ');
      const method = sp > 0 ? req.slice(0, sp).toUpperCase() : '';
      let target = sp > 0 ? req.slice(sp + 1) : req;
      const proto = target.lastIndexOf(' HTTP/');
      if (proto > 0) target = target.slice(0, proto);
      const qpos = target.indexOf('?');
      const path = qpos >= 0 ? target.slice(0, qpos) : target;
      st.web++;
      tick(t);
      if (stored >= o.maxEvents) { st.truncated = true; return; }

      const w = webOf(ip, t);
      w.total++;
      if (t < w.first) w.first = t;
      if (t > w.last) w.last = t;
      if (!w.uaSample) w.uaSample = ua.slice(0, 100);
      if (BOT_UA.test(ua)) w.bot = true;
      const tool = TOOL_UA.exec(ua);
      if (tool && !w.tool) w.tool = tool[0].toLowerCase();

      if (status === 404 || status === 403) { if (w.e4t.length < 50000) { w.e4t.push(t); w.e4p.push(path); stored++; } }

      const npath = normalize(path);
      if (SENSITIVE.test(npath) && (status >= 400 || SECRET.test(npath))) { if (w.sens.length < 2000) { w.sens.push({ t, path: path.slice(0, 120), status, secret: SECRET.test(npath) }); stored++; } }

      if (method === 'POST' && LOGIN_PATH.test(path) && (status === 401 || status === 403 || (status === 200 && /wp-login|xmlrpc/i.test(path)))) {
        push(fails, ip, t, '(веб-форма)');
      }

      const norm = normalize(target);
      let best = null;
      for (const cls of CLASS_ORDER) {
        let score = 0;
        for (const [re, wgt] of SIGNATURES[cls]) if (re.test(norm)) score += wgt;
        if (score > 0 && (!best || score > best.score)) best = { cls, score };
      }
      if (/\$\{jndi:/.test(normalize(ua + ' ' + ref))) best = { cls: 'rce', score: 4 };
      if (best && w.inj.length < 5000) { w.inj.push({ t, cls: best.cls, score: best.score, status, sample: target.slice(0, 160) }); stored++; }
    }

    function addSsh(m) {
      let t;
      if (m[1]) {
        const mon = MONTHS[m[1].toLowerCase()];
        if (mon === undefined) { st.skipped++; return; }
        if (prevMonth === 11 && mon === 0) yearShift++;
        prevMonth = mon;
        let y = o.year + yearShift;
        t = wall(y, mon, +m[2], +m[3], +m[4], +m[5]);
        if (t > Date.now() + 86400000 && yearShift === 0) t = wall(y - 1, mon, +m[2], +m[3], +m[4], +m[5]);
      } else {
        t = wall(+m[6], +m[7] - 1, +m[8], +m[9], +m[10], +m[11]);
      }
      const msg = m[12];
      let r;
      if ((r = SSH_FAIL.exec(msg))) {
        if (!IP_RE.test(r[3])) return;
        st.ssh++; tick(t);
        push(fails, r[3], t, r[2]);
      } else if ((r = SSH_OK.exec(msg))) {
        if (!IP_RE.test(r[3])) return;
        st.ssh++; tick(t);
        push(oks, r[3], t, r[2]);
      }

    }

    function episodes(times, windowMs, threshold, ok) {
      const res = [];
      let l = 0, cur = null;
      for (let r = 0; r < times.length; r++) {
        while (times[r] - times[l] > windowMs) l++;
        if (r - l + 1 >= threshold && (!ok || ok(l, r))) {
          if (cur && times[l] - times[cur.b] <= windowMs) cur.b = r;
          else { if (cur) res.push(cur); cur = { a: l, b: r }; }
        }
      }
      if (cur) res.push(cur);
      return res;
    }

    const sortPair = (rec) => {
      const idx = rec.t.map((_, i) => i).sort((a, b) => rec.t[a] - rec.t[b]);
      return { t: idx.map((i) => rec.t[i]), u: idx.map((i) => rec.u[i]) };
    };
    const lowerBound = (arr, x) => { let lo = 0, hi = arr.length; while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid; } return lo; };

    function finish() {
      const out = [];
      const reportedBruteIps = new Set();
      const BRUTE_MS = o.bruteWindowSec * 1000;

      for (const [ip, raw] of fails) {
        const f = sortPair(raw);
        for (const ep of episodes(f.t, BRUTE_MS, o.bruteThreshold)) {
          const from = f.t[ep.a], to = f.t[ep.b];
          const users = new Map();
          for (let i = ep.a; i <= ep.b; i++) users.set(f.u[i], (users.get(f.u[i]) || 0) + 1);
          const count = ep.b - ep.a + 1;
          const spray = users.size >= o.sprayUsers && count / users.size <= 3.5;
          const topUsers = [...users.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([u, n]) => u + ' (' + n + ')');

          const ok = oks.get(ip);
          let okInEpisode = [], okAround = [];
          if (ok) {
            const so = sortPair(ok);
            for (let i = 0; i < so.t.length; i++) {
              if (so.t[i] >= from && so.t[i] <= to + 600000) okInEpisode.push(so.u[i]);
              if (so.t[i] >= from - 600000 && so.t[i] <= to + 600000) okAround.push(so.u[i]);
            }
          }
          const failedUsers = new Set(users.keys());
          const hit = okInEpisode.filter((u) => failedUsers.has(u) || spray);
          const nat = okAround.length >= 3 && new Set(okAround).size >= 2 && count < 4 * okAround.length;

          let severity = 'medium';
          const notes = [];

          if (nat) { severity = 'low'; notes.push('С этого же адреса много успешных входов разных людей. Возможно, это общий адрес (NAT, офис, школа), а не атака. Проверь вручную.'); }
          else if (hit.length) { severity = 'high'; notes.push('После ошибок был успешный вход: ' + [...new Set(hit)].slice(0, 3).join(', ') + '.'); }
          reportedBruteIps.add(ip);
          out.push({
            type: spray ? 'spray' : 'brute', severity, ip, user: '', from, to, count,
            title: spray ? 'Подбор паролей к многим аккаунтам с одного адреса' : 'Перебор паролей с одного адреса',
            details: [count + ' неудачных входов, логинов: ' + users.size, 'Чаще всего: ' + topUsers.join(', '), 'Скорость: ' + Math.round(count / Math.max(1, (to - from) / 1000) * 60) + ' попыток в минуту'],
            samples: [], notes, mitre: MITRE[spray ? 'spray' : 'brute'],
            advice: ADVICE[spray ? 'spray' : 'brute'] + (severity === 'high' ? '\n' + COMPROMISE_ADVICE : ''),
          });
        }
      }

      const byUser = new Map();
      for (const [ip, raw] of fails) {
        if (reportedBruteIps.has(ip)) continue;
        for (let i = 0; i < raw.t.length; i++) {
          let r = byUser.get(raw.u[i]);
          if (!r) byUser.set(raw.u[i], (r = []));
          r.push({ t: raw.t[i], ip });
        }
      }
      const DIST_MS = o.distWindowSec * 1000;
      for (const [user, evs] of byUser) {
        if (evs.length < o.distFails) continue;
        evs.sort((a, b) => a.t - b.t);
        const times = evs.map((e) => e.t);

        const eps = episodes(times, DIST_MS, o.distFails, (l, r) => { const s = new Set(); for (let i = l; i <= r; i++) { s.add(evs[i].ip); if (s.size >= o.distIps) return true; } return false; });
        for (const ep of eps) {
          const from = times[ep.a], to = times[ep.b];
          const ips = new Map();
          for (let i = ep.a; i <= ep.b; i++) ips.set(evs[i].ip, (ips.get(evs[i].ip) || 0) + 1);
          if (ips.size < o.distIps) continue;

          let okFromAttacker = false, okOther = false;
          for (const [ip, ok] of oks) for (let i = 0; i < ok.t.length; i++) {
            if (ok.u[i] === user && ok.t[i] >= from && ok.t[i] <= to + 600000) { if (ips.has(ip)) okFromAttacker = true; else okOther = true; }
          }
          const notes = [];
          let severity = 'medium';
          if (okFromAttacker) { severity = 'high'; notes.push('Один из этих адресов потом успешно вошёл под этим аккаунтом.'); }
          else if (okOther) notes.push('Были успешные входы с других адресов: возможно, это сам владелец.');
          out.push({
            type: 'dist', severity, ip: ips.size + ' адресов', user, from, to, count: ep.b - ep.a + 1,
            title: 'Перебор одного аккаунта со многих адресов',
            details: ['Аккаунт: ' + user, (ep.b - ep.a + 1) + ' неудачных входов с ' + ips.size + ' разных адресов', 'Ни с одного адреса не набралось достаточно ошибок, чтобы сработал обычный подсчёт по IP'],
            samples: [...ips.keys()].slice(0, 6), notes, mitre: MITRE.dist,
            advice: ADVICE.dist + (okFromAttacker ? '\n' + COMPROMISE_ADVICE : ''),
          });
        }
      }

      for (const [ip, w] of webs) {

        const reasons = [];
        let sFrom = Infinity, sTo = -Infinity, sCount = 0;
        const mark = (a, b, n) => { if (a < sFrom) sFrom = a; if (b > sTo) sTo = b; sCount += n; };

        if (w.e4t.length >= o.scanThreshold) {
          const order = w.e4t.map((_, i) => i).sort((a, b) => w.e4t[a] - w.e4t[b]);
          const t = order.map((i) => w.e4t[i]), p = order.map((i) => w.e4p[i]);
          const eps = episodes(t, o.scanWindowSec * 1000, o.scanThreshold, (l, r) => {
            const s = new Set(); for (let i = l; i <= r; i++) s.add(p[i]);
            return s.size >= 15 && s.size >= 0.6 * (r - l + 1);
          });
          for (const ep of eps) { mark(t[ep.a], t[ep.b], ep.b - ep.a + 1); }
          if (eps.length) reasons.push('Сотни обращений к несуществующим страницам подряд');
        }
        const sens = w.sens.slice().sort((a, b) => a.t - b.t);
        let sensHit = false;
        for (let l = 0, r = 0; r < sens.length; r++) {
          while (sens[r].t - sens[l].t > 300000) l++;
          const set = new Set(); for (let i = l; i <= r; i++) set.add(sens[i].path);
          if (set.size >= o.sensitiveProbes) { sensHit = true; mark(sens[l].t, sens[r].t, r - l + 1); }
        }
        if (sensHit) reasons.push('Проверяет «секретные» адреса: ' + [...new Set(sens.map((s) => s.path))].slice(0, 5).join(', '));
        if (w.tool) { reasons.push('Представился программой-сканером: ' + w.tool); mark(w.first, w.last, w.total); }

        if (reasons.length) {
          let severity = 'medium';
          const notes = [];
          if (w.bot && !sensHit && !w.tool) { severity = 'info'; notes.push('Представился поисковым ботом, и «секретные» адреса не трогал. Похоже на обычный обход сайта. Но заголовок User-Agent легко подделать: надёжно проверяется обратным DNS-запросом.'); }
          else if (w.bot) notes.push('Назвался поисковым ботом, но ведёт себя как сканер. Скорее всего, User-Agent подделан.');
          out.push({
            type: w.tool ? 'scantool' : 'scan', severity, ip, user: '', from: sFrom, to: sTo, count: sCount,
            title: w.tool ? 'Сканирование сайта программой-сканером' : 'Сканирование сайта',
            details: reasons, samples: [...new Set(w.e4p)].slice(0, 5), notes, mitre: w.tool ? MITRE.scantool : MITRE.scan, advice: ADVICE.scan,
          });
        }

        const open = sens.filter((s) => s.secret && s.status >= 200 && s.status < 300);
        if (open.length) {
          const paths = [...new Set(open.map((s) => s.path))];
          out.push({
            type: 'exposure', severity: 'high', ip, user: '', from: open[0].t, to: open[open.length - 1].t, count: open.length,
            title: 'Секретный файл доступен из интернета',
            details: ['Сервер ответил 200 на: ' + paths.slice(0, 4).join(', ')], samples: [], notes: [], mitre: MITRE.exposure, advice: ADVICE.exposure,
          });
        }

        const byClass = {};
        for (const e of w.inj) (byClass[e.cls] = byClass[e.cls] || []).push(e);
        for (const cls in byClass) {
          const list = byClass[cls].sort((a, b) => a.t - b.t);
          const strong = list.filter((e) => e.score >= 2);
          if (!strong.length) {
            out.push({
              type: cls, severity: 'info', ip, user: '', from: list[0].t, to: list[list.length - 1].t, count: list.length,
              title: CLASS_TITLE[cls] + ': слабые признаки', details: ['Найден один слабый признак, этого мало для уверенного вывода (например, обычный поисковый запрос).'],
              samples: list.slice(0, 3).map((e) => e.sample), notes: [], mitre: MITRE[cls], advice: 'Ничего срочного. Посмотри запрос вручную.',
            });
            continue;
          }
          let severity = 'medium';
          const notes = [];
          const ok200 = strong.filter((e) => e.status >= 200 && e.status < 300), err5 = strong.filter((e) => e.status >= 500);
          if (cls === 'rce' && strong.some((e) => e.score >= 4)) { severity = 'high'; notes.push('Попытка использовать Log4Shell (${jndi:...}).'); }
          if (err5.length) { severity = 'high'; notes.push('На ' + err5.length + ' запросов сервер ответил ошибкой 5xx. Возможно, атака повлияла на программу.'); }
          if (ok200.length) { severity = 'high'; notes.push('На ' + ok200.length + ' запросов сервер ответил 200: проверь вручную, не сработала ли атака.'); }
          if (!ok200.length && !err5.length) notes.push('Сервер все такие запросы отклонил (коды 3xx/4xx). Это хороший знак, но сам адрес пытался атаковать.');
          const tool = (webs.get(ip) || {}).tool;
          if (tool) notes.push('User-Agent: ' + tool + ' (автоматическая программа).');
          out.push({
            type: cls, severity, ip, user: '', from: strong[0].t, to: strong[strong.length - 1].t, count: strong.length,
            title: CLASS_TITLE[cls],
            details: [strong.length + ' подозрительных запросов' + (list.length > strong.length ? ' (и ещё ' + (list.length - strong.length) + ' со слабыми признаками)' : '')],
            samples: strong.slice(0, 3).map((e) => e.sample), notes, mitre: MITRE[cls], advice: ADVICE[cls],
          });
        }
      }

      const rank = { high: 0, medium: 1, low: 2, info: 3 };
      out.sort((a, b) => rank[a.severity] - rank[b.severity] || a.from - b.from);
      out.forEach((f, i) => { f.id = i + 1; });

      return { stats: Object.assign({}, st, { from: st.events ? st.from : null, to: st.events ? st.to : null }), findings: out, options: o };
    }

    return { addLine, finish, options: o };
  }

  function analyzeText(text, options) {
    const e = create(options);
    for (const line of String(text).split(/\r?\n/)) e.addLine(line);
    return e.finish();
  }

  const api = { create, analyzeText, normalize, DEFAULTS, MITRE, SIGNATURES };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.LogEngine = api;
})(typeof self !== 'undefined' ? self : this);
