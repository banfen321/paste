'use strict';
// Tiny dependency-free syntax highlighter. Output is a list of [type, text] tokens whose texts always
// concatenate back to the input (lossless); the DOM is built with textContent only, never innerHTML.
(function (root) {
  const MAX = 150000; // beyond this, show plain text: keeps the UI responsive

  const set = s => new Set(s.split(/\s+/).filter(Boolean));
  const y = (re) => new RegExp(re.source, re.flags.includes('y') ? re.flags : re.flags + 'y');

  // word classifier shared by most languages
  function words(o) {
    const kw = set(o.kw || ''), cn = set(o.const || ''), ty = set(o.type || ''), defs = set(o.defs || '');
    return (w, c) => {
      const k = o.ci ? w.toLowerCase() : w;
      if (kw.has(k)) return 'kw';
      if (cn.has(k)) return 'const';
      if (ty.has(k)) return 'type';
      if (defs.has(c.prev)) return 'fn';
      if (c.next === '(') return 'fn';
      return '';
    };
  }

  const cStyleComments = [[/\/\/[^\n]*/y, 'comment'], [/\/\*[\s\S]*?(?:\*\/|$)/y, 'comment']];
  const NUM = /0[xX][\da-fA-F_]+|0[bB][01_]+|\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?|\.\d+/y;

  // ---- shell ----
  const SH_KW = set('if then else elif fi for while until do done case esac in function select return exit break continue local export readonly declare unset source alias set shift trap eval exec');
  const SH_SEP = set('| || && ; & ( { $( !');
  const SH_PRE = set('sudo then do else elif if while until time exec nohup xargs env watch command builtin');
  const shWord = (w, c) => {
    if (SH_KW.has(w)) return 'kw';
    if (/^\d[\d.]*$/.test(w)) return 'num';
    if (c.nl || SH_SEP.has(c.prev) || SH_PRE.has(c.prev) || c.prev === 'function' || /^\(\)/.test(c.code.slice(c.i + w.length, c.i + w.length + 2))) return 'fn';
    return '';
  };

  const LANGS = {
    sh: [
      [/^#![^\n]*/y, 'meta'],
      [/(?<=^|[\s;&|(])#[^\n]*/y, 'comment'],
      [/\$'(?:\\[\s\S]|[^'\\])*'?/y, 'str'],
      [/"(?:\\[\s\S]|[^"\\])*"?/y, 'str'],
      [/'[^']*'?/y, 'str'],
      [/`(?:\\[\s\S]|[^`\\])*`?/y, 'str'],
      [/\$(?:\{[^}\n]*\}?|\(|[A-Za-z_]\w*|[0-9@#?$!*-])/y, m => m === '$(' ? '' : 'var'],
      [/[A-Za-z_]\w*(?=\+?=)/y, 'var'],
      [/(?<![\w])--?[A-Za-z0-9][\w.-]*/y, 'flag'],
      [/&&|\|\||>>?|<<-?|[|;&]/y, 'op'],
      [/[A-Za-z0-9_./~+:@%\\-]+/y, shWord],
    ],
    python: [
      [/#[^\n]*/y, 'comment'],
      [/(?:[rRbBuUfF]{1,2})?("""|''')[\s\S]*?(?:\1|$)/y, 'str'],
      [/(?:[rRbBuUfF]{1,2})?(["'])(?:\\[\s\S]|(?!\1)[^\\\n])*\1?/y, 'str'],
      [/@[A-Za-z_][\w.]*/y, (m, c) => c.nl ? 'meta' : ''],
      [NUM, 'num'],
      [/[A-Za-z_]\w*/y, words({
        kw: 'and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield match case',
        const: 'True False None self cls', defs: 'def class',
        type: 'int str float bool list dict set tuple bytes object type',
      })],
    ],
    js: [
      ...cStyleComments,
      [/"(?:\\[\s\S]|[^"\\\n])*"?/y, 'str'],
      [/'(?:\\[\s\S]|[^'\\\n])*'?/y, 'str'],
      [/`(?:\\[\s\S]|[^`\\])*`?/y, 'str'],
      [NUM, 'num'],
      [/=>/y, 'op'],
      [/[A-Za-z_$][\w$]*/y, words({
        kw: 'const let var function return if else for while do switch case break continue new delete typeof instanceof in of class extends import export from default async await try catch finally throw yield static get set void with interface type enum implements public private protected readonly as abstract namespace declare',
        const: 'true false null undefined NaN Infinity this super', defs: 'function class interface enum',
      })],
    ],
    go: [
      ...cStyleComments,
      [/"(?:\\[\s\S]|[^"\\\n])*"?/y, 'str'],
      [/`[^`]*`?/y, 'str'],
      [/'(?:\\.|[^'\\\n])+'?/y, 'str'],
      [NUM, 'num'],
      [/[A-Za-z_]\w*/y, words({
        kw: 'break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var',
        const: 'true false nil iota', defs: 'func type',
        type: 'string bool byte rune int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 uintptr float32 float64 complex64 complex128 error any',
      })],
    ],
    json: [
      [/"(?:\\.|[^"\\\n])*"(?=\s*:)/y, 'prop'],
      [/"(?:\\.|[^"\\\n])*"?/y, 'str'],
      [/-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/y, 'num'],
      [/[A-Za-z_]\w*/y, w => (w === 'true' || w === 'false' || w === 'null') ? 'const' : ''],
    ],
    yaml: [
      [/(?<=^|\s)#[^\n]*/y, 'comment'],
      [/(?<![^\n])---(?=\s|$)|(?<![^\n])\.\.\.(?=\s|$)/y, 'meta'],
      [/"(?:\\.|[^"\\\n])*"(?=\s*:(?:\s|$))|'[^'\n]*'(?=\s*:(?:\s|$))/y, 'prop'],
      [/"(?:\\.|[^"\\\n])*"?/y, 'str'],
      [/'[^'\n]*'?/y, 'str'],
      [/[&*][\w-]+/y, 'var'],
      [/[A-Za-z0-9_.\/-]+(?=[ \t]*:(?:\s|$))/y, 'prop'],
      [/-?\d+(?:\.\d+)?(?![\w.])/y, 'num'],
      [/[A-Za-z_][\w-]*/y, w => /^(?:true|false|null|yes|no|on|off)$/i.test(w) ? 'const' : ''],
    ],
    sql: [
      [/--[^\n]*/y, 'comment'],
      [/\/\*[\s\S]*?(?:\*\/|$)/y, 'comment'],
      [/'(?:''|[^'])*'?/y, 'str'],
      [/"[^"\n]*"?|`[^`\n]*`?/y, 'prop'],
      [/\d+(?:\.\d+)?/y, 'num'],
      [/[A-Za-z_]\w*/y, words({
        ci: true, const: 'null true false',
        kw: 'select from where insert into values update set delete create table alter drop join left right inner outer full cross on group by order having limit offset as and or not is in like ilike between distinct union all index primary key foreign references default case when then else end exists asc desc with returning begin commit rollback grant revoke truncate view if constraint unique check add column database schema using over partition explain analyze',
      })],
    ],
    dockerfile: [
      [/(?<![^\n])[ \t]*#[^\n]*/y, 'comment'],
      [/(?<![^\n])(?:FROM|RUN|CMD|LABEL|MAINTAINER|EXPOSE|ENV|ADD|COPY|ENTRYPOINT|VOLUME|USER|WORKDIR|ARG|ONBUILD|STOPSIGNAL|HEALTHCHECK|SHELL)\b/iy, 'kw'],
      [/\bAS\b/iy, (m, c) => /FROM/i.test(c.line) ? 'kw' : ''],
      [/"(?:\\.|[^"\\\n])*"?|'[^'\n]*'?/y, 'str'],
      [/\$(?:\{[^}\n]*\}?|[A-Za-z_]\w*)/y, 'var'],
      [/(?<![\w])--[A-Za-z][\w-]*/y, 'flag'],
      [/[A-Za-z0-9_./:@-]+/y, ''],
    ],
    html: [
      [/<!--[\s\S]*?(?:-->|$)/y, 'comment'],
      [/<![^>]*>?/y, 'meta'],
      [/<\/?[A-Za-z][\w:.-]*/y, 'kw'],
      [/\/?>/y, 'kw'],
      [/[A-Za-z_:][\w:.-]*(?==)/y, 'prop'],
      [/"[^"]*"?|'[^']*'?/y, 'str'],
      [/&#?\w+;/y, 'const'],
    ],
  };
  for (const k of Object.keys(LANGS)) LANGS[k] = LANGS[k].map(([re, t]) => [y(re), t]);

  const ALIAS = {
    sh: 'sh', bash: 'sh', shell: 'sh', zsh: 'sh', ksh: 'sh', console: 'sh', shellscript: 'sh',
    py: 'python', python: 'python', python3: 'python',
    js: 'js', javascript: 'js', ts: 'js', typescript: 'js', jsx: 'js', tsx: 'js', mjs: 'js', cjs: 'js',
    go: 'go', golang: 'go', json: 'json', jsonc: 'json', yaml: 'yaml', yml: 'yaml',
    sql: 'sql', psql: 'sql', mysql: 'sql', dockerfile: 'dockerfile', docker: 'dockerfile',
    html: 'html', xml: 'html', svg: 'html', xhtml: 'html', diff: 'diff', patch: 'diff', md: 'md', markdown: 'md',
  };
  const NAMES = { sh: 'Shell', python: 'Python', js: 'JavaScript', go: 'Go', json: 'JSON', yaml: 'YAML', sql: 'SQL', dockerfile: 'Dockerfile', html: 'HTML', diff: 'Diff', md: 'Markdown' };
  const lang = s => ALIAS[String(s || '').toLowerCase()] || '';

  // ---- generic engine ----
  function run(code, rules) {
    const out = [];
    let i = 0, prev = '', nl = true, buf = '';
    const emit = (type, text) => {
      if (!type) { buf += text; return; }
      if (buf) { out.push(['', buf]); buf = ''; }
      out.push([type, text]);
    };
    while (i < code.length) {
      const ch = code[i];
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f') {
        let j = i; while (j < code.length && ' \t\r\n\f'.includes(code[j])) j++;
        const ws = code.slice(i, j); if (ws.includes('\n')) nl = true;
        emit('', ws); i = j; continue;
      }
      let hit = false;
      for (const [re, t] of rules) {
        re.lastIndex = i;
        const m = re.exec(code);
        if (!m || !m[0].length) continue;
        const text = m[0];
        const ls = code.lastIndexOf('\n', i - 1) + 1;
        const type = typeof t === 'function' ? t(text, { prev, nl, next: code[i + text.length], code, i, line: code.slice(ls, code.indexOf('\n', i) < 0 ? undefined : code.indexOf('\n', i)) }) : t;
        emit(type, text); prev = text; nl = false; i += text.length; hit = true; break;
      }
      if (!hit) { // no rule: consume one code point
        const n = code.codePointAt(i) > 0xffff ? 2 : 1;
        emit('', code.slice(i, i + n)); prev = code.slice(i, i + n); nl = false; i += n;
      }
    }
    if (buf) out.push(['', buf]);
    return out;
  }

  // ---- diff / markdown (line oriented) ----
  function diff(code) {
    const out = [];
    code.split('\n').forEach((l, k, a) => {
      let t = '';
      if (/^(?:diff |index |--- |\+\+\+ |new file|deleted file|similarity|rename )/.test(l)) t = 'meta';
      else if (/^@@/.test(l)) t = 'hunk';
      else if (l[0] === '+') t = 'add';
      else if (l[0] === '-') t = 'del';
      if (l) out.push([t, l]);
      if (k < a.length - 1) out.push(['', '\n']);
    });
    return out;
  }

  const MD_INLINE = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(~~[^~\n]+~~)|(\[[^\]\n]+\]\([^)\s]+\))|(https?:\/\/[^\s<>)\]]+)|(\*[^*\n]+\*)|((?<![A-Za-z0-9])_[^_\n]+_(?![A-Za-z0-9]))/g;
  function mdInline(text, out) {
    const re = new RegExp(MD_INLINE.source, 'g');
    let last = 0, m;
    while ((m = re.exec(text))) {
      if (m.index > last) out.push(['', text.slice(last, m.index)]);
      out.push([m[1] ? 'code' : m[2] ? 'bold' : m[3] ? 'strike' : (m[4] || m[5]) ? 'link' : 'em', m[0]]);
      last = m.index + m[0].length;
    }
    if (last < text.length) out.push(['', text.slice(last)]);
  }
  function md(code) {
    const out = [], lines = code.split('\n');
    const nlAfter = k => { if (k < lines.length - 1) out.push(['', '\n']); };
    for (let k = 0; k < lines.length; k++) {
      const l = lines[k], f = /^\s*(```|~~~)\s*([\w+#.-]*)\s*$/.exec(l);
      if (f) {
        let j = k + 1;
        while (j < lines.length && !new RegExp('^\\s*' + f[1] + '\\s*$').test(lines[j])) j++;
        out.push(['kw', l]); nlAfter(k);
        const inner = lines.slice(k + 1, j).join('\n');
        if (j > k + 1) {
          const lg = lang(f[2]) || detect(inner);
          out.push(...(lg && lg !== 'md' ? tokenize(inner, lg) : [['', inner]]));
        }
        if (j >= lines.length) { k = lines.length; break; }
        if (j > k + 1) out.push(['', '\n']);
        out.push(['kw', lines[j]]); nlAfter(j); k = j; continue;
      }
      let m;
      if (/^#{1,6}\s/.test(l)) out.push(['head', l]);
      else if (/^\s*>/.test(l)) out.push(['quote', l]);
      else if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(l)) out.push(['op', l]);
      else if ((m = /^(\s*)([-*+]|\d+[.)])(\s+)(.*)$/.exec(l))) {
        if (m[1]) out.push(['', m[1]]);
        out.push(['kw', m[2]]); out.push(['', m[3]]); mdInline(m[4], out);
      } else mdInline(l, out);
      nlAfter(k);
    }
    return out;
  }

  function tokenize(code, lg) {
    lg = lang(lg) || lg;
    if (!code || code.length > MAX) return [['', code || '']];
    if (lg === 'diff') return diff(code);
    if (lg === 'md') return md(code);
    return LANGS[lg] ? run(code, LANGS[lg]) : [['', code]];
  }
  // previews show a head and a tail cut out of the middle of a file, so state (open strings) must not leak across lines
  function tokenizeLines(code, lg) {
    const out = [];
    code.split('\n').forEach((l, k, a) => { out.push(...tokenize(l, lg)); if (k < a.length - 1) out.push(['', '\n']); });
    return out;
  }

  // ---- detection (conservative: when unsure, plain text) ----
  const EXT = { sh: 'sh', bash: 'sh', zsh: 'sh', py: 'python', js: 'js', mjs: 'js', cjs: 'js', ts: 'js', tsx: 'js', jsx: 'js', json: 'json', yml: 'yaml', yaml: 'yaml', go: 'go', sql: 'sql', md: 'md', markdown: 'md', html: 'html', htm: 'html', xml: 'html', svg: 'html', diff: 'diff', patch: 'diff' };
  const SH_CMD = /^\s*(?:\$ )?(?:sudo\s+)?(kubectl|docker|git|helm|systemctl|journalctl|sudo|apt(?:-get)?|curl|wget|ssh|scp|rsync|chmod|chown|npm|npx|pip3?|openssl|ls|cd|cat|echo|grep|egrep|awk|sed|export|mkdir|rm|cp|mv|tar|ip|ss|ping|dig|nslookup|make|go|cargo|kill|ps|df|du|mount|source|set|unset|read|printf|test|tail|head|find|xargs|sort|uniq|wc|tee|touch|ln|crontab|ufw|iptables|nft|podman|crictl|terraform|ansible|vault|talosctl|kubeadm|nix|nixos-rebuild)\b(.*)$/;
  const SH_DISTINCT = /^(?:kubectl|docker|git|helm|systemctl|journalctl|sudo|apt|apt-get|curl|wget|ssh|scp|rsync|chmod|chown|npm|npx|pip|pip3|openssl|export|podman|terraform|ansible|vault|crictl|talosctl|iptables|ufw)$/;
  const SH_STRONG = /\s-{1,2}[A-Za-z]|\||&&|\$\{?\w|\s>>?\s|\s\.?\.?\/\S|^\s*\w+=\S/;

  function detect(text, name) {
    if (!text || text.length > MAX) return '';
    const ext = /\.([A-Za-z0-9]+)$/.exec(name || '');
    if (ext && EXT[ext[1].toLowerCase()]) return EXT[ext[1].toLowerCase()];
    if (/^(?:Dockerfile|Containerfile)(?:\..+)?$/.test(name || '')) return 'dockerfile';
    const head = text.slice(0, 6000), lines = head.split('\n'), ne = lines.filter(l => l.trim());
    if (!ne.length) return '';
    const sb = /^#!\s*\S*\/(?:env\s+)?(\w+)/.exec(head);
    if (sb) { const l = lang(sb[1].replace(/\d+(\.\d+)*$/, '')) || lang(sb[1]); if (l) return l; }
    if (/^@@ .* @@/m.test(head) || /^diff --git /m.test(head) || (/^--- \S/m.test(head) && /^\+\+\+ \S/m.test(head))) return 'diff';
    const tr = text.trim();
    if ((tr[0] === '{' && tr.endsWith('}')) || (tr[0] === '[' && tr.endsWith(']'))) { try { JSON.parse(tr); return 'json'; } catch { /* not json */ } }
    if (/^\s*<(?:!doctype|\?xml|html|svg|[a-z][\w-]*[\s>])/i.test(head) && /<\/|\/>/.test(head)) return 'html';
    if (/^FROM\s/im.test(head) && ne.filter(l => /^(?:FROM|RUN|COPY|ADD|CMD|ENTRYPOINT|ENV|WORKDIR|EXPOSE|USER|ARG)\s/i.test(l)).length >= 2) return 'dockerfile';
    const hits = res => res.reduce((n, re) => n + (re.test(head) ? 1 : 0), 0);
    if (hits([/^\s*def \w+\(.*\)\s*(?:->.*)?:/m, /^\s*class \w+.*:\s*$/m, /^(?:from \S+ )?import \w+/m, /^if __name__\b/m, /^\s*(?:elif .*|else|try|except\b.*|finally|with .+ as .+|for .+ in .+|while .+):\s*$/m, /\bprint\(/, /^\s*@\w+/m, /\bself\.\w+/]) >= 2) return 'python';
    if (hits([/\b(?:const|let|var)\s+[\w{[]+.*=/, /=>/, /\bfunction\s*\w*\s*\(/, /console\.\w+\(/, /\brequire\(|^import .+ from ['"]/m, /^\s*export\s+(?:default|const|function|class)/m]) >= 2) return 'js';
    if (hits([/^package \w+/m, /^func (?:\(\w+ \*?\w+\) )?\w+\(/m, /\w+ :?= .*/m, /^import \(|^import "/m]) >= 3 || (/^package \w+/m.test(head) && /^func /m.test(head))) return 'go';
    if (/^\s*(?:select\b[\s\S]+\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from|create\s+(?:table|index|view|database)|alter\s+table|drop\s+table)\b/im.test(head)) return 'sql';
    const keys = ne.filter(l => /^\s*(?:-\s+)?["']?[\w./-]+["']?:(?:\s|$)/.test(l)).length;
    const yamlish = ne.filter(l => /^\s*(?:-\s+\S|#|[\w."'/-]+:(?:\s|$))/.test(l)).length;
    if (keys >= 3 && yamlish / ne.length >= 0.7 && !/[{;]\s*$/m.test(head)) return 'yaml';
    const shLines = ne.filter(l => { const m = SH_CMD.exec(l); return m && (SH_DISTINCT.test(m[1]) || SH_STRONG.test(l)); }).length;
    const shAny = ne.filter(l => SH_CMD.test(l) || /^\s*(?:#|\w+=\S|fi$|done$|esac$|then$|do$|\}$)/.test(l)).length;
    if (shLines >= 1 && shAny / ne.length >= 0.6 && (shLines >= 2 || ne.length <= 3)) return 'sh';
    return '';
  }

  // ---- links ----
  // [start, end) of every http(s) address in the text. Trailing punctuation and unmatched brackets stay outside;
  // an address ending in '…' was cut by a preview and is not offered as a link.
  function urls(text) {
    const re = /\bhttps?:\/\/[^\s<>"'`\\]+/gi, out = [];
    let m;
    while ((m = re.exec(text))) {
      let u = m[0];
      if (u.endsWith('\u2026')) continue;
      for (;;) {
        const c = u[u.length - 1], open = { ')': '(', ']': '[', '}': '{' }[c];
        if ('.,;:!?*~|'.includes(c) || (open && u.split(open).length < u.split(c).length)) u = u.slice(0, -1);
        else break;
      }
      try { if (!/[${}]/.test(new URL(u).hostname)) out.push([m.index, m.index + u.length]); } catch { /* not an address */ }
    }
    return out;
  }

  // tokens -> DOM nodes (text via textContent only). Addresses become links even when the highlighter split them
  // into several tokens.
  function toNodes(tokens, doc) {
    const text = tokens.map(t => t[1]).join(''), links = urls(text), out = [];
    const node = (t, s) => {
      if (!t) return doc.createTextNode ? doc.createTextNode(s) : s;
      const e = doc.createElement('span'); e.className = 'tk-' + t; e.textContent = s; return e;
    };
    let pos = 0, k = 0, a = null;
    for (const [t, s] of tokens) {
      let i = 0;
      while (i < s.length) {
        const l = links[k], at = pos + i;
        const inside = !!l && at >= l[0];
        const stop = !l ? pos + s.length : Math.min(pos + s.length, inside ? l[1] : l[0]);
        const piece = node(t, s.slice(i, stop - pos));
        if (inside) {
          if (!a) {
            a = doc.createElement('a'); a.className = 'url'; a.href = text.slice(l[0], l[1]);
            a.target = '_blank'; a.rel = 'noopener noreferrer nofollow'; out.push(a);
          }
          a.append(piece);
          if (stop === l[1]) { a = null; k++; }
        } else out.push(piece);
        i = stop - pos;
      }
      pos += s.length;
    }
    return out;
  }

  root.PasteHL = { tokenize, tokenizeLines, detect, lang, toNodes, urls, NAMES, MAX };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.PasteHL;
})(typeof window !== 'undefined' ? window : globalThis);
