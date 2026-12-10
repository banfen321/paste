'use strict';
// Run: node --test web-test/   (no dependencies; hl.js is plain JS usable from node)
const test = require('node:test');
const assert = require('node:assert/strict');
const HL = require('../cmd/paste/static/hl.js');

const join = toks => toks.map(t => t[1]).join('');
const typed = (code, lang) => HL.tokenize(code, lang).filter(t => t[0]).map(t => t[0] + ':' + t[1]);

const SAMPLES = {
  sh: '#!/bin/bash\nset -euo pipefail\nNS=prod\nsudo kubectl get pods -n "$NS" | grep Running && echo "ok" # trailing\nfor f in *.sh; do ./run.sh --x=2 "$f"; done\ncat <<EOF\nhi\nEOF\n',
  python: '@dec\ndef f(x, *a):\n    """doc\n    string"""\n    s = f"v{x}" + \'q\'\n    return print(s)  # c\nclass A(B): pass\n',
  js: 'const a = (x) => `t${x}`;\n// c\n/* b */ function f() { return null; }\nclass X extends Y {}\n',
  go: 'package main\n\nimport "fmt"\n\nfunc (s *S) Run(x int) error { return fmt.Errorf("x") } // c\nvar r = `raw\nstr`\n',
  json: '{"a": [1, -2.5e3, true, null], "b": {"c": "d\\"e"}}',
  yaml: '---\napiVersion: v1\nkind: Pod # c\nspec:\n  containers:\n    - name: "x"\n      image: nginx:1.2\n      args: [&a b, *a]\n',
  sql: "-- c\nSELECT a, count(*) FROM t WHERE x = 'it''s' AND y > 1 GROUP BY a; /* b */",
  dockerfile: '# c\nFROM golang:1.26 AS build\nRUN go build -o /x ./...\nENV A=$B\nCOPY --from=build /x /x\n',
  html: '<!doctype html>\n<!-- c --><div class="a" id=\'b\">&amp; text</div><br/>',
  diff: 'diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-old\n+new\n ctx\n',
  md: '# Title\n\n**bold** and *em* and `code` and [l](https://x.y) and https://a.b\n- item\n1. one\n> quote\n```python\nimport os\n```\n~~~\nplain\n~~~\n```unterminated\nx = 1\n',
};

test('every language: tokens concatenate back to the input (lossless)', () => {
  for (const [lang, src] of Object.entries(SAMPLES)) {
    assert.equal(join(HL.tokenize(src, lang)), src, lang);
    assert.equal(join(HL.tokenizeLines(src, lang)), src, lang + ' (per line)');
  }
});

test('fuzz: arbitrary input never loops, throws, or loses characters', () => {
  const alphabet = ['"', "'", '`', '#', '$', '(', ')', '{', '}', '\\', '\n', ' ', '*', '_', '[', ']', '<', '>', '/', '-', 'a', 'Z', '0', '9', '=', ':', '|', '&', ';', '@', '😀', '\t', '\r'];
  let seed = 42; const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  for (let n = 0; n < 300; n++) {
    let s = ''; const len = 1 + Math.floor(rnd() * 120);
    for (let k = 0; k < len; k++) s += alphabet[Math.floor(rnd() * alphabet.length)];
    for (const lang of Object.keys(SAMPLES)) assert.equal(join(HL.tokenize(s, lang)), s, `${lang}: ${JSON.stringify(s)}`);
  }
});

test('shell: commands, flags, variables, strings, comments, assignments', () => {
  const t = typed('sudo kubectl get pods -n "$NS" | grep Run && echo hi # c\nFOO=1 ./run.sh --x=2', 'sh');
  for (const want of ['fn:sudo', 'fn:kubectl', 'flag:-n', 'str:"$NS"', 'op:|', 'fn:grep', 'op:&&', 'fn:echo', 'comment:# c', 'var:FOO', 'flag:--x']) assert.ok(t.includes(want), want + ' in ' + t);
  assert.ok(!t.includes('fn:get') && !t.includes('fn:pods'), 'arguments are not commands');
  assert.deepEqual(typed('#!/bin/bash', 'sh'), ['meta:#!/bin/bash']);
  assert.ok(!typed('echo a#b', 'sh').some(x => x.startsWith('comment')), '# inside a word is not a comment');
  assert.ok(typed('echo ${HOME} $1 $(date)', 'sh').includes('var:${HOME}'));
  assert.ok(typed('if true; then\n  ls\nfi', 'sh').includes('kw:if'));
});

test('python: keywords, strings with prefixes, triple quotes, decorators, def names, constants', () => {
  const t = typed('@dec\ndef f(x):\n    """d"""\n    return f"a" or None  # c', 'python');
  for (const want of ['meta:@dec', 'kw:def', 'fn:f', 'str:"""d"""', 'kw:return', 'str:f"a"', 'kw:or', 'const:None', 'comment:# c']) assert.ok(t.includes(want), want + ' in ' + t);
  assert.deepEqual(typed('"""a\nb', 'python'), ['str:"""a\nb'], 'unterminated triple quote runs to the end');
});

test('json: keys differ from string values', () => {
  assert.deepEqual(typed('{"k": "v", "n": 1, "b": true}', 'json'), ['prop:"k"', 'str:"v"', 'prop:"n"', 'num:1', 'prop:"b"', 'const:true']);
});

test('yaml, sql, dockerfile, html, go, js basics', () => {
  assert.ok(typed('key: value # c\n- a: 1', 'yaml').includes('prop:key'));
  assert.ok(typed('key: value # c', 'yaml').includes('comment:# c'));
  assert.ok(typed('select 1 from t', 'sql').includes('kw:select'), 'sql keywords are case-insensitive');
  assert.ok(typed("SELECT 'it''s'", 'sql').includes("str:'it''s'"));
  assert.ok(typed('FROM x AS b', 'dockerfile').includes('kw:AS'));
  assert.ok(typed('<div class="a">', 'html').includes('prop:class'));
  assert.ok(typed('func (s *S) Run() {}', 'go').includes('fn:Run'));
  assert.ok(typed('const a = () => 1', 'js').includes('op:=>'));
});

test('diff and markdown', () => {
  const d = typed('--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y', 'diff');
  for (const want of ['meta:--- a', 'meta:+++ b', 'hunk:@@ -1 +1 @@', 'del:-x', 'add:+y']) assert.ok(d.includes(want), want);
  const m = typed('# T\n**b** `c` [l](https://x.y)\n```sh\nls -la\n```', 'md');
  for (const want of ['head:# T', 'bold:**b**', 'code:`c`', 'link:[l](https://x.y)', 'fn:ls', 'flag:-la']) assert.ok(m.includes(want), want + ' in ' + m);
});

test('markdown fences: unknown language is left plain, fence without close does not hang', () => {
  assert.equal(join(HL.tokenize('```zzz\nx = 1\n```', 'md')), '```zzz\nx = 1\n```');
  assert.equal(join(HL.tokenize('```\nopen only', 'md')), '```\nopen only');
});

test('detect: confident cases', () => {
  const cases = [
    ['#!/bin/bash\necho hi', 'sh'], ['#!/usr/bin/env python3\nprint(1)', 'python'], ['kubectl get pods -A', 'sh'],
    ['ls -la /tmp', 'sh'], ['sudo systemctl restart nginx', 'sh'], ['cd /etc && cat hosts | grep x', 'sh'],
    ['def a(x):\n  return x\nprint(a(1))', 'python'], ['import os\nclass A:\n  pass\n', 'python'],
    ['const a = () => 1;\nconsole.log(a)', 'js'], ['package main\nfunc main() {}\n', 'go'],
    ['apiVersion: v1\nkind: Pod\nmetadata:\n  name: x', 'yaml'], ['{"a":1,"b":[1,2]}', 'json'], ['[1, 2, 3]', 'json'],
    ['SELECT a FROM t WHERE x = 1', 'sql'], ['--- a\n+++ b\n@@ -1 +1 @@\n-x\n+y', 'diff'],
    ['<!doctype html>\n<html></html>', 'html'], ['FROM alpine\nRUN apk add curl\n', 'dockerfile'],
  ];
  for (const [text, want] of cases) assert.equal(HL.detect(text), want, JSON.stringify(text.slice(0, 30)));
});

test('detect: prose and ambiguous text stay plain', () => {
  const plain = [
    'Hi,\nI have looked into the costs for my relocation from Poznan to Gdansk.\nPlease let me know.',
    'go to the shop and buy milk', 'cat is on the table', 'Note: remember this', 'a: b', 'echo hello',
    '{not json}', '[just a list in brackets', 'meeting at 10:30\nroom: 5\nbring laptop', '', '   ',
    'name: Ivan\nage: 5', // two yaml-ish lines only
    'Run this:\nkubectl get pods\nThen tell me what you see.', // one command inside prose
    'Run this on the server and then paste the output back to me when you are done:\nkubectl get pods\nThanks a lot\nSee you tomorrow',
  ];
  for (const t of plain) assert.equal(HL.detect(t), '', JSON.stringify(t.slice(0, 30)));
});

test('detect: by file name wins; oversize input is not analysed', () => {
  assert.equal(HL.detect('anything', 'run.sh'), 'sh');
  assert.equal(HL.detect('x', 'Dockerfile'), 'dockerfile');
  assert.equal(HL.detect('x', 'conf.yml'), 'yaml');
  assert.equal(HL.detect('x', 'notes.txt'), '');
  assert.equal(HL.detect('#!/bin/bash\n' + 'a'.repeat(HL.MAX)), '');
});

test('oversize and unknown languages fall back to one plain token', () => {
  const big = 'x'.repeat(HL.MAX + 1);
  assert.deepEqual(HL.tokenize(big, 'sh'), [['', big]]);
  assert.deepEqual(HL.tokenize('abc', 'cobol'), [['', 'abc']]);
  assert.deepEqual(HL.tokenize('', 'sh'), [['', '']]);
});

test('language aliases', () => {
  assert.equal(HL.lang('Bash'), 'sh'); assert.equal(HL.lang('py'), 'python'); assert.equal(HL.lang('TypeScript'), 'js');
  assert.equal(HL.lang('yml'), 'yaml'); assert.equal(HL.lang('nope'), ''); assert.equal(HL.lang(undefined), '');
});

test('toNodes builds elements with textContent only (no HTML parsing)', () => {
  const made = [];
  const doc = {
    createTextNode: s => ({ text: s }),
    createElement: tag => { const e = { tag, set className(v) { this.cls = v; }, set textContent(v) { this.text = v; } }; made.push(e); return e; },
  };
  const nodes = HL.toNodes(HL.tokenize('echo "<img src=x onerror=alert(1)>"', 'sh'), doc);
  assert.ok(nodes.some(n => n.tag === 'span' && n.cls === 'tk-str' && n.text === '"<img src=x onerror=alert(1)>"'));
  assert.ok(made.every(e => e.tag === 'span' && !('innerHTML' in e)));
});

test('performance: 140 KB of shell tokenizes quickly', () => {
  const line = 'sudo kubectl get pods -n "$NS" | grep Running && echo "done $X" # comment\n';
  const src = line.repeat(Math.floor(140000 / line.length));
  const t0 = process.hrtime.bigint();
  const out = HL.tokenize(src, 'sh');
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  assert.equal(join(out), src);
  assert.ok(ms < 2000, `took ${ms} ms`);
});

// minimal DOM double: enough for toNodes
const doc = {
  createTextNode: s => ({ text: s }),
  createElement: tag => ({
    tag, kids: [], append(...k) { this.kids.push(...k); }, set textContent(s) { this.kids = [{ text: s }]; },
  }),
};
const textOf = n => n.text !== undefined ? n.text : n.kids.map(textOf).join('');
const anchors = (src, lang) => HL.toNodes(lang ? HL.tokenize(src, lang) : [['', src]], doc).filter(n => n.tag === 'a');

test('links: addresses are found without surrounding punctuation', () => {
  const found = s => HL.urls(s).map(([a, b]) => s.slice(a, b));
  assert.deepEqual(found('see https://a.example/x?q=1&b=2#f.'), ['https://a.example/x?q=1&b=2#f']);
  assert.deepEqual(found('(http://a.example), <https://b.example/>; "https://c.example"'), ['http://a.example', 'https://b.example/', 'https://c.example']);
  assert.deepEqual(found('https://en.example/wiki/Go_(game) and https://youtu.example/ab_'), ['https://en.example/wiki/Go_(game)', 'https://youtu.example/ab_']);
  assert.deepEqual(found('**https://a.example**\nHTTPS://B.example/\\n'), ['https://a.example', 'HTTPS://B.example/']);
});

test('links: only http(s) with a real host; cut or templated addresses stay text', () => {
  for (const s of ['', 'javascript:alert(1)', 'data:text/html,x', 'ftp://a.example', 'https://', 'http://${HOST}/x', 'https://a.example/long…', 'xhttps://a.example'])
    assert.deepEqual(HL.urls(s), [], JSON.stringify(s));
});

test('links: one safe anchor per address, even across highlighter tokens, and no text is lost', () => {
  const url = 'https://a.example/p?x=1&y=2';
  for (const lang of ['', 'sh', 'js', 'yaml', 'md', 'json', 'python', 'html']) {
    const src = `curl ${url} done`;
    const nodes = HL.toNodes(lang ? HL.tokenize(src, lang) : [['', src]], doc);
    assert.equal(nodes.map(textOf).join(''), src, lang);
    const a = nodes.filter(n => n.tag === 'a');
    assert.equal(a.length, 1, lang);
    assert.equal(a[0].href, url, lang);
    assert.equal(textOf(a[0]), url, lang);
    assert.equal(a[0].target, '_blank');
    assert.equal(a[0].rel, 'noopener noreferrer nofollow');
  }
  assert.deepEqual(anchors('https://a.example https://b.example').map(a => a.href), ['https://a.example', 'https://b.example']);
  assert.deepEqual(anchors('no links here', 'sh'), []);
});
