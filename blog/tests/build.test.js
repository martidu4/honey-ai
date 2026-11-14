// Hostile-post build test: a post with raw HTML, javascript: URLs and remote
// images must build, and none of it may reach the HTML. Slow (runs astro build).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execSync } from 'node:child_process';
import { writeFileSync, rmSync, readFileSync } from 'node:fs';

const root = new URL('..', import.meta.url).pathname;
const post = `${root}src/content/blog/2099-01-01.md`;
const html = `${root}dist/blog/2099-01-01/index.html`;

test('hostile post builds and renders inert', () => {
  writeFileSync(post, `---
title: "Hostile corpus"
date: 2099-01-01
ai_model: "test"
---

<script>alert('raw')</script>

<img src="https://evil.example/raw.png" onerror="alert(1)">

![x](javascript:alert(1))

![remote](https://evil.example/pixel.png)

![ref][r1]

[r1]: https://evil.example/ref.png

[h1](http:evil.example/a) [h2](http:/evil.example/b) [h3](HTTP:evil.example/c) [h4](//evil.example/d)
[i1](/blog/x/) [i2](#ancla) [i3](https://honey-ai.dev/y)

[ext](https://evil.example/page) and [js](javascript:alert(2)) and [rel](/blog)
`);
  try {
    execSync('pnpm run build', { cwd: root, stdio: 'pipe' });
    const out = readFileSync(html, 'utf8');
    assert.ok(!/<script[^>]*>[^<]*alert\('raw'/.test(out), 'raw script in output');
    assert.ok(!out.includes('src="javascript:'));
    assert.ok(!out.includes('href="javascript:'));
    assert.ok(!/<img[^>]+evil\.example/.test(out), 'remote img');
    assert.ok(!/<img[^>]+javascript:/.test(out));
    assert.match(out, /<a href="https:\/\/evil\.example\/page" rel="nofollow noopener noreferrer"/);
    const rel = 'rel="nofollow noopener noreferrer"';
    for (const l of ['h1', 'h2', 'h3', 'h4']) {
      const m = new RegExp(`<a [^>]*>${l}</a>`).exec(out);
      assert.ok(m && m[0].includes(rel), `${l} external without rel: ${m && m[0]}`);
    }
    for (const l of ['i1', 'i2', 'i3']) {
      const m = new RegExp(`<a [^>]*>${l}</a>`).exec(out);
      assert.ok(m && !m[0].includes('rel='), `${l} internal got rel: ${m && m[0]}`);
    }
  } finally {
    rmSync(post, { force: true });
  }
});
