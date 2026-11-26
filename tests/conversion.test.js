import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import yaml from 'js-yaml';
// Exercise the same converter used by the page without running the DOM UI.
const source = fs.readFileSync(new URL('../src/main.js', import.meta.url), 'utf8');
const logic = source.slice(source.indexOf('function splitSections'), source.indexOf('function render()'));
const ctx = vm.createContext({ yaml });
vm.runInContext(logic, ctx);
function convert(text) { return ctx.clashToQx(text); }
test('existing IPv4 and IPv6 no-resolve is emitted once', () => {
  const output = convert(yaml.dump({ rules: ['IP-CIDR,17.249.0.0/16,Apple Push,no-resolve','IP-CIDR6,2620:149:a44::/48,Apple Push,no-resolve','MATCH,DIRECT'] }));
  assert.match(output, /^ip-cidr, 17\.249\.0\.0\/16, Apple Push, no-resolve$/m);
  assert.match(output, /^ip6-cidr, 2620:149:a44::\/48, Apple Push, no-resolve$/m);
  assert.equal(output.match(/^final,/gm).length, 1);
  assert.doesNotMatch(output, /no-resolve, no-resolve/);
});
test('missing final uses built-in direct and DNS excludes unsupported URL syntax', () => {
  const output = convert(yaml.dump({ dns:{nameserver:['119.29.29.29','tls://119.29.29.29','https://doh.pub/dns-query']}, rules:[] }));
  assert.match(output, /^final, direct$/m);
  assert.match(output, /^server=119\.29\.29\.29$/m);
  assert.doesNotMatch(output, /^server=.*:\/\//m);
});
test('full QX document includes empty remote and auxiliary modules', () => {
  const output = convert('rules: ["MATCH,DIRECT"]');
  for (const name of ['general','policy','server_remote','server_local','dns','filter_remote','filter_local','rewrite_remote','rewrite_local','mitm']) {
    assert.equal(output.split('\n').filter((line) => line === `[${name}]`).length, 1, name);
  }
});
test('txtToHtml outputs dark theme styling and escapes HTML', () => {
  const html = ctx.txtToHtml('<hello> & "world"', 'notes.txt');
  assert.match(html, /background:#131613/);
  assert.match(html, /color:#e4e7df/);
  assert.match(html, /&lt;hello&gt; &amp; &quot;world&quot;/);
  assert.match(html, /<title>notes<\/title>/);
});
test('default input format is txt and output format is html', () => {
  assert.match(source, /<option value="txt" selected>/);
  assert.match(source, /<option value="html" selected>/);
});
