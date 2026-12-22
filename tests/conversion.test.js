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
test('input and output formats stay paired in both directions', () => {
  assert.equal(ctx.pairedFormat('clash'), 'qx');
  assert.equal(ctx.pairedFormat('qx'), 'clash');
  assert.equal(ctx.pairedFormat('txt'), 'html');
  assert.equal(ctx.pairedFormat('html'), 'txt');
  assert.match(source, /\$\('#inputFormat'\)\.addEventListener\('change', \(\) => \{ \$\('#outputFormat'\)\.value = pairedFormat\(/);
  assert.match(source, /\$\('#outputFormat'\)\.addEventListener\('change', \(\) => \{ \$\('#inputFormat'\)\.value = pairedFormat\(/);
});
test('content changes trigger 1s debounced auto conversion', () => {
  assert.match(source, /autoTimer = setTimeout\(runConvert, 1000\)/);
  assert.match(source, /const scheduleAutoConvert = \(\) => \{ clearTimeout\(autoTimer\)/);
  assert.match(source, /\$\('#input'\)\.addEventListener\('input', .*scheduleAutoConvert\(\)/);
  assert.match(source, /\$\('#file'\)\.addEventListener\('change', .*scheduleAutoConvert\(\)/);
  assert.match(source, /inputPane\.addEventListener\('drop', .*scheduleAutoConvert\(\)/);
  assert.match(source, /\$\('#convert'\)\.addEventListener\('click', runConvert\)/);
  assert.match(source, /\$\('#clear'\)\.addEventListener\('click', \(\) => \{ clearTimeout\(autoTimer\)/);
});
const vlessProxy = { name: '🇭🇰 [vless]HK-B', server: '1.2.3.4', port: 443, type: 'vless', uuid: '1264e036-c20c-4f3e-a425-e20416a1969a', tls: true, flow: 'xtls-rprx-vision', 'skip-cert-verify': true, 'reality-opts': { 'public-key': 'L7FJ-to6gVwKdjVWmAOVy6-xYLfCz_nLBBaGDtMv4Cg', 'short-id': '59447a69e5' }, servername: 'www.amazon.com', network: 'tcp', udp: true };
test('vless reality node is emitted and referenced by static policy', () => {
  const output = convert(yaml.dump({ proxies: [vlessProxy], 'proxy-groups': [{ name: '🚀 手动切换', type: 'select', proxies: ['🇭🇰 [vless]HK-B', 'DIRECT'] }], rules: ['MATCH,DIRECT'] }));
  assert.match(output, /^vless=1\.2\.3\.4:443, method=none, password=1264e036-c20c-4f3e-a425-e20416a1969a, obfs=over-tls, obfs-host=www\.amazon\.com, tls-verification=false, vless-flow=xtls-rprx-vision, reality-base64-pubkey=L7FJ-to6gVwKdjVWmAOVy6-xYLfCz_nLBBaGDtMv4Cg, reality-hex-shortid=59447a69e5, fast-open=false, udp-relay=true, tag=🇭🇰 \[vless\]HK-B$/m);
  assert.match(output, /^static=🚀 手动切换, 🇭🇰 \[vless\]HK-B, direct$/m);
});
test('unsupported node types are commented out and dropped from policies', () => {
  const output = convert(yaml.dump({ proxies: [{ name: 'HY2-US', server: '2.3.4.5', port: 8443, type: 'hysteria2', password: 'pwd' }, vlessProxy], 'proxy-groups': [{ name: 'Auto', type: 'select', proxies: ['HY2-US'] }, { name: 'Manual', type: 'select', proxies: ['HY2-US', '🇭🇰 [vless]HK-B'] }], rules: ['MATCH,DIRECT'] }));
  assert.match(output, /^# Unsupported proxy type: hysteria2 \(HY2-US\)$/m);
  assert.match(output, /^static=Auto, direct$/m);
  assert.match(output, /^static=Manual, 🇭🇰 \[vless\]HK-B$/m);
  assert.doesNotMatch(output, /^static=.*HY2-US/m);
});
test('anytls skip-cert-verify maps to tls-verification=false', () => {
  const output = convert(yaml.dump({ proxies: [{ name: 'HK-A', server: '5.6.7.8', port: 45001, type: 'anytls', password: 'pwd', sni: '9.9.9.9', 'skip-cert-verify': true, udp: true }], rules: ['MATCH,DIRECT'] }));
  assert.match(output, /^anytls = 5\.6\.7\.8:45001, .*, tls-verification=false, /m);
});
test('vless reality survives clash -> qx -> clash round trip', () => {
  const qx = convert(yaml.dump({ proxies: [vlessProxy], rules: ['MATCH,DIRECT'] }));
  const back = yaml.load(ctx.qxToClash(qx));
  const p = back.proxies[0];
  assert.equal(p.type, 'vless');
  assert.equal(p.uuid, vlessProxy.uuid);
  assert.equal(p.flow, 'xtls-rprx-vision');
  assert.equal(p.servername, 'www.amazon.com');
  assert.equal(p['reality-opts']['public-key'], vlessProxy['reality-opts']['public-key']);
  assert.equal(p['reality-opts']['short-id'], '59447a69e5');
  assert.equal(p['skip-cert-verify'], true);
});
test('IP-to-IP hosts entry is commented, never emitted as alias', () => {
  const output = convert(yaml.dump({ hosts: { '58.247.187.60': '180.188.20.132' }, rules: ['MATCH,DIRECT'] }));
  assert.doesNotMatch(output, /^alias=\/58\.247\.187\.60\//m);
  assert.doesNotMatch(output, /^address=\/58\.247\.187\.60\//m);
  assert.match(output, /^# .*58\.247\.187\.60 -> 180\.188\.20\.132$/m);
});
test('domain hosts map to address for IPs and alias for domains, with +. expansion', () => {
  const output = convert(yaml.dump({ hosts: { 'example.com': '1.2.3.4', 'a.example.com': 'b.example.com', '+.wild.com': ['5.6.7.8', '9.9.9.9'] }, rules: ['MATCH,DIRECT'] }));
  assert.match(output, /^address=\/example\.com\/1\.2\.3\.4$/m);
  assert.match(output, /^alias=\/a\.example\.com\/b\.example\.com$/m);
  assert.match(output, /^address=\/wild\.com\/5\.6\.7\.8$/m);
  assert.match(output, /^address=\/\*\.wild\.com\/9\.9\.9\.9$/m);
  assert.doesNotMatch(output, /^alias=\/example\.com\//m);
});
test('domain hosts survive clash -> qx -> clash round trip', () => {
  const qx = convert(yaml.dump({ hosts: { 'example.com': '1.2.3.4', 'a.example.com': 'b.example.com' }, rules: ['MATCH,DIRECT'] }));
  const back = yaml.load(ctx.qxToClash(qx));
  assert.equal(back.hosts['example.com'], '1.2.3.4');
  assert.equal(back.hosts['a.example.com'], 'b.example.com');
});
const trojanProxy = { name: '🇭🇰 HK', server: '183.61.45.196', port: 8101, type: 'trojan', password: '82EF7BD0-F826-56F6-6AC6-3171D5E83496', sni: 'cos.ap-guangzhou.myqcloud.com', 'skip-cert-verify': true, udp: true };
test('trojan node is emitted and referenced by static policy', () => {
  const output = convert(yaml.dump({ proxies: [trojanProxy], 'proxy-groups': [{ name: 'Proxies', type: 'select', proxies: ['🇭🇰 HK', 'DIRECT'] }], rules: ['MATCH,DIRECT'] }));
  assert.match(output, /^trojan=183\.61\.45\.196:8101, password=82EF7BD0-F826-56F6-6AC6-3171D5E83496, over-tls=true, tls-host=cos\.ap-guangzhou\.myqcloud\.com, tls-verification=false, fast-open=false, udp-relay=true, tag=🇭🇰 HK$/m);
  assert.match(output, /^static=Proxies, 🇭🇰 HK, direct(, img-url=.*)?$/m);
  assert.doesNotMatch(output, /Unsupported proxy type: trojan/);
});
test('trojan websocket maps to obfs=wss with host and uri', () => {
  const output = convert(yaml.dump({ proxies: [{ ...trojanProxy, network: 'ws', 'ws-opts': { path: '/path', headers: { Host: 'ws.example.com' } } }], rules: ['MATCH,DIRECT'] }));
  assert.match(output, /^trojan=.*obfs=wss, obfs-host=ws\.example\.com, obfs-uri=\/path, tls-host=cos\./m);
});
test('trojan survives clash -> qx -> clash round trip', () => {
  const qx = convert(yaml.dump({ proxies: [trojanProxy], rules: ['MATCH,DIRECT'] }));
  const back = yaml.load(ctx.qxToClash(qx));
  const p = back.proxies[0];
  assert.equal(p.type, 'trojan');
  assert.equal(p.password, trojanProxy.password);
  assert.equal(p.sni, trojanProxy.sni);
  assert.equal(p['skip-cert-verify'], true);
  assert.equal(p.udp, true);
});
