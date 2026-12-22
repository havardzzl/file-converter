import './style.css';
import yaml from 'js-yaml';

const $ = (selector) => document.querySelector(selector);
const state = { fileName: '', input: '' };

function splitSections(text) {
  const sections = {};
  let current = null;
  for (const line of text.replace(/^\uFEFF/, '').split(/\r?\n/)) {
    const heading = line.match(/^\[([^\]]+)\]\s*$/);
    if (heading) { current = heading[1].trim(); sections[current] ||= []; continue; }
    if (current) sections[current].push(line);
  }
  return sections;
}

const clean = (value) => String(value ?? '').trim();
const qxRule = (rule) => {
  const [kind, ...rest] = rule.split(',').map((x) => x.trim());
  const map = { DOMAIN: 'host', 'DOMAIN-SUFFIX': 'host-suffix', 'DOMAIN-KEYWORD': 'host-keyword', 'IP-CIDR': 'ip-cidr', 'IP-CIDR6': 'ip6-cidr', GEOIP: 'geoip', MATCH: 'final', FINAL: 'final' };
  if (!map[kind]) return null;
  const values = rest.map((x) => x.toLowerCase() === 'direct' ? 'direct' : x.toLowerCase() === 'proxy' ? 'Proxies' : x);
  if (kind === 'IP-CIDR' || kind === 'IP-CIDR6') { if (!values.includes('no-resolve')) values.push('no-resolve'); }
  return [map[kind], ...values].join(', ');
};

const builtinPolicy = (name) => ({ direct: 'direct', reject: 'reject', proxy: 'proxy' })[String(name).trim().toLowerCase()] || null;

const isIp = (value) => /^(\d{1,3}\.){3}\d{1,3}$/.test(value) || (value.includes(':') && /^[0-9a-fA-F:.]+$/.test(value));

// QX [dns]: alias 仅支持域名→域名；域名→IP 用 address；IP 起点的映射 QX 无对应写法，只能注释保留。
function clashHostsToQx(hosts) {
  const lines = [];
  for (const [rawFrom, rawTo] of Object.entries(hosts || {})) {
    const from = String(rawFrom).trim();
    const targets = (Array.isArray(rawTo) ? rawTo : [rawTo]).map((x) => String(x ?? '').trim()).filter(Boolean);
    if (!from || !targets.length) continue;
    if (isIp(from)) { lines.push(`# 无法映射的 hosts（QX 不支持以 IP 为键）：${from} -> ${targets.join(', ')}`); continue; }
    const domains = from.startsWith('+.') ? [from.slice(2), `*.${from.slice(2)}`] : [from];
    const domainTarget = targets.find((x) => !isIp(x));
    if (domainTarget) { for (const d of domains) lines.push(`alias=/${d}/${domainTarget}`); }
    else { for (const d of domains) for (const ip of targets) lines.push(`address=/${d}/${ip}`); }
  }
  return lines;
}

function clashProxyToQx(p) {
  const type = p.type || 'anytls';
  if (type === 'anytls') {
    return `anytls = ${p.server}:${p.port}, password=${p.password || ''}, over-tls=true, tls-host=${p.sni || ''}, tls-verification=${p['skip-cert-verify'] ? 'false' : 'true'}, fast-open=${p.tfo ? 'true' : 'false'}, udp-relay=${p.udp === false ? 'false' : 'true'}, tag=${p.name}`;
  }
  if (type === 'vless') {
    const network = p.network || 'tcp';
    if (!['tcp', 'ws', 'http'].includes(network)) return null;
    const parts = [`${p.server}:${p.port}`, 'method=none', `password=${p.uuid || ''}`];
    if (network === 'ws') {
      parts.push(`obfs=${p.tls ? 'wss' : 'ws'}`);
      const host = p['ws-opts']?.headers?.Host || p.servername;
      if (host) parts.push(`obfs-host=${String(host).toLowerCase()}`);
      if (p['ws-opts']?.path) parts.push(`obfs-uri=${p['ws-opts'].path}`);
    } else {
      if (network === 'http') parts.push('obfs=http');
      else if (p.tls) parts.push('obfs=over-tls');
      if (p.servername) parts.push(`obfs-host=${String(p.servername).toLowerCase()}`);
    }
    if (p.tls) parts.push(`tls-verification=${p['skip-cert-verify'] ? 'false' : 'true'}`);
    if (p.flow) parts.push(`vless-flow=${p.flow}`);
    const reality = p['reality-opts'] || {};
    if (reality['public-key']) parts.push(`reality-base64-pubkey=${reality['public-key']}`);
    if (reality['short-id'] !== undefined && reality['short-id'] !== null && reality['short-id'] !== '') parts.push(`reality-hex-shortid=${reality['short-id']}`);
    parts.push(`fast-open=${p.tfo ? 'true' : 'false'}`, `udp-relay=${p.udp === false ? 'false' : 'true'}`, `tag=${p.name}`);
    return `vless=${parts.join(', ')}`;
  }
  if (type === 'trojan') {
    const network = p.network || 'tcp';
    if (!['tcp', 'ws'].includes(network)) return null;
    const parts = [`${p.server}:${p.port}`, `password=${p.password || ''}`, 'over-tls=true'];
    if (network === 'ws') {
      parts.push('obfs=wss');
      const wsHost = p['ws-opts']?.headers?.Host || p.sni;
      if (wsHost) parts.push(`obfs-host=${String(wsHost).toLowerCase()}`);
      if (p['ws-opts']?.path) parts.push(`obfs-uri=${p['ws-opts'].path}`);
    }
    parts.push(`tls-host=${p.sni || p.server}`, `tls-verification=${p['skip-cert-verify'] ? 'false' : 'true'}`, `fast-open=${p.tfo ? 'true' : 'false'}`, `udp-relay=${p.udp === false ? 'false' : 'true'}`, `tag=${p.name}`);
    return `trojan=${parts.join(', ')}`;
  }
  return null;
}

function clashToQx(text) {
  const data = yaml.load(text) || {};
  const proxies = data.proxies || [];
  const groups = data['proxy-groups'] || [];
  const icons = { Proxies: 'Proxy', HK: 'HK', JP: 'JP', SG: 'SG', US: 'US', YouTube: 'YouTube', Disney: 'Disney', Netflix: 'Netflix', Bahamut: 'Bahamut', Bilibili: 'bilibili', Spotify: 'Spotify', Steam: 'Steam', Telegram: 'Telegram', Google: 'Google', Microsoft: 'Microsoft', OpenAI: 'Siri', PayPal: 'PayPal', Apple: 'Apple' };
  const servers = [];
  const nodeNames = new Set();
  for (const p of proxies.filter((p) => p?.server && p?.port)) {
    const line = clashProxyToQx(p);
    if (line) { servers.push(line); nodeNames.add(p.name); }
    else servers.push(`# Unsupported proxy type: ${p.type || 'unknown'} (${p.name || 'unnamed'})`);
  }
  const groupNames = new Set(groups.map((g) => g?.name).filter(Boolean));
  const policy = groups.filter((g) => g?.name && Array.isArray(g.proxies)).map((g) => {
    const candidates = g.proxies.map((name) => builtinPolicy(name) || (nodeNames.has(name) || groupNames.has(name) ? name : null)).filter(Boolean);
    if (!candidates.length) candidates.push('direct');
    const icon = icons[g.name];
    return `static=${g.name}, ${candidates.join(', ')}` + (icon ? `, img-url=https://raw.githubusercontent.com/AGWA5783/Qure/master/IconSet/Color/${icon}.png` : '');
  });
  const dns = data.dns || {};
  const dnsLines = [...new Set([...(dns.nameserver || []).filter((x) => !String(x).includes('://'))])].map((x) => `server=${x}`);
  const aliasLines = clashHostsToQx(data.hosts);
  const rules = (data.rules || []).map(qxRule).filter(Boolean);
  const unsupported = (data.rules || []).filter((r) => !qxRule(r)).map((r) => `# ${r}`);
  const out = [
    '# Quantumult X 配置文件', '# 由 Config Bridge 转换生成', '', '[general]', 'excluded_routes=192.168.0.0/16, 172.16.0.0/12, 100.64.0.0/10, 10.0.0.0/8', 'network_check_url=http://www.aliyun.com', 'server_check_url=http://www.gstatic.com/generate_204', '', '[policy]', ...policy, '', '[server_remote]', '', '[server_local]', ...servers, '', '[dns]', ...dnsLines, ...aliasLines, '', '[filter_remote]', '', '[filter_local]', ...rules, ...(rules.some((r) => r.startsWith('final,')) ? [] : ['final, direct']), ...(unsupported.length ? ['', '# 以下规则无法直接映射到 Quantumult X：', ...unsupported] : []), '', '[rewrite_remote]', '', '[rewrite_local]', '', '[mitm]',
  ];
  return out.join('\n') + '\n';
}

function qxToClash(text) {
  const sections = splitSections(text);
  const proxies = [];
  for (const line of sections.server_local || []) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    const match = line.match(/^\s*(anytls|vless|trojan)\s*=\s*([^:]+):([0-9]+),\s*(.*)$/);
    if (!match) continue;
    const options = Object.fromEntries(match[4].split(',').map((item) => item.trim().split('=').map((x) => x.trim())).filter((pair) => pair.length === 2));
    const name = options.tag || `Node-${proxies.length + 1}`;
    if (match[1] === 'vless') {
      const obfs = options.obfs || '';
      const proxy = { name, type: 'vless', server: match[2], port: Number(match[3]), uuid: options.password || '', tls: obfs === 'over-tls' || obfs === 'wss' || Boolean(options['reality-base64-pubkey']), network: obfs === 'ws' || obfs === 'wss' ? 'ws' : 'tcp', 'skip-cert-verify': options['tls-verification'] === 'false', udp: options['udp-relay'] !== 'false', tfo: options['fast-open'] === 'true' };
      if (options['obfs-host']) proxy.servername = options['obfs-host'];
      if (options['vless-flow']) proxy.flow = options['vless-flow'];
      if (options['reality-base64-pubkey']) proxy['reality-opts'] = { 'public-key': options['reality-base64-pubkey'], ...(options['reality-hex-shortid'] ? { 'short-id': options['reality-hex-shortid'] } : {}) };
      if (proxy.network === 'ws') proxy['ws-opts'] = { path: options['obfs-uri'] || '/', ...(options['obfs-host'] ? { headers: { Host: options['obfs-host'] } } : {}) };
      proxies.push(proxy);
      continue;
    }
    if (match[1] === 'trojan') {
      const proxy = { name, type: 'trojan', server: match[2], port: Number(match[3]), password: options.password || '', 'skip-cert-verify': options['tls-verification'] === 'false', udp: options['udp-relay'] !== 'false', tfo: options['fast-open'] === 'true' };
      if (options['tls-host']) proxy.sni = options['tls-host'];
      if (options.obfs === 'ws' || options.obfs === 'wss') { proxy.network = 'ws'; proxy['ws-opts'] = { path: options['obfs-uri'] || '/', ...(options['obfs-host'] ? { headers: { Host: options['obfs-host'] } } : {}) }; }
      proxies.push(proxy);
      continue;
    }
    proxies.push({ name, type: 'anytls', server: match[2], port: Number(match[3]), password: options.password || '', sni: options['tls-host'] || '', 'skip-cert-verify': options['tls-verification'] === 'false', udp: options['udp-relay'] !== 'false', tfo: options['fast-open'] === 'true' });
  }
  const groups = (sections.policy || []).filter((line) => line.trim().startsWith('static=')).map((line) => {
    const values = line.slice(7).split(',').map(clean); const name = values.shift();
    return { name, type: 'select', proxies: values.filter((x) => !x.startsWith('img-url=')) };
  });
  const rules = (sections.filter_local || []).map((line) => {
    const l = line.trim(); if (!l || l.startsWith('#')) return null;
    const [kind, ...rest] = l.split(',').map(clean);
    const map = { host: 'DOMAIN', 'host-suffix': 'DOMAIN-SUFFIX', 'host-keyword': 'DOMAIN-KEYWORD', 'ip-cidr': 'IP-CIDR', 'ip6-cidr': 'IP-CIDR6', geoip: 'GEOIP', final: 'MATCH' };
    if (!map[kind]) return null;
    const args = rest.filter((x) => x !== 'no-resolve').map((x) => x === 'direct' ? 'DIRECT' : x === 'Proxies' ? 'Proxies' : x);
    if (kind === 'final') args[0] = args[0] || 'Final';
    return [map[kind], ...args].join(',');
  }).filter(Boolean);
  const nameserver = (sections.dns || []).filter((x) => /^server=[^/]/.test(x) && !x.includes('://')).map((x) => x.slice(7).trim());
  const hosts = {};
  for (const line of sections.dns || []) {
    const m = line.trim().match(/^(address|alias)=\/([^/]+)\/([^/\s]+)/);
    if (!m) continue;
    hosts[m[2]] = hosts[m[2]] ? [].concat(hosts[m[2]], m[3]) : m[3];
  }
  const config = { 'mixed-port': 7893, mode: 'rule', 'log-level': 'info', ipv6: false, ...(Object.keys(hosts).length ? { hosts } : {}), dns: { enable: true, nameserver }, proxies, 'proxy-groups': groups, rules };
  return yaml.dump(config, { noRefs: true, lineWidth: -1, sortKeys: false });
}

function escapeHtml(text) {
  return text.replace(/[&<>"']/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[character]));
}

function txtToHtml(text, title = '文本阅读') {
  const safeTitle = escapeHtml(title.replace(/\.[^.]+$/, '') || '文本阅读');
  return `<!doctype html>\n<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>${safeTitle}</title>\n<style>\n:root{color-scheme:dark}body{margin:0;background:#131613;color:#e4e7df;font-family:system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}.reader{max-width:920px;margin:0 auto;padding:clamp(24px,6vw,72px) clamp(18px,5vw,56px);font-size:clamp(16px,1.5vw,20px);line-height:1.9;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word}\n</style>\n</head>\n<body><article class="reader">${escapeHtml(text)}</article></body>\n</html>\n`;
}

function convert(inputFormat, outputFormat, text, title) {
  if (inputFormat === 'txt' && outputFormat === 'html') return txtToHtml(text, title);
  if (inputFormat === 'clash' && outputFormat === 'qx') return clashToQx(text);
  if (inputFormat === 'qx' && outputFormat === 'clash') return qxToClash(text);
  throw new Error('当前只支持 Clash ↔ QX，以及 TXT → HTML');
}

function pairedFormat(format) { return { clash: 'qx', qx: 'clash', txt: 'html', html: 'txt' }[format] || format; }

function render() {
  $('#app').innerHTML = `<main class="shell"><header><div class="eyebrow">CONFIG BRIDGE <span>01</span></div><h1>把配置格式<br><em>转换成你需要的样子。</em></h1><p class="intro">配置转换与长文本阅读工具。所有内容都在浏览器本地处理。</p></header><section class="converter"><div class="toolbar"><label class="select-wrap"><span>输入格式</span><select id="inputFormat"><option value="clash">Clash / Mihomo YAML</option><option value="qx">Quantumult X</option><option value="txt" selected>TXT 长文本</option></select></label><div class="arrow">→</div><label class="select-wrap"><span>输出格式</span><select id="outputFormat"><option value="qx">Quantumult X</option><option value="clash">Clash / Mihomo YAML</option><option value="html" selected>HTML 阅读文档</option></select></label><button id="swap" class="icon-btn" title="交换格式">⇄</button></div><div class="panes"><div class="pane"><div class="pane-head"><span>源配置</span><label class="file-btn">导入文件<input id="file" type="file" accept=".yaml,.yml,.conf,.config,.txt" /></label></div><textarea id="input" spellcheck="false" placeholder="粘贴文本或配置内容，或从文件导入…"></textarea><div class="pane-foot"><span id="fileName">等待输入</span><button id="clear" class="text-btn">清空</button></div></div><div class="pane output-pane"><div class="pane-head"><span>转换结果</span><div class="head-actions"><button id="fullscreen" class="text-btn">全屏展示</button><button id="copy" class="text-btn">复制源码</button></div></div><textarea id="output" readonly spellcheck="false" placeholder="转换结果会显示在这里…"></textarea><iframe id="preview" title="HTML 阅读预览" sandbox="allow-same-origin"></iframe><div class="pane-foot"><span id="status">准备就绪</span><button id="download" class="download">下载文件</button></div></div></div><div class="actions"><button id="convert" class="primary">开始转换 <span>↗</span></button><span class="hint">支持拖放文件 · 配置不会上传服务器</span></div></section><footer><span>CLASH ↔ QX · TXT ↗ HTML</span><span>本地处理 · 隐私优先</span></footer></main>`;
  const updatePreviewMode = () => { const html = $('#outputFormat').value === 'html'; const hasPreview = html && Boolean($('#preview').getAttribute('srcdoc')); $('#output').classList.toggle('hidden-output', hasPreview); $('#preview').classList.toggle('visible-preview', hasPreview); $('#copy').textContent = html ? '复制源码' : '复制'; };
  updatePreviewMode();
  let autoTimer = null;
  const runConvert = () => { clearTimeout(autoTimer); try { const input = $('#input').value.trim(); if (!input) throw new Error('请先粘贴配置或导入文件'); const output = convert($('#inputFormat').value, $('#outputFormat').value, input, state.fileName); $('#output').value = output; if ($('#outputFormat').value === 'html') $('#preview').srcdoc = output; else $('#preview').removeAttribute('srcdoc'); updatePreviewMode(); $('#status').textContent = `转换完成 · ${output.split('\n').length} 行`; } catch (error) { $('#status').textContent = `转换失败：${error.message}`; $('#output').value = ''; $('#preview').removeAttribute('srcdoc'); updatePreviewMode(); } };
  const scheduleAutoConvert = () => { clearTimeout(autoTimer); if (!$('#input').value.trim()) return; $('#status').textContent = '停止输入 1 秒后自动转换…'; autoTimer = setTimeout(runConvert, 1000); };
  $('#input').addEventListener('input', (e) => { state.input = e.target.value; if (state.input.trim()) scheduleAutoConvert(); else { clearTimeout(autoTimer); $('#status').textContent = '准备就绪'; } });
  $('#file').addEventListener('change', async (e) => { const file = e.target.files[0]; if (!file) return; state.fileName = file.name; state.input = await file.text(); $('#input').value = state.input; $('#fileName').textContent = file.name; $('#status').textContent = '文件已载入'; scheduleAutoConvert(); });
  const inputPane = document.querySelector('.pane:first-child');
  ['dragenter', 'dragover'].forEach((event) => inputPane.addEventListener(event, (e) => { e.preventDefault(); inputPane.classList.add('dragging'); }));
  ['dragleave', 'drop'].forEach((event) => inputPane.addEventListener(event, (e) => { e.preventDefault(); inputPane.classList.remove('dragging'); }));
  inputPane.addEventListener('drop', async (e) => { const file = e.dataTransfer.files[0]; if (!file) return; state.fileName = file.name; state.input = await file.text(); $('#input').value = state.input; $('#fileName').textContent = file.name; $('#status').textContent = '文件已载入'; scheduleAutoConvert(); });
  $('#convert').addEventListener('click', runConvert);
  $('#swap').addEventListener('click', () => { const a = $('#inputFormat').value; const b = $('#outputFormat').value; if (a === 'txt' || b === 'html') return; $('#inputFormat').value = b; $('#outputFormat').value = a; updatePreviewMode(); });
  $('#inputFormat').addEventListener('change', () => { $('#outputFormat').value = pairedFormat($('#inputFormat').value); updatePreviewMode(); });
  $('#outputFormat').addEventListener('change', () => { $('#inputFormat').value = pairedFormat($('#outputFormat').value); updatePreviewMode(); });
  $('#clear').addEventListener('click', () => { clearTimeout(autoTimer); $('#input').value = ''; $('#output').value = ''; $('#preview').removeAttribute('srcdoc'); $('#fileName').textContent = '等待输入'; $('#status').textContent = '准备就绪'; state.input = ''; updatePreviewMode(); });
  $('#copy').addEventListener('click', async () => { if (!$('#output').value) return; await navigator.clipboard.writeText($('#output').value); $('#status').textContent = '已复制到剪贴板'; });
  $('#fullscreen').addEventListener('click', async () => { const pane = document.querySelector('.output-pane'); if (!document.fullscreenElement) await pane.requestFullscreen?.(); else await document.exitFullscreen?.(); });
  document.addEventListener('fullscreenchange', () => { $('#fullscreen').textContent = document.fullscreenElement ? '退出全屏' : '全屏展示'; });
  $('#download').addEventListener('click', () => { const content = $('#output').value; if (!content) return; const ext = $('#outputFormat').value === 'clash' ? 'yaml' : $('#outputFormat').value === 'html' ? 'html' : 'conf'; const blob = new Blob([content], { type: 'text/plain;charset=utf-8' }); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `converted.${ext}`; a.click(); URL.revokeObjectURL(a.href); });
}
render();
