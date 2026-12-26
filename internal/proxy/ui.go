package proxy

import "net/http"

const uiHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>unleak live firewall console</title>
<style>
  :root {
    --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #e6edf3;
    --muted: #8b949e; --green: #3fb950; --orange: #d29922; --red: #f85149; --blue: #58a6ff;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: var(--bg); color: var(--text); font-size: 13px; }
  header { display: flex; justify-content: space-between; align-items: center; padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--card); }
  header h1 { margin: 0; font-size: 15px; font-weight: 600; }
  .badge { font-size: 11px; padding: 3px 8px; border-radius: 12px; border: 1px solid #238636; color: var(--green); background: #0f1d18; }
  main { max-width: 1180px; margin: 0 auto; padding: 20px; display: grid; gap: 16px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
  .stat { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
  .stat .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
  .stat .value { font-size: 24px; font-weight: 700; margin-top: 6px; }
  .panel { background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  .panel h2 { margin: 0; padding: 12px 16px; font-size: 12px; color: var(--muted); text-transform: uppercase; border-bottom: 1px solid var(--border); }
  .cats { padding: 14px 16px; display: grid; gap: 8px; }
  .cat-row { display: grid; grid-template-columns: 140px 1fr 48px; align-items: center; gap: 10px; }
  .bar-bg { background: #21262d; height: 8px; border-radius: 4px; overflow: hidden; }
  .bar { background: var(--blue); height: 100%; border-radius: 4px; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 8px 14px; border-bottom: 1px solid #21262d; text-align: left; white-space: nowrap; }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; }
  .scroll { overflow-x: auto; }
  .ok { color: var(--green); } .warn { color: var(--orange); } .bad { color: var(--red); } .muted { color: var(--muted); }
  footer { text-align: center; color: var(--muted); font-size: 11px; padding: 14px; }
</style>
</head>
<body>
<header>
  <h1>unleak · live secret &amp; egress console</h1>
  <span class="badge" id="status">LIVE · 0s</span>
</header>
<main>
  <section class="grid">
    <div class="stat"><div class="label">Requests</div><div class="value" id="v-req">0</div></div>
    <div class="stat"><div class="label">Secrets Masked</div><div class="value ok" id="v-mask">0</div></div>
    <div class="stat"><div class="label">Restored</div><div class="value" style="color:var(--blue)" id="v-rest">0</div></div>
    <div class="stat"><div class="label">Exfil Blocked</div><div class="value bad" id="v-exfil">0</div></div>
    <div class="stat"><div class="label">Vault Entries</div><div class="value" id="v-vault">0</div></div>
    <div class="stat"><div class="label">.env Loaded</div><div class="value" id="v-env">0</div></div>
  </section>
  <section class="panel">
    <h2>Masked By Category</h2>
    <div class="cats" id="cats"><span class="muted">No masked secrets recorded yet.</span></div>
  </section>
  <section class="panel">
    <h2>Recent Requests (metadata only — zero secret values stored)</h2>
    <div class="scroll">
      <table>
        <thead><tr><th>Time</th><th>Provider</th><th>Method</th><th>Path</th><th>Status</th><th>Masked</th><th>Restored</th><th>Exfil</th><th>Rules</th><th>Latency</th></tr></thead>
        <tbody id="rows"><tr><td colspan="10" class="muted">Waiting for traffic...</td></tr></tbody>
      </table>
    </div>
  </section>
</main>
<footer>Zero-CDN localhost console · polls /_unleak/stats every 2s</footer>
<script>
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function refresh() {
  try {
    const r = await fetch('/_unleak/stats');
    const d = await r.json();
    document.getElementById('v-req').textContent = d.requests || 0;
    document.getElementById('v-mask').textContent = d.masked_total || 0;
    document.getElementById('v-rest').textContent = d.restored_total || 0;
    document.getElementById('v-exfil').textContent = d.exfil_blocked || 0;
    document.getElementById('v-vault').textContent = d.vault_entries || 0;
    document.getElementById('v-env').textContent = (d.dotenv_files || 0) + ' (' + (d.dotenv_secrets || 0) + ')';
    const status = document.getElementById('status');
    status.textContent = 'LIVE · ' + new Date().toLocaleTimeString();

    const catsEl = document.getElementById('cats');
    const entries = Object.entries(d.by_category || {}).sort((a,b) => b[1]-a[1]);
    if (entries.length === 0) {
      catsEl.innerHTML = '<span class="muted">No masked secrets recorded yet.</span>';
    } else {
      const max = Math.max(...entries.map(e => e[1]), 1);
      catsEl.innerHTML = entries.map(([k,v]) =>
        '<div class="cat-row"><span>' + esc(k) + '</span><div class="bar-bg"><div class="bar" style="width:' + Math.round(v/max*100) + '%"></div></div><span style="text-align:right">' + esc(v) + '</span></div>'
      ).join('');
    }

    const rowsEl = document.getElementById('rows');
    const reqs = d.recent_requests || [];
    if (reqs.length === 0) {
      rowsEl.innerHTML = '<tr><td colspan="10" class="muted">Waiting for traffic...</td></tr>';
    } else {
      rowsEl.innerHTML = reqs.slice().reverse().map(e => {
        const ts = e.ts ? new Date(e.ts).toLocaleTimeString() : '-';
        const stCls = e.status >= 400 ? 'bad' : 'ok';
        const exCls = e.exfil_blocked > 0 ? 'bad' : 'muted';
        const rules = (e.rules || []).join(', ') || '-';
        const lat = e.latency_us >= 1000 ? (e.latency_us/1000).toFixed(1) + 'ms' : e.latency_us + 'us';
        return '<tr><td>' + esc(ts) + '</td><td>' + esc(e.provider) + '</td><td>' + esc(e.method) + '</td><td>' + esc(e.path) + '</td><td class="' + stCls + '">' + esc(e.status) + '</td><td>' + esc(e.masked||0) + '</td><td>' + esc(e.restored||0) + '</td><td class="' + exCls + '">' + esc(e.exfil_blocked||0) + '</td><td class="muted">' + esc(rules) + '</td><td class="muted">' + esc(lat) + '</td></tr>';
      }).join('');
    }
  } catch (err) {
    document.getElementById('status').textContent = 'DISCONNECTED';
  }
}
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
`

func serveUI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(uiHTML))
}
