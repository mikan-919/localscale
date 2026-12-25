//! Zero-dependency single-binary embedded Web UI (`GET /anatomy`) for Localscale v0.7.0.
//!
//! Renders a self-contained dark blueprint console using inline HTML, vanilla CSS,
//! vanilla JavaScript, and inline SVG with zero external CDNs or web fonts.

use crate::crypto::html_escape;

/// Renders the complete HTML document for the `/anatomy` live blueprint console.
pub(crate) fn render_anatomy_html(csp_nonce: &str) -> String {
    let escaped_nonce = html_escape(csp_nonce);
    ANATOMY_HTML.replace("__LOCALSCALE_CSP_NONCE__", &escaped_nonce)
}

const ANATOMY_HTML: &str = r####"<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Localscale — Anatomy 生きた設計図</title>
<style>
:root{
  --bg:#0b0e14;
  --panel:#121823;
  --card:#171f2e;
  --card-hover:#1d2739;
  --border:#243047;
  --border-bright:#334566;
  --text:#e6edf3;
  --muted:#8b949e;
  --dim:#5f6b7a;
  --blue:#4da3ff;
  --blue-bg:rgba(77,163,255,0.14);
  --amber:#d29922;
  --amber-bright:#f59e0b;
  --amber-bg:rgba(210,153,34,0.14);
  --red:#f85149;
  --red-bg:rgba(248,81,73,0.15);
  --magenta:#ff4d9e;
  --orange:#f97316;
  --orange-bg:rgba(249,115,22,0.18);
  --purple:#a371f7;
  --purple-bg:rgba(163,113,247,0.18);
  --green:#3fb950;
  --green-bg:rgba(46,160,67,0.16);
  --cyan:#39c5cf;
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI","Hiragino Sans","Hiragino Kaku Gothic ProN","Yu Gothic UI","Meiryo",sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%;overflow:hidden;background:var(--bg);color:var(--text);font-family:var(--sans);font-size:13px;line-height:1.45}
a{color:var(--blue);text-decoration:none}
button,input,select,textarea{font-family:inherit;font-size:inherit;color:inherit}
.mono{font-family:var(--mono)}
.muted{color:var(--muted)}
.dim{color:var(--dim)}

/* Top Header (Unified with /gpu) */
.topbar{
  height:52px;display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:0 16px;background:var(--panel);border-bottom:1px solid var(--border);flex-shrink:0;z-index:40;
}
.topbar-left,.topbar-right,.topbar-center{display:flex;align-items:center;gap:10px;min-width:0}
.brand{display:flex;align-items:center;gap:8px;font-weight:700;font-size:14px;letter-spacing:.2px;white-space:nowrap}
.brand-dot{width:10px;height:10px;border-radius:3px;background:linear-gradient(135deg,var(--blue),var(--cyan));box-shadow:0 0 10px rgba(77,163,255,.55)}
.nav-pills{display:inline-flex;align-items:center;background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:2px;gap:2px}
.nav-pill{
  display:inline-flex;align-items:center;gap:6px;padding:4px 11px;border-radius:6px;
  font-size:12px;font-weight:600;color:var(--muted);transition:background .15s,color .15s;white-space:nowrap;
}
.nav-pill:hover{color:var(--text);background:rgba(255,255,255,.04)}
.nav-pill.active{background:var(--blue-bg);color:var(--blue);border:1px solid rgba(77,163,255,.35)}

.btn{
  display:inline-flex;align-items:center;gap:6px;padding:5px 10px;border-radius:6px;
  background:var(--card);border:1px solid var(--border);color:var(--text);
  font-size:12px;font-weight:500;cursor:pointer;white-space:nowrap;transition:border-color .15s,background .15s;
}
.btn:hover{border-color:var(--border-bright);background:var(--card-hover)}
.btn-primary{background:var(--blue-bg);border-color:rgba(77,163,255,.5);color:#93c9ff}
.btn-primary:hover{background:rgba(77,163,255,.24);border-color:var(--blue)}
.btn-sm{padding:3px 7px;font-size:11px;border-radius:5px}
.btn-danger{background:var(--red-bg);border-color:rgba(248,81,73,.45);color:#ffa198}
.kbd{font-family:var(--mono);font-size:10px;padding:1px 5px;border-radius:4px;border:1px solid var(--border-bright);background:var(--bg);color:var(--muted)}

.repo-dropdown-btn{
  max-width:310px;overflow:hidden;text-overflow:ellipsis;display:inline-flex;align-items:center;gap:8px;
  padding:5px 11px;border-radius:7px;background:var(--bg);border:1px solid var(--border);cursor:pointer;
}
.repo-dropdown-btn:hover{border-color:var(--blue)}
.repo-dropdown-name{font-family:var(--mono);font-size:12px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

/* Badges & Pulses */
.badge{
  display:inline-flex;align-items:center;gap:4px;padding:1px 6px;border-radius:999px;
  font-size:10px;font-weight:600;border:1px solid transparent;white-space:nowrap;line-height:1.5;
}
.badge-blue{background:var(--blue-bg);color:#7cc0ff;border-color:rgba(77,163,255,.35)}
.badge-amber{background:var(--amber-bg);color:#f3bf4f;border-color:rgba(210,153,34,.4)}
.badge-red{background:var(--red-bg);color:#ff948d;border-color:rgba(248,81,73,.45)}
.badge-green{background:var(--green-bg);color:#7ee787;border-color:rgba(46,160,67,.4)}
.badge-purple{background:var(--purple-bg);color:#d2a8ff;border-color:rgba(163,113,247,.45)}
.badge-orange{background:var(--orange-bg);color:#fdba74;border-color:rgba(249,115,22,.45)}
.badge-slate{background:rgba(139,148,158,.12);color:var(--muted);border-color:rgba(139,148,158,.25)}

@keyframes pulse-dot{
  0%{box-shadow:0 0 0 0 rgba(77,163,255,.75)}
  70%{box-shadow:0 0 0 7px rgba(77,163,255,0)}
  100%{box-shadow:0 0 0 0 rgba(77,163,255,0)}
}
@keyframes pulse-lease{
  0%,100%{box-shadow:0 0 0 1px rgba(77,163,255,.7),0 0 12px rgba(77,163,255,.22)}
  50%{box-shadow:0 0 0 2px rgba(77,163,255,1),0 0 20px rgba(77,163,255,.42)}
}
@keyframes dash-flow{
  to{stroke-dashoffset:-24}
}
.pulse-dot{width:7px;height:7px;border-radius:50%;background:var(--blue);animation:pulse-dot 1.8s infinite;flex-shrink:0}
.poll-dot{width:7px;height:7px;border-radius:50%;background:var(--green);flex-shrink:0}
.poll-dot.paused{background:var(--dim)}

/* Shell Layout */
.app{display:flex;flex-direction:column;height:100vh;overflow:hidden}
.workspace{flex:1;display:flex;min-height:0;overflow:hidden;position:relative}

/* Left Repo Sidebar */
.sidebar-left{
  width:270px;min-width:270px;background:var(--panel);border-right:1px solid var(--border);
  display:flex;flex-direction:column;min-height:0;transition:margin-left .18s ease;
}
.sidebar-left.collapsed{margin-left:-270px}
.sidebar-head{padding:10px 12px;border-bottom:1px solid var(--border);display:flex;flex-direction:column;gap:8px}
.input{
  width:100%;padding:6px 9px;border-radius:6px;background:var(--bg);border:1px solid var(--border);
  color:var(--text);font-size:12px;outline:none;
}
.input:focus{border-color:var(--blue)}
.repo-list{flex:1;overflow-y:auto;padding:8px;display:flex;flex-direction:column;gap:6px}
.repo-item{
  padding:9px 10px;border-radius:8px;background:var(--card);border:1px solid var(--border);
  cursor:pointer;display:flex;flex-direction:column;gap:5px;transition:border-color .15s,background .15s;
}
.repo-item:hover{background:var(--card-hover);border-color:var(--border-bright)}
.repo-item.active{border-color:var(--blue);background:rgba(77,163,255,.09)}
.repo-item.has-lease{border-color:rgba(77,163,255,.55)}
.repo-item-top{display:flex;align-items:center;justify-content:space-between;gap:6px}
.repo-item-title{font-family:var(--mono);font-size:12px;font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.repo-item-meta{display:flex;align-items:center;flex-wrap:wrap;gap:6px;font-size:11px;color:var(--muted)}
.repo-item-owners{font-size:10px;color:#93c9ff;font-family:var(--mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}

/* Main Center Stage */
.main-stage{flex:1;display:flex;flex-direction:column;min-width:0;min-height:0;background:var(--bg);position:relative}
.subbar{
  min-height:42px;padding:6px 14px;background:rgba(18,24,35,.88);border-bottom:1px solid var(--border);
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;flex-shrink:0;
}
.breadcrumbs{display:flex;align-items:center;flex-wrap:wrap;gap:4px;font-size:12px}
.crumb{
  padding:2px 6px;border-radius:4px;cursor:pointer;color:var(--muted);font-family:var(--mono);font-size:11px;
}
.crumb:hover{background:var(--card);color:var(--text)}
.crumb.current{color:var(--text);font-weight:700}
.crumb-sep{color:var(--dim)}
.zoom-controls{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.seg{display:inline-flex;background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:2px;gap:2px}
.seg button{
  border:0;background:transparent;color:var(--muted);padding:3px 9px;border-radius:4px;
  font-size:11px;font-weight:600;cursor:pointer;
}
.seg button:hover{color:var(--text)}
.seg button.active{background:var(--blue-bg);color:#8fc7ff}

/* Summary Strip */
.kpi-strip{
  display:flex;align-items:center;gap:14px;padding:6px 14px;background:#0e131c;
  border-bottom:1px solid var(--border);font-size:11px;flex-wrap:wrap;flex-shrink:0;
}
.kpi{display:inline-flex;align-items:center;gap:5px;color:var(--muted)}
.kpi strong{font-family:var(--mono);color:var(--text);font-weight:700}

/* Canvas Area (Blueprint Grid + SVG Overlay) */
.canvas-scroll{
  flex:1;overflow:auto;position:relative;padding:18px 18px 140px;
  background-image:
    linear-gradient(to right, rgba(36,48,71,.22) 1px, transparent 1px),
    linear-gradient(to bottom, rgba(36,48,71,.22) 1px, transparent 1px);
  background-size:28px 28px;
}
.canvas-inner{position:relative;min-height:100%}
.edge-svg{position:absolute;top:0;left:0;width:100%;height:100%;pointer-events:none;z-index:2;overflow:visible}
.edge-path{fill:none;stroke-linecap:round;transition:opacity .15s}
.edge-path.cycle{stroke:var(--magenta);stroke-dasharray:6 5;animation:dash-flow 1.2s linear infinite}
.edge-path.impact-hop1{stroke:var(--orange)}
.edge-path.impact-hop2{stroke:var(--purple)}
.edge-path.impact-test{stroke:var(--green)}
.edge-tooltip{
  position:fixed;z-index:90;pointer-events:none;background:#0e1420;border:1px solid var(--border-bright);
  border-radius:6px;padding:6px 9px;font-size:11px;max-width:340px;box-shadow:0 8px 24px rgba(0,0,0,.55);display:none;
}

/* Overview Grid */
.overview-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:8px}
.overview-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:14px}
.overview-card{
  background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px;
  display:flex;flex-direction:column;gap:10px;transition:border-color .15s,transform .12s;position:relative;
}
.overview-card:hover{border-color:var(--border-bright);transform:translateY(-1px)}
.overview-card.has-lease{border-color:rgba(77,163,255,.7);animation:pulse-lease 2.8s infinite}
.overview-card.has-quarantine{box-shadow:inset 0 0 0 1px rgba(248,81,73,.45)}
.lang-bar{height:6px;border-radius:999px;background:var(--bg);overflow:hidden;display:flex;gap:1px}
.lang-seg{height:100%}

/* Blueprint Districts & Boxes */
.districts{display:flex;flex-direction:column;gap:16px;position:relative;z-index:3}
.district{
  background:rgba(18,24,35,.68);border:1px dashed var(--border-bright);border-radius:10px;padding:12px;
}
.district-head{
  display:flex;align-items:center;justify-content:space-between;margin-bottom:10px;font-family:var(--mono);font-size:11px;color:var(--muted);
}
.box-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(235px,1fr));gap:12px;align-items:stretch}
.box-grid.symbols{grid-template-columns:repeat(auto-fill,minmax(265px,1fr))}
.node-box{
  position:relative;background:var(--panel);border:1px solid var(--border);border-radius:9px;
  padding:10px 11px;display:flex;flex-direction:column;gap:6px;cursor:pointer;
  transition:border-color .14s,box-shadow .14s,background .14s,opacity .14s;min-height:102px;
}
.node-box:hover{background:var(--card);border-color:var(--border-bright)}
.node-box.bloat-warn{background:linear-gradient(160deg,rgba(210,153,34,.14),var(--panel) 62%);border-color:rgba(210,153,34,.55)}
.node-box.bloat-critical{background:linear-gradient(160deg,rgba(248,81,73,.16),var(--panel) 62%);border-color:rgba(248,81,73,.65)}
.node-box.has-lease{animation:pulse-lease 2.6s infinite;border-color:var(--blue)}
.node-box.quarantined{border:2px solid var(--red);box-shadow:0 0 16px rgba(248,81,73,.32)}
.node-box.selected-packet{box-shadow:inset 0 0 0 2px var(--cyan)}
.node-box.focused{border-color:#e6edf3}
.node-box.dimmed{opacity:.32}
.node-box.impact-target{border:2px solid #fff;box-shadow:0 0 0 3px rgba(57,197,207,.55),0 0 22px rgba(57,197,207,.45)}
.node-box.impact-hop1{border:2px solid var(--orange);box-shadow:0 0 16px rgba(249,115,22,.35)}
.node-box.impact-hop2{border:2px solid var(--purple);box-shadow:0 0 16px rgba(163,113,247,.32)}
.node-box.impact-test{border:2px solid var(--green);box-shadow:0 0 14px rgba(63,185,80,.28)}
.node-top{display:flex;align-items:flex-start;justify-content:space-between;gap:6px}
.node-title{font-family:var(--mono);font-size:12px;font-weight:700;word-break:break-all;line-height:1.3}
.node-check{width:15px;height:15px;cursor:pointer;accent-color:var(--cyan);flex-shrink:0;margin-top:1px}
.node-sig{font-family:var(--mono);font-size:10.5px;color:#9bb0c9;background:var(--bg);border:1px solid rgba(36,48,71,.7);border-radius:4px;padding:3px 5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.node-badges{display:flex;flex-wrap:wrap;gap:4px}
.node-metrics{display:flex;align-items:center;justify-content:space-between;font-family:var(--mono);font-size:10.5px;color:var(--muted);margin-top:auto}
.loc-bar{height:4px;border-radius:999px;background:var(--bg);overflow:hidden}
.loc-bar > span{display:block;height:100%;border-radius:999px;background:var(--blue)}
.loc-bar.warn > span{background:var(--amber-bright)}
.loc-bar.critical > span{background:var(--red)}
.node-actions{display:flex;align-items:center;gap:5px;padding-top:4px;border-top:1px solid rgba(36,48,71,.55)}

/* Right Inspector Panel */
.sidebar-right{
  width:340px;min-width:340px;background:var(--panel);border-left:1px solid var(--border);
  display:flex;flex-direction:column;min-height:0;
}
.tabs{display:flex;border-bottom:1px solid var(--border);background:#0f141d;flex-shrink:0}
.tab{
  flex:1;padding:9px 8px;border:0;background:transparent;color:var(--muted);font-size:12px;font-weight:600;
  cursor:pointer;border-bottom:2px solid transparent;
}
.tab.active{color:var(--text);border-bottom-color:var(--blue);background:var(--panel)}
.right-scroll{flex:1;overflow-y:auto;padding:12px;display:flex;flex-direction:column;gap:12px}
.sec-card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:10px;display:flex;flex-direction:column;gap:7px}
.sec-title{font-size:11.5px;font-weight:700;display:flex;align-items:center;justify-content:space-between;color:#cdd9e5}
.diag-item{
  padding:6px 8px;border-radius:6px;background:var(--bg);border:1px solid var(--border);cursor:pointer;
  display:flex;flex-direction:column;gap:3px;transition:border-color .14s;
}
.diag-item:hover{border-color:var(--blue)}
.diag-item-row{display:flex;align-items:center;justify-content:space-between;gap:6px;font-family:var(--mono);font-size:11px}
.impact-stat-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:6px}
.impact-stat{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:7px;text-align:center}
.impact-stat .num{font-family:var(--mono);font-size:17px;font-weight:800}
.impact-stat .lbl{font-size:10px;color:var(--muted)}

/* Bottom Packet Drawer */
.packet-drawer{
  position:absolute;left:12px;right:12px;bottom:10px;z-index:30;background:rgba(18,24,35,.97);
  border:1px solid var(--border-bright);border-radius:10px;box-shadow:0 12px 32px rgba(0,0,0,.6);
  display:flex;flex-direction:column;max-height:56vh;
}
.packet-head{
  padding:8px 12px;display:flex;align-items:center;justify-content:space-between;gap:8px;
  cursor:pointer;border-bottom:1px solid transparent;
}
.packet-drawer.open .packet-head{border-bottom-color:var(--border)}
.packet-body{padding:12px;display:none;flex-direction:column;gap:10px;overflow-y:auto}
.packet-drawer.open .packet-body{display:flex}
.packet-grid{display:grid;grid-template-columns:1fr 1.2fr;gap:12px}
.chip-list{display:flex;flex-wrap:wrap;gap:5px}
.chip{
  display:inline-flex;align-items:center;gap:5px;padding:2px 7px;border-radius:999px;
  background:var(--bg);border:1px solid var(--border-bright);font-family:var(--mono);font-size:10.5px;
}
.chip button{border:0;background:transparent;color:var(--muted);cursor:pointer;font-size:11px;line-height:1}
.chip button:hover{color:var(--red)}
.prompt-preview{
  width:100%;min-height:185px;max-height:260px;background:var(--bg);border:1px solid var(--border);
  border-radius:6px;padding:9px;font-family:var(--mono);font-size:11px;color:#d6e2f0;resize:vertical;line-height:1.45;
}

/* Command Palette Modal */
.modal-backdrop{
  position:fixed;inset:0;background:rgba(5,8,14,.72);z-index:100;display:none;
  align-items:flex-start;justify-content:center;padding-top:11vh;
}
.modal-backdrop.open{display:flex}
.modal{
  width:min(620px,92vw);background:var(--panel);border:1px solid var(--border-bright);border-radius:12px;
  box-shadow:0 24px 64px rgba(0,0,0,.7);overflow:hidden;display:flex;flex-direction:column;max-height:70vh;
}
.modal-input-wrap{padding:12px;border-bottom:1px solid var(--border)}
.modal-list{overflow-y:auto;padding:6px;display:flex;flex-direction:column;gap:3px}
.modal-item{
  padding:8px 10px;border-radius:7px;cursor:pointer;display:flex;align-items:center;justify-content:space-between;gap:8px;
}
.modal-item:hover,.modal-item.active{background:var(--blue-bg)}

/* Toast */
.toast{
  position:fixed;bottom:76px;left:50%;transform:translateX(-50%);z-index:120;
  background:#1f6feb;color:#fff;padding:7px 14px;border-radius:8px;font-size:12px;font-weight:600;
  box-shadow:0 8px 24px rgba(0,0,0,.45);display:none;
}
.toast.show{display:block}
.empty{padding:36px 20px;text-align:center;color:var(--muted)}
.err-banner{background:var(--red-bg);border:1px solid rgba(248,81,73,.5);color:#ffa198;padding:8px 12px;border-radius:6px;font-size:12px;margin-bottom:12px}

@media (max-width:1100px){
  .sidebar-right{width:290px;min-width:290px}
  .packet-grid{grid-template-columns:1fr}
}
@media (max-width:860px){
  .sidebar-left{position:absolute;top:0;bottom:0;left:0;z-index:35;box-shadow:8px 0 28px rgba(0,0,0,.5)}
  .sidebar-right{display:none}
}
</style>
</head>
<body>
<div class="app">
  <header class="topbar">
    <div class="topbar-left">
      <button class="btn btn-sm" id="btn-toggle-sidebar" title="リポジトリ一覧を開閉">☰</button>
      <div class="brand">
        <span class="brand-dot"></span>
        <span>Localscale</span>
      </div>
      <nav class="nav-pills" aria-label="Localscale Console">
        <a class="nav-pill" href="/gpu">GPU Queue (/gpu)</a>
        <a class="nav-pill active" href="/anatomy">Anatomy 設計図 (/anatomy)</a>
      </nav>
    </div>
    <div class="topbar-center">
      <button class="repo-dropdown-btn" id="btn-repo-picker" title="Ctrl+K でリポジトリ切替">
        <span id="header-lease-dot" class="pulse-dot" style="display:none"></span>
        <span class="repo-dropdown-name" id="header-repo-name">全リポジトリ俯瞰</span>
        <span id="header-lease-badge" class="badge badge-blue" style="display:none"></span>
        <span class="kbd">Ctrl+K</span>
      </button>
    </div>
    <div class="topbar-right">
      <button class="btn btn-sm" id="btn-poll-toggle" title="5秒ごとの自動更新">
        <span id="poll-dot" class="poll-dot"></span>
        <span id="poll-label">自動更新 5s</span>
      </button>
      <button class="btn btn-sm" id="btn-refresh">↻ 更新</button>
    </div>
  </header>

  <div class="workspace">
    <aside class="sidebar-left" id="sidebar-left">
      <div class="sidebar-head">
        <button class="btn btn-primary" id="btn-overview" style="width:100%;justify-content:center">
          🗺 ワークスペース全体俯瞰 (全リポジトリ)
        </button>
        <input class="input" id="repo-filter" type="search" placeholder="リポジトリを絞り込み...">
      </div>
      <div class="repo-list" id="repo-list">
        <div class="empty">読み込み中...</div>
      </div>
    </aside>

    <main class="main-stage">
      <div class="subbar" id="subbar">
        <div class="breadcrumbs" id="breadcrumbs">
          <span class="crumb current">Workspace</span>
        </div>
        <div class="zoom-controls" id="zoom-controls" style="display:none">
          <div class="seg" role="group" aria-label="表示深度">
            <button data-depth="dir">1. ディレクトリ</button>
            <button data-depth="file">2. ファイル都市</button>
            <button data-depth="symbol">3. シンボル回路</button>
          </div>
          <select class="input" id="edge-mode" style="width:auto;padding:3px 7px;font-size:11px">
            <option value="important">結合線: 循環・強結合のみ</option>
            <option value="all">結合線: すべて</option>
            <option value="none">結合線: 非表示</option>
          </select>
        </div>
      </div>

      <div class="kpi-strip" id="kpi-strip" style="display:none"></div>

      <div class="canvas-scroll" id="canvas-scroll">
        <div class="canvas-inner" id="canvas-inner">
          <svg class="edge-svg" id="edge-svg"></svg>
          <div id="canvas-content">
            <div class="empty">ワークスペースの設計図を読み込み中...</div>
          </div>
        </div>
      </div>

      <section class="packet-drawer" id="packet-drawer">
        <div class="packet-head" id="packet-head">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <strong>📦 エージェント発注パケット</strong>
            <span class="badge badge-blue mono" id="packet-count-badge">選択中: 0件</span>
            <span class="muted" style="font-size:11px" id="packet-hint">箱のチェック / Shift+Click で追加</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px">
            <button class="btn btn-sm btn-primary" id="btn-copy-quick">📋 @Localscale プロンプトをコピー</button>
            <button class="btn btn-sm" id="btn-packet-toggle">▲ 開く</button>
          </div>
        </div>
        <div class="packet-body">
          <div class="packet-grid">
            <div style="display:flex;flex-direction:column;gap:8px">
              <label style="font-size:11px;font-weight:600">目的プリセット</label>
              <select class="input" id="packet-purpose">
                <option value="split">肥大化モジュールの分割・疎結合化</option>
                <option value="impact">仕様変更の影響調査と改修</option>
                <option value="test">テスト追加・境界検証</option>
                <option value="custom">自由記述</option>
              </select>
              <label style="font-size:11px;font-weight:600">追加の要望・制約</label>
              <textarea class="input" id="packet-note" rows="3" placeholder="例: 公開APIの互換性を維持しつつ、500行以下の責務別モジュールに分割してほしい"></textarea>
              <div style="display:flex;align-items:center;justify-content:space-between">
                <span style="font-size:11px;font-weight:600">選択中の箱 (重複スコープ自動整理)</span>
                <button class="btn btn-sm btn-danger" id="btn-packet-clear">すべて解除</button>
              </div>
              <div class="chip-list" id="packet-chips"></div>
            </div>
            <div style="display:flex;flex-direction:column;gap:6px">
              <div style="display:flex;align-items:center;justify-content:space-between">
                <span style="font-size:11px;font-weight:600">生成される @Localscale 指示プロンプト</span>
                <button class="btn btn-sm btn-primary" id="btn-copy-prompt">📋 コピー</button>
              </div>
              <textarea class="prompt-preview" id="prompt-preview" readonly></textarea>
            </div>
          </div>
        </div>
      </section>
    </main>

    <aside class="sidebar-right">
      <div class="tabs">
        <button class="tab active" data-tab="diag">診断クイックジャンプ</button>
        <button class="tab" data-tab="impact">爆風解析 (Impact)</button>
      </div>
      <div class="right-scroll" id="right-panel"></div>
    </aside>
  </div>
</div>

<div class="modal-backdrop" id="cmd-modal">
  <div class="modal" role="dialog" aria-modal="true" aria-label="リポジトリ・ファイル切替">
    <div class="modal-input-wrap">
      <input class="input" id="cmd-input" type="text" placeholder="リポジトリ名・ファイル・シンボルを検索... (↑↓ Enter Esc)">
    </div>
    <div class="modal-list" id="cmd-list"></div>
  </div>
</div>

<div class="edge-tooltip" id="edge-tooltip"></div>
<div class="toast" id="toast"></div>

<script nonce="__LOCALSCALE_CSP_NONCE__">
(function(){
  "use strict";

  const state = {
    repos: [],
    repoFilter: "",
    currentRepo: "",
    subpath: "",
    depth: "file",
    activeSymbol: "",
    graph: null,
    impact: null,
    impactHops: 2,
    edgeMode: "important",
    hoveredNodeId: null,
    focusedNodeId: null,
    rightTab: "diag",
    autoPoll: true,
    pollTimer: null,
    sidebarCollapsed: false,
    packetOpen: false,
    packetItems: new Map(), // key -> {repo_path, path, symbol, label, kind, loc, bloat_level, target_spec, claim_scope_spec}
    impactCache: new Map(), // target_spec -> impact response
    cmdOpen: false,
    cmdIndex: 0,
    cmdResults: [],
    lastError: ""
  };

  const LANG_COLORS = {
    rust:"#dea584", python:"#3572a5", typescript:"#3178c6", ts:"#3178c6",
    javascript:"#f1e05a", js:"#f1e05a", cuda:"#76b900", cpp:"#f34b7d",
    "cuda/c++":"#76b900", c:"#555555", go:"#00add8", toml:"#9c4221",
    nix:"#7e7eff", json:"#8b949e", markdown:"#4da3ff", md:"#4da3ff"
  };

  const $ = (id) => document.getElementById(id);

  function escHtml(v){
    return String(v ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
  }

  function relTime(ts){
    if(!ts) return "不明";
    const diff = Math.max(0, Math.floor(Date.now()/1000 - Number(ts)));
    if(diff < 60) return diff + "秒前";
    if(diff < 3600) return Math.floor(diff/60) + "分前";
    if(diff < 86400) return Math.floor(diff/3600) + "時間前";
    return Math.floor(diff/86400) + "日前";
  }

  function fmtNum(n){
    return Number(n ?? 0).toLocaleString("ja-JP");
  }

  function showToast(msg){
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.remove("show"), 2000);
  }

  function readUrl(){
    const p = new URLSearchParams(window.location.search);
    state.currentRepo = p.get("repo") || "";
    state.subpath = p.get("path") || "";
    const d = p.get("depth");
    state.depth = (d === "dir" || d === "file" || d === "symbol") ? d : (state.currentRepo ? "file" : "dir");
    state.activeSymbol = p.get("symbol") || "";
  }

  function syncUrl(replace){
    const p = new URLSearchParams();
    if(state.currentRepo) p.set("repo", state.currentRepo);
    if(state.subpath) p.set("path", state.subpath);
    if(state.currentRepo && state.depth) p.set("depth", state.depth);
    if(state.activeSymbol) p.set("symbol", state.activeSymbol);
    const qs = p.toString();
    const url = window.location.pathname + (qs ? "?" + qs : "");
    if(replace) window.history.replaceState(null, "", url);
    else window.history.pushState(null, "", url);
  }

  async function fetchJson(url){
    const res = await fetch(url, { headers: { "Accept": "application/json" } });
    if(!res.ok) throw new Error("HTTP " + res.status + " (" + url + ")");
    return res.json();
  }

  async function loadRepos(){
    try{
      const data = await fetchJson("/api/anatomy/repos");
      state.repos = Array.isArray(data?.repos) ? data.repos : [];
      state.lastError = "";
      renderSidebar();
      renderHeaderRepo();
      if(!state.currentRepo) renderOverview();
    }catch(err){
      state.lastError = String(err?.message || err);
      if(!state.currentRepo) renderOverview();
      renderSidebar();
    }
  }

  async function loadGraph(opts){
    if(!state.currentRepo){
      state.graph = null;
      state.impact = null;
      renderSubbar();
      renderKpiStrip();
      renderOverview();
      renderRightPanel();
      return;
    }
    const preserveScroll = opts && opts.preserveScroll;
    const sc = $("canvas-scroll");
    const prevTop = sc.scrollTop, prevLeft = sc.scrollLeft;
    const qs = new URLSearchParams({
      repo: state.currentRepo,
      subpath: state.subpath || "",
      depth: state.depth || "file"
    });
    try{
      const data = await fetchJson("/api/anatomy/graph?" + qs.toString());
      state.graph = data;
      if(data && (data.depth === "dir" || data.depth === "file" || data.depth === "symbol")){
        state.depth = data.depth;
      }
      if(data && typeof data.subpath === "string"){
        state.subpath = data.subpath;
      }
      state.lastError = "";
      renderHeaderRepo();
      renderSubbar();
      renderKpiStrip();
      renderGraph();
      renderRightPanel();
      if(preserveScroll){ sc.scrollTop = prevTop; sc.scrollLeft = prevLeft; }
      if(state.depth === "symbol" && state.activeSymbol && !(opts && opts.skipImpact)){
        await loadImpact(state.subpath, state.activeSymbol, state.impactHops);
      }
    }catch(err){
      state.lastError = String(err?.message || err);
      renderGraph();
    }
  }

  async function loadImpact(path, symbol, hops){
    if(!state.currentRepo || !path || !symbol) return;
    state.activeSymbol = symbol;
    state.impactHops = hops || 2;
    state.rightTab = "impact";
    syncUrl(true);
    const qs = new URLSearchParams({
      repo: state.currentRepo,
      path: path,
      symbol: symbol,
      hops: String(state.impactHops)
    });
    try{
      const data = await fetchJson("/api/anatomy/impact?" + qs.toString());
      state.impact = data;
      if(data?.target?.target_spec){
        state.impactCache.set(data.target.target_spec, data);
      }
      renderRightPanel();
      applyImpactHighlight();
      drawEdges();
      renderPacket();
    }catch(err){
      showToast("爆風解析の取得に失敗: " + (err?.message || err));
    }
  }

  function navigateRepo(repoPath, subpath, depth, symbol, replace){
    state.currentRepo = repoPath || "";
    state.subpath = subpath || "";
    state.depth = depth || (repoPath ? "file" : "dir");
    state.activeSymbol = symbol || "";
    state.impact = null;
    state.focusedNodeId = null;
    syncUrl(!!replace);
    renderSidebar();
    renderHeaderRepo();
    if(!state.currentRepo){
      state.graph = null;
      renderSubbar();
      renderKpiStrip();
      renderOverview();
      renderRightPanel();
      return;
    }
    loadGraph();
  }

  function renderHeaderRepo(){
    const nameEl = $("header-repo-name");
    const dotEl = $("header-lease-dot");
    const badgeEl = $("header-lease-badge");
    if(!state.currentRepo){
      const leasedRepos = state.repos.filter(r => (r.active_lease_count || 0) > 0).length;
      nameEl.textContent = "全リポジトリ俯瞰 (" + state.repos.length + ")";
      dotEl.style.display = leasedRepos > 0 ? "inline-block" : "none";
      if(leasedRepos > 0){
        badgeEl.textContent = "工事中 " + leasedRepos;
        badgeEl.style.display = "inline-flex";
      }else{
        badgeEl.style.display = "none";
      }
      return;
    }
    nameEl.textContent = state.currentRepo;
    const repo = state.repos.find(r => r.repo_path === state.currentRepo);
    const lc = repo?.active_lease_count ?? state.graph?.summary?.active_lease_count ?? 0;
    dotEl.style.display = lc > 0 ? "inline-block" : "none";
    if(lc > 0){
      badgeEl.textContent = "工事中 " + lc;
      badgeEl.style.display = "inline-flex";
    }else{
      badgeEl.style.display = "none";
    }
  }

  function renderSidebar(){
    const el = $("repo-list");
    const q = state.repoFilter.trim().toLowerCase();
    const list = state.repos.filter(r => {
      if(!q) return true;
      return (r.repo_path || "").toLowerCase().includes(q)
        || (r.display_name || "").toLowerCase().includes(q)
        || (r.primary_lang || "").toLowerCase().includes(q)
        || (r.lease_owners || []).some(o => String(o).toLowerCase().includes(q));
    });
    if(!list.length){
      el.innerHTML = `<div class="empty">${state.lastError ? escHtml(state.lastError) : "該当するリポジトリがありません"}</div>`;
      return;
    }
    el.innerHTML = list.map(r => {
      const active = r.repo_path === state.currentRepo ? " active" : "";
      const hasLease = (r.active_lease_count || 0) > 0;
      const hasQ = (r.quarantined_count || 0) > 0;
      const owners = (r.lease_owners || []).join(", ");
      return `<div class="repo-item${active}${hasLease ? " has-lease" : ""}" data-repo="${escHtml(r.repo_path)}">
        <div class="repo-item-top">
          <div style="display:flex;align-items:center;gap:6px;min-width:0">
            ${hasLease ? `<span class="pulse-dot"></span>` : ``}
            <span class="repo-item-title" title="${escHtml(r.repo_path)}">${escHtml(r.display_name || r.repo_path)}</span>
          </div>
          ${hasLease ? `<span class="badge badge-blue">工事中 (${r.active_lease_count})</span>` : ``}
        </div>
        ${hasLease && owners ? `<div class="repo-item-owners">🔒 ${escHtml(owners)}</div>` : ``}
        <div class="repo-item-meta">
          <span class="badge badge-slate mono">${escHtml(r.primary_lang || "unknown")}</span>
          <span>${fmtNum(r.source_file_count || 0)} files</span>
          <span>${escHtml(relTime(r.updated_at))}</span>
          ${hasQ ? `<span class="badge badge-red">検疫 ${r.quarantined_count}</span>` : ``}
          ${r.read_only ? `<span class="badge badge-amber">RO</span>` : ``}
        </div>
      </div>`;
    }).join("");
    el.querySelectorAll(".repo-item").forEach(item => {
      item.addEventListener("click", () => {
        navigateRepo(item.getAttribute("data-repo"), "", "file", "");
      });
    });
  }

  function renderSubbar(){
    const bc = $("breadcrumbs");
    const zc = $("zoom-controls");
    if(!state.currentRepo){
      bc.innerHTML = `<span class="crumb current">Workspace 全リポジトリ俯瞰</span>`;
      zc.style.display = "none";
      return;
    }
    zc.style.display = "flex";
    zc.querySelectorAll("[data-depth]").forEach(btn => {
      btn.classList.toggle("active", btn.getAttribute("data-depth") === state.depth);
    });
    const crumbs = [{ label: "Workspace", action: "overview" }];
    const apiCrumbs = Array.isArray(state.graph?.breadcrumbs) ? state.graph.breadcrumbs : [];
    if(apiCrumbs.length){
      apiCrumbs.forEach(c => crumbs.push({ label: c.label, subpath: c.subpath || "", depth: c.depth || "file" }));
    }else{
      crumbs.push({ label: state.currentRepo, subpath: "", depth: "file" });
      if(state.subpath) crumbs.push({ label: state.subpath, subpath: state.subpath, depth: state.depth });
    }
    bc.innerHTML = crumbs.map((c, idx) => {
      const isLast = idx === crumbs.length - 1;
      const sep = idx > 0 ? `<span class="crumb-sep">&gt;</span>` : ``;
      return `${sep}<span class="crumb${isLast ? " current" : ""}" data-idx="${idx}">${escHtml(c.label)}</span>`;
    }).join("");
    bc.querySelectorAll(".crumb").forEach(el => {
      el.addEventListener("click", () => {
        const c = crumbs[Number(el.getAttribute("data-idx"))];
        if(!c) return;
        if(c.action === "overview") navigateRepo("", "", "dir", "");
        else navigateRepo(state.currentRepo, c.subpath, c.depth, "");
      });
    });
  }

  function renderKpiStrip(){
    const el = $("kpi-strip");
    if(!state.currentRepo || !state.graph){
      el.style.display = "none";
      return;
    }
    const s = state.graph.summary || {};
    el.style.display = "flex";
    el.innerHTML = `
      <span class="kpi">ファイル <strong>${fmtNum(s.total_files)}</strong></span>
      <span class="kpi">LOC <strong>${fmtNum(s.total_loc)}</strong></span>
      <span class="kpi">推定トークン <strong>${fmtNum(s.total_tokens)}</strong></span>
      <span class="kpi">シンボル <strong>${fmtNum(s.total_symbols)}</strong></span>
      <span class="kpi">肥大化ファイル <strong style="color:${(s.bloated_file_count||0)>0?"var(--amber-bright)":"var(--green)"}">${fmtNum(s.bloated_file_count)}</strong></span>
      <span class="kpi">肥大化シンボル <strong style="color:${(s.bloated_symbol_count||0)>0?"var(--amber-bright)":"var(--green)"}">${fmtNum(s.bloated_symbol_count)}</strong></span>
      <span class="kpi">循環エッジ <strong style="color:${(s.cycle_edge_count||0)>0?"var(--magenta)":"var(--green)"}">${fmtNum(s.cycle_edge_count)}</strong></span>
      <span class="kpi">工事中リース <strong style="color:${(s.active_lease_count||0)>0?"var(--blue)":"var(--muted)"}">${fmtNum(s.active_lease_count)}</strong></span>
      <span class="kpi">検疫 <strong style="color:${(s.quarantined_count||0)>0?"var(--red)":"var(--muted)"}">${fmtNum(s.quarantined_count)}</strong></span>
    `;
  }

  function clearSvg(){
    $("edge-svg").innerHTML = "";
  }

  function renderOverview(){
    clearSvg();
    const wrap = $("canvas-content");
    const errHtml = state.lastError ? `<div class="err-banner">API 取得エラー: ${escHtml(state.lastError)}</div>` : "";
    if(!state.repos.length){
      wrap.innerHTML = errHtml + `<div class="empty">利用可能なリポジトリがありません</div>`;
      return;
    }
    const totalLeases = state.repos.reduce((a, r) => a + (r.active_lease_count || 0), 0);
    const totalQ = state.repos.reduce((a, r) => a + (r.quarantined_count || 0), 0);
    const cards = state.repos.map(r => {
      const hasLease = (r.active_lease_count || 0) > 0;
      const hasQ = (r.quarantined_count || 0) > 0;
      const langs = Array.isArray(r.languages) ? r.languages : [];
      const langSum = Math.max(1, langs.reduce((a, l) => a + (l.files || 0), 0));
      const langBar = langs.slice(0, 6).map(l => {
        const pct = Math.max(4, Math.round(((l.files || 0) / langSum) * 100));
        const col = LANG_COLORS[(l.lang || "").toLowerCase()] || "#5c708a";
        return `<div class="lang-seg" style="width:${pct}%;background:${col}" title="${escHtml(l.lang)}: ${l.files} files"></div>`;
      }).join("");
      const leaseBanner = hasLease
        ? `<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;padding:6px 8px;border-radius:6px;background:var(--blue-bg);border:1px solid rgba(77,163,255,.4)">
             <span class="pulse-dot"></span>
             <strong style="font-size:11px;color:#8fc7ff">工事中 (${r.active_lease_count})</strong>
             <span class="mono" style="font-size:10.5px;color:#cbe5ff">${escHtml((r.lease_owners || []).join(", "))}</span>
           </div>`
        : "";
      const qBanner = hasQ
        ? `<span class="badge badge-red">☣ 検疫 ${r.quarantined_count}</span>`
        : "";
      return `<article class="overview-card${hasLease ? " has-lease" : ""}${hasQ ? " has-quarantine" : ""}">
        <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:8px">
          <div style="min-width:0">
            <div class="dim mono" style="font-size:10.5px">${escHtml(r.short_group || "")}</div>
            <h3 class="mono" style="font-size:15px;font-weight:800;word-break:break-all">${escHtml(r.display_name || r.repo_path)}</h3>
          </div>
          <div style="display:flex;gap:4px;flex-wrap:wrap;justify-content:flex-end">
            <span class="badge badge-slate mono">${escHtml(r.primary_lang || "unknown")}</span>
            ${qBanner}
          </div>
        </div>
        ${leaseBanner}
        <div class="lang-bar">${langBar || `<div class="lang-seg" style="width:100%;background:#334566"></div>`}</div>
        <div style="display:flex;align-items:center;justify-content:space-between;font-size:11.5px;color:var(--muted)">
          <span class="mono">${fmtNum(r.source_file_count || 0)} ソースファイル</span>
          <span>最終更新: ${escHtml(relTime(r.updated_at))}</span>
        </div>
        <div style="display:flex;justify-content:flex-end;gap:6px;margin-top:auto">
          <button class="btn btn-sm" data-open-dir="${escHtml(r.repo_path)}">ディレクトリ俯瞰</button>
          <button class="btn btn-sm btn-primary" data-open-repo="${escHtml(r.repo_path)}">設計図を開く →</button>
        </div>
      </article>`;
    }).join("");
    wrap.innerHTML = `${errHtml}
      <div class="overview-header">
        <div>
          <h2 style="font-size:16px;font-weight:800">ワークスペース全リポジトリ俯瞰マップ</h2>
          <div class="muted" style="font-size:12px">稼働中のエージェント工事（リース）・検疫状態・言語構成を一覧表示</div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <span class="badge badge-slate">リポジトリ ${state.repos.length}</span>
          <span class="badge badge-blue">アクティブリース ${totalLeases}</span>
          ${totalQ > 0 ? `<span class="badge badge-red">検疫 ${totalQ}</span>` : `<span class="badge badge-green">検疫 0</span>`}
        </div>
      </div>
      <div class="overview-grid">${cards}</div>`;
    wrap.querySelectorAll("[data-open-repo]").forEach(btn => {
      btn.addEventListener("click", () => navigateRepo(btn.getAttribute("data-open-repo"), "", "file", ""));
    });
    wrap.querySelectorAll("[data-open-dir]").forEach(btn => {
      btn.addEventListener("click", () => navigateRepo(btn.getAttribute("data-open-dir"), "", "dir", ""));
    });
  }

  function packetKey(node){
    return node.target_spec || (state.currentRepo + "/" + (node.path || "") + (node.symbol ? "::" + node.symbol : ""));
  }

  function togglePacketNode(node){
    const key = packetKey(node);
    if(state.packetItems.has(key)){
      state.packetItems.delete(key);
    }else{
      state.packetItems.set(key, {
        repo_path: state.currentRepo,
        path: node.path || "",
        symbol: node.symbol || null,
        label: node.label || node.symbol || node.path || key,
        kind: node.kind || (node.symbol ? "symbol" : "file"),
        loc: node.loc || 0,
        bloat_level: node.bloat_level || "ok",
        target_spec: node.target_spec || key,
        claim_scope_spec: node.claim_scope_spec || node.target_spec || key
      });
    }
    syncPacketSelectionClasses();
    renderPacket();
  }

  function syncPacketSelectionClasses(){
    document.querySelectorAll(".node-box").forEach(box => {
      const key = box.getAttribute("data-packet-key");
      const sel = state.packetItems.has(key);
      box.classList.toggle("selected-packet", sel);
      const cb = box.querySelector(".node-check");
      if(cb) cb.checked = sel;
    });
  }

  function renderNodeBox(n, maxLoc){
    const bloat = n.bloat_level || "ok";
    const bloatCls = bloat === "critical" ? " bloat-critical" : (bloat === "warn" ? " bloat-warn" : "");
    const leases = Array.isArray(n.leases) ? n.leases : [];
    const leaseCls = leases.length ? " has-lease" : "";
    const qCls = n.quarantined ? " quarantined" : "";
    const key = packetKey(n);
    const selCls = state.packetItems.has(key) ? " selected-packet" : "";
    const focusCls = state.focusedNodeId === n.id ? " focused" : "";
    const pct = Math.max(4, Math.min(100, Math.round(((n.loc || 0) / Math.max(1, maxLoc)) * 100)));
    const barCls = bloat === "critical" ? " critical" : (bloat === "warn" ? " warn" : "");

    let badges = "";
    if(n.kind === "dir") badges += `<span class="badge badge-slate">${fmtNum(n.file_count || 0)} files</span>`;
    if(n.is_public && state.depth === "symbol") badges += `<span class="badge badge-green">pub</span>`;
    if(n.kind && state.depth === "symbol") badges += `<span class="badge badge-slate mono">${escHtml(n.kind)}</span>`;
    if(bloat === "critical"){
      badges += `<span class="badge badge-red">${state.depth === "symbol" ? "肥大化 300+行" : "肥大化警告 1500+行"}</span>`;
    }else if(bloat === "warn"){
      badges += `<span class="badge badge-amber">${state.depth === "symbol" ? "注意 150+行" : "注意 800+行"}</span>`;
    }
    if(leases.length){
      const l = leases[0];
      badges += `<span class="badge badge-blue">🔒 ${escHtml(l.owner || "agent")}${l.lease_id ? " (" + escHtml(l.lease_id) + ")" : ""}</span>`;
    }
    if(n.quarantined){
      badges += `<span class="badge badge-red">☣ 検疫 (ValidityOracle)</span>`;
    }

    const actions = state.depth === "dir"
      ? `<button class="btn btn-sm btn-primary" data-drill-dir="${escHtml(n.path)}">街区を開く →</button>`
      : state.depth === "file"
        ? `<button class="btn btn-sm btn-primary" data-drill-file="${escHtml(n.path)}">シンボル回路図 →</button>`
        : `<button class="btn btn-sm btn-primary" data-impact-path="${escHtml(n.path)}" data-impact-sym="${escHtml(n.symbol || n.label)}">💥 爆風解析</button>`;

    return `<div class="node-box${bloatCls}${leaseCls}${qCls}${selCls}${focusCls}" data-node-id="${escHtml(n.id)}" data-packet-key="${escHtml(key)}">
      <div class="node-top">
        <span class="node-title">${escHtml(n.label || n.symbol || n.path)}</span>
        <input class="node-check" type="checkbox" title="発注パケットに追加/解除" ${state.packetItems.has(key) ? "checked" : ""}>
      </div>
      ${n.signature ? `<div class="node-sig" title="${escHtml(n.signature)}">${escHtml(n.signature)}</div>` : ``}
      <div class="node-badges">${badges}</div>
      <div class="loc-bar${barCls}"><span style="width:${pct}%"></span></div>
      <div class="node-metrics">
        <span>${fmtNum(n.loc || 0)} LOC</span>
        <span>${fmtNum(n.estimated_tokens || 0)} tok</span>
        <span>in:${n.in_degree || 0} out:${n.out_degree || 0}</span>
      </div>
      <div class="node-actions">${actions}</div>
    </div>`;
  }

  function renderGraph(){
    const wrap = $("canvas-content");
    const errHtml = state.lastError ? `<div class="err-banner">グラフ取得エラー: ${escHtml(state.lastError)}</div>` : "";
    const nodes = Array.isArray(state.graph?.nodes) ? state.graph.nodes : [];
    if(!nodes.length){
      clearSvg();
      wrap.innerHTML = errHtml + `<div class="empty">この階層には表示できるノードがありません</div>`;
      return;
    }
    const maxLoc = Math.max(100, ...nodes.map(n => n.loc || 0));
    if(state.depth === "file"){
      const groups = new Map();
      nodes.forEach(n => {
        const g = n.parent_dir || "(root)";
        if(!groups.has(g)) groups.set(g, []);
        groups.get(g).push(n);
      });
      const districtsHtml = Array.from(groups.entries()).sort((a,b) => a[0].localeCompare(b[0])).map(([dir, list]) => {
        const dirLoc = list.reduce((a, n) => a + (n.loc || 0), 0);
        return `<section class="district">
          <div class="district-head">
            <span>📁 ${escHtml(dir)}</span>
            <span>${list.length} files · ${fmtNum(dirLoc)} LOC</span>
          </div>
          <div class="box-grid">${list.map(n => renderNodeBox(n, maxLoc)).join("")}</div>
        </section>`;
      }).join("");
      wrap.innerHTML = errHtml + `<div class="districts">${districtsHtml}</div>`;
    }else if(state.depth === "symbol"){
      wrap.innerHTML = errHtml + `<div class="districts">
        <section class="district">
          <div class="district-head">
            <span>⚡ ${escHtml(state.subpath || state.currentRepo)} シンボル回路図</span>
            <span>${nodes.length} symbols</span>
          </div>
          <div class="box-grid symbols">${nodes.map(n => renderNodeBox(n, maxLoc)).join("")}</div>
        </section>
      </div>`;
    }else{
      wrap.innerHTML = errHtml + `<div class="districts">
        <section class="district">
          <div class="district-head">
            <span>🧭 ディレクトリ / クレート俯瞰</span>
            <span>${nodes.length} modules</span>
          </div>
          <div class="box-grid">${nodes.map(n => renderNodeBox(n, maxLoc)).join("")}</div>
        </section>
      </div>`;
    }

    const nodeById = new Map(nodes.map(n => [n.id, n]));
    wrap.querySelectorAll(".node-box").forEach(box => {
      const id = box.getAttribute("data-node-id");
      const node = nodeById.get(id);
      if(!node) return;
      box.addEventListener("mouseenter", () => { state.hoveredNodeId = id; drawEdges(); });
      box.addEventListener("mouseleave", () => { state.hoveredNodeId = null; drawEdges(); });
      box.addEventListener("click", (ev) => {
        if(ev.target.closest("button") || ev.target.classList.contains("node-check")) return;
        if(ev.shiftKey){ togglePacketNode(node); return; }
        state.focusedNodeId = id;
        wrap.querySelectorAll(".node-box").forEach(b => b.classList.toggle("focused", b === box));
        if(state.depth === "symbol"){
          loadImpact(node.path, node.symbol || node.label, state.impactHops);
        }else{
          drawEdges();
        }
      });
      box.addEventListener("dblclick", (ev) => {
        if(ev.target.closest("button") || ev.target.classList.contains("node-check")) return;
        if(state.depth === "dir") navigateRepo(state.currentRepo, node.path, "file", "");
        else if(state.depth === "file") navigateRepo(state.currentRepo, node.path, "symbol", "");
      });
      const cb = box.querySelector(".node-check");
      if(cb) cb.addEventListener("change", () => togglePacketNode(node));
    });
    wrap.querySelectorAll("[data-drill-dir]").forEach(btn => {
      btn.addEventListener("click", () => navigateRepo(state.currentRepo, btn.getAttribute("data-drill-dir"), "file", ""));
    });
    wrap.querySelectorAll("[data-drill-file]").forEach(btn => {
      btn.addEventListener("click", () => navigateRepo(state.currentRepo, btn.getAttribute("data-drill-file"), "symbol", ""));
    });
    wrap.querySelectorAll("[data-impact-sym]").forEach(btn => {
      btn.addEventListener("click", () => loadImpact(btn.getAttribute("data-impact-path"), btn.getAttribute("data-impact-sym"), state.impactHops));
    });

    applyImpactHighlight();
    requestAnimationFrame(drawEdges);
  }

  function applyImpactHighlight(){
    const boxes = document.querySelectorAll(".node-box");
    boxes.forEach(b => b.classList.remove("impact-target","impact-hop1","impact-hop2","impact-test","dimmed"));
    if(!state.impact) return;
    const t = state.impact.target || {};
    const targetFileId = t.path || "";
    const targetSymId = t.path && t.symbol ? (t.path + "::" + t.symbol) : "";
    const tierByNode = new Map();
    const tierByFile = new Map();
    (state.impact.nodes || []).forEach(n => {
      if(n.id) tierByNode.set(n.id, n.tier);
      if(n.file_id && (!tierByFile.has(n.file_id) || n.tier === "hop1")) tierByFile.set(n.file_id, n.tier);
    });
    (state.impact.file_impacts || []).forEach(f => {
      if(f.path && !tierByFile.has(f.path)) tierByFile.set(f.path, f.tier);
    });
    boxes.forEach(b => {
      const id = b.getAttribute("data-node-id") || "";
      if(id === targetSymId || (state.depth !== "symbol" && id === targetFileId)){
        b.classList.add("impact-target");
      }else if(tierByNode.has(id)){
        const tr = tierByNode.get(id);
        b.classList.add(tr === "hop1" ? "impact-hop1" : tr === "hop2" ? "impact-hop2" : "impact-test");
      }else if(state.depth !== "symbol" && tierByFile.has(id)){
        const tr = tierByFile.get(id);
        b.classList.add(tr === "hop1" ? "impact-hop1" : tr === "hop2" ? "impact-hop2" : "impact-test");
      }else{
        b.classList.add("dimmed");
      }
    });
  }

  function drawEdges(){
    const svg = $("edge-svg");
    if(!state.currentRepo || !state.graph || state.edgeMode === "none"){
      svg.innerHTML = "";
      return;
    }
    const inner = $("canvas-inner");
    const baseRect = inner.getBoundingClientRect();
    svg.setAttribute("width", String(inner.scrollWidth));
    svg.setAttribute("height", String(inner.scrollHeight));

    const boxRects = new Map();
    inner.querySelectorAll(".node-box").forEach(el => {
      const r = el.getBoundingClientRect();
      boxRects.set(el.getAttribute("data-node-id"), {
        cx: r.left - baseRect.left + r.width / 2,
        cy: r.top - baseRect.top + r.height / 2,
        w: r.width, h: r.height
      });
    });

    let edges = Array.isArray(state.graph.edges) ? state.graph.edges : [];
    const activeId = state.hoveredNodeId || state.focusedNodeId;
    if(state.edgeMode === "important"){
      edges = edges.filter(e => e.is_cycle || e.mutual || (e.weight || 0) >= 5 || e.from === activeId || e.to === activeId);
    }
    edges = edges.slice(0, 120);

    const defs = `<defs>
      <marker id="arr-blue" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="rgba(77,163,255,0.75)"/></marker>
      <marker id="arr-cycle" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ff4d9e"/></marker>
      <marker id="arr-hop1" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M 0 1 L 10 5 L 0 9 z" fill="#f97316"/></marker>
    </defs>`;

    const paths = edges.map(e => {
      const a = boxRects.get(e.from);
      const b = boxRects.get(e.to);
      if(!a || !b || e.from === e.to) return "";
      const dx = b.cx - a.cx, dy = b.cy - a.cy;
      const dist = Math.hypot(dx, dy) || 1;
      const bend = Math.min(70, Math.max(22, dist * 0.18));
      const mx = (a.cx + b.cx) / 2 - (dy / dist) * bend;
      const my = (a.cy + b.cy) / 2 + (dx / dist) * bend;
      const sw = Math.min(4.8, Math.max(1.2, Math.log2((e.weight || 1) + 1) * 1.15));
      const isCycle = !!(e.is_cycle || e.mutual);
      const touchesActive = activeId && (e.from === activeId || e.to === activeId);
      const opacity = activeId ? (touchesActive ? 0.92 : 0.14) : (isCycle ? 0.85 : 0.42);
      const stroke = isCycle ? "#ff4d9e" : (touchesActive ? "#7cc0ff" : "#4da3ff");
      const markerStart = isCycle ? ` marker-start="url(#arr-cycle)"` : "";
      const markerEnd = isCycle ? ` marker-end="url(#arr-cycle)"` : ` marker-end="url(#arr-blue)"`;
      const cls = isCycle ? "edge-path cycle" : "edge-path";
      const syms = Array.isArray(e.sample_symbols) ? e.sample_symbols.slice(0, 6).join(", ") : "";
      return `<path class="${cls}" style="pointer-events:stroke" d="M ${a.cx.toFixed(1)} ${a.cy.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${b.cx.toFixed(1)} ${b.cy.toFixed(1)}" stroke="${stroke}" stroke-width="${sw.toFixed(2)}" opacity="${opacity}"${markerStart}${markerEnd} data-from="${escHtml(e.from)}" data-to="${escHtml(e.to)}" data-weight="${e.weight||1}" data-rweight="${e.reverse_weight||0}" data-cycle="${isCycle?"1":"0"}" data-syms="${escHtml(syms)}"/>`;
    }).join("");

    svg.innerHTML = defs + paths;
    const tip = $("edge-tooltip");
    svg.querySelectorAll(".edge-path").forEach(p => {
      p.addEventListener("mouseenter", (ev) => {
        const isCycle = p.getAttribute("data-cycle") === "1";
        tip.innerHTML = `<div class="mono" style="font-weight:700;margin-bottom:2px">${escHtml(p.getAttribute("data-from"))} ${isCycle ? "⇄" : "→"} ${escHtml(p.getAttribute("data-to"))}</div>
          <div>参照重み: <strong>${p.getAttribute("data-weight")}</strong>${isCycle ? ` / 逆参照: <strong>${p.getAttribute("data-rweight")}</strong> <span class="badge badge-red">循環</span>` : ""}</div>
          ${p.getAttribute("data-syms") ? `<div class="mono muted" style="margin-top:2px">${escHtml(p.getAttribute("data-syms"))}</div>` : ""}`;
        tip.style.display = "block";
        tip.style.left = (ev.clientX + 12) + "px";
        tip.style.top = (ev.clientY + 12) + "px";
      });
      p.addEventListener("mousemove", (ev) => {
        tip.style.left = (ev.clientX + 12) + "px";
        tip.style.top = (ev.clientY + 12) + "px";
      });
      p.addEventListener("mouseleave", () => { tip.style.display = "none"; });
    });
  }

  function renderRightPanel(){
    document.querySelectorAll(".sidebar-right .tab").forEach(t => {
      t.classList.toggle("active", t.getAttribute("data-tab") === state.rightTab);
    });
    const el = $("right-panel");
    if(!state.currentRepo){
      const active = state.repos.filter(r => (r.active_lease_count || 0) > 0);
      el.innerHTML = `<div class="sec-card">
        <div class="sec-title"><span>🔒 現在のエージェント工事中リース</span><span class="badge badge-blue">${active.length} repos</span></div>
        ${active.length ? active.map(r => `<div class="diag-item" data-jump-repo="${escHtml(r.repo_path)}">
          <div class="diag-item-row"><strong>${escHtml(r.display_name || r.repo_path)}</strong><span class="badge badge-blue">工事中 (${r.active_lease_count})</span></div>
          <div class="mono muted" style="font-size:10.5px">${escHtml((r.lease_owners || []).join(", "))}</div>
        </div>`).join("") : `<div class="muted" style="font-size:11.5px">現在アクティブなリースはありません。</div>`}
      </div>
      <div class="sec-card">
        <div class="sec-title">使い方</div>
        <div class="muted" style="font-size:11.5px;line-height:1.55">
          1. 左一覧またはカードからリポジトリを開く<br>
          2. <b>1.ディレクトリ → 2.ファイル都市 → 3.シンボル回路</b> でズーム<br>
          3. 関数をクリックして <b>爆風解析 (1-hop/2-hop)</b><br>
          4. 箱をチェック / Shift+Click して <b>@Localscale 発注プロンプト</b> を一発コピー
        </div>
      </div>`;
      el.querySelectorAll("[data-jump-repo]").forEach(item => {
        item.addEventListener("click", () => navigateRepo(item.getAttribute("data-jump-repo"), "", "file", ""));
      });
      return;
    }

    if(state.rightTab === "impact"){
      renderImpactPanel(el);
      return;
    }

    const bf = Array.isArray(state.graph?.top_bloated_files) ? state.graph.top_bloated_files : [];
    const bs = Array.isArray(state.graph?.top_bloated_symbols) ? state.graph.top_bloated_symbols : [];
    const ca = Array.isArray(state.graph?.coupling_alerts) ? state.graph.coupling_alerts : [];

    el.innerHTML = `
      <div class="sec-card">
        <div class="sec-title"><span>🔥 肥大化ファイル Top 10</span><span class="badge badge-amber">${bf.length}</span></div>
        ${bf.length ? bf.slice(0,10).map(f => `<div class="diag-item" data-jump-file="${escHtml(f.path)}">
          <div class="diag-item-row"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(f.path)}</span><span class="badge ${f.bloat_level==="critical"?"badge-red":"badge-amber"}">${fmtNum(f.loc)} LOC</span></div>
          <div class="muted mono" style="font-size:10px">${fmtNum(f.estimated_tokens||0)} tok · ${f.symbol_count||0} sym${f.quarantined?" · ☣ 検疫":""}</div>
        </div>`).join("") : `<div class="muted" style="font-size:11px">肥大化ファイルはありません</div>`}
      </div>
      <div class="sec-card">
        <div class="sec-title"><span>⚡ 肥大化シンボル Top 10</span><span class="badge badge-amber">${bs.length}</span></div>
        ${bs.length ? bs.slice(0,10).map(s => `<div class="diag-item" data-jump-sym-path="${escHtml(s.path)}" data-jump-sym="${escHtml(s.symbol)}">
          <div class="diag-item-row"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(s.symbol)}</span><span class="badge ${s.bloat_level==="critical"?"badge-red":"badge-amber"}">${fmtNum(s.loc)} LOC</span></div>
          <div class="muted mono" style="font-size:10px">${escHtml(s.path)}:${s.start_line||0}–${s.end_line||0}</div>
        </div>`).join("") : `<div class="muted" style="font-size:11px">肥大化シンボルはありません</div>`}
      </div>
      <div class="sec-card">
        <div class="sec-title"><span>🔁 密結合・循環依存アラート</span><span class="badge badge-red">${ca.length}</span></div>
        ${ca.length ? ca.slice(0,10).map(c => `<div class="diag-item" data-focus-from="${escHtml(c.from)}" data-focus-to="${escHtml(c.to)}">
          <div class="diag-item-row">
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(c.from)} ${c.mutual||c.is_cycle?"⇄":"→"} ${escHtml(c.to)}</span>
            <span class="badge ${c.is_cycle||c.mutual?"badge-red":"badge-blue"}">w:${c.weight||0}${c.reverse_weight?"/"+c.reverse_weight:""}</span>
          </div>
          ${Array.isArray(c.sample_symbols) && c.sample_symbols.length ? `<div class="mono muted" style="font-size:10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escHtml(c.sample_symbols.join(", "))}</div>` : ""}
        </div>`).join("") : `<div class="muted" style="font-size:11px">循環・密結合アラートはありません</div>`}
      </div>`;

    el.querySelectorAll("[data-jump-file]").forEach(item => {
      item.addEventListener("click", () => navigateRepo(state.currentRepo, item.getAttribute("data-jump-file"), "symbol", ""));
    });
    el.querySelectorAll("[data-jump-sym]").forEach(item => {
      item.addEventListener("click", () => {
        const p = item.getAttribute("data-jump-sym-path");
        const sym = item.getAttribute("data-jump-sym");
        state.rightTab = "impact";
        navigateRepo(state.currentRepo, p, "symbol", sym);
      });
    });
    el.querySelectorAll("[data-focus-from]").forEach(item => {
      item.addEventListener("click", () => {
        state.focusedNodeId = item.getAttribute("data-focus-from");
        state.edgeMode = "all";
        $("edge-mode").value = "all";
        drawEdges();
        showToast("結合ペアをハイライトしました");
      });
    });
  }

  function renderImpactPanel(el){
    if(!state.impact){
      el.innerHTML = `<div class="sec-card">
        <div class="sec-title">💥 爆風 (Impact) シミュレータ</div>
        <div class="muted" style="font-size:11.5px">シンボル回路図で関数・構造体をクリックするか、「肥大化シンボル Top 10」から選ぶと、1-hop / 2-hop / テストへの波及範囲を即時シミュレーションします。</div>
      </div>`;
      return;
    }
    const t = state.impact.target || {};
    const s = state.impact.summary || {};
    const callers = Array.isArray(state.impact.nodes) ? state.impact.nodes : [];
    const role = (s.hop1_direct_count || 0) >= 6 ? "公開API / 高中心性ハブ" : (t.kind === "struct" || t.kind === "enum") ? "データ構造" : "内部ロジック";

    el.innerHTML = `<div class="sec-card">
      <div class="sec-title">
        <span>🎯 ${escHtml(t.symbol || t.path)}</span>
        <div class="seg">
          <button data-hops="1" class="${state.impactHops===1?"active":""}">1-hop</button>
          <button data-hops="2" class="${state.impactHops===2?"active":""}">2-hop</button>
        </div>
      </div>
      <div class="node-badges">
        <span class="badge badge-slate mono">${escHtml(t.kind || "symbol")}</span>
        <span class="badge badge-blue">${escHtml(role)}</span>
        <span class="badge badge-slate mono">L${t.start_line||0}–${t.end_line||0} (${fmtNum(t.loc||0)} LOC)</span>
      </div>
      ${t.signature ? `<div class="node-sig" style="white-space:normal;word-break:break-word">${escHtml(t.signature)}</div>` : ""}
      <div class="impact-stat-grid">
        <div class="impact-stat"><div class="num" style="color:var(--orange)">${fmtNum(s.hop1_direct_count||0)}</div><div class="lbl">🔥 1-hop 直撃</div></div>
        <div class="impact-stat"><div class="num" style="color:var(--purple)">${fmtNum(s.hop2_count||0)}</div><div class="lbl">🌊 2-hop 波及</div></div>
        <div class="impact-stat"><div class="num" style="color:var(--green)">${fmtNum(s.test_count||0)}</div><div class="lbl">🧪 テスト</div></div>
      </div>
      <button class="btn btn-primary" id="btn-add-impact-packet" style="justify-content:center">＋ 影響範囲をまとめて指示パケットに追加</button>
    </div>
    <div class="sec-card">
      <div class="sec-title"><span>波及ファイル・呼び出し元 (${callers.length})</span><span class="badge badge-slate">${fmtNum(s.affected_file_count||0)} files</span></div>
      ${callers.slice(0, 40).map(c => {
        const cls = c.tier === "hop1" ? "badge-orange" : c.tier === "hop2" ? "badge-purple" : "badge-green";
        const lbl = c.tier === "hop1" ? "1-hop" : c.tier === "hop2" ? "2-hop" : "テスト";
        return `<div class="diag-item" data-caller-path="${escHtml(c.path)}" data-caller-sym="${escHtml(c.symbol||"")}">
          <div class="diag-item-row"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(c.symbol || c.path)}</span><span class="badge ${cls}">${lbl}</span></div>
          <div class="mono muted" style="font-size:10px">${escHtml(c.path)}:${c.line||0}</div>
          ${c.preview ? `<div class="mono muted" style="font-size:10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${escHtml(c.preview)}</div>` : ""}
        </div>`;
      }).join("")}
    </div>`;

    el.querySelectorAll("[data-hops]").forEach(btn => {
      btn.addEventListener("click", () => {
        const h = Number(btn.getAttribute("data-hops"));
        loadImpact(t.path, t.symbol, h);
      });
    });
    const addBtn = $("btn-add-impact-packet");
    if(addBtn){
      addBtn.addEventListener("click", () => {
        if(t.target_spec){
          state.packetItems.set(t.target_spec, {
            repo_path: state.currentRepo, path: t.path, symbol: t.symbol, label: t.symbol || t.path,
            kind: t.kind || "symbol", loc: t.loc || 0, bloat_level: "ok",
            target_spec: t.target_spec, claim_scope_spec: t.claim_scope_spec || t.target_spec
          });
        }
        callers.slice(0, 20).forEach(c => {
          const spec = c.target_spec || (state.currentRepo + "/" + c.path + (c.symbol ? "::" + c.symbol : ""));
          state.packetItems.set(spec, {
            repo_path: state.currentRepo, path: c.path, symbol: c.symbol || null, label: c.symbol || c.path,
            kind: c.kind || "symbol", loc: 0, bloat_level: "ok",
            target_spec: spec, claim_scope_spec: c.claim_scope_spec || spec
          });
        });
        state.packetOpen = true;
        $("packet-drawer").classList.add("open");
        $("btn-packet-toggle").textContent = "▼ 閉じる";
        syncPacketSelectionClasses();
        renderPacket();
        showToast("影響範囲を指示パケットに追加しました");
      });
    }
    el.querySelectorAll("[data-caller-path]").forEach(item => {
      item.addEventListener("click", () => {
        const cp = item.getAttribute("data-caller-path");
        const cs = item.getAttribute("data-caller-sym");
        navigateRepo(state.currentRepo, cp, "symbol", cs);
      });
    });
  }

  function normalizeScopes(items){
    const raw = Array.from(new Set(items.map(i => i.claim_scope_spec || i.target_spec).filter(Boolean))).sort();
    const out = [];
    raw.forEach(s => {
      const covered = out.some(p => {
        if(p === s) return true;
        if(s.startsWith(p + "::")) return true;
        if(p.endsWith("/") && s.startsWith(p)) return true;
        if(s.startsWith(p + "/")) return true;
        return false;
      });
      if(!covered) out.push(s);
    });
    return out;
  }

  function buildPrompt(){
    const items = Array.from(state.packetItems.values());
    const repo = state.currentRepo || (items[0]?.repo_path) || "<repo>";
    const purposeMap = {
      split: "肥大化モジュールの分割・疎結合化",
      impact: "仕様変更の影響調査と改修",
      test: "テスト追加・境界検証",
      custom: "カスタム改修"
    };
    const purpose = purposeMap[$("packet-purpose").value] || "改修";
    const note = ($("packet-note").value || "").trim();
    const scopes = normalizeScopes(items);
    const targets = Array.from(new Set(items.map(i => i.target_spec).filter(Boolean)));
    const lines = [
      "@Localscale",
      `対象リポジトリ: ${repo}`,
      `目的: ${purpose}`
    ];
    if(note) lines.push(`追加の要望・制約: ${note}`);
    lines.push("");
    lines.push("## 1. 事前手順とロック確保");
    lines.push("1. `get_instructions` を呼び出してワークスペース規約を確認すること。");
    lines.push("2. 以下の非重複スコープで `claim_scope` を確保すること:");
    lines.push("```json");
    lines.push(JSON.stringify({ scopes: scopes.length ? scopes : [repo + "/"] }, null, 2));
    lines.push("```");
    if(scopes.length >= 2){
      lines.push(`※ 独立スコープが ${scopes.length} 件あるため、親リース発行後に \`parent_token\` で並列サブエージェント分割を推奨します。`);
    }
    lines.push("");
    lines.push("## 2. コンテキスト取得 (`pack_context`)");
    lines.push("```json");
    lines.push(JSON.stringify({ target_specs: targets.length ? targets : [repo + "/"] }, null, 2));
    lines.push("```");
    items.filter(i => i.loc >= 150 || i.bloat_level === "warn" || i.bloat_level === "critical").forEach(i => {
      lines.push(`- 肥大化メモ: \`${i.target_spec}\` (${fmtNum(i.loc)} LOC, ${i.bloat_level})`);
    });

    const impactMemos = [];
    targets.forEach(t => {
      const imp = state.impactCache.get(t);
      if(imp){
        const sm = imp.summary || {};
        impactMemos.push(`- \`${t}\`: 1-hop直撃 ${sm.hop1_direct_count||0}件 / 2-hop波及 ${sm.hop2_count||0}件 / テスト ${sm.test_count||0}件 (影響ファイル ${sm.affected_file_count||0}件)`);
      }
    });
    lines.push("");
    lines.push("## 3. 爆風範囲チェック (`impact_check`)");
    if(impactMemos.length){
      lines.push("設計図で計測済みの波及サマリー:");
      impactMemos.forEach(m => lines.push(m));
    }else{
      lines.push("変更前に各 `target_specs` に対して `impact_check` を実行し、呼び出し元・テストへの波及を確認すること。");
    }
    lines.push("");
    lines.push("## 4. 変更適用と検証ゲート");
    lines.push("- すべての変更は `apply_transaction`（`isolation: \"cleanroom\"`）で適用し、テスト・lintを通過させること。");
    lines.push("- 完了後、変更概要・検証結果・残課題を報告すること。");
    return lines.join("\n");
  }

  function renderPacket(){
    const count = state.packetItems.size;
    $("packet-count-badge").textContent = "選択中: " + count + "件";
    const chips = $("packet-chips");
    chips.innerHTML = Array.from(state.packetItems.entries()).map(([k, v]) => {
      return `<span class="chip" title="${escHtml(k)}">${escHtml(v.label)}${v.loc ? " ("+v.loc+")" : ""}<button data-rm-key="${escHtml(k)}" title="削除">×</button></span>`;
    }).join("") || `<span class="muted" style="font-size:11px">箱が選択されていません</span>`;
    chips.querySelectorAll("[data-rm-key]").forEach(btn => {
      btn.addEventListener("click", () => {
        state.packetItems.delete(btn.getAttribute("data-rm-key"));
        syncPacketSelectionClasses();
        renderPacket();
      });
    });
    $("prompt-preview").value = buildPrompt();
  }

  async function copyPrompt(){
    const text = $("prompt-preview").value || buildPrompt();
    try{
      if(navigator.clipboard && navigator.clipboard.writeText){
        await navigator.clipboard.writeText(text);
      }else{
        throw new Error("no clipboard");
      }
    }catch(_){
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    showToast("コピーしました！");
  }

  function openCmdPalette(){
    state.cmdOpen = true;
    state.cmdIndex = 0;
    $("cmd-modal").classList.add("open");
    $("cmd-input").value = "";
    renderCmdList();
    setTimeout(() => $("cmd-input").focus(), 10);
  }
  function closeCmdPalette(){
    state.cmdOpen = false;
    $("cmd-modal").classList.remove("open");
  }
  function renderCmdList(){
    const q = ($("cmd-input").value || "").trim().toLowerCase();
    const results = [];
    state.repos.forEach(r => {
      const text = (r.repo_path + " " + (r.display_name || "") + " " + (r.primary_lang || "")).toLowerCase();
      if(!q || text.includes(q)){
        results.push({ type: "repo", label: r.repo_path, sub: (r.active_lease_count ? "工事中 " + r.active_lease_count + " · " : "") + (r.primary_lang || ""), repo: r.repo_path });
      }
    });
    (state.graph?.nodes || []).forEach(n => {
      const text = ((n.label || "") + " " + (n.path || "") + " " + (n.symbol || "")).toLowerCase();
      if(q && text.includes(q)){
        results.push({ type: n.kind || "node", label: n.label || n.path, sub: n.path, repo: state.currentRepo, path: n.path, symbol: n.symbol || "", depth: n.symbol ? "symbol" : (n.kind === "dir" ? "file" : "symbol") });
      }
    });
    state.cmdResults = results.slice(0, 30);
    if(state.cmdIndex >= state.cmdResults.length) state.cmdIndex = 0;
    const list = $("cmd-list");
    list.innerHTML = state.cmdResults.map((r, i) => `<div class="modal-item${i===state.cmdIndex?" active":""}" data-cmd-idx="${i}">
      <span class="mono" style="font-size:12px">${escHtml(r.label)}</span>
      <span class="badge badge-slate">${escHtml(r.type)}</span>
    </div>`).join("") || `<div class="empty">一致する項目がありません</div>`;
    list.querySelectorAll(".modal-item").forEach(el => {
      el.addEventListener("click", () => execCmdResult(state.cmdResults[Number(el.getAttribute("data-cmd-idx"))]));
    });
  }
  function execCmdResult(r){
    if(!r) return;
    closeCmdPalette();
    if(r.type === "repo") navigateRepo(r.repo, "", "file", "");
    else navigateRepo(r.repo, r.path, r.depth, r.symbol);
  }

  function startPoll(){
    stopPoll();
    if(!state.autoPoll) return;
    state.pollTimer = setInterval(() => {
      loadRepos();
      if(state.currentRepo) loadGraph({ preserveScroll: true, skipImpact: true });
    }, 5000);
  }
  function stopPoll(){
    if(state.pollTimer){ clearInterval(state.pollTimer); state.pollTimer = null; }
  }

  // Event wiring
  $("btn-toggle-sidebar").addEventListener("click", () => {
    state.sidebarCollapsed = !state.sidebarCollapsed;
    $("sidebar-left").classList.toggle("collapsed", state.sidebarCollapsed);
    setTimeout(drawEdges, 200);
  });
  $("btn-overview").addEventListener("click", () => navigateRepo("", "", "dir", ""));
  $("repo-filter").addEventListener("input", (e) => { state.repoFilter = e.target.value; renderSidebar(); });
  $("btn-repo-picker").addEventListener("click", openCmdPalette);
  $("btn-refresh").addEventListener("click", () => { loadRepos(); if(state.currentRepo) loadGraph({ preserveScroll: true }); showToast("更新しました"); });
  $("btn-poll-toggle").addEventListener("click", () => {
    state.autoPoll = !state.autoPoll;
    $("poll-dot").classList.toggle("paused", !state.autoPoll);
    $("poll-label").textContent = state.autoPoll ? "自動更新 5s" : "自動更新 OFF";
    if(state.autoPoll) startPoll(); else stopPoll();
  });
  $("zoom-controls").querySelectorAll("[data-depth]").forEach(btn => {
    btn.addEventListener("click", () => {
      const d = btn.getAttribute("data-depth");
      if(d === "dir"){
        navigateRepo(state.currentRepo, "", "dir", "");
      }else if(d === "file"){
        const curIsFile = (state.depth === "symbol") && state.subpath && state.subpath.includes(".");
        const nextSub = curIsFile ? (state.subpath.includes("/") ? state.subpath.slice(0, state.subpath.lastIndexOf("/")) : "") : state.subpath;
        navigateRepo(state.currentRepo, nextSub, "file", "");
      }else{
        let targetFile = "";
        if(state.depth === "symbol" && state.subpath){
          targetFile = state.subpath;
        }else if(state.focusedNodeId){
          const fn = (state.graph?.nodes || []).find(n => n.id === state.focusedNodeId && n.kind === "file");
          if(fn) targetFile = fn.path;
        }
        if(!targetFile){
          const topF = (state.graph?.top_bloated_files || [])[0] || (state.graph?.nodes || []).find(n => n.kind === "file");
          if(topF) targetFile = topF.path;
        }
        if(targetFile){
          navigateRepo(state.currentRepo, targetFile, "symbol", "");
        }else{
          showToast("回路図を表示するファイルを選択してください");
        }
      }
    });
  });
  $("edge-mode").addEventListener("change", (e) => { state.edgeMode = e.target.value; drawEdges(); });
  document.querySelectorAll(".sidebar-right .tab").forEach(tab => {
    tab.addEventListener("click", () => { state.rightTab = tab.getAttribute("data-tab"); renderRightPanel(); });
  });
  $("packet-head").addEventListener("click", (ev) => {
    if(ev.target.closest("#btn-copy-quick")) return;
    state.packetOpen = !state.packetOpen;
    $("packet-drawer").classList.toggle("open", state.packetOpen);
    $("btn-packet-toggle").textContent = state.packetOpen ? "▼ 閉じる" : "▲ 開く";
  });
  $("btn-copy-quick").addEventListener("click", copyPrompt);
  $("btn-copy-prompt").addEventListener("click", copyPrompt);
  $("btn-packet-clear").addEventListener("click", () => {
    state.packetItems.clear();
    syncPacketSelectionClasses();
    renderPacket();
  });
  $("packet-purpose").addEventListener("change", renderPacket);
  $("packet-note").addEventListener("input", renderPacket);
  $("cmd-modal").addEventListener("click", (e) => { if(e.target === $("cmd-modal")) closeCmdPalette(); });
  $("cmd-input").addEventListener("input", () => { state.cmdIndex = 0; renderCmdList(); });
  $("cmd-input").addEventListener("keydown", (e) => {
    if(e.key === "ArrowDown"){ e.preventDefault(); state.cmdIndex = Math.min(state.cmdResults.length - 1, state.cmdIndex + 1); renderCmdList(); }
    else if(e.key === "ArrowUp"){ e.preventDefault(); state.cmdIndex = Math.max(0, state.cmdIndex - 1); renderCmdList(); }
    else if(e.key === "Enter"){ e.preventDefault(); execCmdResult(state.cmdResults[state.cmdIndex]); }
    else if(e.key === "Escape"){ closeCmdPalette(); }
  });
  window.addEventListener("keydown", (e) => {
    if((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k"){
      e.preventDefault();
      if(state.cmdOpen) closeCmdPalette(); else openCmdPalette();
    }else if(e.key === "Escape" && state.cmdOpen){
      closeCmdPalette();
    }
  });
  window.addEventListener("popstate", () => {
    readUrl();
    renderSidebar();
    renderHeaderRepo();
    if(state.currentRepo) loadGraph(); else { state.graph = null; renderSubbar(); renderKpiStrip(); renderOverview(); renderRightPanel(); }
  });
  window.addEventListener("resize", drawEdges);

  // Boot
  readUrl();
  renderPacket();
  loadRepos().then(() => {
    if(state.currentRepo) loadGraph();
    else { renderSubbar(); renderKpiStrip(); renderRightPanel(); }
  });
  startPoll();
})();
</script>
</body>
</html>
"####;

#[cfg(test)]
mod tests {
    use super::render_anatomy_html;

    #[test]
    fn anatomy_html_is_self_contained_and_wired() {
        let html = render_anatomy_html("testnonce123");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("<script nonce=\"testnonce123\">"));
        assert!(!html.contains("__LOCALSCALE_CSP_NONCE__"));
        assert!(html.contains("/api/anatomy/repos"));
        assert!(html.contains("/api/anatomy/graph"));
        assert!(html.contains("/api/anatomy/impact"));
        assert!(html.contains("href=\"/gpu\""));
        assert!(html.contains("claim_scope"));
        assert!(html.contains("pack_context"));
        assert!(html.contains("impact_check"));
        assert!(html.contains("apply_transaction"));
        assert!(!html.contains("<script src=\"https://"));
        assert!(!html.contains("<link href=\"https://"));
        assert!(!html.contains("@import"));
    }
}
