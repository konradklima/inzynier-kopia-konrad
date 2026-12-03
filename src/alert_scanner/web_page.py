"""Strona panelu WWW dla aplikacji AgentGuard.

Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych
z wykorzystaniem architektury wieloagentowej.
"""

PAGE = r"""<!doctype html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentGuard - Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej.</title>
<style>
:root{
  --fg:#0f172a;
  --muted:#64748b;
  --muted-strong:#334155;
  --glass-shell:rgba(255,255,255,.54);
  --glass-sidebar:rgba(255,255,255,.36);
  --glass-card:linear-gradient(145deg,rgba(255,255,255,.76) 0%,rgba(255,255,255,.48) 100%);
  --glass-card-solid:rgba(255,255,255,.68);
  --glass-subtle:rgba(255,255,255,.42);
  --glass-hover:rgba(255,255,255,.78);
  --glass-border:rgba(255,255,255,.76);
  --glass-border-soft:rgba(148,163,184,.24);
  --glass-highlight:rgba(255,255,255,.92);
  --glass-shadow:0 14px 36px rgba(15,23,42,.08),inset 0 1px 0 rgba(255,255,255,.88);
  --shell-shadow:0 28px 80px rgba(15,23,42,.14),0 4px 18px rgba(15,23,42,.06),inset 0 1px 0 rgba(255,255,255,.9);
  --blue:#465775;
  --blue-hover:#33415c;
  --blue-soft:rgba(70,87,117,.10);
  --blue-line:rgba(70,87,117,.22);
  --red:#ff3b30;
  --red-text:#c81e1e;
  --red-bg:rgba(255,59,48,.13);
  --red-line:rgba(255,59,48,.26);
  --orange:#ff9500;
  --orange-text:#b45309;
  --orange-bg:rgba(255,149,0,.14);
  --orange-line:rgba(255,149,0,.28);
  --yellow:#eab308;
  --yellow-text:#854d0e;
  --yellow-bg:rgba(234,179,8,.16);
  --yellow-line:rgba(234,179,8,.3);
  --green:#34c759;
  --green-text:#15803d;
  --green-bg:rgba(52,199,89,.14);
  --green-line:rgba(52,199,89,.32);
  --bar:rgba(100,116,139,.20);
  --dot:rgba(15,23,42,.14);
  --ring-center:rgba(255,255,255,.86);
}
html[data-theme="dark"]{
  color-scheme:dark;
  --fg:#f1f5f9;
  --muted:#94a3b8;
  --muted-strong:#cbd5e1;
  --glass-shell:rgba(15,21,36,.58);
  --glass-sidebar:rgba(9,13,24,.46);
  --glass-card:linear-gradient(145deg,rgba(36,47,74,.58) 0%,rgba(20,27,45,.44) 100%);
  --glass-card-solid:rgba(26,34,54,.68);
  --glass-subtle:rgba(255,255,255,.06);
  --glass-hover:rgba(255,255,255,.11);
  --glass-border:rgba(255,255,255,.15);
  --glass-border-soft:rgba(255,255,255,.09);
  --glass-highlight:rgba(255,255,255,.18);
  --glass-shadow:0 16px 40px rgba(0,0,0,.38),inset 0 1px 0 rgba(255,255,255,.14);
  --shell-shadow:0 32px 90px rgba(0,0,0,.62),0 4px 20px rgba(0,0,0,.4),inset 0 1px 0 rgba(255,255,255,.16);
  --blue:#b8c7e0;
  --blue-hover:#d3dff2;
  --blue-soft:rgba(184,199,224,.13);
  --blue-line:rgba(184,199,224,.24);
  --red:#ff5c54;
  --red-text:#ff8b85;
  --red-bg:rgba(255,92,84,.18);
  --red-line:rgba(255,92,84,.32);
  --orange:#ffaa33;
  --orange-text:#ffc066;
  --orange-bg:rgba(255,170,51,.18);
  --orange-line:rgba(255,170,51,.32);
  --yellow:#facc15;
  --yellow-text:#fde047;
  --yellow-bg:rgba(250,204,21,.16);
  --yellow-line:rgba(250,204,21,.3);
  --green:#30d158;
  --green-text:#6ee790;
  --green-bg:rgba(48,209,88,.16);
  --green-line:rgba(48,209,88,.32);
  --bar:rgba(203,213,225,.18);
  --dot:rgba(255,255,255,.18);
  --ring-center:rgba(18,25,41,.9);
}

*{box-sizing:border-box}
button,input,select,textarea{font-family:inherit;font-size:inherit;line-height:inherit}
html,body{min-height:100%}
body{
  margin:0;
  padding:22px 24px;
  font:14px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Inter","Segoe UI",Roboto,sans-serif;
  color:var(--fg);
  background:
    radial-gradient(circle at 12% 16%,rgba(147,197,253,.72) 0%,transparent 42%),
    radial-gradient(circle at 86% 14%,rgba(216,180,254,.68) 0%,transparent 44%),
    radial-gradient(circle at 78% 86%,rgba(167,243,208,.62) 0%,transparent 46%),
    radial-gradient(circle at 18% 84%,rgba(254,205,211,.6) 0%,transparent 42%),
    linear-gradient(135deg,#e8f0fc 0%,#eef2fb 50%,#e6f4f1 100%);
  background-attachment:fixed;
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
  transition:color .2s;
}
html[data-theme="dark"] body{
  background:
    radial-gradient(circle at 14% 18%,rgba(56,82,138,.36) 0%,transparent 44%),
    radial-gradient(circle at 86% 16%,rgba(104,76,166,.30) 0%,transparent 46%),
    radial-gradient(circle at 78% 84%,rgba(45,108,136,.24) 0%,transparent 46%),
    radial-gradient(circle at 16% 86%,rgba(130,62,102,.18) 0%,transparent 42%),
    linear-gradient(145deg,#050814 0%,#0a1024 55%,#070c1b 100%);
  background-attachment:fixed;
}

/* Główne szklane okno iOS Liquid Glass */
.shell{
  max-width:1280px;
  min-height:calc(100vh - 44px);
  margin:0 auto;
  background:var(--glass-shell);
  backdrop-filter:blur(38px) saturate(190%);
  -webkit-backdrop-filter:blur(38px) saturate(190%);
  border:1px solid var(--glass-border);
  border-radius:26px;
  box-shadow:var(--shell-shadow);
  overflow:hidden;
  display:flex;
  flex-direction:column;
  position:relative;
}

/* Szklany pasek górny z iPhone Dynamic Island */
.titlebar{
  height:56px;
  padding:0 20px;
  background:rgba(255,255,255,.16);
  border-bottom:1px solid var(--glass-border-soft);
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:14px;
  position:relative;
  flex:none;
}
html[data-theme="dark"] .titlebar{background:rgba(255,255,255,.03)}
.tb-left,.tb-right{
  display:flex;align-items:center;gap:10px;min-width:0;flex:1;
}
.tb-right{justify-content:flex-end}
.tb-agent-pill{
  display:inline-flex;align-items:center;gap:7px;
  padding:5px 12px;border-radius:999px;
  background:var(--glass-subtle);
  border:1px solid var(--glass-border);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  font-size:11.5px;font-weight:600;color:var(--muted-strong);
  white-space:nowrap;
}
.pulse-dot{
  width:7px;height:7px;border-radius:50%;
  background:var(--green);
  box-shadow:0 0 0 0 rgba(52,199,89,.55);
  animation:pulse 2.2s infinite;flex:none;
}
.pulse-dot.busy{
  background:var(--blue);
  box-shadow:0 0 0 0 rgba(148,176,220,.6);
  animation:pulseBlue 1.3s infinite;
}
@keyframes pulse{
  0%{box-shadow:0 0 0 0 rgba(52,199,89,.55)}
  70%{box-shadow:0 0 0 7px rgba(52,199,89,0)}
  100%{box-shadow:0 0 0 0 rgba(52,199,89,0)}
}
@keyframes pulseBlue{
  0%{box-shadow:0 0 0 0 rgba(148,176,220,.6)}
  70%{box-shadow:0 0 0 8px rgba(148,176,220,0)}
  100%{box-shadow:0 0 0 0 rgba(148,176,220,0)}
}

/* iPhone Dynamic Island */
.dynamic-island{
  display:inline-flex;align-items:center;justify-content:center;gap:10px;
  padding:7px 18px;
  border-radius:999px;
  background:linear-gradient(180deg,rgba(22,28,42,.92) 0%,rgba(10,13,22,.96) 100%);
  color:#f8fafc;
  border:1px solid rgba(255,255,255,.22);
  box-shadow:0 10px 26px rgba(15,23,42,.22),inset 0 1px 0 rgba(255,255,255,.2);
  font-size:12.5px;font-weight:600;letter-spacing:.005em;
  cursor:pointer;
  transition:transform .2s cubic-bezier(.22,1,.36,1),padding .2s,box-shadow .2s;
  max-width:520px;min-width:0;overflow:hidden;
}
html[data-theme="dark"] .dynamic-island{
  background:linear-gradient(180deg,rgba(16,22,38,.94) 0%,rgba(5,8,16,.98) 100%);
  border-color:rgba(255,255,255,.18);
  box-shadow:0 12px 30px rgba(0,0,0,.55),inset 0 1px 0 rgba(255,255,255,.16);
}
.dynamic-island:hover{
  transform:scale(1.03);
  padding:7px 22px;
  box-shadow:0 14px 32px rgba(15,23,42,.28),inset 0 1px 0 rgba(255,255,255,.28);
}
.di-dot{width:8px;height:8px;border-radius:50%;flex:none}
.di-dot.ok{background:#34c759;box-shadow:0 0 10px #34c759}
.di-dot.warn{background:#ff9f0a;box-shadow:0 0 10px #ff9f0a}
.di-dot.bad{background:#ff453a;box-shadow:0 0 10px #ff453a}
.di-dot.blue{background:#cbd5e1;box-shadow:0 0 10px rgba(203,213,225,.75)}
.di-main{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.di-tag{
  padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;
  background:rgba(255,255,255,.14);color:#e2e8f0;white-space:nowrap;flex:none;
}
.di-tag.ok{background:rgba(52,199,89,.24);color:#86efac}
.di-tag.warn{background:rgba(255,159,10,.24);color:#fcd34d}
.di-tag.bad{background:rgba(255,69,58,.26);color:#fca5a5}
.di-tag.blue{background:rgba(226,232,240,.16);color:#e2e8f0}
.di-sep{opacity:.35;flex:none}
.di-sub{font-size:11.5px;color:rgba(226,232,240,.74);white-space:nowrap;flex:none}

.tb-theme-btn{
  width:32px;height:32px;border-radius:50%;
  display:grid;place-items:center;cursor:pointer;
  background:var(--glass-subtle);
  border:1px solid var(--glass-border);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  color:var(--fg);transition:transform .14s,background .14s;
  padding:0;
}
.tb-theme-btn:hover{background:var(--glass-hover);transform:scale(1.06)}
.tb-theme-btn svg{width:15px;height:15px}

/* Układ główny */
.workspace{display:flex;flex:1;min-height:0}

/* Szklany pasek boczny */
aside{
  width:254px;
  padding:20px 14px 18px;
  background:var(--glass-sidebar);
  border-right:1px solid var(--glass-border-soft);
  flex:none;
  display:flex;
  flex-direction:column;
}
.brand{
  padding:4px 10px 18px;
  margin-bottom:10px;
  border-bottom:1px solid var(--glass-border-soft);
  cursor:pointer;
}
.brand-row{
  display:flex;align-items:center;gap:10px;
  font-weight:750;font-size:18px;letter-spacing:-.025em;color:var(--fg);
}
.brand-badge{
  width:32px;height:32px;border-radius:10px;
  background:linear-gradient(145deg,#3d4c68 0%,#1c2538 100%);
  color:#f8fafc;display:grid;place-items:center;flex:none;
  border:1px solid rgba(255,255,255,.22);
  box-shadow:0 6px 16px rgba(15,23,42,.22),inset 0 1px 0 rgba(255,255,255,.28);
}
html[data-theme="dark"] .brand-badge{
  background:linear-gradient(145deg,rgba(232,240,255,.24) 0%,rgba(164,182,214,.12) 100%);
  border-color:rgba(255,255,255,.26);
  box-shadow:0 6px 16px rgba(0,0,0,.32),inset 0 1px 0 rgba(255,255,255,.34);
}
.brand-badge svg{width:18px;height:18px}
.brand-full{margin-top:8px;font-size:11px;line-height:1.4;color:var(--muted);font-weight:450}

nav{display:flex;flex-direction:column;gap:5px}
nav a{
  display:flex;align-items:center;gap:11px;
  padding:11px 13px;border-radius:14px;
  color:var(--muted-strong);text-decoration:none;
  font-weight:550;font-size:14px;cursor:pointer;
  transition:background .16s,color .16s,box-shadow .16s,transform .12s;
  user-select:none;border:1px solid transparent;
}
nav a svg{width:18px;height:18px;color:var(--muted);flex:none;transition:color .16s}
nav a:hover{
  background:var(--glass-subtle);
  border-color:var(--glass-border-soft);
  color:var(--fg);
}
nav a.on{
  background:var(--glass-card);
  border-color:var(--glass-border);
  color:var(--fg);font-weight:650;
  box-shadow:0 8px 20px rgba(15,23,42,.08),inset 0 1px 0 var(--glass-highlight);
}
nav a.on svg{color:var(--blue)}
.nav-count{
  margin-left:auto;font-size:11.5px;font-weight:700;
  padding:2px 8px;border-radius:999px;
  background:var(--red-bg);color:var(--red-text);border:1px solid var(--red-line);
}
.nav-count.zero{background:var(--green-bg);color:var(--green-text);border-color:var(--green-line)}

main{flex:1;min-width:0;display:flex;flex-direction:column}

/* Nagłówek główny widoku */
header{
  padding:22px 30px 14px;
  display:flex;align-items:center;justify-content:space-between;
  gap:16px;flex-wrap:wrap;
}
.head-left{min-width:0}
header h1{font-size:21px;font-weight:750;letter-spacing:-.025em;margin:0;color:var(--fg)}
.sub{color:var(--muted-strong);font-size:12.5px;margin-top:3px;opacity:.88}
.head-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}

/* Przyciski Liquid Glass */
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:8px;
  background:linear-gradient(180deg,rgba(44,54,74,.92) 0%,rgba(22,30,46,.96) 100%);
  color:#f8fafc;border:1px solid rgba(255,255,255,.22);
  border-radius:999px;padding:10px 19px;
  font:inherit;font-weight:650;font-size:13.5px;cursor:pointer;
  box-shadow:0 8px 22px rgba(15,23,42,.18),inset 0 1px 0 rgba(255,255,255,.28);
  transition:transform .12s,box-shadow .15s,filter .15s,background .15s;
  white-space:nowrap;text-decoration:none;
}
.btn svg{width:15px;height:15px;flex:none}
.btn:hover{filter:brightness(1.09);transform:translateY(-1px);box-shadow:0 11px 26px rgba(15,23,42,.24),inset 0 1px 0 rgba(255,255,255,.34)}
.btn:active{transform:scale(.98)}
.btn:disabled{opacity:.55;cursor:default;transform:none}
html[data-theme="dark"] .btn:not(.warn):not(.danger):not(.ghost):not(.del){
  background:linear-gradient(180deg,rgba(232,240,255,.21) 0%,rgba(192,208,236,.12) 100%);
  backdrop-filter:blur(18px);-webkit-backdrop-filter:blur(18px);
  color:#f8fafc;border:1px solid rgba(255,255,255,.26);
  box-shadow:0 8px 24px rgba(0,0,0,.32),inset 0 1px 0 rgba(255,255,255,.34);
}
html[data-theme="dark"] .btn:not(.warn):not(.danger):not(.ghost):not(.del):hover{
  background:linear-gradient(180deg,rgba(240,246,255,.29) 0%,rgba(204,218,244,.18) 100%);
  filter:none;
  box-shadow:0 12px 28px rgba(0,0,0,.38),inset 0 1px 0 rgba(255,255,255,.42);
}
.btn.warn{
  background:linear-gradient(180deg,#ff9f1a 0%,#e06800 100%);
  box-shadow:0 8px 22px rgba(238,131,34,.32),inset 0 1px 0 rgba(255,255,255,.38);
}
.btn.danger{
  background:linear-gradient(180deg,#ff5247 0%,#d9221d 100%);
  box-shadow:0 8px 22px rgba(224,45,48,.34),inset 0 1px 0 rgba(255,255,255,.38);
}
.btn.ghost{
  background:var(--glass-card);
  backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px);
  color:var(--fg);border:1px solid var(--glass-border);
  box-shadow:0 4px 14px rgba(15,23,42,.06),inset 0 1px 0 var(--glass-highlight);
  font-weight:550;
}
.btn.ghost:hover{background:var(--glass-hover);box-shadow:0 8px 18px rgba(15,23,42,.09),inset 0 1px 0 var(--glass-highlight)}
.btn.sm{padding:6px 14px;font-size:12.5px}
.btn.del{
  background:var(--red-bg);color:var(--red-text);
  border:1px solid var(--red-line);border-radius:999px;
  padding:5px 13px;font-size:12px;font-weight:650;box-shadow:none;
}
.btn.del:hover{filter:brightness(.96);transform:translateY(-1px)}
.btn-wrap{
  white-space:normal;text-align:center;line-height:1.4;
  padding:13px 22px;border-radius:15px;width:100%;max-width:100%;overflow-wrap:break-word;
}

/* Szklany dymek powiadomień (Liquid Glass Toast) */
.msg{
  position:fixed;right:24px;bottom:24px;z-index:9999;
  max-width:min(420px,calc(100vw - 32px));
  padding:13px 15px 13px 14px;border-radius:18px;
  font-size:13px;line-height:1.45;font-weight:500;
  display:flex;align-items:center;gap:11px;
  background:rgba(255,255,255,.82);color:var(--fg);
  border:1px solid rgba(255,255,255,.88);
  backdrop-filter:blur(28px) saturate(195%);
  -webkit-backdrop-filter:blur(28px) saturate(195%);
  box-shadow:0 18px 44px rgba(15,23,42,.18),0 4px 12px rgba(15,23,42,.08),inset 0 1px 0 rgba(255,255,255,.95);
  opacity:0;transform:translateY(16px) scale(.96);
  pointer-events:none;visibility:hidden;
  transition:opacity .26s ease,transform .3s cubic-bezier(.22,1,.36,1),visibility .26s;
}
html[data-theme="dark"] .msg{
  background:rgba(24,33,54,.84);color:#f1f5f9;
  border-color:rgba(255,255,255,.20);
  box-shadow:0 22px 52px rgba(0,0,0,.55),0 4px 14px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.22);
}
.msg.show{opacity:1;transform:translateY(0) scale(1);pointer-events:auto;visibility:visible}
.msg.ok{border-color:var(--green-line)}
.msg.err{border-color:var(--red-line)}
.msg.info{border-color:var(--glass-border)}
.msg-ico{
  width:26px;height:26px;border-radius:50%;
  display:grid;place-items:center;flex:none;font-size:13px;font-weight:800;
}
.msg.ok .msg-ico{background:var(--green-bg);color:var(--green-text);border:1px solid var(--green-line)}
.msg.err .msg-ico{background:var(--red-bg);color:var(--red-text);border:1px solid var(--red-line)}
.msg-body{flex:1;min-width:0;overflow-wrap:break-word}
.msg.info .msg-body{display:flex;align-items:center;gap:10px}
.msg-close{
  background:transparent;border:0;color:var(--muted);cursor:pointer;
  width:24px;height:24px;border-radius:50%;display:grid;place-items:center;flex:none;
  font-size:16px;line-height:1;padding:0;transition:background .14s,color .14s;
}
.msg-close:hover{background:var(--glass-subtle);color:var(--fg)}
.spin{
  display:inline-block;width:16px;height:16px;
  border:2px solid var(--blue-line);border-top-color:var(--blue);
  border-radius:50%;animation:spin 1s linear infinite;flex:none;
}
@keyframes spin{to{transform:rotate(360deg)}}

/* Główna przestrzeń treści */
section#view{padding:8px 30px 32px;flex:1;min-width:0}

/* Wspólna szklana powierzchnia (Glass Card) */
.glass{
  background:var(--glass-card);
  backdrop-filter:blur(24px) saturate(180%);
  -webkit-backdrop-filter:blur(24px) saturate(180%);
  border:1px solid var(--glass-border);
  border-radius:20px;
  box-shadow:var(--glass-shadow);
  min-width:0;
}

/* ======================================================
   ZAKŁADKA 1: PULPIT — CENTRUM KONDYCJI & PRACA AGENTÓW
   ====================================================== */
.hero-glass{
  padding:24px 26px;
  display:grid;
  grid-template-columns:auto minmax(0,1fr) auto;
  gap:24px;
  align-items:center;
}
.score-ring{
  width:104px;height:104px;border-radius:50%;
  display:grid;place-items:center;position:relative;flex:none;
  box-shadow:0 12px 30px rgba(15,23,42,.12);
}
.score-ring::after{
  content:"";position:absolute;inset:10px;border-radius:50%;
  background:var(--ring-center);
  backdrop-filter:blur(12px);
  box-shadow:inset 0 1px 2px rgba(255,255,255,.4);
}
.score-inner{position:relative;z-index:1;text-align:center;line-height:1}
.score-grade{font-size:28px;font-weight:800;letter-spacing:-.03em;color:var(--fg)}
.score-pts{font-size:11px;font-weight:650;color:var(--muted);margin-top:3px}

.hero-body{min-width:0}
.hero-kicker{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 11px;border-radius:999px;
  background:var(--glass-subtle);border:1px solid var(--glass-border-soft);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  font-size:11px;font-weight:650;letter-spacing:.04em;text-transform:uppercase;
  color:var(--muted-strong);margin-bottom:8px;max-width:100%;overflow-wrap:anywhere;
}
.hero-title{margin:0;font-size:21px;font-weight:750;letter-spacing:-.02em;line-height:1.25;overflow-wrap:break-word}
.hero-desc{margin:6px 0 0;font-size:13.5px;color:var(--muted-strong);line-height:1.5;max-width:560px;overflow-wrap:break-word}
.hero-chips{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.hchip{
  display:inline-flex;align-items:center;gap:6px;
  padding:5px 12px;border-radius:999px;font-size:12px;font-weight:650;
  background:var(--glass-subtle);border:1px solid var(--glass-border);
  color:var(--fg);
}
.hchip.good{background:var(--green-bg);color:var(--green-text);border-color:var(--green-line)}
.hchip.warn{background:var(--orange-bg);color:var(--orange-text);border-color:var(--orange-line)}
.hchip.bad{background:var(--red-bg);color:var(--red-text);border-color:var(--red-line)}
.hero-cta{display:flex;flex-direction:column;gap:8px;align-items:flex-end}

/* 4 Karty Architektury Wieloagentowej */
.section-label{
  margin:22px 0 11px;
  display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:6px 12px;
}
.section-label h2{margin:0;font-size:15px;font-weight:700;letter-spacing:-.01em}
.section-label span{font-size:12.5px;color:var(--muted)}

.agents-grid{
  display:grid;
  grid-template-columns:repeat(4,minmax(0,1fr));
  gap:14px;
}
.agent-card{
  padding:18px;
  display:flex;flex-direction:column;gap:8px;
  transition:transform .16s,box-shadow .16s;overflow:hidden;
}
.agent-card.clickable{cursor:pointer}
.agent-card.clickable:hover{transform:translateY(-2px)}
.agent-top{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px 8px}
.agent-ico{
  width:38px;height:38px;border-radius:12px;
  display:grid;place-items:center;flex:none;
  background:var(--blue-soft);color:var(--blue);
  border:1px solid var(--blue-line);
}
.agent-ico.green{background:var(--green-bg);color:var(--green-text);border-color:var(--green-line)}
.agent-ico.orange{background:var(--orange-bg);color:var(--orange-text);border-color:var(--orange-line)}
.agent-ico.red{background:var(--red-bg);color:var(--red-text);border-color:var(--red-line)}
.agent-ico svg{width:19px;height:19px}
.agent-pill{
  font-size:10.5px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;
  padding:3px 8px;border-radius:999px;white-space:nowrap;max-width:100%;
  background:var(--green-bg);color:var(--green-text);
}
.agent-name{font-size:13px;font-weight:700;color:var(--fg);margin-top:2px;overflow-wrap:break-word}
.agent-val{font-size:26px;font-weight:800;letter-spacing:-.03em;line-height:1.1;color:var(--fg)}
.agent-sub{font-size:12px;color:var(--muted-strong);line-height:1.4;overflow-wrap:break-word}

/* Dolny rząd Pulpitu: 4 Filary Ochrony + Trend historii */
.dash-split{
  display:grid;
  grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);
  gap:16px;
  margin-top:18px;
}
.glass-panel{padding:20px 22px;display:flex;flex-direction:column;overflow:hidden}
.panel-head{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:4px 10px;margin-bottom:14px}
.panel-head h3{margin:0;font-size:15.5px;font-weight:700;letter-spacing:-.01em}
.panel-head small{font-size:12px;color:var(--muted)}

.pillars-grid{
  display:grid;
  grid-template-columns:repeat(2,minmax(0,1fr));
  gap:10px;
}
.pillar-tile{
  padding:14px 15px;border-radius:16px;
  background:var(--glass-subtle);
  border:1px solid var(--glass-border);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  cursor:pointer;
  transition:transform .14s,background .14s,border-color .14s;
  display:flex;flex-direction:column;gap:8px;min-width:0;overflow:hidden;
}
.pillar-tile:hover{transform:translateY(-2px);background:var(--glass-hover);border-color:var(--blue)}
.pillar-top{display:flex;align-items:center;justify-content:space-between;gap:8px;min-width:0}
.pillar-name{font-size:13.5px;font-weight:700;color:var(--fg);line-height:1.3;overflow-wrap:break-word}
.pillar-desc{font-size:12px;color:var(--muted-strong);line-height:1.35;overflow-wrap:break-word}
.pillar-dot{width:9px;height:9px;border-radius:50%;flex:none}
.pillar-dot.ok{background:var(--green);box-shadow:0 0 10px var(--green)}
.pillar-dot.warn{background:var(--orange);box-shadow:0 0 10px var(--orange)}
.pillar-dot.bad{background:var(--red);box-shadow:0 0 10px var(--red)}

/* Wykres słupkowy historii w szkle */
.chart-wrap{
  flex:1;display:flex;flex-direction:column;justify-content:flex-end;
  min-height:175px;padding-top:10px;
}
.bars{display:flex;gap:12px;align-items:flex-end;padding:6px 4px 2px}
.bar-col{
  flex:1;display:flex;flex-direction:column;align-items:center;gap:6px;
  justify-content:flex-end;cursor:pointer;min-width:0;
}
.bar-track{
  width:100%;height:112px;display:flex;align-items:flex-end;justify-content:center;
}
.bar-stick{
  width:100%;max-width:44px;border-radius:10px 10px 6px 6px;
  background:var(--bar);
  border:1px solid var(--glass-border);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  transition:transform .14s,filter .14s;min-height:14px;
  position:relative;
}
.bar-col:hover .bar-stick{transform:translateY(-3px);filter:brightness(1.08)}
.bar-col.active .bar-stick{
  background:linear-gradient(180deg,#ff6b63 0%,#e02d30 100%);
  box-shadow:0 8px 18px rgba(224,45,48,.3),inset 0 1px 0 rgba(255,255,255,.45);
}
.bar-col.active.clean .bar-stick{
  background:linear-gradient(180deg,#4ade80 0%,#1fa049 100%);
  box-shadow:0 8px 18px rgba(31,160,73,.3),inset 0 1px 0 rgba(255,255,255,.45);
}
.bar-num{font-size:12px;font-weight:700;color:var(--fg);line-height:1.2;flex:none}
.bar-lbl{
  font-size:11.5px;font-weight:500;line-height:1.3;color:var(--muted-strong);
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:100%;flex:none;
}

/* ======================================================
   ZAKŁADKA 2: ZAGROŻENIA — INTERAKTYWNY PLAN NAPRAWCZY
   ====================================================== */
.progress-glass{
  padding:18px 22px;margin-bottom:16px;
  display:flex;align-items:center;justify-content:space-between;gap:14px 20px;flex-wrap:wrap;
}
.prog-main{flex:1 1 260px;min-width:0}
.prog-head{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:4px 12px;margin-bottom:8px}
.prog-head b{font-size:14.5px;color:var(--fg);overflow-wrap:anywhere}
.prog-head span{font-size:12.5px;font-weight:700;color:var(--green-text);white-space:nowrap}
.prog-track{
  height:10px;border-radius:999px;
  background:var(--glass-subtle);
  border:1px solid var(--glass-border-soft);
  overflow:hidden;
}
.prog-fill{
  height:100%;border-radius:999px;
  background:linear-gradient(90deg,#34c759 0%,#6ee7b7 100%);
  transition:width .25s ease;
}

.toolbar{
  display:flex;align-items:center;justify-content:space-between;
  gap:12px;flex-wrap:wrap;margin-bottom:14px;
}
.filter-pills{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.fpill{
  border:1px solid var(--glass-border);
  background:var(--glass-subtle);
  backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px);
  color:var(--muted-strong);border-radius:999px;
  padding:6px 13px;font:inherit;font-size:12.5px;font-weight:550;cursor:pointer;
  transition:all .14s;
}
.fpill:hover{background:var(--glass-hover);color:var(--fg)}
.fpill.on{
  background:var(--fg);color:var(--ring-center);border-color:var(--fg);font-weight:650;
}
html[data-theme="dark"] .fpill.on{background:rgba(241,245,249,.92);color:#0f172a;border-color:rgba(255,255,255,.88)}
.fpill.cat-active{background:var(--blue-soft);color:var(--fg);border-color:var(--blue-line);font-weight:650}

.toolbar-right{display:flex;align-items:center;gap:10px;flex-wrap:wrap;max-width:100%}
.search-box{
  padding:8px 14px;border:1px solid var(--glass-border);border-radius:999px;
  background:var(--glass-subtle);backdrop-filter:blur(14px);
  color:var(--fg);font:inherit;font-size:13px;outline:none;min-width:0;width:220px;max-width:100%;flex:1 1 180px;
}
.search-box:focus{border-color:var(--blue);background:var(--glass-card-solid)}

/* Grupowanie wg podstrony */
.group-header{
  margin:18px 0 8px;
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px 10px;
  font-size:12.5px;font-weight:700;color:var(--muted-strong);
  padding:0 6px;
}
.group-header code{
  font-size:12.5px;color:var(--fg);background:var(--glass-subtle);
  padding:3px 10px;border-radius:999px;border:1px solid var(--glass-border);max-width:100%;
}

/* Szklana lista wierszy */
.list{
  background:var(--glass-card);
  backdrop-filter:blur(24px) saturate(180%);
  -webkit-backdrop-filter:blur(24px) saturate(180%);
  border:1px solid var(--glass-border);
  border-radius:20px;
  box-shadow:var(--glass-shadow);
  overflow:hidden;
}
.row{
  display:flex;gap:14px;align-items:center;
  padding:15px 18px;border-bottom:1px solid var(--glass-border-soft);
  cursor:pointer;transition:background .14s;
}
.row:last-child{border-bottom:0}
.row:hover{background:var(--glass-hover)}
.row.fixed{opacity:.64}
.row.fixed .t b{text-decoration:line-through;color:var(--muted-strong)}

.fix-check{
  width:24px;height:24px;border-radius:8px;
  border:1.8px solid var(--glass-border-soft);
  background:var(--glass-subtle);
  display:grid;place-items:center;cursor:pointer;flex:none;
  color:transparent;transition:all .15s;padding:0;
}
.fix-check:hover{border-color:var(--green)}
.fix-check.on{
  background:var(--green);border-color:var(--green);color:#fff;
  box-shadow:0 4px 12px rgba(52,199,89,.35);
}
.fix-check svg{width:14px;height:14px}

.row-ico{
  width:42px;height:42px;border-radius:13px;
  display:grid;place-items:center;flex:none;
  border:1px solid transparent;
}
.row-ico svg{width:19px;height:19px}
.row-ico.lg{width:50px;height:50px;border-radius:15px}
.row-ico.lg svg{width:23px;height:23px}
.row-ico.high{background:var(--red-bg);color:var(--red-text);border-color:var(--red-line)}
.row-ico.medium{background:var(--orange-bg);color:var(--orange-text);border-color:var(--orange-line)}
.row-ico.low{background:var(--yellow-bg);color:var(--yellow-text);border-color:var(--yellow-line)}
.row-ico.neutral{background:var(--glass-subtle);color:var(--muted-strong);border-color:var(--glass-border-soft)}

.row .t{flex:1;min-width:0}
.row .t b{
  display:block;font-size:14.5px;font-weight:650;line-height:1.35;color:var(--fg);
  margin-bottom:3px;overflow-wrap:break-word;
}
.row-sub,code,.mono{
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:12px;color:var(--muted);overflow-wrap:anywhere;
}
.row-sub{font-family:inherit;font-size:12.5px;line-height:1.4;display:block;overflow-wrap:break-word}
.row-sub code{font-size:12px;color:var(--muted-strong)}
.row-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;flex:none}
.badge{
  padding:5px 12px;border-radius:999px;font-size:12px;font-weight:650;
  white-space:nowrap;flex:none;border:1px solid transparent;
}
.badge.high{background:var(--red-bg);color:var(--red-text);border-color:var(--red-line)}
.badge.medium{background:var(--orange-bg);color:var(--orange-text);border-color:var(--orange-line)}
.badge.low{background:var(--yellow-bg);color:var(--yellow-text);border-color:var(--yellow-line)}
.badge.ok{background:var(--green-bg);color:var(--green-text);border-color:var(--green-line)}
.chev{color:var(--muted);font-size:18px;line-height:1;transition:transform .12s;flex:none}
.row:hover .chev{transform:translateX(3px);color:var(--fg)}

.empty{padding:44px 24px;text-align:center;color:var(--muted-strong);font-size:14px}
.guide-steps{
  display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;
  max-width:780px;margin:20px auto 0;text-align:left;
}
.guide-step{
  background:var(--glass-subtle);border:1px solid var(--glass-border);
  border-radius:16px;padding:16px;box-shadow:inset 0 1px 0 var(--glass-highlight);
}
.guide-step b{display:block;color:var(--fg);font-size:13.5px;margin:8px 0 4px}
.guide-step span{font-size:12.5px;color:var(--muted-strong)}

/* ======================================================
   KREATOR NOWY SKAN
   ====================================================== */
.scan-card{padding:24px 26px;max-width:940px}
.step-label{
  display:flex;align-items:center;gap:9px;
  font-size:13px;font-weight:700;color:var(--fg);margin:16px 0 8px;
}
.step-label:first-of-type{margin-top:0}
.step-num{
  width:22px;height:22px;border-radius:50%;
  background:var(--blue-soft);color:var(--fg);border:1px solid var(--blue-line);
  font-size:11.5px;font-weight:750;display:grid;place-items:center;flex:none;
}
.url-row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.url-row input[type=text]{
  flex:1;min-width:0;width:100%;padding:12px 16px;
  border:1px solid var(--glass-border);border-radius:14px;
  background:var(--glass-card-solid);font:inherit;font-size:14px;outline:none;color:var(--fg);
  box-shadow:inset 0 1px 2px rgba(15,23,42,.05);
}
.url-row input[type=text]:focus{border-color:var(--blue);box-shadow:0 0 0 3px var(--blue-soft)}

.mode-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;align-items:stretch}
.mode-card{
  display:flex;flex-direction:column;align-items:flex-start;justify-content:flex-start;
  width:100%;min-width:0;
  background:var(--glass-subtle);
  border:1.5px solid var(--glass-border);
  border-radius:16px;padding:15px 16px;cursor:pointer;
  transition:border-color .15s,background .15s,transform .12s,box-shadow .15s;
  text-align:left;overflow:hidden;
  box-shadow:inset 0 1px 0 var(--glass-highlight);
}
.mode-card:hover{background:var(--glass-hover);transform:translateY(-1px)}
.mode-card.on{
  border-color:var(--blue);background:var(--blue-soft);
  box-shadow:0 10px 24px rgba(15,23,42,.12),inset 0 1px 0 var(--glass-highlight);
}
.mode-card-top{display:flex;flex-direction:column;align-items:flex-start;gap:6px;width:100%;min-width:0;margin-bottom:8px}
.mode-card b{font-size:14px;font-weight:700;line-height:1.25;color:var(--fg);overflow-wrap:break-word}
.mode-tag{
  display:inline-block;font-size:11px;font-weight:650;line-height:1.3;
  padding:3px 9px;border-radius:999px;max-width:100%;white-space:normal;overflow-wrap:break-word;
}
.mode-tag.safe{background:var(--green-bg);color:var(--green-text)}
.mode-tag.med{background:var(--orange-bg);color:var(--orange-text)}
.mode-tag.hard{background:var(--red-bg);color:var(--red-text)}
.mode-card p{margin:0;font-size:12.5px;line-height:1.45;color:var(--muted-strong);overflow-wrap:break-word}

.attack-preview{
  margin-top:12px;padding:13px 16px;border-radius:14px;
  font-size:12.5px;line-height:1.5;display:flex;gap:11px;align-items:flex-start;
  backdrop-filter:blur(12px);
}
.attack-preview.safe{background:var(--green-bg);border:1px solid var(--green-line);color:var(--green-text)}
.attack-preview.med{background:var(--orange-bg);border:1px solid var(--orange-line);color:var(--orange-text)}
.attack-preview.hard{background:var(--red-bg);border:1px solid var(--red-line);color:var(--red-text)}
.attack-preview svg{width:18px;height:18px;flex:none;margin-top:1px}
.attack-preview > div{min-width:0;overflow-wrap:break-word}
.attack-preview b{display:block;font-size:13px;margin-bottom:2px}

.opts{display:none;width:100%;font-size:12.5px;color:var(--muted-strong);margin-top:10px}
.opts.show{display:block}
.consent-box{
  margin-top:8px;padding:13px 15px;background:var(--glass-subtle);
  border:1px solid var(--glass-border);border-radius:14px;
}
.check-line{display:flex;gap:10px;align-items:flex-start;cursor:pointer;font-size:13px;line-height:1.45;color:var(--fg)}
.check-line > span{min-width:0;overflow-wrap:break-word}
.check-line input[type=checkbox]{accent-color:var(--blue);width:16px;height:16px;margin-top:2px;flex:none}
.check-detail{color:var(--muted-strong);font-size:12.5px}
.submit-bar{margin-top:14px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}

/* ======================================================
   SZCZEGÓŁY ZAGROŻENIA (Z CZARNYM MIEJSCEM NA ANIMACJĘ)
   ====================================================== */
.crumb{
  color:var(--muted-strong);font-size:13px;margin:2px 0 18px;
  display:flex;align-items:center;gap:7px;flex-wrap:wrap;
}
.crumb button{background:none;border:0;color:var(--muted-strong);cursor:pointer;font:inherit;padding:0}
.crumb button:hover{color:var(--fg);text-decoration:underline}
.active-tag{
  display:inline-block;margin-left:6px;padding:1px 8px;border-radius:999px;
  font-size:11px;font-weight:650;color:var(--muted-strong);
  background:var(--glass-subtle);border:1px solid var(--glass-border);
  vertical-align:middle;
}
.crumb b{color:var(--fg);font-weight:650}

.detail-head{display:flex;align-items:center;gap:16px;margin-bottom:22px;flex-wrap:wrap}
.detail-head-text{flex:1;min-width:200px}
.detail-head-text h2{
  margin:0;font-size:21px;font-weight:750;letter-spacing:-.02em;color:var(--fg);
  line-height:1.28;overflow-wrap:break-word;
}
.detail-head-text .detail-sub{display:block;margin-top:4px;font-size:13px;color:var(--muted-strong);overflow-wrap:break-word}

.detail-grid{
  display:grid;grid-template-columns:minmax(0,1.52fr) minmax(290px,1fr);gap:20px;align-items:stretch;
}

/* Czarny ekran — miejsce zarezerwowane na przyszłą animację */
.anim-placeholder{
  position:relative;border-radius:20px;min-height:290px;
  background:radial-gradient(ellipse at 50% 42%,#17243b 0%,#0b101b 65%,#06090f 100%);
  border:1px solid rgba(255,255,255,.16);
  box-shadow:0 18px 42px rgba(0,0,0,.28),inset 0 1px 0 rgba(255,255,255,.18);
  overflow:hidden;display:flex;flex-direction:column;justify-content:space-between;
  padding:20px 22px;user-select:none;
}
.anim-caption-top{font-size:11px;font-weight:650;letter-spacing:.09em;text-transform:uppercase;color:rgba(255,255,255,.76)}
.anim-center{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:12px;flex:1}
.anim-play{
  width:64px;height:64px;border-radius:50%;
  background:rgba(255,255,255,.16);border:1.5px solid rgba(255,255,255,.32);
  color:#fff;display:grid;place-items:center;cursor:pointer;
  transition:transform .16s,background .16s;
  backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px);
  box-shadow:0 8px 24px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.4);
}
.anim-play:hover{transform:scale(1.07);background:rgba(255,255,255,.25)}
.anim-play svg{width:22px;height:22px;margin-left:3px}
.anim-note{
  font-size:12.5px;color:rgba(255,255,255,.72);text-align:center;
  max-width:340px;opacity:0;transition:opacity .2s;line-height:1.45;
}
.anim-note.show{opacity:1}
.anim-time{
  align-self:flex-start;background:rgba(0,0,0,.52);border:1px solid rgba(255,255,255,.14);
  color:rgba(255,255,255,.88);font:500 11.5px ui-monospace,SFMono-Regular,Menlo,monospace;
  padding:3px 10px;border-radius:8px;backdrop-filter:blur(8px);
}

.det-card{padding:20px 22px;display:flex;flex-direction:column;overflow:hidden}
.det-card h4{margin:0 0 10px;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:700}
.kv{
  display:flex;justify-content:space-between;align-items:baseline;
  gap:12px;padding:10px 0;border-bottom:1px solid var(--glass-border-soft);font-size:13px;min-width:0;
}
.kv:last-of-type{border-bottom:0}
.kv-k{color:var(--muted-strong);flex:none;white-space:nowrap}
.kv-v{color:var(--fg);text-align:right;min-width:0;overflow-wrap:anywhere;word-break:break-word;font-weight:550}
.kv-v.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.kv-v.red{color:var(--red-text);font-weight:650}
.conf-block{margin-top:auto;padding-top:10px;border-top:1px solid var(--glass-border-soft)}
.conf-head{display:flex;justify-content:space-between;align-items:baseline;gap:8px;flex-wrap:wrap;font-size:13px;margin-bottom:8px}
.conf-head .kv-k{white-space:normal;flex:1 1 auto;min-width:0;overflow-wrap:break-word}
.conf-pct{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:700;color:var(--red-text);font-size:13px;flex:none}
.conf-track{height:7px;border-radius:999px;background:var(--glass-subtle);overflow:hidden}
.conf-fill{height:100%;border-radius:999px;background:linear-gradient(90deg,#ff9500 0%,#ff3b30 100%)}

.impacts{display:flex;flex-wrap:wrap;gap:10px;margin-top:18px}
.impact-pill{
  display:inline-flex;align-items:center;gap:8px;
  background:var(--red-bg);color:var(--red-text);border:1px solid var(--red-line);
  backdrop-filter:blur(12px);border-radius:12px;
  padding:9px 15px;font-size:13px;font-weight:600;
}
.impact-pill svg{width:15px;height:15px;flex:none;opacity:.92}

.fix-banner{
  margin-top:20px;background:var(--green-bg);border:1px solid var(--green-line);
  backdrop-filter:blur(22px);-webkit-backdrop-filter:blur(22px);
  border-radius:20px;padding:20px 24px;
  box-shadow:0 12px 30px rgba(31,160,73,.09),inset 0 1px 0 rgba(255,255,255,.45);
}
.fix-top{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.fix-left{display:flex;align-items:center;gap:14px}
.fix-ico{
  width:44px;height:44px;border-radius:13px;background:var(--glass-card-solid);color:var(--green-text);
  display:grid;place-items:center;border:1px solid var(--glass-border);flex:none;
}
.fix-ico svg{width:20px;height:20px}
.fix-kicker{font-size:11px;font-weight:750;letter-spacing:.07em;text-transform:uppercase;color:var(--green-text)}
.fix-title{font-size:16px;font-weight:750;color:var(--fg);margin-top:1px}
.fix-body{display:none;margin-top:16px;padding-top:16px;border-top:1px solid var(--green-line)}
.fix-body.open{display:block}
.fix-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.fix-box{
  background:var(--glass-card-solid);border:1px solid var(--glass-border);
  border-radius:15px;padding:16px 18px;min-width:0;overflow-wrap:break-word;
}
.fix-box h5{margin:0 0 7px;font-size:11.5px;letter-spacing:.06em;text-transform:uppercase;color:var(--green-text)}
.fix-box p{margin:0;font-size:13.5px;line-height:1.58;color:var(--fg);white-space:pre-wrap;overflow-wrap:break-word}
.fix-steps{margin:0;padding-left:18px;font-size:13.5px;line-height:1.62;color:var(--fg)}
.fix-steps li{margin-bottom:5px;overflow-wrap:break-word}
.fix-actions-row{margin-top:14px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.tech-details{
  margin-top:14px;background:var(--glass-subtle);border:1px solid var(--glass-border);
  border-radius:14px;padding:11px 15px;
}
.tech-details summary{cursor:pointer;font-size:12.5px;font-weight:650;color:var(--muted-strong);user-select:none}
.tech-meta{margin-top:10px;display:flex;gap:8px;flex-wrap:wrap}
.tech-chip{
  background:var(--glass-card-solid);border:1px solid var(--glass-border);border-radius:9px;
  padding:4px 10px;font:500 12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted-strong);
  max-width:100%;overflow-wrap:anywhere;
}
.evidence-pre{
  margin:10px 0 0;padding:12px 14px;background:rgba(10,14,24,.88);color:#e2e8f0;
  border-radius:12px;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;
  overflow-x:auto;white-space:pre-wrap;word-break:break-all;
}

/* ======================================================
   USTAWIENIA (LIQUID GLASS)
   ====================================================== */
.settings-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.set-card{padding:20px 22px;display:flex;flex-direction:column;overflow:hidden;min-width:0}
.set-card h3{margin:0 0 4px;font-size:15.5px;font-weight:750;overflow-wrap:break-word}
.set-card .sub{margin-bottom:14px;overflow-wrap:break-word}
.set-row{
  display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;
  gap:10px 14px;padding:11px 0;border-bottom:1px solid var(--glass-border-soft);font-size:13.5px;
  min-width:0;
}
.set-row:not(.col) > div:first-child{min-width:0;flex:1 1 150px;overflow-wrap:break-word}
.set-row:last-of-type{border-bottom:0}
.set-row-sub{display:block;font-size:12px;color:var(--muted);margin-top:2px;line-height:1.4;overflow-wrap:break-word}
.set-select{
  padding:7px 12px;border:1px solid var(--glass-border);border-radius:11px;
  background:var(--glass-card-solid);font:inherit;font-size:13px;color:var(--fg);
  max-width:100%;min-width:0;flex:0 1 auto;
}
.set-row.col{flex-direction:column;align-items:stretch;gap:10px}
.set-row.col > div{flex:none;width:100%;min-width:0}
.set-row-top{display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:8px 12px;width:100%}
.set-row-top > div{min-width:0;flex:1 1 180px;overflow-wrap:break-word}
.api-input-row{display:flex;gap:8px;align-items:center;width:100%;flex-wrap:wrap}
.set-input{
  flex:1 1 180px;min-width:0;width:100%;padding:8px 12px;
  border:1px solid var(--glass-border);border-radius:11px;
  background:var(--glass-card-solid);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:12.5px;color:var(--fg);outline:none;
}
.set-input:focus{border-color:var(--blue);box-shadow:0 0 0 3px var(--blue-soft)}
.set-actions{margin-top:auto;padding-top:14px;display:flex;gap:10px;flex-wrap:wrap}

/* Segmented control (iOS glass pill) */
.seg{
  display:inline-flex;flex-wrap:wrap;align-items:center;flex:0 1 auto;
  background:var(--glass-subtle);border:1px solid var(--glass-border);
  border-radius:12px;padding:3px;gap:2px;max-width:100%;
  box-shadow:inset 0 1px 2px rgba(15,23,42,.06);
}
.seg button{
  border:0;background:transparent;color:var(--muted-strong);
  padding:5px 11px;border-radius:9px;font-size:12.5px;font-weight:550;cursor:pointer;
  transition:background .15s,color .15s,box-shadow .15s;white-space:nowrap;flex:0 0 auto;
}
.seg button:hover{color:var(--fg)}
.seg button.on{
  background:var(--glass-card-solid);color:var(--fg);font-weight:650;
  box-shadow:0 3px 10px rgba(15,23,42,.12),inset 0 1px 0 var(--glass-highlight);
}

/* Przełącznik iOS */
.switch{position:relative;display:inline-block;width:46px;height:26px;flex:none;cursor:pointer}
.switch input{opacity:0;width:0;height:0;position:absolute}
.switch span{
  position:absolute;inset:0;border-radius:999px;
  background:rgba(148,163,184,.36);border:1px solid var(--glass-border-soft);
  transition:background .18s;
}
.switch span::after{
  content:"";position:absolute;top:2px;left:2px;width:20px;height:20px;
  border-radius:50%;background:#fff;box-shadow:0 2px 6px rgba(0,0,0,.22);
  transition:transform .18s cubic-bezier(.34,1.3,.64,1);
}
.switch input:checked + span{background:var(--green);border-color:transparent}
.switch input:checked + span::after{transform:translateX(20px)}

/* Responsywność */
@media(max-width:1220px){
  .agents-grid{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@media(max-width:1160px){
  .settings-grid,.dash-split,.mode-grid,.detail-grid{grid-template-columns:1fr}
  .hero-glass{grid-template-columns:auto minmax(0,1fr)}
  .hero-cta{grid-column:1 / -1;flex-direction:row;align-items:center}
}
@media(max-width:980px){
  .fix-grid,.guide-steps{grid-template-columns:1fr}
}
@media(max-width:820px){
  body{padding:0}
  .shell{border-radius:0;border:0;min-height:100vh}
  .titlebar{padding:0 14px;gap:10px}
  .tb-left{flex:0 0 auto}
  .tb-right{flex:0 0 auto}
  .workspace{flex-direction:column}
  aside{width:100%;border-right:0;border-bottom:1px solid var(--glass-border-soft);padding:12px 16px}
  .brand{padding:0 0 10px;margin-bottom:8px}
  .brand-full{display:none!important}
  nav{flex-direction:row;overflow-x:auto;gap:6px;padding-bottom:2px;scrollbar-width:none}
  nav::-webkit-scrollbar{display:none}
  nav a{white-space:nowrap;flex:none;padding:8px 12px;font-size:13px}
  header,section#view{padding-left:16px;padding-right:16px}
  .msg{left:16px;right:16px;bottom:16px;max-width:none}
  .hero-glass{grid-template-columns:1fr;text-align:center;padding:20px 18px}
  .score-ring{margin:0 auto}
  .hero-chips,.hero-cta{justify-content:center}
  .di-sep,.di-sub{display:none}
  .row{flex-wrap:wrap;gap:10px 12px}
  .row .t{min-width:180px}
  .row-actions{margin-left:auto}
}
@media(max-width:640px){
  .agents-grid,.pillars-grid{grid-template-columns:1fr}
  .tb-agent-pill{display:none}
  .dynamic-island{padding:6px 13px;font-size:12px;gap:7px}
  .scan-card,.glass-panel,.set-card,.det-card,.fix-banner{padding:16px}
  .toolbar-right{width:100%}
  .search-box{width:100%;flex:1 1 100%}
  .kv{flex-wrap:wrap;gap:4px 10px}
  .kv-k{white-space:normal}
  .kv-v{text-align:left}
  .detail-head-text{min-width:0;flex:1 1 100%}
}

/* Druk / Eksport PDF */
@media print{
  body{padding:0;background:#fff!important;color:#14171f!important}
  .shell,.glass,.list{box-shadow:none!important;background:#fff!important;backdrop-filter:none!important;border-color:#ddd!important}
  .titlebar,aside,.head-actions,.msg,.crumb,.anim-play,.fix-actions-row,.fix-check{display:none!important}
  .fix-body{display:block!important}
  header{padding:0 0 12px;border-bottom:1px solid #ddd}
  section#view{padding:16px 0 0}
}

/* ======================================================
   KOLORYSTYKA PANELU
   Układ i responsywność zostają z reguł powyżej, tu są tylko kolory,
   gradienty, cienie i zaokrąglenia.
   ====================================================== */
:root{
  --fg:#0f1422;
  --muted:#7c8597;
  --muted-strong:#4b5466;
  --surface:#ffffff;
  --surface-alt:#f7f8fb;
  --sunken:#f1f3f8;
  --line:#e7eaf0;
  --line-strong:#d8dde6;
  --glass-shell:#ffffff;
  --glass-card:#ffffff;
  --glass-card-solid:#ffffff;
  --glass-subtle:#f4f6fa;
  --glass-hover:#f8faff;
  --glass-border:#e7eaf0;
  --glass-border-soft:#e7eaf0;
  --glass-highlight:transparent;
  --glass-shadow:0 1px 2px rgba(16,24,40,.05);
  --shadow-md:0 12px 30px -12px rgba(16,24,40,.2),0 2px 6px rgba(16,24,40,.05);
  --shell-shadow:0 30px 80px -24px rgba(15,23,42,.28),0 2px 8px rgba(15,23,42,.06);
  --blue:#3366ff;
  --blue-hover:#2855e6;
  --violet:#6d4aff;
  --blue-soft:rgba(51,102,255,.10);
  --blue-line:rgba(51,102,255,.25);
  --red:#e5484d;--red-text:#c62a2f;--red-bg:#fdeced;--red-line:#f6c9cb;
  --orange:#f76b15;--orange-text:#c2410c;--orange-bg:#fff0e5;--orange-line:#fcd3b6;
  --yellow:#e5a50a;--yellow-text:#8f6400;--yellow-bg:#fdf4d8;--yellow-line:#f3df9e;
  --green:#17a34a;--green-text:#15803d;--green-bg:#e9f8ef;--green-line:#c9ecd6;
  --bar:#dfe7fb;
  --ring-center:#ffffff;
  --titlebar:#f9fafc;
  --side-bg:#0d1220;
  --side-fg:#c9d1e2;
  --side-muted:#7f8aa3;
  --side-line:rgba(255,255,255,.07);
  --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
html[data-theme="dark"]{
  --fg:#edf1f8;
  --muted:#8a94a9;
  --muted-strong:#b6bfd1;
  --surface:#0f1420;
  --surface-alt:#141a28;
  --sunken:#0b0f19;
  --line:#1e2535;
  --line-strong:#2a3346;
  --glass-shell:#0f1420;
  --glass-card:#0f1420;
  --glass-card-solid:#141a28;
  --glass-subtle:#141a28;
  --glass-hover:#151c2b;
  --glass-border:#1e2535;
  --glass-border-soft:#1e2535;
  --glass-shadow:0 1px 2px rgba(0,0,0,.3);
  --shadow-md:0 16px 34px -14px rgba(0,0,0,.75),0 2px 8px rgba(0,0,0,.35);
  --shell-shadow:0 30px 90px -20px rgba(0,0,0,.8),0 0 0 1px rgba(255,255,255,.02);
  --blue:#5b8cff;
  --blue-hover:#7aa2ff;
  --violet:#8b6cff;
  --blue-soft:rgba(91,140,255,.16);
  --blue-line:rgba(91,140,255,.32);
  --red:#ff6369;--red-text:#ff8a8f;--red-bg:rgba(229,72,77,.15);--red-line:rgba(229,72,77,.32);
  --orange:#ff8b3d;--orange-text:#ffa466;--orange-bg:rgba(247,107,21,.15);--orange-line:rgba(247,107,21,.32);
  --yellow:#f5c04a;--yellow-text:#f7cd6a;--yellow-bg:rgba(229,165,10,.15);--yellow-line:rgba(229,165,10,.3);
  --green:#3ad37a;--green-text:#5ee095;--green-bg:rgba(23,163,74,.15);--green-line:rgba(58,211,122,.3);
  --bar:#212c45;
  --ring-center:#0f1420;
  --titlebar:#0c111c;
  --side-bg:#080b14;
}

body{
  font-family:"Inter",-apple-system,BlinkMacSystemFont,"SF Pro Text","Segoe UI",Roboto,sans-serif;
  background:
    radial-gradient(1100px 560px at 8% -12%,rgba(51,102,255,.13),transparent 62%),
    radial-gradient(900px 520px at 108% 112%,rgba(109,74,255,.12),transparent 60%),
    #e9edf4;
  background-attachment:fixed;
}
html[data-theme="dark"] body{
  background:
    radial-gradient(1100px 560px at 8% -12%,rgba(51,102,255,.16),transparent 62%),
    radial-gradient(900px 520px at 108% 112%,rgba(109,74,255,.14),transparent 60%),
    #05070d;
  background-attachment:fixed;
}
:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
.agent-val,.score-grade,.bar-num,.prog-head span,.nav-count{font-variant-numeric:tabular-nums}

.shell,.glass,.list,.mode-card,.fpill,.search-box,.btn.ghost,.impact-pill,.fix-banner,.msg{
  backdrop-filter:none;-webkit-backdrop-filter:none;
}
.shell{border-radius:18px;border-color:var(--line-strong)}
.glass,.list{border-radius:16px;border-color:var(--line);box-shadow:var(--glass-shadow)}
.glass.clickable,.agent-card.clickable{transition:transform .15s,box-shadow .15s,border-color .15s}
.agent-card.clickable:hover{box-shadow:var(--shadow-md);border-color:var(--line-strong)}

/* Pasek okna */
.titlebar{background:var(--titlebar);border-bottom:1px solid var(--line)}
html[data-theme="dark"] .titlebar{background:var(--titlebar)}
.tb-agent-pill{background:var(--surface);border-color:var(--line);box-shadow:none}
.tb-theme-btn{border-radius:10px;background:var(--surface);border-color:var(--line);box-shadow:none}
.tb-theme-btn:hover{background:var(--surface-alt);transform:none;border-color:var(--line-strong)}
.dynamic-island{background:linear-gradient(180deg,#17203a,#0b1020);border-color:rgba(255,255,255,.12)}

/* Pasek boczny */
aside{
  background:
    radial-gradient(420px 260px at 0% 0%,rgba(51,102,255,.22),transparent 70%),
    linear-gradient(180deg,#111830 0%,var(--side-bg) 55%);
  border-right:0;color:var(--side-fg);
}
.brand{border-bottom-color:var(--side-line)}
.brand-row{color:#fff}
.brand-full{color:var(--side-muted)}
.brand-badge,html[data-theme="dark"] .brand-badge{
  width:34px;height:34px;border-radius:10px;border:0;
  background:linear-gradient(135deg,#3f7bff,#7a4dff);
  box-shadow:0 8px 22px -6px rgba(80,110,255,.75),inset 0 1px 0 rgba(255,255,255,.25);
}
nav a{position:relative;color:var(--side-fg);border:0;border-radius:10px}
nav a svg{color:var(--side-muted)}
nav a:hover{background:rgba(255,255,255,.05);color:#fff}
nav a:hover svg{color:#c3cdf0}
nav a.on,html[data-theme="dark"] nav a.on{background:rgba(255,255,255,.09);color:#fff;box-shadow:none;border:0}
nav a.on svg{color:#8fb0ff}
nav a.on::before{
  content:"";position:absolute;left:-14px;top:9px;bottom:9px;width:3px;border-radius:0 3px 3px 0;
  background:linear-gradient(180deg,#5b8cff,#8b6cff);box-shadow:0 0 12px rgba(91,140,255,.8);
}
.nav-count{background:rgba(255,99,105,.18);color:#ff9599;border:0}
.nav-count.zero{background:rgba(58,211,122,.15);color:#6ee6a0;border:0}

/* Przyciski */
.btn,html[data-theme="dark"] .btn:not(.warn):not(.danger):not(.ghost):not(.del){
  background:linear-gradient(135deg,var(--blue),var(--violet));
  color:#fff;border:0;border-radius:11px;
  box-shadow:0 8px 18px -8px rgba(51,102,255,.7),inset 0 1px 0 rgba(255,255,255,.2);
}
.btn:hover,html[data-theme="dark"] .btn:not(.warn):not(.danger):not(.ghost):not(.del):hover{
  background:linear-gradient(135deg,var(--blue),var(--violet));
  filter:brightness(1.07);box-shadow:0 12px 24px -10px rgba(51,102,255,.8),inset 0 1px 0 rgba(255,255,255,.2);
}
.btn.warn{background:linear-gradient(135deg,#f97316,#ea580c);box-shadow:0 8px 18px -8px rgba(234,88,12,.7)}
.btn.danger{background:linear-gradient(135deg,#ef4444,#be123c);box-shadow:0 8px 18px -8px rgba(225,29,72,.7)}
.btn.ghost{background:var(--surface);color:var(--fg);border:1px solid var(--line-strong);box-shadow:0 1px 2px rgba(16,24,40,.05)}
.btn.ghost:hover{background:var(--surface-alt);border-color:var(--muted);filter:none}
.btn.sm{border-radius:9px}
.btn.del{background:transparent;border:1px solid var(--red-line);border-radius:9px}
.btn.del:hover{background:var(--red-bg)}
.btn-wrap{border-radius:12px}

/* Pulpit */
.hero-glass{
  position:relative;overflow:hidden;
  background:radial-gradient(520px 260px at 100% 0%,rgba(109,74,255,.10),transparent 70%),
             radial-gradient(420px 240px at 0% 100%,rgba(51,102,255,.08),transparent 70%),var(--surface);
}
.score-ring{width:120px;height:120px;box-shadow:none}
.score-ring::after{inset:12px;background:var(--surface);backdrop-filter:none;box-shadow:inset 0 0 0 1px var(--line)}
.score-grade{font-size:34px}
.hero-kicker{background:var(--blue-soft);border-color:transparent;color:var(--blue);box-shadow:none}
.hero-title{font-size:24px;font-weight:800;letter-spacing:-.03em}
.hchip{background:var(--surface-alt);border-color:var(--line)}
.agent-card{border-radius:16px}
.agent-ico{border:0;background:var(--blue-soft);color:var(--blue)}
.agent-ico.green{background:var(--green-bg);color:var(--green-text)}
.agent-ico.orange{background:var(--orange-bg);color:var(--orange-text)}
.agent-ico.red{background:var(--red-bg);color:var(--red-text)}
.agent-val{font-size:30px}
.agent-pill{background:var(--sunken);color:var(--muted-strong)}
.pillar-tile{background:var(--surface-alt);border-color:var(--line);box-shadow:none;border-radius:13px}
.pillar-tile:hover{background:var(--surface);border-color:var(--blue-line)}
.bar-stick{background:var(--bar);border:0;box-shadow:none;border-radius:8px 8px 5px 5px}
.bar-col.active .bar-stick{background:linear-gradient(180deg,var(--blue),var(--violet));box-shadow:0 8px 18px -6px rgba(51,102,255,.6)}
.bar-col.active.clean .bar-stick{background:linear-gradient(180deg,#34d399,var(--green));box-shadow:0 8px 18px -6px rgba(23,163,74,.5)}

/* Lista napraw */
.prog-track{background:var(--sunken);border:0;height:9px}
.prog-fill{background:linear-gradient(90deg,#34d399,var(--green))}
.fpill{background:var(--surface);border-color:var(--line-strong);border-radius:999px}
.fpill:hover{background:var(--surface-alt)}
.fpill.on,html[data-theme="dark"] .fpill.on{background:var(--fg);color:var(--surface);border-color:var(--fg)}
html[data-theme="dark"] .fpill.on{background:var(--blue);border-color:var(--blue);color:#fff}
.search-box{background:var(--surface);border-color:var(--line-strong);border-radius:11px}
.search-box:focus{box-shadow:0 0 0 3px var(--blue-soft);background:var(--surface)}
.seg{background:var(--sunken);border-color:var(--line);box-shadow:none;border-radius:11px}
.seg button.on{background:var(--surface);box-shadow:0 1px 3px rgba(15,23,42,.12)}
html[data-theme="dark"] .seg button.on{background:#263044}
.group-header code{background:var(--surface);border-color:var(--line)}
.row{border-bottom-color:var(--line)}
.row:hover{background:var(--glass-hover)}
.row.tier-high{box-shadow:inset 3px 0 0 var(--red)}
.row.tier-medium{box-shadow:inset 3px 0 0 var(--orange)}
.row.tier-low{box-shadow:inset 3px 0 0 var(--yellow)}
.row.fixed{box-shadow:inset 3px 0 0 var(--green)}
.row-ico{border:0;border-radius:12px}
.badge{border:0;border-radius:8px}
.fix-check{border:1.5px solid var(--line-strong);background:var(--surface)}
.fix-check.on{box-shadow:0 4px 12px -4px var(--green)}

/* Nowy skan */
.step-num{background:linear-gradient(135deg,var(--blue),var(--violet));color:#fff;border-radius:7px}
.mode-card{background:var(--surface);border-color:var(--line-strong);box-shadow:none}
.mode-card:hover{background:var(--surface);border-color:var(--blue-line)}
.mode-card.on{background:var(--blue-soft);border-color:var(--blue);box-shadow:0 0 0 3px var(--blue-soft)}
.url-row input[type=text]{background:var(--surface);border-color:var(--line-strong);border-radius:12px}
.url-row input[type=text]:focus{box-shadow:0 0 0 4px var(--blue-soft)}
.consent-box{background:var(--surface);border-color:var(--line-strong);box-shadow:none}

/* Szczegóły */
.det-card{border-radius:16px}
.kv{border-bottom-color:var(--line)}
.impact-pill{border:0;border-radius:11px}
.fix-banner{
  background:linear-gradient(135deg,var(--green-bg),transparent 80%),var(--surface);
  border-color:var(--green-line);box-shadow:none;border-radius:16px;
}
.fix-ico{background:var(--green);color:#fff;border:0;box-shadow:0 10px 22px -10px var(--green)}
.fix-box,html[data-theme="dark"] .fix-box{background:var(--surface);border-color:var(--green-line)}
.tech-details,html[data-theme="dark"] .tech-details{background:var(--surface);border-color:var(--line)}
.tech-chip{background:var(--sunken);border-color:var(--line)}
.evidence-pre{background:#0d1220;color:#dbe3f4}

/* Ustawienia */
.set-card{border-radius:16px}
.set-row{border-bottom-color:var(--line)}
.set-select,.set-input{background:var(--surface);border-color:var(--line-strong);border-radius:10px}
.switch input:checked + span{background:linear-gradient(135deg,var(--blue),var(--violet))}

/* Powiadomienia */
.msg,html[data-theme="dark"] .msg{background:#111729;color:#eef2fb;border:1px solid rgba(255,255,255,.08);box-shadow:0 18px 40px -14px rgba(0,0,0,.55)}
.msg-close{color:#9aa6c0}
.msg-close:hover{background:rgba(255,255,255,.08);color:#fff}
.empty{color:var(--muted-strong)}
.guide-step{background:var(--surface-alt);border-color:var(--line)}

@media(max-width:820px){
  aside{border-bottom:0}
  nav a.on::before{display:none}
}

/* Schemat ataku (kategorie bez własnego laboratorium) */
.scene{
  position:relative;border-radius:18px;min-height:300px;overflow:hidden;color:#e7ecf7;
  background:
    radial-gradient(600px 300px at 50% -20%,rgba(91,140,255,.28),transparent 70%),
    linear-gradient(180deg,#0e1424,#080b14);
  border:1px solid #1b2438;padding:18px 22px 20px;display:flex;flex-direction:column;gap:16px;
}
.scene::after{
  content:"";position:absolute;inset:0;pointer-events:none;opacity:.35;
  background-image:linear-gradient(rgba(255,255,255,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.04) 1px,transparent 1px);
  background-size:26px 26px;mask-image:radial-gradient(ellipse at 50% 40%,#000 30%,transparent 75%);
}
.scene > *{position:relative;z-index:1}
.scene-head{display:flex;justify-content:space-between;align-items:center;gap:10px}
.scene-kicker{font-size:11px;font-weight:650;letter-spacing:.1em;text-transform:uppercase;color:rgba(231,236,247,.7)}
.scene-replay{
  display:inline-flex;align-items:center;gap:6px;border:1px solid rgba(255,255,255,.16);background:rgba(255,255,255,.06);
  color:#e7ecf7;border-radius:9px;padding:5px 11px;font-size:12px;font-weight:600;cursor:pointer;transition:background .15s;
}
.scene-replay:hover{background:rgba(255,255,255,.12)}
.scene-replay svg{width:13px;height:13px}
.scene-stage{display:grid;grid-template-columns:auto minmax(30px,1fr) auto minmax(30px,1fr) auto;align-items:start;padding:10px 4px 0}
.node-wrap{display:flex;flex-direction:column;align-items:center;gap:9px;width:96px;text-align:center}
.node-wrap span{font-size:12px;line-height:1.35;color:rgba(231,236,247,.75)}
.node{
  width:72px;height:72px;border-radius:22px;display:grid;place-items:center;
  background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.14);color:#e7ecf7;
  transition:all .3s;
}
.node svg{width:30px;height:30px}
.node.attacker{color:#ffb3b6;border-color:rgba(255,99,105,.35);background:rgba(255,99,105,.08)}
.node.impact{opacity:.35;filter:grayscale(1)}
.wire{position:relative;height:2px;margin-top:36px;background:linear-gradient(90deg,rgba(255,255,255,.08),rgba(255,255,255,.22),rgba(255,255,255,.08))}
.packet{position:absolute;top:-5px;left:0;width:12px;height:12px;border-radius:50%;opacity:0;background:#ff6369;box-shadow:0 0 14px #ff6369,0 0 4px #fff}
.wire.w2 .packet{background:#ffb02e;box-shadow:0 0 14px #ffb02e,0 0 4px #fff}
.scene-steps{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px;counter-reset:step}
.scene-steps li{
  counter-increment:step;display:flex;gap:10px;align-items:flex-start;font-size:13px;line-height:1.5;
  color:rgba(231,236,247,.9);opacity:.3;transition:opacity .3s;
}
.scene-steps li::before{
  content:counter(step);width:20px;height:20px;border-radius:7px;flex:none;display:grid;place-items:center;
  font-size:11px;font-weight:700;background:rgba(255,255,255,.1);margin-top:1px;
}
.scene-steps code{color:#ffd0d2;font-size:12px;background:rgba(255,255,255,.07);padding:1px 6px;border-radius:5px}
.scene.run .w1 .packet{animation:travel 1.1s cubic-bezier(.5,0,.5,1) .3s forwards}
.scene.run .node.site{animation:hit .7s ease 1.35s forwards}
.scene.run .w2 .packet{animation:travel 1s cubic-bezier(.5,0,.5,1) 2s forwards}
.scene.run .node.impact{animation:appear .6s ease 2.9s forwards}
.scene.run .scene-steps li:nth-child(1){animation:stepOn .4s .2s forwards}
.scene.run .scene-steps li:nth-child(2){animation:stepOn .4s 1.35s forwards}
.scene.run .scene-steps li:nth-child(3){animation:stepOn .4s 2.9s forwards}
@keyframes travel{0%{left:0;opacity:0}12%{opacity:1}88%{opacity:1}100%{left:calc(100% - 12px);opacity:0}}
@keyframes hit{
  40%{transform:scale(1.08);border-color:#ff6369;box-shadow:0 0 0 7px rgba(255,99,105,.2),0 0 34px rgba(255,99,105,.55)}
  100%{border-color:#ff6369;background:rgba(255,99,105,.14);color:#ffc2c4;box-shadow:0 0 0 4px rgba(255,99,105,.14),0 0 26px rgba(255,99,105,.3)}
}
@keyframes appear{to{opacity:1;filter:none;border-color:#ffb02e;background:rgba(255,176,46,.13);color:#ffd590;box-shadow:0 0 26px rgba(255,176,46,.28)}}
@keyframes stepOn{to{opacity:1}}

/* Pewność skanera, miejsca wykrycia, odrzucone alarmy */
.conf-val{font-weight:700;color:var(--fg);text-transform:capitalize}
.conf-meter{display:grid;grid-template-columns:repeat(4,1fr);gap:4px}
.conf-meter i{height:7px;border-radius:999px;background:var(--sunken)}
.conf-meter i.on{background:linear-gradient(90deg,var(--blue),var(--violet))}
.conf-note{font-size:11.5px;color:var(--muted);margin-top:7px}
.detail-grid:has(.lab){grid-template-columns:1fr}
.detail-grid:has(.lab) .det-card{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));column-gap:28px}
.detail-grid:has(.lab) .det-card h4{grid-column:1 / -1}
.detail-grid:has(.lab) .det-card .kv:nth-of-type(n+4){border-bottom:0}
.detail-grid:has(.lab) .det-card .conf-block{margin-top:0;padding-top:10px;border-top:0}
@media(max-width:900px){.detail-grid:has(.lab) .det-card{grid-template-columns:1fr}}
.filtered-intro{
  display:flex;gap:16px;align-items:center;padding:18px 20px;margin-bottom:16px;border-radius:16px;
  background:linear-gradient(135deg,var(--green-bg),transparent 75%),var(--surface);border:1px solid var(--green-line);
}
.filtered-intro b.big{font-size:34px;font-weight:800;color:var(--green);line-height:1}
.filtered-intro p{margin:0;color:var(--muted-strong);font-size:13.5px;line-height:1.55}
.group-head{
  display:flex;align-items:center;gap:8px;padding:10px 18px;background:var(--surface-alt);
  border-bottom:1px solid var(--line);font-size:12.5px;font-weight:650;color:var(--muted-strong);
}
.group-head b{color:var(--fg)}
.row.static{cursor:default}
.badge.noise{background:var(--sunken);color:var(--muted-strong)}
.badge.fp{background:color-mix(in srgb,var(--violet) 13%,transparent);color:var(--violet)}

/* Interaktywne laboratorium ataku */
.lab{
  position:relative;border-radius:20px;border:1px solid var(--line);overflow:hidden;
  background:
    radial-gradient(420px 220px at 100% 0%,rgba(109,74,255,.10),transparent 70%),
    radial-gradient(380px 220px at 0% 100%,rgba(51,102,255,.08),transparent 70%),var(--surface);
  padding:18px 20px 20px;display:flex;flex-direction:column;gap:14px;box-shadow:var(--glass-shadow);
}
.lab-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px 14px;flex-wrap:wrap}
.lab-kicker{display:inline-flex;align-items:center;gap:7px;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--blue)}
.lab-kicker::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--blue);box-shadow:0 0 0 3px var(--blue-soft)}
.lab-title{margin:5px 0 0;font-size:17px;font-weight:750;letter-spacing:-.02em;line-height:1.3}
.lab-reset{border:1px solid var(--line-strong);background:var(--surface);color:var(--muted-strong);border-radius:9px;padding:6px 11px;font:inherit;font-size:12px;font-weight:600;cursor:pointer}
.lab-reset{display:inline-flex;align-items:center;gap:6px}
.lab-reset svg{width:12px;height:12px}
.lab-go svg{width:15px;height:15px}
.lab-reset:hover{color:var(--fg);border-color:var(--muted)}
.lab-steps{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px}
.lab-step{
  display:flex;align-items:center;gap:8px;min-width:0;border:1px solid var(--line);background:var(--surface-alt);
  color:var(--muted-strong);border-radius:12px;padding:7px 9px;font:inherit;font-size:12px;font-weight:600;cursor:pointer;text-align:left;
  transition:border-color .15s,background .15s,color .15s;
}
.lab-step span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.lab-step i{width:22px;height:22px;border-radius:8px;flex:none;display:grid;place-items:center;font-style:normal;font-size:11px;font-weight:750;background:var(--sunken);color:var(--muted-strong)}
.lab-step i svg{width:13px;height:13px}
.lab-step:hover{border-color:var(--blue-line)}
.lab-step.now{border-color:var(--blue);background:var(--blue-soft);color:var(--blue)}
.lab-step.now i{background:linear-gradient(135deg,var(--blue),var(--violet));color:#fff}
.lab-step.done{color:var(--green-text)}
.lab-step.done i{background:var(--green);color:#fff}

.lab-browser{border:1px solid var(--line);border-radius:14px;background:var(--surface);overflow:hidden;box-shadow:0 12px 28px -18px rgba(16,24,40,.45)}
.lab-bar{display:flex;align-items:center;gap:9px;padding:8px 12px;background:var(--sunken);border-bottom:1px solid var(--line)}
.lab-dots{display:flex;gap:5px;flex:none}
.lab-dots i{width:9px;height:9px;border-radius:50%;background:var(--line-strong)}
.lab-url{flex:1;min-width:0;font:12px var(--mono);color:var(--muted);background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:4px 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.lab-url b{color:var(--fg);font-weight:600}
.lab-url b.bad{color:var(--red-text)}
.lab-search{display:flex;gap:8px;padding:14px 14px 10px}
.lab-input{
  flex:1;min-width:0;padding:11px 14px;border:1.5px solid var(--line-strong);border-radius:11px;
  font:13.5px var(--mono);background:var(--surface);color:var(--fg);outline:none;transition:border-color .15s,box-shadow .15s;
}
.lab-input:focus{border-color:var(--blue);box-shadow:0 0 0 4px var(--blue-soft)}
.lab-go.pulse{animation:goPulse 1.8s ease-in-out infinite}
@keyframes goPulse{0%,100%{box-shadow:0 8px 18px -8px rgba(51,102,255,.7),0 0 0 0 rgba(51,102,255,.45)}50%{box-shadow:0 8px 18px -8px rgba(51,102,255,.7),0 0 0 7px rgba(51,102,255,0)}}
.lab-presets{display:flex;gap:6px;flex-wrap:wrap;padding:0 14px 12px;align-items:center;font-size:12px;color:var(--muted)}
.lab-preset{border:1px dashed var(--line-strong);background:var(--surface-alt);border-radius:8px;padding:4px 9px;font:12px var(--mono);cursor:pointer;color:var(--fg);max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lab-preset:hover{border-color:var(--blue);color:var(--blue)}
.lab-results{padding:0 14px 14px;min-height:118px}
.lab-wait{display:flex;align-items:center;justify-content:center;gap:9px;min-height:104px;border:1px dashed var(--line-strong);border-radius:12px;color:var(--muted);font-size:13px;text-align:center;padding:12px}
.lab-wait svg{width:18px;height:18px;flex:none}
.lab-loading{display:flex;flex-direction:column;gap:6px}
.lab-loading i{height:36px;border-radius:10px;background:linear-gradient(90deg,var(--sunken),var(--surface-alt),var(--sunken));background-size:200% 100%;animation:shimmer 1s linear infinite}
@keyframes shimmer{to{background-position:-200% 0}}
.lab-product{
  display:flex;justify-content:space-between;align-items:center;gap:10px;padding:9px 12px;margin-top:6px;
  border:1px solid var(--line);border-radius:10px;background:var(--surface-alt);font-size:13px;animation:labPop .35s cubic-bezier(.2,.8,.2,1) both;
}
.lab-product:first-child{margin-top:0}
.lab-product b{font-weight:650}
.lab-product span{color:var(--muted-strong);font-variant-numeric:tabular-nums}
.lab-product.hidden-item{border-style:dashed;border-color:var(--orange-line);background:var(--orange-bg);color:var(--orange-text)}
.lab-product.hidden-item span{color:var(--orange-text)}
.lab-leak{border:1px solid var(--red-line);border-radius:12px;overflow:hidden;background:var(--red-bg);animation:labPop .3s both}
.lab-leak-head{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:8px 12px;font-size:12px;font-weight:700;color:var(--red-text)}
.lab-leak-head em{font-style:normal;font-size:11px;letter-spacing:.06em;text-transform:uppercase;background:var(--red);color:#fff;padding:2px 8px;border-radius:999px}
.lab-leak-row{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:10px;padding:7px 12px;border-top:1px solid var(--red-line);font:12.5px var(--mono);color:var(--fg);animation:labLeak .45s cubic-bezier(.2,.8,.2,1) both}
.lab-leak-row span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lab-leak-row.cols{font-family:inherit;font-size:11px;font-weight:600;color:var(--red-text);letter-spacing:.04em;text-transform:uppercase;animation:none}
.lab-card{display:flex;gap:14px;align-items:center;padding:16px;border-radius:12px;animation:labPop .35s both}
.lab-card b.code{font:800 28px var(--mono);letter-spacing:-.02em}
.lab-card strong{display:block;font-size:14px}
.lab-card span{font-size:12.5px;color:var(--muted-strong)}
.lab-card svg{width:30px;height:30px;flex:none}
.lab-card.error{background:var(--orange-bg);border:1px solid var(--orange-line);color:var(--orange-text)}
.lab-card.blocked{background:var(--green-bg);border:1px solid var(--green-line);color:var(--green-text)}
@keyframes labPop{from{opacity:0;transform:translateY(6px) scale(.98)}}
@keyframes labLeak{from{opacity:0;transform:translateX(-10px);background:rgba(229,72,77,.35)}}

.lab{container-type:inline-size}
.lab-grid{display:grid;grid-template-columns:minmax(0,1.08fr) 62px minmax(0,1fr);align-items:start}
.lab-backend{display:flex;flex-direction:column;min-width:0}
.lab-flow{align-self:center;display:flex;flex-direction:column;align-items:center;gap:6px;padding:0 6px;color:var(--muted);font-size:11px;font-weight:600}
.lab-flow-line{position:relative;display:block;width:100%;height:2px;background:repeating-linear-gradient(90deg,var(--line-strong) 0 5px,transparent 5px 9px)}
.lab-flow-line i{position:absolute;top:-5px;left:-6px;width:12px;height:12px;border-radius:50%;opacity:0;background:var(--blue);box-shadow:0 0 12px var(--blue)}
.lab-flow.bad .lab-flow-line i{background:var(--red);box-shadow:0 0 12px var(--red)}
.lab.send .lab-flow-line i{animation:labSlide .45s ease-in forwards}
@keyframes labSlide{0%{left:-6px;opacity:0}20%{opacity:1}100%{left:calc(100% - 6px);opacity:0}}
.lab-pipe{display:flex;align-items:center;gap:12px;padding:0 4px;color:var(--muted);font-size:12px;font-weight:600}
.lab-pipe-line{position:relative;display:block;width:2px;height:30px;margin-left:26px;border-radius:2px;background:repeating-linear-gradient(180deg,var(--line-strong) 0 5px,transparent 5px 9px)}
.lab-pipe-line i{position:absolute;left:-5px;top:-6px;width:12px;height:12px;border-radius:50%;opacity:0;background:var(--blue);box-shadow:0 0 12px var(--blue)}
.lab-pipe.bad .lab-pipe-line i{background:var(--red);box-shadow:0 0 12px var(--red)}
.lab.send .lab-pipe .lab-pipe-line i{animation:labDrop .45s ease-in .5s forwards}
.lab-backend .lab-protect{margin-top:12px}
@container (max-width:760px){
  .lab-grid{grid-template-columns:1fr}
  .lab-flow{flex-direction:row;align-self:stretch;justify-content:flex-start;gap:12px;padding:0 4px;font-size:12px}
  .lab-flow-line{width:2px;height:30px;margin-left:26px;background:repeating-linear-gradient(180deg,var(--line-strong) 0 5px,transparent 5px 9px)}
  .lab-flow-line i{left:-5px;top:-6px}
  .lab.send .lab-flow-line i{animation-name:labDrop}
  .lab-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@keyframes labDrop{0%{top:-6px;opacity:0}20%{opacity:1}100%{top:28px;opacity:0}}

.lab-sql{border-radius:14px;background:#0d1220;border:1px solid #1b2438;padding:12px 15px 13px;color:#c9d4ec;transition:box-shadow .3s}
.lab.send .lab-sql{box-shadow:0 0 0 3px rgba(91,140,255,.35)}
.lab-sql-top{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:7px;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:#8a96b3;font-weight:650}
.lab-legend{display:flex;gap:10px;letter-spacing:0;text-transform:none;font-weight:500}
.lab-legend span{display:inline-flex;align-items:center;gap:5px}
.lab-legend span::before{content:"";width:9px;height:9px;border-radius:3px}
.lab-legend .l-txt::before{background:#3ad37a}
.lab-legend .l-cmd::before{background:#ff6369}
.lab-code{margin:0;font:13px/1.65 var(--mono);white-space:pre-wrap;word-break:break-word}
.lab-code .kw{color:#8fb0ff;font-weight:600}
.lab-code .txt{color:#86efac;background:rgba(58,211,122,.13);border-radius:4px;padding:1px 3px}
.lab-code .cmd{color:#ffc2c4;background:rgba(255,99,105,.22);border-radius:4px;padding:1px 3px;box-shadow:0 0 0 1px rgba(255,99,105,.45)}
.lab-code .par{color:#ffd590;font-weight:700}
.lab-code .cm{color:#6b7794}

.lab-db{display:flex;align-items:center;gap:14px;padding:12px 14px;border-radius:14px;border:1px solid var(--line);background:var(--surface);transition:border-color .3s,background .3s}
.lab-db-ico{width:48px;height:48px;border-radius:15px;flex:none;display:grid;place-items:center;background:var(--sunken);color:var(--muted-strong);transition:all .3s}
.lab-db-ico svg{width:24px;height:24px}
.lab-db b{display:block;font-size:14px}
.lab-db span{font-size:12.5px;color:var(--muted-strong)}
.lab-db.ok .lab-db-ico{background:var(--green-bg);color:var(--green-text)}
.lab-db.warn{border-color:var(--orange-line)}
.lab-db.warn .lab-db-ico{background:var(--orange-bg);color:var(--orange-text)}
.lab-db.bad{border-color:var(--red-line);background:linear-gradient(135deg,var(--red-bg),transparent 70%),var(--surface)}
.lab-db.bad .lab-db-ico{background:var(--red);color:#fff;box-shadow:0 0 0 6px var(--red-bg);animation:labShake .5s}
.lab-db.safe{border-color:var(--green-line);background:linear-gradient(135deg,var(--green-bg),transparent 70%),var(--surface)}
.lab-db.safe .lab-db-ico{background:var(--green);color:#fff;box-shadow:0 0 0 6px var(--green-bg);animation:labShield .5s}
@keyframes labShake{20%{transform:translateX(-4px) rotate(-3deg)}40%{transform:translateX(4px) rotate(3deg)}60%{transform:translateX(-3px)}80%{transform:translateX(2px)}}
@keyframes labShield{0%{transform:scale(.6)}60%{transform:scale(1.12)}100%{transform:scale(1)}}

.lab-protect{
  display:flex;align-items:center;gap:11px;padding:10px 14px;border-radius:14px;border:1px solid var(--line);
  background:var(--surface);cursor:pointer;font-size:13px;transition:border-color .2s,background .2s;
}
.lab-protect input{position:absolute;opacity:0;width:0;height:0}
.lab-switch{position:relative;width:40px;height:23px;border-radius:999px;background:var(--line-strong);flex:none;transition:background .2s}
.lab-switch::after{content:"";position:absolute;top:3px;left:3px;width:17px;height:17px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25);transition:transform .2s cubic-bezier(.3,.8,.3,1)}
.lab-protect input:checked + .lab-switch{background:var(--green)}
.lab-protect input:checked + .lab-switch::after{transform:translateX(17px)}
.lab-protect input:focus-visible + .lab-switch{outline:2px solid var(--blue);outline-offset:2px}
.lab-protect b{display:block;font-size:13px}
.lab-protect small{display:block;font-size:12px;color:var(--muted-strong)}
.lab-protect.on{border-color:var(--green-line);background:var(--green-bg)}
.lab-protect.on b{color:var(--green-text)}

.lab-explain{display:flex;gap:12px;align-items:flex-start;padding:13px 15px;border-radius:14px;font-size:13.5px;line-height:1.55;background:var(--sunken);border:1px solid var(--line);color:var(--fg)}
.lab-explain .lab-ex-ico{width:32px;height:32px;border-radius:10px;flex:none;display:grid;place-items:center;background:var(--surface);color:var(--muted-strong)}
.lab-explain .lab-ex-ico svg{width:17px;height:17px}
.lab-explain .lab-ex-body{flex:1;min-width:0}
.lab-explain code{font-size:12px;background:var(--surface);border:1px solid var(--line);padding:1px 5px;border-radius:5px;color:var(--fg)}
.lab-explain .btn{margin-top:10px}
.lab-explain.ok{background:var(--green-bg);border-color:var(--green-line)}
.lab-explain.ok .lab-ex-ico,.lab-explain.safe .lab-ex-ico{color:var(--green-text)}
.lab-explain.warn{background:var(--orange-bg);border-color:var(--orange-line)}
.lab-explain.warn .lab-ex-ico{color:var(--orange-text)}
.lab-explain.bad{background:var(--red-bg);border-color:var(--red-line)}
.lab-explain.bad .lab-ex-ico{color:var(--red-text)}
.lab-explain.safe{background:var(--green-bg);border-color:var(--green-line)}
.lab-explain.finish{background:linear-gradient(135deg,var(--blue-soft),transparent 80%),var(--surface);border-color:var(--blue-line)}
.lab-explain.finish .lab-ex-ico{background:linear-gradient(135deg,var(--blue),var(--violet));color:#fff}

@media(max-width:640px){
  .lab{padding:14px}
  .lab-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
  .lab-search{flex-wrap:wrap}
  .lab-search .btn{width:100%}
}
@media(prefers-reduced-motion:reduce){
  .lab *,.lab *::before,.lab *::after{animation:none!important;transition:none!important}
}

/* Spokojniejsze przyciski i akcenty: pełny kolor zamiast gradientu i poświaty */
.btn,html[data-theme="dark"] .btn:not(.warn):not(.danger):not(.ghost):not(.del){
  background:var(--blue);border:1px solid var(--blue);border-radius:10px;
  box-shadow:0 1px 2px rgba(16,24,40,.08);
}
.btn:hover,html[data-theme="dark"] .btn:not(.warn):not(.danger):not(.ghost):not(.del):hover{
  background:var(--blue-hover);border-color:var(--blue-hover);filter:none;transform:none;
  box-shadow:0 1px 2px rgba(16,24,40,.08);
}
.btn:active{transform:translateY(1px)}
.btn.warn{background:#e0640f;border-color:#e0640f;box-shadow:0 1px 2px rgba(16,24,40,.08)}
.btn.warn:hover{background:#c8570b;border-color:#c8570b}
.btn.danger{background:#d93a3f;border-color:#d93a3f;box-shadow:0 1px 2px rgba(16,24,40,.08)}
.btn.danger:hover{background:#c22f34;border-color:#c22f34}
.btn.ghost{box-shadow:none}
.brand-badge,html[data-theme="dark"] .brand-badge{background:var(--blue);box-shadow:none}
nav a.on::before{background:var(--blue);box-shadow:none}
.step-num{background:var(--blue)}
.switch input:checked + span{background:var(--blue)}
.bar-col.active .bar-stick{background:var(--blue);box-shadow:none}
.bar-col.active.clean .bar-stick{background:var(--green);box-shadow:none}
.conf-meter i.on{background:var(--blue)}
.fix-ico{box-shadow:none}
.hero-glass{background:var(--surface)}
.lab{background:var(--surface)}
.lab-step.now i{background:var(--blue)}
.lab-go.pulse{animation:none}
.lab-explain.finish{background:var(--blue-soft)}
.lab-explain.finish .lab-ex-ico{background:var(--blue)}
.lab-db.bad .lab-db-ico,.lab-db.safe .lab-db-ico{box-shadow:none}

/* Wszystkie karty podsumowania zachowują się tak samo */
.agent-card.clickable:hover{transform:translateY(-2px)}
.agent-card .agent-sub::after{content:"\00a0→";color:var(--blue);font-weight:600}

/* Starszy skan */
.older-scan{
  display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px;padding:12px 16px;border-radius:14px;
  background:var(--yellow-bg);border:1px solid var(--yellow-line);color:var(--yellow-text);font-size:13.5px;font-weight:550;
}
.older-scan svg{width:18px;height:18px;flex:none}
.older-scan span{flex:1;min-width:200px}

/* Wszystkie ostrzeżenia */
.alerts-summary{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-bottom:16px}
.as-item{display:flex;align-items:baseline;gap:10px;padding:16px 18px;border-radius:16px;border:1px solid var(--line);background:var(--surface);cursor:pointer;transition:border-color .15s,transform .12s}
.as-item:hover{transform:translateY(-1px);border-color:var(--line-strong)}
.as-item b{font-size:30px;font-weight:800;letter-spacing:-.03em;line-height:1}
.as-item span{color:var(--muted-strong);font-size:13.5px}
.as-item.bad b{color:var(--red)}
.as-item.ok b{color:var(--green)}

/* Ustawienia: krótkie karty nie rozciągają się do wysokości sąsiada */
.settings-grid{align-items:start}
.settings-grid > .set-card:nth-child(1){grid-column:1;grid-row:1}
.settings-grid > .set-card:nth-child(2){grid-column:2;grid-row:1 / span 3}
.settings-grid > .set-card:nth-child(3){grid-column:1;grid-row:2}
.settings-grid > .set-card:nth-child(4){grid-column:1;grid-row:3}
@media(max-width:1160px){.settings-grid > .set-card{grid-column:auto!important;grid-row:auto!important}}

/* Własne komunikaty przy polach formularza */
.field-error{display:none;align-items:center;gap:7px;margin-top:7px;font-size:12.5px;font-weight:600;color:var(--red-text)}
.field-error.show{display:flex;animation:labPop .2s both}
.field-error::before{content:"!";width:17px;height:17px;border-radius:50%;flex:none;display:grid;place-items:center;background:var(--red);color:#fff;font-size:11px;font-weight:800}
.url-row.invalid input[type=text]{border-color:var(--red);box-shadow:0 0 0 4px var(--red-bg)}
.consent-box.invalid{border-color:var(--red);box-shadow:0 0 0 4px var(--red-bg)}

/* Okno potwierdzenia w stylu panelu */
.modal{position:fixed;inset:0;z-index:10000;display:grid;place-items:center;padding:20px;background:rgba(8,11,20,.45);opacity:0;transition:opacity .18s}
.modal[hidden]{display:none}
.modal.show{opacity:1}
.modal-card{
  width:min(420px,100%);background:var(--surface);color:var(--fg);border:1px solid var(--line);border-radius:18px;
  padding:22px 22px 18px;box-shadow:0 30px 70px -20px rgba(0,0,0,.45);transform:translateY(8px) scale(.98);transition:transform .2s;
}
.modal.show .modal-card{transform:none}
.modal-ico{width:42px;height:42px;border-radius:12px;display:grid;place-items:center;background:var(--blue-soft);color:var(--blue);margin-bottom:14px}
.modal-ico svg{width:20px;height:20px}
.modal-ico.danger{background:var(--red-bg);color:var(--red-text)}
.modal-card h3{margin:0 0 6px;font-size:17px;font-weight:750;letter-spacing:-.01em}
.modal-card p{margin:0;color:var(--muted-strong);font-size:13.5px;line-height:1.55}
.modal-card textarea{width:100%;min-height:200px;margin-top:12px;border:1px solid var(--line-strong);border-radius:10px;padding:10px 12px;font:12px/1.5 var(--mono);background:var(--surface-alt);color:var(--fg);resize:vertical}
.modal-actions{display:flex;justify-content:flex-end;gap:10px;margin-top:20px;flex-wrap:wrap}
</style>
</head>
<body>
<div class="shell">
  <div class="titlebar">
    <div class="tb-left">
      <span class="tb-agent-pill" id="tb-agent-pill">
        <span class="pulse-dot" id="tb-pulse"></span>
        <span id="tb-agent-text">System gotowy</span>
      </span>
    </div>

    <button type="button" class="dynamic-island" id="dynamic-island" style="display:none" onclick="onIslandClick()" title="Kliknij, aby przejść między Pulpitem a zakładką Zacznij naprawę"></button>

    <div class="tb-right">
      <button type="button" class="tb-theme-btn" id="tb-theme-btn" onclick="quickToggleTheme()" title="Przełącz tryb jasny / ciemny"></button>
    </div>
  </div>

  <div class="workspace">
    <aside>
      <div class="brand" onclick="go('dash')" title="Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej.">
        <div class="brand-row">
          <span class="brand-badge">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 3l7 3v5c0 4.8-3.1 8.5-7 10-3.9-1.5-7-5.2-7-10V6l7-3z"/>
              <path d="M9.2 12.2l1.9 1.9 3.9-4"/>
            </svg>
          </span>
          <span>AgentGuard</span>
        </div>
        <div class="brand-full">Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej.</div>
      </div>

      <nav>
        <a data-view="dash" class="on">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="3.5" width="7" height="7" rx="2"/><rect x="13.5" y="3.5" width="7" height="7" rx="2"/><rect x="3.5" y="13.5" width="7" height="7" rx="2"/><rect x="13.5" y="13.5" width="7" height="7" rx="2"/></svg>
          Pulpit
        </a>
        <a data-view="threats">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>
          Zacznij naprawę
          <span class="nav-count zero" id="nav-threat-badge" style="display:none">0</span>
        </a>
        <a data-view="scan">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="16"/><line x1="8" y1="12" x2="16" y2="12"/></svg>
          Nowy skan
        </a>
        <a data-view="history">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><polyline points="14 3 14 8 19 8"/><line x1="9" y1="13" x2="15" y2="13"/><line x1="9" y1="17" x2="13" y2="17"/></svg>
          Historia i raporty
        </a>
        <a data-view="settings">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
          Ustawienia
        </a>
      </nav>
    </aside>

    <main>
      <header id="page-header">
        <div class="head-left">
          <h1 id="title">Pulpit</h1>
          <div class="sub" id="subtitle">Ocena bezpieczeństwa strony i raport pracy agentów</div>
        </div>
        <div class="head-actions" id="head-actions"></div>
      </header>

      <section id="view"></section>
    </main>
  </div>
</div>
<div class="msg" id="msg" role="status" aria-live="polite"></div>
<div class="modal" id="modal" hidden></div>

<script>
const APP_SHORT="AgentGuard";
const APP_FULL="Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej.";
const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

let current=null, view="dash", detailIdx=0;
let threatFilter="all", threatStatusFilter="all", threatPillar="", threatGroup="priority", threatQuery="";
let polling=null, liveJob=null, cachedStatus=null, statusLoading=false, statusRetryTimer=null;
let scanDraft={url:"",mode:"baseline",ajax:false,consent:false};

/* 4 Filary ochrony strony na Pulpicie (mapowanie kategorii) */
const PILLARS=[
  {id:"crypto",name:"Szyfrowanie i logowanie",desc:"HTTPS, certyfikat SSL oraz ochrona sesji i ciasteczek",cats:["transport","cookies"],ico:"lock"},
  {id:"browser",name:"Ochrona przeglądarki",desc:"Nagłówki CSP, clickjacking oraz ochrona przed obcymi domenami",cats:["headers","clickjacking","cross_site"],ico:"shield"},
  {id:"code",name:"Aktualność i kod strony",desc:"Aktualizacje komponentów, ochrona bazy danych i skryptów",cats:["outdated","injection","xss","third_party"],ico:"code"},
  {id:"privacy",name:"Prywatność zasobów",desc:"Ukryte pliki, brak wycieków informacji i bezpieczne linki",cats:["files","info_leak","redirect","other"],ico:"eye"},
];

/* Oznaczone jako naprawione (lokalna checklista w przeglądarce per skan) */
function loadFixedMap(){
  try{return JSON.parse(localStorage.getItem("agentguard_fixed")||"{}")}catch(_){return{}}
}
let fixedMap=loadFixedMap();
function fixKey(scanId,f){return `${scanId}:${f.rule_id||f.id}:${f.path||""}`}
function isFixed(scanId,f){return !!fixedMap[fixKey(scanId,f)]}
function toggleFixed(e,idx){
  if(e)e.stopPropagation();
  if(!current||!current.real[idx])return;
  const k=fixKey(current.id,current.real[idx]);
  if(fixedMap[k])delete fixedMap[k];
  else fixedMap[k]=1;
  try{localStorage.setItem("agentguard_fixed",JSON.stringify(fixedMap))}catch(_){}
  updateChrome();
  if(view==="threats")renderThreats($("#view"));
  else if(view==="detail")refreshDetailHead(idx);
  else if(view==="dash")renderDash($("#view"));
}
function fixedCountFor(scan){
  if(!scan)return 0;
  return scan.real.filter(f=>isFixed(scan.id,f)).length;
}

/* Preferencje aplikacji */
const DEFAULT_PREFS={
  theme:"light",
  animApiProvider:"gemini",
  animApiKey:"",
  mode:"baseline",
  ajax:false,
  spiderMin:0,
  scanMin:0,
  sound:true,
  notify:false,
};
function loadPrefs(){
  const p={...DEFAULT_PREFS};
  try{
    const raw=localStorage.getItem("agentguard_prefs")||localStorage.getItem("sabai_prefs")||localStorage.getItem("sygnal_prefs");
    if(raw){
      const parsed=JSON.parse(raw);
      Object.keys(DEFAULT_PREFS).forEach(k=>{if(k in parsed)p[k]=parsed[k]});
    }
  }catch(_){}
  return p;
}
let prefs=loadPrefs();
scanDraft.mode=prefs.mode;
scanDraft.ajax=!!prefs.ajax;
function persistPrefs(){try{localStorage.setItem("agentguard_prefs",JSON.stringify(prefs))}catch(_){}}

const sysDarkQuery=window.matchMedia?window.matchMedia("(prefers-color-scheme: dark)"):null;
function applyAppearance(){
  const effectiveTheme=prefs.theme==="system"?(sysDarkQuery&&sysDarkQuery.matches?"dark":"light"):prefs.theme;
  document.documentElement.setAttribute("data-theme",effectiveTheme);
  const tBtn=$("#tb-theme-btn");
  if(tBtn){
    tBtn.innerHTML=effectiveTheme==="dark"
      ?'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>'
      :'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
    tBtn.title=effectiveTheme==="dark"?"Przełącz na tryb jasny":"Przełącz na tryb ciemny";
  }
}
function quickToggleTheme(){
  const cur=document.documentElement.getAttribute("data-theme")==="dark"?"dark":"light";
  prefs.theme=cur==="dark"?"light":"dark";
  persistPrefs();
  applyAppearance();
  if(view==="settings")renderSettings(false);
  updateIsland();
}
if(sysDarkQuery){
  const onSysChange=()=>{if(prefs.theme==="system")applyAppearance()};
  if(sysDarkQuery.addEventListener)sysDarkQuery.addEventListener("change",onSysChange);
  else if(sysDarkQuery.addListener)sysDarkQuery.addListener(onSysChange);
}
applyAppearance();

function playDoneSound(){
  try{
    const Ctx=window.AudioContext||window.webkitAudioContext;
    if(!Ctx)return;
    const ctx=new Ctx();
    const tone=(freq,start,dur)=>{
      const osc=ctx.createOscillator(), gain=ctx.createGain();
      osc.type="sine";osc.frequency.value=freq;
      gain.gain.setValueAtTime(0.001,start);
      gain.gain.exponentialRampToValueAtTime(0.11,start+0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001,start+dur);
      osc.connect(gain);gain.connect(ctx.destination);
      osc.start(start);osc.stop(start+dur);
    };
    const t=ctx.currentTime;
    tone(587.33,t,0.18);
    tone(880.0,t+0.13,0.28);
  }catch(_){}
}
function sendDoneNotification(target){
  try{
    if(prefs.notify&&"Notification" in window&&Notification.permission==="granted"){
      new Notification(`${APP_SHORT} - skan zakończony`,{
        body:`Sprawdzanie strony ${cleanHost(target)} zostało ukończone. Kliknij, aby zobaczyć wyniki.`
      });
    }
  }catch(_){}
}

const MODE_META={
  baseline:{
    short:"szybki przegląd",
    level:"safe",
    btnClass:"btn btn-wrap",
    btnText:"Rozpocznij skan",
    consentDetail:"(skan tylko ogląda stronę i niczego nie zmienia)",
    previewTitle:"Co zrobi ten skan?",
    previewBody:"Program otworzy publiczne podstrony i sprawdzi ustawienia: szyfrowanie HTTPS, ciasteczka, nagłówki przeglądarki i ujawnione dane. Niczego nie zmienia na stronie.",
  },
  focused:{
    short:"dokładny przegląd",
    level:"med",
    btnClass:"btn warn btn-wrap",
    btnText:"Rozpocznij skan",
    consentDetail:"(skan wpisze przykładowe dane w formularze i pola wyszukiwania)",
    previewTitle:"Co zrobi ten skan?",
    previewBody:"Oprócz ustawień program wpisze przykładowe dane w formularze i wyszukiwarkę i sprawdzi, jak strona na nie reaguje. Może chwilowo spowolnić stronę.",
  },
  full:{
    short:"pełny przegląd",
    level:"hard",
    btnClass:"btn danger btn-wrap",
    btnText:"Rozpocznij skan",
    consentDetail:"(skan sprawdzi wszystkie podstrony i formularze i mocno obciąży serwer)",
    previewTitle:"Co zrobi ten skan?",
    previewBody:"Program sprawdzi w ten sposób każdą znalezioną podstronę i formularz. Mocno obciąża stronę i może zostawić wpisy w formularzach, więc najlepiej uruchom go na kopii strony.",
  },
};

function plural(n,one,few,many){
  if(n===1)return one;
  const m10=n%10,m100=n%100;
  return m10>=2&&m10<=4&&(m100<12||m100>14)?few:many;
}
const stripParam=path=>(path||"/").replace(/\s*\[.*\]$/,"");

/* ZAP zapisuje w polu "param" nazwę parametru, nagłówka albo ciasteczka. Dla właściciela strony to różnica. */
const COOKIE_RULES=new Set(["10010","10011","10054","90033"]);
const HEADER_CATEGORIES=new Set(["headers","clickjacking"]);
function paramInfo(f,param,method){
  let p=(param??f.param)||"";
  if(!p)return null;
  const m=(method||f.method||"GET").toUpperCase();
  const header=n=>({kind:"Nagłówek",label:`nagłówek „${n}”`,loc:`nagłówku „${n}”`});
  if(/^header\s+/i.test(p))return header(p.replace(/^header\s+/i,""));
  if(COOKIE_RULES.has(f.rule_id))return{kind:"Ciasteczko",label:`ciasteczko „${p}”`,loc:`ciasteczku „${p}”`};
  if(f.rule_id==="120000")return{kind:"Klucz w przeglądarce",label:`klucz „${p}” w sessionStorage`,loc:`kluczu „${p}”`};
  if(HEADER_CATEGORIES.has(f.category)||/^(x-|content-|cross-origin|strict-transport|permissions-|referrer-|cache-control$|server$)/i.test(p))return header(p);
  if(m==="POST")return{kind:"Pole formularza",label:`pole formularza „${p}”`,loc:`polu formularza „${p}”`};
  return{kind:"Parametr w adresie",label:`parametr „${p}”`,loc:`parametrze „${p}”`};
}

const CONF_LEVEL={"niska":1,"średnia":2,"wysoka":3,"potwierdzona":4};
function confidenceHtml(f){
  const level=CONF_LEVEL[f.confidence]||2;
  const note=level<=1?"Warto sprawdzić ręcznie.":level===2?"Skaner jest dość pewny.":"Skaner jest pewny.";
  return `<div class="conf-block">
    <div class="conf-head"><span class="kv-k">Pewność wykrycia</span><span class="conf-val">${esc(f.confidence)}</span></div>
    <div class="conf-meter">${[1,2,3,4].map(k=>`<i class="${k<=level?"on":""}"></i>`).join("")}</div>
    <div class="conf-note">${note}</div>
  </div>`;
}

/* ======================================================
   WIZUALIZACJE ZAGROŻEŃ
   Kategoria z własnym laboratorium dostaje interaktywną scenę (LABS),
   pozostałe animowany schemat: atakujący → strona → skutek.
   ====================================================== */
const ATTACK_STORY={
  injection:["Atakujący wysyła na {gdzie}{w} fragment polecenia dla bazy danych.","Strona dokleja ten tekst do zapytania, a baza wykonuje go jak własne polecenie."],
  xss:["Atakujący wysyła na {gdzie}{w} kawałek kodu JavaScript.","Strona pokazuje go innym odwiedzającym, a ich przeglądarki ten kod uruchamiają."],
  files:["Atakujący prosi o {gdzie}, czyli plik, który nie powinien być publiczny.","Serwer oddaje go każdemu, kto zna adres."],
  redirect:["Atakujący wysyła ofierze link do {gdzie} z adresem swojej strony{w}.","Twoja strona posłusznie przekierowuje odwiedzającego tam, gdzie chce atakujący."],
  clickjacking:["Atakujący osadza {gdzie} w niewidocznej ramce na swojej stronie.","Odwiedzający myśli, że klika coś niewinnego, a naprawdę klika przycisk na Twojej stronie."],
  cookies:["Atakujący przechwytuje identyfikator sesji z {gdzie}.","Z cudzą sesją wchodzi na konto bez znajomości hasła."],
  cross_site:["Atakujący podsuwa zalogowanej ofierze swoją stronę z ukrytym formularzem.","Przeglądarka ofiary wysyła żądanie na {gdzie}, a strona bierze je za prośbę użytkownika."],
  outdated:["Atakujący rozpoznaje na {gdzie} starą wersję oprogramowania.","Sięga po gotowy, publiczny opis luki w tej wersji."],
  headers:["Atakujący szuka sposobu, żeby wstawić coś na {gdzie}.","Przeglądarka nie dostała od serwera zasad ochrony, więc niczego nie blokuje."],
  info_leak:["Atakujący ogląda {gdzie} i widzi wersje programów oraz szczegóły serwera.","Wie, jakich znanych luk szukać, i oszczędza czas na rozpoznaniu."],
  third_party:["Atakujący przejmuje obcy serwer, z którego {gdzie} ładuje skrypt.","Podmieniony skrypt uruchamia się na Twojej stronie u każdego odwiedzającego."],
  transport:["Atakujący jest w tej samej sieci Wi‑Fi co osoba otwierająca {gdzie}.","Ruch nie jest w pełni szyfrowany, więc może go podejrzeć albo zmienić."],
  other:["Atakujący sprawdza ustawienia {gdzie}.","Słabe ustawienie ułatwia mu kolejne kroki."],
};
function attackScene(f){
  const story=ATTACK_STORY[f.category]||ATTACK_STORY.other;
  const pi=paramInfo(f);
  const impact=categoryImpacts(f.category)[0];
  const fill=s=>esc(s)
    .replace("{gdzie}",`<code>${esc(formatPlace(stripParam(f.path)))}</code>`)
    .replace("{w}",pi?` w ${esc(pi.loc)}`:"");
  const result=impact[1].charAt(0).toLowerCase()+impact[1].slice(1);
  return `<div class="scene" id="threat-animation-slot" data-category="${esc(f.category||"other")}" data-rule="${esc(f.rule_id||"")}">
    <div class="scene-head">
      <span class="scene-kicker">Zobacz, jak to działa</span>
      <button type="button" class="scene-replay" onclick="playScene()">${ICONS.refresh} Odtwórz</button>
    </div>
    <div class="scene-stage">
      <div class="node-wrap"><div class="node attacker">${ICONS.incognito}</div><span>Atakujący</span></div>
      <div class="wire w1"><i class="packet"></i></div>
      <div class="node-wrap"><div class="node site">${ICONS.globe}</div><span>Twoja strona</span></div>
      <div class="wire w2"><i class="packet"></i></div>
      <div class="node-wrap"><div class="node impact">${ICONS[impact[0]]||ICONS.shield}</div><span>${esc(impact[1])}</span></div>
    </div>
    <ol class="scene-steps">
      <li><span>${fill(story[0])}</span></li>
      <li><span>${fill(story[1])}</span></li>
      <li><span>Skutek: ${esc(result)}.</span></li>
    </ol>
  </div>`;
}
function playScene(){
  const s=$("#threat-animation-slot");
  if(!s||!s.classList.contains("scene"))return;
  s.classList.remove("run");void s.offsetWidth;s.classList.add("run");
}

const LABS={injection:{render:sqlLabHtml,start:sqlLabStart}};
function threatVisual(f){return LABS[f.category]?LABS[f.category].render(f):attackScene(f)}
function startThreatVisual(f){
  if(LABS[f.category])LABS[f.category].start(f);
  else requestAnimationFrame(playScene);
}

/* ---------- Laboratorium: włamanie do bazy danych (SQL injection) ---------- */
const LAB_PRODUCTS=[["Buty do biegania","249 zł"],["Buty trekkingowe","329 zł"],["Kurtka przeciwdeszczowa","199 zł"],["Plecak 30 l","159 zł"],["Czapka zimowa","49 zł"]];
const LAB_HIDDEN=[["Bon rabatowy -100% (ukryty)","0 zł"],["Produkt testowy (ukryty)","1 zł"]];
const LAB_CUSTOMERS=[["anna.k@example.com","5f4dcc3b5aa765d6…"],["marek.n@example.com","e10adc3949ba59ab…"],["ola.w@example.com","25d55ad283aa400a…"],["piotr.z@example.com","d8578edf8458ce06…"]];
const LAB_UNION="' UNION SELECT email, haslo FROM klienci--";
let lab=null;

function sqlLabSteps(probe){
  return [
    {name:"Zwykły klient",input:"buty",protect:false,goal:"products",hint:"Tak szuka zwykły klient sklepu. Kliknij „Szukaj”."},
    {name:"Test skanera",input:probe,protect:false,goal:"error",hint:`Tak sprawdzał Twoją stronę skaner: wpisał <code>${esc(probe)}</code>. Kliknij „Szukaj”.`},
    {name:"Atak",input:LAB_UNION,protect:false,goal:"leak",hint:"Teraz prawdziwy atak: polecenie dla bazy ukryte w wyszukiwarce. Kliknij „Szukaj”."},
    {name:"Ochrona",input:LAB_UNION,protect:true,goal:"blocked",hint:"Ten sam atak, ale ochrona jest włączona. Kliknij „Szukaj” i zobacz różnicę."},
  ];
}
function sqlLabHtml(f){
  const pi=paramInfo(f);
  const param=(pi&&f.param)||"q";
  const where=stripParam(f.path);
  return `<div class="lab" id="threat-animation-slot" data-category="injection" data-rule="${esc(f.rule_id||"")}">
    <div class="lab-head">
      <div>
        <span class="lab-kicker">Sprawdź sam</span>
        <h3 class="lab-title">Jak ktoś może dostać się do Twojej bazy danych</h3>
      </div>
      <button type="button" class="lab-reset" onclick="labGo(0)">${ICONS.refresh} Od początku</button>
    </div>
    <div class="lab-steps" id="lab-steps"></div>

    <div class="lab-grid">
      <div class="lab-browser">
        <div class="lab-bar"><span class="lab-dots"><i></i><i></i><i></i></span><span class="lab-url" id="lab-url" data-base="${esc(cleanHost(current.target))}${esc(where)}?${esc(param)}="></span></div>
        <div class="lab-search">
          <input class="lab-input" id="lab-input" spellcheck="false" autocomplete="off" aria-label="Wyszukiwarka sklepu" oninput="labType(this.value)" onkeydown="if(event.key==='Enter')labRun()">
          <button type="button" class="btn lab-go" id="lab-go" onclick="labRun()">${ICONS.search} Szukaj</button>
        </div>
        <div class="lab-presets">Przykłady:
          <button type="button" class="lab-preset" onclick="labPreset('buty')">buty</button>
          <button type="button" class="lab-preset" id="lab-probe-btn" onclick="labPreset(lab.probe)"></button>
          <button type="button" class="lab-preset" onclick="labPreset(LAB_UNION)">${esc(LAB_UNION)}</button>
        </div>
        <div class="lab-results" id="lab-results"></div>
      </div>

      <div class="lab-flow"><span class="lab-flow-line"><i></i></span><small>zapytanie</small></div>
      <div class="lab-backend">
        <div class="lab-sql">
          <div class="lab-sql-top"><span>Co strona wysyła do bazy</span><span class="lab-legend"><span class="l-txt">tekst z wyszukiwarki</span><span class="l-cmd">polecenie atakującego</span></span></div>
          <pre class="lab-code" id="lab-sql"></pre>
        </div>
        <div class="lab-pipe"><span class="lab-pipe-line"><i></i></span>Baza danych odpowiada</div>
        <div class="lab-db" id="lab-db"></div>
        <label class="lab-protect" id="lab-protect">
          <input type="checkbox" id="lab-protect-input" onchange="labProtect(this.checked)">
          <span class="lab-switch"></span>
          <span><b id="lab-protect-title">Ochrona wyłączona</b><small>Tekst z wyszukiwarki trafia do bazy osobno od polecenia.</small></span>
        </label>
      </div>
    </div>

    <div class="lab-explain" id="lab-explain" aria-live="polite"></div>
  </div>`;
}
function sqlLabStart(f){
  const place=(f.places&&f.places[0])||{};
  const probe=place.attack||f.attack||"'(";
  lab={f,probe,evidence:place.evidence||f.evidence||"",steps:sqlLabSteps(probe),step:0,input:"",protect:false,outcome:null,running:false,done:new Set(),finished:false};
  $("#lab-probe-btn").textContent=probe;
  labGo(0,true);
}
function labGo(k,silent){
  if(!lab)return;
  if(k===0&&!silent){lab.done.clear();lab.finished=false}
  const s=lab.steps[k];
  lab.step=k;lab.input=s.input;lab.protect=s.protect;lab.outcome=null;
  $("#lab-input").value=s.input;
  $("#lab-protect-input").checked=s.protect;
  labPaint();
  if(!silent)$("#lab-input").focus();
}
function labType(val){lab.input=val;lab.outcome=null;labPaint()}
function labPreset(val){$("#lab-input").value=val;labType(val);$("#lab-input").focus()}
function labProtect(on){lab.protect=on;lab.outcome=null;labPaint()}

function labMatches(text){
  const q=text.trim().toLowerCase();
  return q?LAB_PRODUCTS.filter(([name])=>name.toLowerCase().includes(q)):[];
}
function labOutcome(input,protect){
  const s=input.toLowerCase();
  const quote=/['"]/.test(s);
  if(protect||!quote)return labMatches(input).length?"products":(quote?"blocked":"empty");
  if(/union\s+(all\s+)?select/.test(s))return "leak";
  if(/\bor\b\s*('?\w+'?)\s*=\s*\1/.test(s)||/\bor\s+true\b/.test(s))return "all";
  return "error";
}
function labSqlHtml(){
  const kw=w=>`<span class="kw">${w}</span>`;
  const head=`${kw("SELECT")} nazwa, cena ${kw("FROM")} produkty\n${kw("WHERE")} nazwa ${kw("LIKE")} `;
  const text=lab.input;
  if(lab.protect){
    return `${head}<span class="par">?</span>\n<span class="cm">-- tekst wysłany osobno:</span> <span class="txt">"%${esc(text)}%"</span>`;
  }
  const cut=text.search(/['"]/);
  const part=cut<0?`<span class="txt">${esc(text)}</span>`
    :`${cut>0?`<span class="txt">${esc(text.slice(0,cut))}</span>`:""}<span class="cmd">${esc(text.slice(cut))}</span>`;
  return `${head}'%${part}%'`;
}
function labResultsHtml(o){
  if(lab.running)return `<div class="lab-loading"><i></i><i></i></div>`;
  if(!o)return `<div class="lab-wait">${ICONS.info}<span>Tu pojawi się to, co strona pokaże po kliknięciu „Szukaj”.</span></div>`;
  const items=list=>list.map(([n,p],k)=>`<div class="lab-product${LAB_HIDDEN.some(h=>h[0]===n)?" hidden-item":""}" style="animation-delay:${k*70}ms"><b>${esc(n)}</b><span>${esc(p)}</span></div>`).join("");
  if(o==="products")return items(labMatches(lab.input));
  if(o==="all")return items([...LAB_PRODUCTS,...LAB_HIDDEN]);
  if(o==="empty")return `<div class="lab-wait">Brak produktów dla „${esc(lab.input)}”.</div>`;
  if(o==="error")return `<div class="lab-card error"><b class="code">500</b><div><strong>Błąd serwera</strong><span>Strona nie poradziła sobie z zapytaniem.</span></div></div>`;
  if(o==="blocked")return `<div class="lab-card blocked">${ICONS.shield}<div><strong>Brak wyników</strong><span>Baza szukała produktu o nazwie „${esc(lab.input)}” i nic nie znalazła.</span></div></div>`;
  return `<div class="lab-leak"><div class="lab-leak-head"><span>Wyniki wyszukiwania</span><em>dane klientów</em></div>
    <div class="lab-leak-row cols"><span>E-mail</span><span>Hasło (skrót)</span></div>
    ${LAB_CUSTOMERS.map(([m,h],k)=>`<div class="lab-leak-row" style="animation-delay:${120+k*110}ms"><span>${m}</span><span>${h}</span></div>`).join("")}</div>`;
}
function labDbHtml(o){
  const st={
    idle:["","Baza czeka na zapytanie","Kliknij „Szukaj”, żeby je wysłać."],
    products:["ok","Baza oddała pasujące produkty",`${labMatches(lab.input).length} ${plural(labMatches(lab.input).length,"wynik","wyniki","wyników")}, zwykłe zapytanie.`],
    empty:["ok","Baza nic nie znalazła","Zwykłe zapytanie, brak takich produktów."],
    error:["warn","Baza zgłosiła błąd","Apostrof zepsuł zapytanie."],
    leak:["bad","Baza wykonała polecenie atakującego",`Oddała ${LAB_CUSTOMERS.length} rekordy z tabeli klienci.`],
    all:["bad","Baza oddała całą tabelę","Także produkty, których klient nie powinien widzieć."],
    blocked:["safe","Baza potraktowała to jako zwykły tekst","Polecenie atakującego nie zostało wykonane."],
  }[o||"idle"];
  return `<div class="lab-db-ico">${o==="blocked"?ICONS.shield:ICONS.db}</div><div><b>${st[1]}</b><span>${st[2]}</span></div>`;
}
function labExplain(o){
  const host=esc(cleanHost(current.target));
  const ev=lab.evidence?`„${esc(lab.evidence)}”`:"błąd serwera";
  const map={
    products:["ok",ICONS.check,"Strona wstawiła słowo z wyszukiwarki do zapytania, a baza oddała pasujące produkty. Tak to powinno działać."],
    empty:["",ICONS.info,"Baza nie znalazła takich produktów. Wybierz jeden z przykładów poniżej wyszukiwarki."],
    error:["warn",ICONS.info,`Apostrof zepsuł zapytanie i strona pokazała błąd. To znak, że tekst z wyszukiwarki trafia prosto do bazy. Tak właśnie skaner wykrył lukę na ${host}: wysłał <code>${esc(lab.probe)}</code> i dostał ${ev}.`],
    leak:["bad",ICONS.db,"Atakujący dokleił do wyszukiwania własne polecenie. Baza je wykonała, a strona pokazała e-maile i hasła klientów. Tak wygląda wyciek danych."],
    all:["bad",ICONS.db,"Warunek <code>OR 1=1</code> jest zawsze prawdziwy, więc baza oddała wszystko, także ukryte produkty."],
    blocked:["safe",ICONS.shield,"Z ochroną strona wysyła polecenie i tekst osobno. Baza szuka produktu o dziwnej nazwie, nic nie znajduje, a atak nie działa."],
  };
  return map[o];
}
function labPaint(){
  const o=lab.outcome;
  const s=lab.steps[lab.step];
  const bad=!lab.protect&&/['"]/.test(lab.input);
  $("#lab-steps").innerHTML=lab.steps.map((x,k)=>{
    const cls=lab.done.has(k)?"done":k===lab.step?"now":"";
    return `<button type="button" class="lab-step ${cls}" onclick="labGo(${k})"><i>${lab.done.has(k)?ICONS.check:k+1}</i><span>${x.name}</span></button>`;
  }).join("");
  const url=$("#lab-url");
  url.innerHTML=`${esc(url.dataset.base)}<b class="${bad?"bad":""}">${esc(encodeURIComponent(lab.input))}</b>`;
  $("#lab-sql").innerHTML=labSqlHtml();
  $("#lab-results").innerHTML=labResultsHtml(o);
  const db=$("#lab-db");
  db.className=`lab-db ${o?({products:"ok",empty:"ok",error:"warn",leak:"bad",all:"bad",blocked:"safe"})[o]:""}`;
  db.innerHTML=labDbHtml(o);
  $("#lab-protect").classList.toggle("on",lab.protect);
  $("#lab-protect-title").textContent=lab.protect?"Ochrona włączona":"Ochrona wyłączona";
  document.querySelectorAll(".lab-pipe,.lab-flow").forEach(p=>p.classList.toggle("bad",bad));
  $("#lab-go").classList.toggle("pulse",!o&&!lab.running);

  const box=$("#lab-explain");
  if(lab.finished&&o===s.goal&&lab.step===lab.steps.length-1){
    box.className="lab-explain finish";
    box.innerHTML=`<span class="lab-ex-ico">${ICONS.check}</span><div class="lab-ex-body"><b>Gotowe. Wiesz już, jak działa ten atak i jak się przed nim chronić.</b><br>Ochrona z ostatniego kroku to dokładnie to, co trzeba zrobić na Twojej stronie.<br><button type="button" class="btn sm" onclick="labShowFix()">Pokaż, jak to naprawić →</button></div>`;
  }else if(o){
    const [tone,ico,text]=labExplain(o);
    const next=o===s.goal&&lab.step<lab.steps.length-1;
    box.className=`lab-explain ${tone}`;
    box.innerHTML=`<span class="lab-ex-ico">${ico}</span><div class="lab-ex-body">${text}${next?`<br><button type="button" class="btn sm" onclick="labGo(${lab.step+1})">Dalej: ${lab.steps[lab.step+1].name} →</button>`:""}</div>`;
  }else{
    box.className="lab-explain";
    box.innerHTML=`<span class="lab-ex-ico">${lab.step+1}</span><div class="lab-ex-body">${s.hint}</div>`;
  }
}
function labRun(){
  if(!lab||lab.running)return;
  lab.running=true;lab.outcome=null;
  const root=$("#threat-animation-slot");
  root.classList.remove("send");void root.offsetWidth;root.classList.add("send");
  labPaint();
  setTimeout(()=>{
    lab.running=false;
    lab.outcome=labOutcome(lab.input,lab.protect);
    if(lab.outcome===lab.steps[lab.step].goal){
      lab.done.add(lab.step);
      if(lab.done.size===lab.steps.length)lab.finished=true;
    }
    labPaint();
    root.classList.remove("send");
  },reducedMotion()?0:1000);
}
function reducedMotion(){return !!(window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches)}
function labShowFix(){
  const body=$("#fix-body");
  if(body&&!body.classList.contains("open"))toggleFixBody();
  const banner=document.querySelector(".fix-banner");
  if(banner)banner.scrollIntoView({behavior:"smooth",block:"start"});
}

/* Odświeża przycisk i etykietę po odhaczeniu, bez przerysowania sceny. */
function refreshDetailHead(i){
  const f=current&&current.real[i];
  if(!f)return;
  const done=isFixed(current.id,f);
  const btn=$("#fix-toggle"), badge=$("#detail-badge");
  if(btn){btn.className=`btn ${done?"ghost":"sm"}`;btn.textContent=done?"✓ Oznaczono jako naprawione":"Oznacz jako naprawione"}
  if(badge){badge.className=`badge ${done?"ok":f.tier}`;badge.textContent=done?"Naprawione":f.tier_label}
}

/* ODRZUCONE ALARMY: co program usunął z listy i dlaczego */
function renderFiltered(v){
  const r=current.filtered||[];
  const total=r.length+current.real.length;
  const groups=new Map();
  r.forEach(f=>{const k=f.reason||"inny powód";if(!groups.has(k))groups.set(k,[]);groups.get(k).push(f)});
  const sorted=[...groups].sort((a,b)=>b[1].length-a[1].length);
  const capital=s=>s.charAt(0).toUpperCase()+s.slice(1);
  v.innerHTML=`
    <div class="filtered-intro">
      <b class="big">${r.length}</b>
      <p>${total?Math.round(r.length/total*100):0}% ostrzeżeń program uznał za nieistotne. Nie musisz się nimi zajmować.</p>
    </div>
    <div class="list">${r.length
      ?sorted.map(([reason,items])=>`<div class="group-head">${esc(capital(reason))} <b>${items.length}</b></div>${items.map(filteredRow).join("")}`).join("")
      :'<div class="empty">Nic nie zostało odrzucone.</div>'}</div>`;
}
function filteredRow(f){
  const pi=paramInfo(f);
  return `<div class="row static">
    <div class="row-ico neutral">${categoryIcon(f.category)}</div>
    <div class="t"><b>${esc(f.name)}</b><span class="row-sub"><code>${esc(formatPlace(stripParam(f.path)))}</code>${pi?` · ${esc(pi.label)}`:""}</span></div>
    <span class="badge ${f.verdict_key==="fp"?"fp":"noise"}">${esc(f.verdict)}</span>
  </div>`;
}

const MODE_LABEL={baseline:"Szybki przegląd",focused:"Dokładny przegląd",full:"Pełny przegląd"};
const modeLabel=m=>MODE_LABEL[m]||"";
const baseName=p=>String(p||"").split(/[\\/]/).pop();
function scanLabel(s){return `${s.mode?modeLabel(s.mode)+" · ":""}${fmtRelative(s.created_at)}`}
function openThreatsBy(kind){
  threatFilter="all";threatPillar="";threatQuery="";
  threatStatusFilter=kind==="todo"?"todo":"all";
  threatGroup=kind==="path"?"path":"priority";
  go("threats");
}
function olderScanBanner(){
  if(!current||!current.latest_id||current.latest_id===current.id)return "";
  const when=[modeLabel(current.mode),fmtRelative(current.created_at)].filter(Boolean).join(", ");
  return `<div class="older-scan">${ICONS.clock}<span>Oglądasz starszy skan (${esc(when)}).</span><button type="button" class="btn sm" onclick="openScan(${current.latest_id})">Wróć do najnowszego</button></div>`;
}

/* Okna dialogowe w stylu panelu zamiast systemowych okien przeglądarki. */
function openModal(html,onKey){
  const m=$("#modal");
  m.innerHTML=`<div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="modal-title">${html}</div>`;
  m.hidden=false;
  requestAnimationFrame(()=>m.classList.add("show"));
  return m;
}
function closeModal(){
  const m=$("#modal");
  m.classList.remove("show");
  setTimeout(()=>{m.hidden=true;m.innerHTML=""},180);
}
function askConfirm({title,text,ok="Usuń",danger=true}){
  return new Promise(resolve=>{
    const m=openModal(`<div class="modal-ico ${danger?"danger":""}">${danger?ICONS.trash:ICONS.info}</div>
      <h3 id="modal-title">${esc(title)}</h3><p>${esc(text)}</p>
      <div class="modal-actions"><button type="button" class="btn ghost" data-answer="0">Anuluj</button><button type="button" class="btn ${danger?"danger":""}" data-answer="1">${esc(ok)}</button></div>`);
    const finish=answer=>{document.removeEventListener("keydown",onKey);closeModal();resolve(answer)};
    const onKey=e=>{if(e.key==="Escape")finish(false)};
    document.addEventListener("keydown",onKey);
    m.onclick=e=>{
      if(e.target===m)return finish(false);
      const b=e.target.closest("[data-answer]");
      if(b)finish(b.dataset.answer==="1");
    };
    m.querySelector('[data-answer="1"]').focus();
  });
}
function showTextDialog(title,text){
  const m=openModal(`<div class="modal-ico">${ICONS.copy}</div><h3 id="modal-title">${esc(title)}</h3>
    <p>Zaznacz tekst i skopiuj go.</p><textarea readonly>${esc(text)}</textarea>
    <div class="modal-actions"><button type="button" class="btn" data-close>Zamknij</button></div>`);
  m.onclick=e=>{if(e.target===m||e.target.closest("[data-close]"))closeModal()};
  const area=m.querySelector("textarea");area.focus();area.select();
}
function fieldError(name,message){
  const box=$(`#${name}-error`), field=$(`#${name}`);
  if(box){box.textContent=message||"";box.classList.toggle("show",!!message)}
  const wrap=field&&field.closest(".url-row,.consent-box");
  if(wrap)wrap.classList.toggle("invalid",!!message);
}
function fieldOk(name){fieldError(name,"")}

/* WSZYSTKIE OSTRZEŻENIA: do naprawy i odrzucone na jednej liście */
function renderAlerts(v){
  const real=current.real, dropped=current.filtered||[];
  v.innerHTML=`
    <div class="alerts-summary">
      <div class="as-item bad" onclick="openThreatsBy('all')"><b>${real.length}</b><span>do naprawy</span></div>
      <div class="as-item ok" onclick="go('filtered')"><b>${dropped.length}</b><span>odrzucone jako nieistotne</span></div>
    </div>
    <div class="list">
      <div class="group-head">Do naprawy <b>${real.length}</b></div>
      ${real.map((f,i)=>threatRow(f,i)).join("")||'<div class="empty">Nic do naprawy.</div>'}
      <div class="group-head">Odrzucone <b>${dropped.length}</b></div>
      ${dropped.map(filteredRow).join("")||'<div class="empty">Nic nie zostało odrzucone.</div>'}
    </div>`;
}

/* Podpis słupka: data, a gdy wszystkie skany są z jednego dnia, godzina. */
function barLabel(x,list){
  const day=t=>fmtShortDate(t);
  const sameDay=list.every(y=>day(y.created_at)===day(x.created_at));
  const d=new Date(x.created_at);
  if(sameDay&&!isNaN(d))return d.toLocaleTimeString("pl-PL",{hour:"2-digit",minute:"2-digit"});
  return day(x.created_at)||("#"+x.id);
}

function cleanHost(u){
  return String(u||"").replace(/^https?:\/\//i,"").replace(/\/+$/,"").replace(/^host\.docker\.internal/i,"localhost");
}
function fmtRelative(t){
  const d=new Date(t);
  if(isNaN(d))return t||"";
  const now=new Date();
  const sameDay=d.getFullYear()===now.getFullYear()&&d.getMonth()===now.getMonth()&&d.getDate()===now.getDate();
  const hm=d.toLocaleTimeString("pl-PL",{hour:"2-digit",minute:"2-digit"});
  if(sameDay)return `dziś ${hm}`;
  return d.toLocaleString("pl-PL",{day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit"});
}
function fmtShortDate(t){
  const d=new Date(t);
  if(isNaN(d))return "";
  return d.toLocaleDateString("pl-PL",{day:"2-digit",month:"2-digit"});
}
function pluralZadania(n){
  if(n===1)return "1 zadanie";
  const m10=n%10,m100=n%100;
  if(m10>=2&&m10<=4&&(m100<12||m100>14))return `${n} zadania`;
  return `${n} zadań`;
}

const ICONS={
  trash:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>',
  incognito:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 11h20"/><path d="M5 11l1.6-5.2A2 2 0 0 1 8.5 4.4h7a2 2 0 0 1 1.9 1.4L19 11"/><circle cx="7" cy="16.5" r="2.8"/><circle cx="17" cy="16.5" r="2.8"/><path d="M9.8 16.5h4.4"/></svg>',
  search:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="16.5" y1="16.5" x2="21" y2="21"/></svg>',
  mail:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><polyline points="3 7 12 13 21 7"/></svg>',
  code:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/><line x1="14" y1="4" x2="10" y2="20"/></svg>',
  eye:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  db:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5"/><path d="M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3"/></svg>',
  lock:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  shield:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.8-3.1 8.5-7 10-3.9-1.5-7-5.2-7-10V6l7-3z"/><line x1="12" y1="9" x2="12" y2="13"/><circle cx="12" cy="16" r=".6" fill="currentColor"/></svg>',
  file:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><polyline points="14 3 14 8 19 8"/></svg>',
  clock:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>',
  user:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="19" y1="8" x2="19" y2="14"/><line x1="22" y1="11" x2="16" y2="11"/></svg>',
  link:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>',
  globe:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z"/></svg>',
  check:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
  checkBox:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="4"/><polyline points="8.5 12.5 11 15 15.5 9.5"/></svg>',
  plus:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
  refresh:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>',
  play:'<svg viewBox="0 0 24 24" fill="currentColor"><polygon points="6 4 20 12 6 20 6 4"/></svg>',
  copy:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  info:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="16" x2="12" y2="12"/><circle cx="12" cy="8.5" r=".6" fill="currentColor"/></svg>',
  radar:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><line x1="12" y1="12" x2="18.5" y2="5.5"/></svg>',
  filter:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polygon points="22 3 2 3 10 12.46 10 19 14 21 14 12.46 22 3"/></svg>',
  spark:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2l2.4 7.2L22 12l-7.6 2.8L12 22l-2.4-7.2L2 12l7.6-2.8z"/></svg>',
};

function categoryIcon(cat){
  const map={injection:"db",xss:"code",files:"file",redirect:"link",clickjacking:"shield",cookies:"lock",cross_site:"mail",outdated:"clock",headers:"shield",info_leak:"eye",third_party:"code",transport:"globe",other:"shield"};
  return ICONS[map[cat]||"shield"];
}
function categoryPlainType(cat){
  const map={
    injection:"Włamanie do bazy danych",xss:"Złośliwy kod na stronie",files:"Dostęp do prywatnych plików",
    redirect:"Fałszywe przekierowanie",clickjacking:"Ukryte przyciski na stronie",cookies:"Słaba ochrona logowania",
    cross_site:"Podszycie pod użytkownika",outdated:"Przestarzałe oprogramowanie",headers:"Brak ochrony przeglądarki",
    info_leak:"Zbyt wiele danych o serwerze",third_party:"Skrypty z obcych stron",transport:"Brak pełnego szyfrowania",
    other:"Błąd w ustawieniach strony"
  };
  return map[cat]||"Problem z konfiguracją";
}
function categoryImpacts(cat){
  const map={
    injection:[["db","Wyciek bazy klientów"],["user","Przejęcie kont"],["lock","Usunięcie lub zmiana danych"]],
    xss:[["lock","Kradzież logowania"],["user","Przejęcie konta odwiedzającego"],["code","Podmiana treści na stronie"]],
    files:[["file","Odczyt prywatnych plików"],["lock","Wyciek haseł i kluczy"],["eye","Podgląd kodu strony"]],
    redirect:[["link","Przekierowanie na fałszywą stronę"],["lock","Wyłudzenie haseł"],["user","Utrata zaufania klientów"]],
    clickjacking:[["shield","Nieświadome kliknięcia"],["user","Niechciane akcje na koncie"],["lock","Wyłudzenie zgód"]],
    cookies:[["lock","Kradzież hasła / sesji"],["user","Przejęcie konta"],["clock","Dostęp bez logowania"]],
    cross_site:[["user","Działania w imieniu klienta"],["lock","Zmiana danych na koncie"],["mail","Wyciek prywatnych danych"]],
    outdated:[["shield","Wykorzystanie znanej dziury"],["user","Przejęcie kontroli nad stroną"],["clock","Ryzyko włamania"]],
    headers:[["code","Łatwiejsze wstrzyknięcie kodu"],["shield","Przejęcie kliknięć"],["lock","Słabsza ochrona odwiedzających"]],
    info_leak:[["eye","Podpowiedź dla hakera"],["shield","Ułatwienie dalszych ataków"],["file","Ujawnienie ustawień"]],
    third_party:[["code","Podmiana skryptu przez obcą stronę"],["lock","Kradzież danych z formularzy"],["user","Utrata kontroli nad treścią"]],
    transport:[["globe","Podsłuch danych w Wi‑Fi"],["lock","Kradzież haseł w sieci"],["shield","Podmiana zawartości strony"]],
    other:[["shield","Osłabienie ochrony strony"],["eye","Warto sprawdzić ustawienia"],["clock","Ryzyko drobnych błędów"]],
  };
  return map[cat]||map.other;
}
function categoryPlainSteps(cat,fallback){
  const map={
    injection:[
      "Poproś programistę o przejście na bezpieczne zapytania parametryzowane (prepared statements), żeby wpisy z formularzy nigdy nie były traktowane jak polecenia dla bazy.",
      "Dodaj sprawdzanie poprawności danych wpisywanych przez użytkowników w formularzach.",
      "Ogranicz uprawnienia konta bazy danych tylko do tych tabel, których strona naprawdę potrzebuje."
    ],
    xss:[
      "Zabezpiecz wyświetlanie wszystkich treści wpisywanych przez użytkowników, aby przeglądarka traktowała je jako zwykły tekst, a nie kod.",
      "Włącz nagłówek Content-Security-Policy (CSP), który blokuje uruchamianie nieznanych skryptów.",
      "Po poprawce wykonaj ponowny skan, aby upewnić się, że problem zniknął."
    ],
    files:[
      "Usuń z katalogu publicznego strony wszystkie kopie zapasowe, stare pliki i pliki konfiguracyjne.",
      "Wyłącz w ustawieniach serwera podgląd listy plików w folderach (tzw. listowanie katalogów).",
      "Zablokuj dostęp z internetu do plików, które mają być widoczne tylko dla administratora."
    ],
    redirect:[
      "Nie pozwalaj, aby adres docelowy przekierowania pochodził bezpośrednio z linku klikniętego przez użytkownika.",
      "Ogranicz przekierowania wyłącznie do podstron wewnątrz Twojej własnej domeny."
    ],
    clickjacking:["Włącz w ustawieniach serwera ochronę przed osadzaniem strony w obcych ramkach (nagłówki X-Frame-Options lub CSP frame-ancestors)."],
    cookies:[
      "Włącz w plikach cookie flagi HttpOnly, Secure oraz SameSite - przeglądarka automatycznie ochroni sesję przed kradzieżą.",
      "Upewnij się, że numer sesji użytkownika nigdy nie pojawia się w adresie URL."
    ],
    cross_site:[
      "Dodaj jednorazowe kody ochronne (tokeny CSRF) do wszystkich formularzy, które zmieniają dane lub wysyłają zamówienia.",
      "Ustaw ograniczenie CORS wyłącznie do własnych, zaufanych adresów stron."
    ],
    outdated:[
      "Zaktualizuj oprogramowanie serwera, CMS lub używane wtyczki do najnowszej, wspieranej wersji.",
      "Usuń nieużywane wtyczki i motywy, które nie dostają już poprawek bezpieczeństwa.",
      "Włącz regularne przypomnienia o aktualizacjach raz w miesiącu."
    ],
    headers:[
      "Poproś administratora hostingu lub programistę o dodanie brakujących nagłówków bezpieczeństwa (CSP, X-Content-Type-Options, Permissions-Policy).",
      "To zazwyczaj kilka linijek w ustawieniach serwera WWW - nie wymaga przebudowy strony."
    ],
    info_leak:[
      "Ukryj w ustawieniach serwera dokładne numery wersji używanego oprogramowania (np. PHP, Apache, Nginx).",
      "Wyłącz pokazywanie szczegółowych komunikatów błędów dla zwykłych odwiedzających stronę."
    ],
    third_party:[
      "Sprawdź, czy wszystkie zewnętrzne skrypty (np. czcionki, widżety, biblioteki) są rzeczywiście potrzebne.",
      "Dodaj do nich sumy kontrolne (atrybut integrity) lub wgraj je na własny serwer, aby nikt z zewnątrz nie mógł ich podmienić."
    ],
    transport:[
      "Włącz certyfikat SSL (zielona kłódka / HTTPS) na całej stronie i ustaw automatyczne przekierowanie ze starego adresu http:// na https://.",
      "Dodaj nagłówek HSTS, który mówi przeglądarce, aby zawsze łączyła się z Twoją stroną wyłącznie szyfrowanym połączeniem."
    ],
  };
  if(map[cat])return map[cat];
  return fallback?[fallback]:["Przekaż szczegóły techniczne osobie opiekującej się stroną lub firmie hostingowej."];
}

function formatPlace(path){if(!path||path==="/")return "Strona główna (/)";return path}
function formatChannelHuman(f){
  const isHttps=(f.uri||"").toLowerCase().startsWith("https://");
  const isPost=(f.method||"").toUpperCase()==="POST";
  if(isPost)return isHttps?"Formularz (HTTPS)":"Formularz (HTTP)";
  return isHttps?"Szyfrowana strona (HTTPS)":"Zwykłe połączenie (HTTP)";
}

let msgTimer=null, msgKind="";
function scheduleMsgHide(ms){
  clearTimeout(msgTimer);msgTimer=null;
  if(ms>0)msgTimer=setTimeout(()=>clearMsg(),ms);
}
function setMsg(kind,html){
  const m=$("#msg");
  if(!m)return;
  clearTimeout(msgTimer);msgTimer=null;
  msgKind=kind;
  const ico=kind==="ok"?'<span class="msg-ico">✓</span>':(kind==="err"?'<span class="msg-ico">!</span>':"");
  const closeBtn=kind==="info"?"":'<button type="button" class="msg-close" onclick="clearMsg()" aria-label="Zamknij powiadomienie">×</button>';
  m.innerHTML=`${ico}<div class="msg-body">${html}</div>${closeBtn}`;
  m.className="msg show "+kind;
  m.onmouseenter=()=>{if(msgKind!=="info"){clearTimeout(msgTimer);msgTimer=null}};
  m.onmouseleave=()=>{if(msgKind==="ok")scheduleMsgHide(2200);else if(msgKind==="err")scheduleMsgHide(3500)};
  if(kind==="ok")scheduleMsgHide(3600);
  else if(kind==="err")scheduleMsgHide(6000);
}
function clearMsg(){
  clearTimeout(msgTimer);msgTimer=null;msgKind="";
  const m=$("#msg");if(m)m.className="msg";
}
async function api(path,opt){const r=await fetch(path,opt);const d=await r.json();if(!r.ok)throw new Error(d.error||"Wystąpił nieoczekiwany błąd.");return d}

document.querySelectorAll("nav a").forEach(a=>a.onclick=()=>go(a.dataset.view));

function go(v,extra){
  view=v;
  if(v==="detail"&&typeof extra==="number")detailIdx=extra;
  if(v==="scan"&&typeof extra==="string")scanDraft.url=cleanHost(extra);
  if(v==="threats"&&typeof extra==="string"){threatPillar=extra;threatFilter="all"}
  else if(v!=="threats"&&v!=="detail"){threatPillar=""}
  document.querySelectorAll("nav a").forEach(a=>a.classList.toggle("on",a.dataset.view===(({detail:"threats",filtered:"dash",alerts:"dash"})[v]||v)));
  render();
}

function openNewScan(prefillUrl=""){
  scanDraft.url=prefillUrl?cleanHost(prefillUrl):"";
  scanDraft.mode=MODE_META[prefs.mode]?prefs.mode:"baseline";
  scanDraft.ajax=!!prefs.ajax;
  go("scan");
  setTimeout(()=>{const inp=$("#url");if(inp){inp.focus();if(prefillUrl)inp.select()}},30);
}

function poll(){
  clearInterval(polling);
  const tick=async()=>{
    const j=await api("/api/job");
    liveJob=j.state==="running"?j:null;
    updateIsland();
    const goBtn=$("#go");
    if(goBtn)goBtn.disabled=j.state==="running";
    const rescanBtn=$("#btn-rescan");
    if(rescanBtn)rescanBtn.disabled=j.state==="running";
    if(j.state==="running"){
      const modeName=(MODE_META[j.mode]||MODE_META.baseline).short;
      const st=j.status?` · ${esc(j.status)}`:"";
      setMsg("info",`<span class="spin"></span><span>Sprawdzam stronę <b>${esc(cleanHost(j.target))}</b>  · ${modeName}${st}</span>`);
    }else{
      clearInterval(polling);polling=null;
      liveJob=null;
      updateIsland();
      if(j.state==="done"){
        if(prefs.sound)playDoneSound();
        sendDoneNotification(j.target);
        setMsg("ok","Skan zakończony.");
        cachedStatus=null;
        await load(j.scan_id);
        fetchStatusAsync(true);
        go("dash");
      }else if(j.state==="error"){
        setMsg("err",esc(j.error));
      }else{
        clearMsg();
      }
    }
  };
  tick();polling=setInterval(tick,1500);
}

async function load(id){current=await api("/api/scans/"+id)}

async function init(){
  applyAppearance();
  const scans=await api("/api/scans");
  if(scans.length)await load(scans[0].id);
  render();
  fetchStatusAsync(false);
  const j=await api("/api/job");
  if(j.state==="running")poll();
}

function onIslandClick(){
  if(liveJob){return}
  if(!current){openNewScan();return}
  if(view==="dash")go("threats");
  else go("dash");
}

function updateIsland(){
  const island=$("#dynamic-island"), pulse=$("#tb-pulse"), agentTxt=$("#tb-agent-text");
  if(!island)return;
  if(liveJob&&liveJob.state==="running"){
    if(pulse)pulse.className="pulse-dot busy";
    if(agentTxt)agentTxt.textContent="Trwa sprawdzanie…";
    island.style.display="";
    island.innerHTML=`
      <span class="di-dot blue"></span>
      <span class="di-main">Sprawdzam ${esc(cleanHost(liveJob.target))}</span>
      <span class="di-tag blue">W toku</span>
      <span class="di-sep">·</span>
      <span class="di-sub">Analiza strony</span>`;
    return;
  }
  if(pulse)pulse.className="pulse-dot";
  if(agentTxt)agentTxt.textContent="System gotowy";

  if(view==="detail"&&current&&current.real[detailIdx]){
    const f=current.real[detailIdx];
    const done=isFixed(current.id,f);
    const tone=done?"ok":(f.tier==="high"?"bad":(f.tier==="medium"?"warn":"warn"));
    island.style.display="";
    island.innerHTML=`
      <span class="di-dot ${tone}"></span>
      <span class="di-main">${esc(categoryPlainType(f.category))}</span>
      <span class="di-tag ${tone}">${done?"Naprawione":esc(f.tier_label)}</span>
      <span class="di-sep">·</span>
      <span class="di-sub">${esc(formatPlace(f.path))}</span>`;
    return;
  }
  if(view==="scan"){
    island.style.display="";
    island.innerHTML=`
      <span class="di-dot blue"></span>
      <span class="di-main">Nowy skan</span>
      <span class="di-tag blue">Gotowy</span>`;
    return;
  }
  if(view==="history"){
    const cnt=cachedStatus?cachedStatus.scans_count:(current&&current.history?current.history.length:0);
    const skanWord=cnt===1?"skan":(cnt%10>=2&&cnt%10<=4&&(cnt%100<12||cnt%100>14)?"skany":"skanów");
    island.style.display="";
    island.innerHTML=`
      <span class="di-dot ok"></span>
      <span class="di-main">Historia skanów</span>
      <span class="di-tag ok">${cnt} ${skanWord}</span>`;
    return;
  }
  if(view==="settings"){
    const dark=document.documentElement.getAttribute("data-theme")==="dark";
    island.style.display="";
    island.innerHTML=`
      <span class="di-dot blue"></span>
      <span class="di-main">Ustawienia wyglądu</span>
      <span class="di-tag blue">${dark?"Tryb ciemny":"Tryb jasny"}</span>`;
    return;
  }
  if(current){
    const h=computeHealth(current);
    const rem=Math.max(0,current.real.length-fixedCountFor(current));
    const tone=h.score>=80?"ok":(h.score>=45?"warn":"bad");
    island.style.display="";
    island.innerHTML=`
      <span class="di-dot ${tone}"></span>
      <span class="di-main">${esc(cleanHost(current.target))}</span>
      <span class="di-tag ${tone}">Ocena ${h.grade} · ${h.score}/100</span>
      <span class="di-sep">·</span>
      <span class="di-sub">${rem>0?pluralZadania(rem):"Wszystko gotowe"}</span>`;
    return;
  }
  island.style.display="none";
  island.innerHTML="";
}

function updateChrome(){
  const sub=$("#subtitle"), actions=$("#head-actions");
  const titles={
    dash:"Pulpit",
    threats:"Zacznij naprawę",
    scan:"Nowy skan strony",
    history:"Historia i raporty",
    settings:"Ustawienia",
    detail:"Szczegóły zagrożenia",
    filtered:"Odrzucone alarmy",
    alerts:"Wszystkie ostrzeżenia",
  };
  $("#title").textContent=titles[view]||"Pulpit";

  const badge=$("#nav-threat-badge");
  if(current){
    const remaining=Math.max(0,current.real.length-fixedCountFor(current));
    badge.style.display="inline-block";
    badge.textContent=remaining;
    badge.classList.toggle("zero",remaining===0);
  }else{
    badge.style.display="none";
  }

  updateIsland();

  if(view==="detail"){
    sub.style.display="none";
    actions.innerHTML=`<button type="button" class="btn ghost" onclick="window.print()">Eksport PDF</button>`;
  }else if(view==="scan"){
    sub.style.display="block";
    sub.textContent="Wpisz adres strony, wybierz tryb skanu i uruchom";
    actions.innerHTML="";
  }else if(view==="history"){
    sub.style.display="block";
    sub.textContent="Wszystkie skany z raportem HTML i PDF";
    actions.innerHTML=`<button type="button" class="btn" onclick="openNewScan()">${ICONS.plus} Nowy skan</button>`;
  }else if(view==="settings"){
    sub.style.display="block";
    sub.textContent="Wygląd, ustawienia skanu i dane";
    actions.innerHTML="";
  }else if(view==="alerts"){
    sub.style.display="block";
    sub.textContent=current?`${cleanHost(current.target)} · wszystko, co zgłosił skaner`:"Brak aktywnego skanu";
    actions.innerHTML=`<button type="button" class="btn ghost" onclick="go('dash')">← Pulpit</button>`;
  }else if(view==="filtered"){
    sub.style.display="block";
    sub.textContent=current?`${cleanHost(current.target)} · alarmy, których nie musisz naprawiać`:"Brak aktywnego skanu";
    actions.innerHTML=`<button type="button" class="btn ghost" onclick="go('dash')">← Pulpit</button>`;
  }else if(view==="threats"){
    sub.style.display="block";
    sub.textContent=current?`${cleanHost(current.target)} · odhaczaj naprawione rzeczy i kliknij dowolną, aby zobaczyć instrukcję`:"Brak aktywnego skanu";
    actions.innerHTML=current?`<button type="button" class="btn ghost" onclick="copyAllPlan()">${ICONS.copy} Kopiuj listę zadań</button><button type="button" class="btn ghost" onclick="window.print()">PDF</button>`:"";
  }else{
    sub.style.display="block";
    sub.textContent=current?`${cleanHost(current.target)} · ${scanLabel(current)}`:"Dodaj pierwszą stronę, żeby ją sprawdzić";
    actions.innerHTML=current
      ? `<button type="button" class="btn ghost" onclick="openNewScan()">${ICONS.plus} Dodaj stronę</button>
         <button type="button" class="btn" id="btn-rescan" onclick="openNewScan(current.target)">${ICONS.refresh} Skanuj ponownie</button>`
      : `<button type="button" class="btn" onclick="openNewScan()">${ICONS.plus} Dodaj stronę</button>`;
  }
}

function render(){
  updateChrome();
  const v=$("#view");
  if(view==="scan")return renderNewScan(v);
  if(view==="history")return renderHistory(v);
  if(view==="settings")return renderSettings(false);
  if(!current){
    v.innerHTML=`<div class="glass empty">
      <b style="font-size:18px;color:var(--fg);display:block;margin-bottom:6px">Witaj w ${APP_SHORT}!</b>
      <div style="font-size:12.5px;color:var(--muted-strong);max-width:620px;margin:0 auto 14px">${esc(APP_FULL)}</div>
      <div class="guide-steps">
        <div class="guide-step"><span class="step-num">1</span><b>Uruchom Nowy skan</b><span>Podaj adres strony i wybierz tryb skanu</span></div>
        <div class="guide-step"><span class="step-num">2</span><b>Sprawdź Pulpit</b><span>Zobaczysz ocenę A-F, podsumowanie skanu i obszary z problemami</span></div>
        <div class="guide-step"><span class="step-num">3</span><b>Zacznij naprawę</b><span>Odhaczaj kolejne zadania albo wyślij opis informatykowi</span></div>
      </div>
      <div style="margin-top:22px"><button type="button" class="btn" onclick="openNewScan()">${ICONS.plus} Rozpocznij pierwszy skan</button></div>
    </div>`;
    return;
  }
  if(view==="dash")return renderDash(v);
  if(view==="threats")return renderThreats(v);
  if(view==="detail")return renderDetail(v,detailIdx);
  if(view==="filtered")return renderFiltered(v);
  if(view==="alerts")return renderAlerts(v);
}

/* Obliczenie Indeksu Bezpieczeństwa (0-100 pkt) + ocena A+..F */
function computeHealth(scan){
  const active=scan.real.filter(f=>!isFixed(scan.id,f));
  const high=active.filter(f=>f.tier==="high").length;
  const med=active.filter(f=>f.tier==="medium").length;
  const low=active.filter(f=>f.tier==="low").length;
  const score=Math.max(8,Math.min(100,100-high*22-med*9-low*4));
  if(score>=92)return{score,grade:"A+",color:"#34c759",headline:"Bardzo dobrze zabezpieczona strona",desc:"Strona jest bardzo dobrze zabezpieczona - nie znaleźliśmy żadnych pilnych zagrożeń."};
  if(score>=80)return{score,grade:"A",color:"#34c759",headline:"Dobrze zabezpieczona strona",desc:"Wykryto wyłącznie drobne rzeczy, które warto poprawić przy okazji."};
  if(score>=65)return{score,grade:"B",color:"#38b2ac",headline:"Stabilnie, ale warto wzmocnić ochronę",desc:"Brak poważnych dziur, jednak kilka ważnych ustawień warto poprawić w najbliższym czasie."};
  if(score>=45)return{score,grade:"C",color:"#ff9500",headline:"Strona wymaga uwagi",desc:"Wykryliśmy istotne braki w ochronie strony. Kliknij „Zacznij naprawę”, aby szybko wdrożyć poprawki."};
  return{score,grade:"D",color:"#ff3b30",headline:"Wysokie ryzyko - działaj pilnie",desc:"Wykryto poważne zagrożenia, które mogą narazić odwiedzających lub dane strony. Zacznij od pozycji Pilnych."};
}

/* ======================================================
   TAB 1: PULPIT KONDYCJI & ARCHITEKTURA WIELOAGENTOWA
   (Zero duplikacji listy zagrożeń - tylko kondycja, agenty, filary i trend!)
   ====================================================== */
function renderDash(v){
  const r=current.real, totalReal=r.length;
  const doneCount=fixedCountFor(current);
  const remaining=Math.max(0,totalReal-doneCount);
  const rawTotal=totalReal+(current.noise_count||0);
  const noisePct=rawTotal>0?Math.round(((current.noise_count||0)/rawTotal)*100):0;
  const health=computeHealth(current);
  const pathsCount=current.unique_paths_count||new Set(r.map(f=>f.path)).size||1;
  const isHttps=String(current.target||"").toLowerCase().startsWith("https://");

  /* Trend porównania z poprzednim skanem TEJ SAMEJ strony */
  const hist=current.history||[];
  const sameSitePrev=hist.filter(x=>cleanHost(x.target)===cleanHost(current.target)&&x.id<current.id).slice(-1)[0];
  let trendChip=`<span class="hchip">Pierwszy skan tej strony</span>`;
  if(sameSitePrev){
    const diff=totalReal-sameSitePrev.real;
    if(diff<0)trendChip=`<span class="hchip good">↓ ${Math.abs(diff)} mniej niż poprzednio</span>`;
    else if(diff>0)trendChip=`<span class="hchip bad">↑ +${diff} więcej niż poprzednio</span>`;
    else trendChip=`<span class="hchip">Bez zmian od ostatniego skanu</span>`;
  }

  /* 4 Filary ochrony strony */
  const pillarCards=PILLARS.map(p=>{
    const items=r.filter(f=>p.cats.includes(f.category||"other")&&!isFixed(current.id,f));
    const hasHigh=items.some(f=>f.tier==="high");
    const hasMed=items.some(f=>f.tier==="medium");
    const state=items.length===0?"ok":(hasHigh?"bad":(hasMed?"warn":"warn"));
    const label=items.length===0?"Chronione":(hasHigh?`Pilne (${items.length})`:`Do poprawy (${items.length})`);
    const badgeCls=items.length===0?"ok":(hasHigh?"high":"medium");
    return `
      <div class="pillar-tile" onclick="go('threats','${p.id}')" title="Kliknij, aby zobaczyć zadania naprawcze dla tego obszaru">
        <div class="pillar-top">
          <span class="badge ${badgeCls}">${label}</span>
          <span class="pillar-dot ${state}"></span>
        </div>
        <div class="pillar-name">${esc(p.name)}</div>
        <div class="pillar-desc">${esc(p.desc)}</div>
      </div>`;
  }).join("");

  /* Wykres trendu w historii */
  const recentHist=hist.slice(-6);
  const maxH=Math.max(1,...recentHist.map(x=>x.real));
  const barsHtml=recentHist.length
    ? recentHist.map(x=>{
        const isAct=x.id===current.id;
        const hPct=Math.max(16,Math.round((x.real/maxH)*100));
        return `<div class="bar-col ${isAct?"active":""} ${x.real===0?"clean":""}" onclick="openScan(${x.id})" title="Skan #${x.id} (${esc(cleanHost(x.target))}) - ${x.real} zagrożeń">
          <span class="bar-num">${x.real}</span>
          <div class="bar-track"><div class="bar-stick" style="height:${hPct}%"></div></div>
          <span class="bar-lbl">${esc(barLabel(x,recentHist))}</span>
        </div>`;
      }).join("")
    : `<div class="empty" style="padding:18px">Brak historii skanów</div>`;

  v.innerHTML=`${olderScanBanner()}
    <div class="glass hero-glass">
      <div class="score-ring" style="background:conic-gradient(${health.color} ${health.score}%, rgba(148,163,184,.22) 0)">
        <div class="score-inner">
          <div class="score-grade">${health.grade}</div>
          <div class="score-pts">${health.score}/100 pkt</div>
        </div>
      </div>

      <div class="hero-body">
        <div class="hero-kicker">Indeks bezpieczeństwa · ${esc(cleanHost(current.target))}</div>
        <h2 class="hero-title">${esc(health.headline)}</h2>
        <p class="hero-desc">${esc(health.desc)}</p>
        <div class="hero-chips">
          ${trendChip}
          <span class="hchip good">Odfiltrowano ${noisePct}% szumu (${current.noise_count} alarmów)</span>
          ${doneCount>0?`<span class="hchip good">Naprawiono już ${doneCount}/${totalReal}</span>`:""}
        </div>
      </div>

      <div class="hero-cta">
        <button type="button" class="btn" onclick="go('threats')">
          ${remaining>0?`Zacznij naprawę (${remaining}) →`:"Zobacz listę zadań →"}
        </button>
      </div>
    </div>

    <div class="section-label">
      <h2>Jak sprawdziliśmy Twoją stronę</h2>
    </div>
    <div class="agents-grid">
      <div class="glass agent-card clickable" onclick="openThreatsBy('path')" title="Zadania pogrupowane według podstron">
        <div class="agent-top">
          <div class="agent-ico">${ICONS.radar}</div>
          <span class="agent-pill">Gotowe</span>
        </div>
        <div class="agent-name">Podstrony z uwagami</div>
        <div class="agent-val">${pathsCount}</div>
        <div class="agent-sub">Miejsca, w których skaner coś znalazł · ${isHttps?"bezpieczne połączenie HTTPS":"zwykłe połączenie HTTP"}</div>
      </div>

      <div class="glass agent-card clickable" onclick="go('alerts')" title="Wszystko, co zgłosił skaner">
        <div class="agent-top">
          <div class="agent-ico orange">${ICONS.shield}</div>
          <span class="agent-pill">Gotowe</span>
        </div>
        <div class="agent-name">Sprawdzone ostrzeżenia</div>
        <div class="agent-val">${rawTotal}</div>
        <div class="agent-sub">Wszystko, co zgłosił skaner</div>
      </div>

      <div class="glass agent-card clickable" onclick="go('filtered')" title="Zobacz, które alarmy zostały odrzucone">
        <div class="agent-top">
          <div class="agent-ico green">${ICONS.filter}</div>
          <span class="agent-pill">-${noisePct}% zbędnych</span>
        </div>
        <div class="agent-name">Odrzucone fałszywe alarmy</div>
        <div class="agent-val">${current.noise_count}</div>
        <div class="agent-sub">Nieistotnych uwag, którymi nie musisz się przejmować</div>
      </div>

      <div class="glass agent-card clickable" onclick="openThreatsBy('todo')" title="Zadania, które zostały do zrobienia">
        <div class="agent-top">
          <div class="agent-ico ${remaining?"red":"green"}">${ICONS.spark}</div>
          <span class="agent-pill">${doneCount}/${totalReal} gotowe</span>
        </div>
        <div class="agent-name">Rzeczy do poprawy</div>
        <div class="agent-val">${remaining}</div>
        <div class="agent-sub">${remaining>0?"Czeka na Ciebie w zakładce „Zacznij naprawę”":"Wszystko zostało już oznaczone jako naprawione!"}</div>
      </div>
    </div>

    <div class="dash-split">
      <div class="glass glass-panel">
        <div class="panel-head">
          <h3>Gdzie są problemy</h3>
          <small>Kliknij obszar, żeby zobaczyć, co w nim naprawić</small>
        </div>
        <div class="pillars-grid">${pillarCards}</div>
      </div>

      <div class="glass glass-panel">
        <div class="panel-head">
          <h3>Poprzednie skany tej strony</h3>
          <small>Ile było do naprawy w każdym skanie. Kliknij słupek, żeby go otworzyć.</small>
        </div>
        <div class="chart-wrap">
          <div class="bars">${barsHtml}</div>
        </div>
      </div>
    </div>`;
}

/* ======================================================
   TAB 2: PLAN NAPRAWCZY (INTERAKTYWNA CHECKLISTA ZADAŃ)
   ====================================================== */
function formatRowSub(f){
  const place=formatPlace(stripParam(f.path));
  const pi=paramInfo(f);
  return `<code>${esc(place)}</code> · ${esc(pi?pi.label:categoryPlainType(f.category))}`;
}

function threatRow(f,i){
  const done=isFixed(current.id,f);
  return `<div class="row tier-${f.tier} ${done?"fixed":""}" onclick="go('detail',${i})" title="Kliknij, aby zobaczyć szczegóły i instrukcję naprawy">
    <button type="button" class="fix-check ${done?"on":""}" onclick="toggleFixed(event,${i})" title="${done?"Cofnij oznaczenie naprawy":"Oznacz jako naprawione"}" aria-label="Oznacz jako naprawione">
      ${ICONS.check}
    </button>
    <div class="row-ico ${f.tier}">${categoryIcon(f.category)}</div>
    <div class="t">
      <b>${esc(f.title)}</b>
      <span class="row-sub">${formatRowSub(f)}</span>
    </div>
    <span class="badge ${done?"ok":f.tier}">${done?"Naprawione":esc(f.tier_label)}</span>
    <span class="chev">›</span>
  </div>`;
}

function renderThreats(v){
  const r=current.real;
  const total=r.length;
  const doneCnt=fixedCountFor(current);
  const pct=total?Math.round((doneCnt/total)*100):100;

  const activePillarObj=PILLARS.find(p=>p.id===threatPillar);
  const counts={
    all:r.length,
    high:r.filter(f=>f.tier==="high").length,
    medium:r.filter(f=>f.tier==="medium").length,
    low:r.filter(f=>f.tier==="low").length,
  };
  const q=threatQuery.trim().toLowerCase();
  const filtered=r.map((f,idx)=>({f,idx,done:isFixed(current.id,f)})).filter(({f,done})=>{
    if(activePillarObj&&!activePillarObj.cats.includes(f.category||"other"))return false;
    if(threatFilter!=="all"&&f.tier!==threatFilter)return false;
    if(threatStatusFilter==="todo"&&done)return false;
    if(threatStatusFilter==="done"&&!done)return false;
    if(q&&!`${f.title} ${f.name} ${f.path} ${categoryPlainType(f.category)}`.toLowerCase().includes(q))return false;
    return true;
  });

  const pill=(key,label)=>`<button type="button" class="fpill ${threatFilter===key?"on":""}" onclick="setThreatFilter('${key}')">${label} (${counts[key]})</button>`;

  let listHtml="";
  if(!filtered.length){
    listHtml=`<div class="list"><div class="empty">${total===0?"Brak zagrożeń - Twoja strona jest czysta!":"Brak zadań pasujących do wybranych filtrów."}</div></div>`;
  }else if(threatGroup==="path"){
    const byPath={};
    filtered.forEach(item=>{
      const p=formatPlace(item.f.path?item.f.path.replace(/\s*\[.*\]$/,""):"/");
      if(!byPath[p])byPath[p]=[];
      byPath[p].push(item);
    });
    listHtml=Object.entries(byPath).map(([place,items])=>`
      <div class="group-header">
        <code>${esc(place)}</code>
        <span>${pluralZadania(items.length)}</span>
      </div>
      <div class="list">${items.map(({f,idx})=>threatRow(f,idx)).join("")}</div>
    `).join("");
  }else{
    listHtml=`<div class="list">${filtered.map(({f,idx})=>threatRow(f,idx)).join("")}</div>`;
  }

  v.innerHTML=`${olderScanBanner()}
    <div class="glass progress-glass">
      <div class="prog-main">
        <div class="prog-head">
          <b>Postęp realizacji napraw dla ${esc(cleanHost(current.target))}</b>
          <span>${doneCnt} z ${total} ukończono (${pct}%)</span>
        </div>
        <div class="prog-track"><div class="prog-fill" style="width:${pct}%"></div></div>
      </div>
      <div class="seg">
        <button type="button" class="${threatStatusFilter==="all"?"on":""}" onclick="setThreatStatus('all')">Wszystkie</button>
        <button type="button" class="${threatStatusFilter==="todo"?"on":""}" onclick="setThreatStatus('todo')">Do zrobienia</button>
        <button type="button" class="${threatStatusFilter==="done"?"on":""}" onclick="setThreatStatus('done')">Naprawione</button>
      </div>
    </div>

    <div class="toolbar">
      <div class="filter-pills">
        ${pill("all","Wszystkie")}
        ${pill("high","Pilne")}
        ${pill("medium","Ważne")}
        ${pill("low","Warto poprawić")}
        ${activePillarObj?`<button type="button" class="fpill cat-active" onclick="clearThreatPillar()">Filar: ${esc(activePillarObj.name)} ×</button>`:""}
      </div>
      <div class="toolbar-right">
        <div class="seg" title="Sposób grupowania listy">
          <button type="button" class="${threatGroup==="priority"?"on":""}" onclick="setThreatGroup('priority')">Wg priorytetu</button>
          <button type="button" class="${threatGroup==="path"?"on":""}" onclick="setThreatGroup('path')">Wg podstrony</button>
        </div>
        <input type="search" class="search-box" placeholder="Szukaj zadania lub ścieżki…" value="${esc(threatQuery)}" oninput="setThreatQuery(this.value)">
      </div>
    </div>

    ${listHtml}`;
}

function setThreatFilter(k){threatFilter=k;renderThreats($("#view"))}
function setThreatStatus(k){threatStatusFilter=k;renderThreats($("#view"))}
function setThreatGroup(g){threatGroup=g;renderThreats($("#view"))}
function clearThreatPillar(){threatPillar="";renderThreats($("#view"))}
function setThreatQuery(val){
  threatQuery=val;
  renderThreats($("#view"));
  const box=$(".search-box");
  if(box){box.focus();box.setSelectionRange(val.length,val.length)}
}

function copyAllPlan(){
  if(!current)return;
  const todo=current.real.filter(f=>!isFixed(current.id,f));
  if(!todo.length){setMsg("ok","Wszystkie zadania są już oznaczone jako naprawione!");return}
  const lines=[
    `Lista zadań bezpieczeństwa dla strony ${cleanHost(current.target)} (${APP_SHORT}):`,
    `Pozostało do poprawy: ${todo.length} pozycji`,
    ``,
    ...todo.map((f,i)=>`${i+1}. [${f.tier_label.toUpperCase()}] ${f.title}\n   Gdzie: ${f.uri||f.path}${f.param?` (parametr: ${f.param})`:""}\n   Technicznie: ${f.name}${f.cwe?` (CWE-${f.cwe})`:""}\n   Jak naprawić: ${f.solution||"Sprawdź ustawienia bezpieczeństwa."}`),
  ].join("\n\n");
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(lines).then(()=>setMsg("ok",`Skopiowano listę zadań (${todo.length}).`));
  }else{
    showTextDialog("Lista zadań",lines);
  }
}

/* ======================================================
   TAB 3: NOWY SKAN
   ====================================================== */
function renderNewScan(v){
  const mode=MODE_META[scanDraft.mode]?scanDraft.mode:"baseline";
  const meta=MODE_META[mode];
  v.innerHTML=`
    <div class="glass scan-card">
      <form id="form" autocomplete="off" novalidate>
        <input type="hidden" id="mode" value="${mode}">

        <div class="step-label"><span class="step-num">1</span> Wpisz adres strony internetowej</div>
        <div class="url-row">
          <input type="text" id="url" value="${esc(scanDraft.url)}" placeholder="np. mojafirma.pl, https://sklep.pl albo localhost:3000" spellcheck="false" required oninput="scanDraft.url=this.value;fieldOk('url')">
        </div>
        <div class="field-error" id="url-error"></div>

        <div class="step-label"><span class="step-num">2</span> Wybierz tryb skanu</div>
        <div class="mode-grid">
          <button type="button" class="mode-card ${mode==="baseline"?"on":""}" onclick="selectScanMode('baseline')">
            <div class="mode-card-top"><b>Szybki przegląd</b><span class="mode-tag safe">Bez obciążenia · ~2 min</span></div>
            <p>Ogląda stronę jak zwykły użytkownik i sprawdza ustawienia. Niczego nie zmienia.</p>
          </button>
          <button type="button" class="mode-card ${mode==="focused"?"on":""}" onclick="selectScanMode('focused')">
            <div class="mode-card-top"><b>Dokładny przegląd</b><span class="mode-tag med">Lekkie obciążenie · ~10 min</span></div>
            <p>Sprawdza też formularze, bazę danych, prywatne pliki i przekierowania.</p>
          </button>
          <button type="button" class="mode-card ${mode==="full"?"on":""}" onclick="selectScanMode('full')">
            <div class="mode-card-top"><b>Pełny przegląd</b><span class="mode-tag hard">Duże obciążenie · ~25 min</span></div>
            <p>Sprawdza dokładnie każdą znalezioną podstronę i formularz.</p>
          </button>
        </div>

        <div class="attack-preview ${meta.level}">
          ${meta.level==="safe"?ICONS.info:ICONS.shield}
          <div><b>${esc(meta.previewTitle)}</b>${esc(meta.previewBody)}</div>
        </div>

        <div class="opts ${mode!=="baseline"?"show":""}">
          <label class="check-line">
            <input type="checkbox" id="ajax" ${scanDraft.ajax?"checked":""} onchange="scanDraft.ajax=this.checked">
            <span><b>Sprawdź też dynamiczne zakładki</b> <span class="check-detail">(dla sklepów i aplikacji, skan potrwa kilka minut dłużej)</span></span>
          </label>
        </div>

        <div class="step-label"><span class="step-num">3</span> Potwierdzenie zgody i start</div>
        <div class="consent-box">
          <label class="check-line">
            <input type="checkbox" id="consent" ${scanDraft.consent?"checked":""} onchange="scanDraft.consent=this.checked;fieldOk('consent')" required>
            <span><b>Potwierdzam, że ta strona należy do mnie albo mam zgodę jej właściciela</b> <span class="check-detail">${esc(meta.consentDetail)}</span></span>
          </label>
        </div>
        <div class="field-error" id="consent-error"></div>

        <div class="submit-bar">
          <button class="${meta.btnClass}" id="go" type="submit">${esc(meta.btnText)}</button>
        </div>
      </form>
    </div>`;

  $("#form").onsubmit=submitScanForm;
}
function selectScanMode(mode){scanDraft.mode=mode;renderNewScan($("#view"))}
async function submitScanForm(e){
  e.preventDefault();
  fieldOk("url");fieldOk("consent");
  if(!$("#url").value.trim()){fieldError("url","Wpisz adres strony, np. mojafirma.pl.");$("#url").focus();return}
  if(!$("#consent").checked){fieldError("consent","Zaznacz zgodę, żeby rozpocząć skan.");return}
  try{
    const payload={url:$("#url").value,mode:scanDraft.mode,consent:true,ajax:!!scanDraft.ajax};
    if(prefs.spiderMin>0)payload.spider_minutes=prefs.spiderMin;
    if(prefs.scanMin>0)payload.max_scan_minutes=prefs.scanMin;
    await api("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    poll();
  }catch(err){
    if(/adres|port|http/i.test(err.message))fieldError("url",err.message);
    else setMsg("err",esc(err.message));
  }
}

/* ======================================================
   SZCZEGÓŁY ZAGROŻENIA
   ====================================================== */
function copyDevMessage(i){
  const f=current&&current.real[i];
  if(!f)return;
  const lines=[
    `Cześć, przeskanowałem stronę ${cleanHost(current.target)} w systemie ${APP_SHORT} i wykryto problem bezpieczeństwa (${f.tier_label}):`,
    ``,
    `Problem: ${f.title}`,
    `Gdzie: ${f.uri||f.path}${f.param?` (parametr: ${f.param})`:""}`,
    `Nazwa techniczna: ${f.name}${f.cwe?` (CWE-${f.cwe})`:""}`,
    f.owasp&&f.owasp!=="-"?`Kategoria OWASP: ${f.owasp}`:null,
    ``,
    `Zalecane rozwiązanie:`,
    f.solution||"Sprawdź konfigurację zabezpieczeń dla wskazanego adresu.",
  ].filter(x=>x!==null).join("\n");
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(lines).then(()=>setMsg("ok","Skopiowano wiadomość."));
  }else{
    showTextDialog("Wiadomość dla informatyka",lines);
  }
}

function renderDetail(v,i){
  const f=current.real[i];
  if(!f){go("threats");return}
  const channel=formatChannelHuman(f);
  const impacts=categoryImpacts(f.category);
  const steps=categoryPlainSteps(f.category,f.solution);
  const subLine=`${categoryPlainType(f.category)} · ${channel}`;
  const done=isFixed(current.id,f);
  const pi=paramInfo(f);

  v.innerHTML=`
    <div class="crumb">
      <button type="button" onclick="go('threats')">Zacznij naprawę</button>
      <span>/</span>
      <b>${esc(f.title)}</b>
    </div>

    <div class="detail-head">
      <div class="row-ico lg ${f.tier}">${categoryIcon(f.category)}</div>
      <div class="detail-head-text">
        <h2>${esc(f.title)}</h2>
        <span class="detail-sub">${esc(subLine)}</span>
      </div>
      <button type="button" id="fix-toggle" class="btn ${done?"ghost":"sm"}" onclick="toggleFixed(null,${i})">
        ${done?"✓ Oznaczono jako naprawione":"Oznacz jako naprawione"}
      </button>
      <span class="badge ${done?"ok":f.tier}" id="detail-badge">${done?"Naprawione":esc(f.tier_label)}</span>
    </div>

    <div class="detail-grid">
      ${threatVisual(f)}

      <div class="glass det-card">
        <h4>Szczegóły wykrycia</h4>
        <div class="kv"><span class="kv-k">Rodzaj problemu</span><span class="kv-v">${esc(categoryPlainType(f.category))}</span></div>
        <div class="kv"><span class="kv-k">Gdzie wykryto</span><span class="kv-v mono red">${esc(formatPlace(f.path))}</span></div>
        <div class="kv"><span class="kv-k">${pi?esc(pi.kind):"Czego dotyczy"}</span><span class="kv-v${pi?" mono":""}">${esc(pi?f.param:f.name)}</span></div>
        <div class="kv"><span class="kv-k">Połączenie</span><span class="kv-v">${esc(channel)}</span></div>
        <div class="kv"><span class="kv-k">Kiedy wykryto</span><span class="kv-v">${esc(fmtRelative(current.created_at))}</span></div>
        ${confidenceHtml(f)}
      </div>
    </div>

    <div class="impacts">
      ${impacts.map(([ico,txt])=>`<span class="impact-pill">${ICONS[ico]||ICONS.shield}<span>${esc(txt)}</span></span>`).join("")}
    </div>

    <div class="fix-banner">
      <div class="fix-top">
        <div class="fix-left">
          <div class="fix-ico">${ICONS.checkBox}</div>
          <div>
            <div class="fix-kicker">Zalecane działanie</div>
            <div class="fix-title">Jak to naprawić</div>
          </div>
        </div>
        <button type="button" class="btn" id="toggle-fix-btn" onclick="toggleFixBody()">Pokaż instrukcję →</button>
      </div>

      <div class="fix-body" id="fix-body">
        <div class="fix-grid">
          <div class="fix-box">
            <h5>Na czym polega problem?</h5>
            <p>${esc(f.description)||"Skaner wykrył ustawienie strony, które warto poprawić, aby zwiększyć bezpieczeństwo odwiedzających."}</p>
          </div>
          <div class="fix-box">
            <h5>Co warto zrobić krok po kroku</h5>
            <ol class="fix-steps">${steps.map(s=>`<li>${esc(s)}</li>`).join("")}</ol>
          </div>
        </div>

        <div class="fix-actions-row">
          <span style="font-size:12.5px;color:var(--green-text)">Nie wprowadzasz zmian samodzielnie? Wyślij gotowy opis do osoby od strony:</span>
          <button type="button" class="btn ghost sm" onclick="copyDevMessage(${i})">${ICONS.copy} Kopiuj wiadomość dla informatyka</button>
        </div>

        <details class="tech-details">
          <summary>Szczegóły techniczne (dla programisty / administratora)</summary>
          <div class="tech-meta">
            <span class="tech-chip">Alert: ${esc(f.name)}</span>
            <span class="tech-chip">Wystąpień: ${f.occurrences}</span>
            <span class="tech-chip">Ryzyko: ${esc(f.severity)}</span>
            <span class="tech-chip">Pewność: ${esc(f.confidence)}</span>
            ${f.cwe?`<span class="tech-chip">CWE-${f.cwe}</span>`:""}
            ${f.owasp&&f.owasp!=="-"?`<span class="tech-chip">${esc(f.owasp)}</span>`:""}
          </div>
          ${f.solution?`<p style="margin:10px 0 0;font-size:12.5px;color:var(--muted-strong)"><b>Zalecenie techniczne:</b> ${esc(f.solution)}</p>`:""}
          ${(f.attack||f.evidence)?`<pre class="evidence-pre">${f.attack?"Wysłana próba: "+esc(f.attack)+"\n":""}${f.evidence?"Odpowiedź serwera: "+esc(f.evidence):""}</pre>`:""}
        </details>
      </div>
    </div>`;
  startThreatVisual(f);
}
function toggleFixBody(){
  const b=$("#fix-body"), btn=$("#toggle-fix-btn");
  if(!b)return;
  const open=b.classList.toggle("open");
  btn.textContent=open?"Ukryj instrukcję ↑":"Pokaż instrukcję →";
}

/* ======================================================
   TAB 4: HISTORIA I RAPORTY
   ====================================================== */
async function renderHistory(v){
  const list=await api("/api/scans");
  v.innerHTML=`
    <div class="section-label" style="margin-top:4px">
      <h2>Wykonane skany</h2>
      <span>Łącznie: ${list.length}</span>
    </div>
    <div class="list">
      ${list.length?list.map(s=>`
        <div class="row" onclick="openScan(${s.id})">
          <div class="row-ico ${s.real?"high":"neutral"}">${ICONS.globe}</div>
          <div class="t">
            <b>${esc(cleanHost(s.target))}${current&&current.id===s.id?' <span class="active-tag">otwarty</span>':""}</b>
            <span class="row-sub">Skan #${s.id} · ${esc(scanLabel(s))}</span>
          </div>
          <span class="badge ${s.real?"high":"ok"}">${s.real?`${s.real} do naprawy`:"Bezpieczna"}</span>
          <div class="row-actions" onclick="event.stopPropagation()">
            <a class="btn ghost sm" href="/api/scans/${s.id}/report.html" target="_blank" title="Otwórz pełny raport HTML">HTML</a>
            <button class="btn ghost sm" type="button" onclick="printScan(${s.id})" title="Zapisz jako PDF / Drukuj">PDF</button>
            <button class="btn del" type="button" onclick="deleteScan(event,${s.id})">Usuń</button>
          </div>
        </div>`).join(""):'<div class="empty">Brak zapisanych skanów. Przejdź do zakładki <b>Nowy skan</b>, żeby wykonać pierwszy skan.</div>'}
    </div>`;
}
async function printScan(id){await load(id);go("dash");setTimeout(()=>window.print(),150)}

/* ======================================================
   TAB 5: USTAWIENIA (NATYCHMIASTOWE, BEZ CZEKANIA NA DOCKER)
   ====================================================== */
function statusRowsHtml(st){
  if(!st){
    return `
      <div class="set-row"><div>Program Docker<span class="set-row-sub">Sprawdzanie w tle…</span></div><span class="badge medium">…</span></div>
      <div class="set-row"><div>Praca w tle<span class="set-row-sub">Włącza się samoczynnie przy starcie skanu</span></div><span class="badge medium">…</span></div>
      <div class="set-row"><div>Skaner OWASP ZAP<span class="set-row-sub">Narzędzie, które sprawdza stronę</span></div><span class="badge medium">…</span></div>`;
  }
  return `
    <div class="set-row">
      <div>Program Docker<span class="set-row-sub">${st.docker_path?esc(st.docker_path):"Wymagany do uruchamiania skanera na żywo"}</span></div>
      <span class="badge ${st.docker_found?"ok":"high"}">${st.docker_found?"Zainstalowany":"Nie znaleziono"}</span>
    </div>
    <div class="set-row">
      <div>Praca w tle<span class="set-row-sub">Włącza się samoczynnie przy starcie skanu</span></div>
      <span class="badge ${st.docker_running?"ok":"medium"}">${st.docker_running?"Działa":"Uśpiony"}</span>
    </div>
    <div class="set-row">
      <div>Skaner OWASP ZAP<span class="set-row-sub">Narzędzie, które sprawdza stronę</span></div>
      <span class="badge ${st.zap_image_ready?"ok":"medium"}">${st.zap_image_ready?"Gotowy":"Pobierze się sam"}</span>
    </div>`;
}
function dbRowsHtml(st){
  return `
    <div class="set-row">
      <div>Zapisane skany<span class="set-row-sub">Łącznie ostrzeżeń: ${st?st.findings_count:"…"}</span></div>
      <span class="badge ok">${st?st.scans_count:"…"}</span>
    </div>
    <div class="set-row">
      <div>Plik z historią<span class="set-row-sub">Zapisany na tym komputerze</span></div>
      <code>${esc(baseName(st?st.db_path:"scans.db"))}</code>
    </div>`;
}
async function fetchStatusAsync(force=false){
  if(statusLoading||(cachedStatus&&!force))return;
  statusLoading=true;
  clearTimeout(statusRetryTimer);statusRetryTimer=null;
  try{
    cachedStatus=await api("/api/status");
    const eng=$("#set-engine-rows");if(eng)eng.innerHTML=statusRowsHtml(cachedStatus);
    const dbBox=$("#set-db-rows");if(dbBox)dbBox.innerHTML=dbRowsHtml(cachedStatus);
    if(view==="settings"&&cachedStatus&&cachedStatus.docker_found&&!cachedStatus.docker_running){
      statusRetryTimer=setTimeout(()=>fetchStatusAsync(true),5000);
    }
  }catch(_){}
  finally{statusLoading=false}
}

function renderSettings(forceStatus=false){
  const v=$("#view");
  const seg=(group,val,items)=>`<div class="seg">${items.map(([k,lbl])=>
    `<button type="button" class="${val===k?"on":""}" onclick="setPref('${group}','${k}')">${lbl}</button>`
  ).join("")}</div>`;
  const sw=(key,checked,extra="")=>`<label class="switch"><input type="checkbox" ${checked?"checked":""} onchange="togglePref('${key}',this.checked)" ${extra}><span></span></label>`;

  const notifSupported="Notification" in window;
  const notifDenied=notifSupported&&Notification.permission==="denied";

  v.innerHTML=`
    <div class="settings-grid" style="margin-top:6px">
      <div class="glass set-card">
        <h3>Wygląd</h3>
        <div class="sub">Kolory panelu</div>

        <div class="set-row">
          <div>Motyw kolorystyczny<span class="set-row-sub">Jasny w dzień, ciemny wieczorem</span></div>
          ${seg("theme",prefs.theme,[["light","Jasny"],["dark","Ciemny"],["system","Systemowy"]])}
        </div>

      </div>

      <div class="glass set-card">
        <h3>Skanowanie i powiadomienia</h3>
        <div class="sub">Stosowane automatycznie w zakładce Nowy skan</div>

        <div class="set-row">
          <div>Domyślny tryb skanu<span class="set-row-sub">Na start polecamy Szybki przegląd</span></div>
          <select class="set-select" onchange="setPref('mode',this.value)">
            <option value="baseline" ${prefs.mode==="baseline"?"selected":""}>Szybki przegląd</option>
            <option value="focused" ${prefs.mode==="focused"?"selected":""}>Dokładny przegląd</option>
            <option value="full" ${prefs.mode==="full"?"selected":""}>Pełny przegląd</option>
          </select>
        </div>

        <div class="set-row">
          <div>Dynamiczne zakładki (AJAX)<span class="set-row-sub">Dla nowoczesnych sklepów i aplikacji (React, Angular)</span></div>
          ${sw("ajax",prefs.ajax)}
        </div>

        <div class="set-row">
          <div>Limit szukania podstron<span class="set-row-sub">Maksymalny czas zbierania linków na stronie</span></div>
          <select class="set-select" onchange="setPref('spiderMin',Number(this.value))">
            <option value="0" ${prefs.spiderMin===0?"selected":""}>Domyślny (2 min)</option>
            <option value="1" ${prefs.spiderMin===1?"selected":""}>Szybki (1 min)</option>
            <option value="3" ${prefs.spiderMin===3?"selected":""}>Dokładniejszy (3 min)</option>
            <option value="5" ${prefs.spiderMin===5?"selected":""}>Bardzo dokładny (5 min)</option>
          </select>
        </div>

        <div class="set-row">
          <div>Limit czasu dokładnego skanu<span class="set-row-sub">Dotyczy dokładnego i pełnego przeglądu</span></div>
          <select class="set-select" onchange="setPref('scanMin',Number(this.value))">
            <option value="0" ${prefs.scanMin===0?"selected":""}>Domyślny (15 min)</option>
            <option value="5" ${prefs.scanMin===5?"selected":""}>Krótki (5 min)</option>
            <option value="10" ${prefs.scanMin===10?"selected":""}>Średni (10 min)</option>
            <option value="20" ${prefs.scanMin===20?"selected":""}>Długi (20 min)</option>
            <option value="30" ${prefs.scanMin===30?"selected":""}>Wyczerpujący (30 min)</option>
          </select>
        </div>

        <div class="set-row">
          <div>Dźwięk po zakończeniu skanu<span class="set-row-sub">Delikatny sygnał po zakończeniu (<a href="javascript:void(0)" onclick="playDoneSound()" style="color:var(--fg);text-decoration:underline;text-underline-offset:2px;font-weight:550">odsłuchaj</a>)</span></div>
          ${sw("sound",prefs.sound)}
        </div>

        <div class="set-row">
          <div>Powiadomienie na pulpicie<span class="set-row-sub">${notifDenied?"Zablokowane w ustawieniach przeglądarki":"Pokaże dymek systemowy po zakończeniu skanu"}</span></div>
          ${sw("notify",prefs.notify,notifDenied?"disabled":"")}
        </div>
      </div>

      <div class="glass set-card">
        <h3>Silnik skanowania na Twoim komputerze</h3>
        <div class="sub">Skaner działa w programie Docker na tym komputerze</div>
        <div id="set-engine-rows">${statusRowsHtml(cachedStatus)}</div>
        <div class="set-actions">
          <button type="button" class="btn sm" id="btn-start-docker" onclick="startDockerNow()">Uruchom i przygotuj silnik</button>
        </div>
      </div>

      <div class="glass set-card">
        <h3>Dane i historia skanów</h3>
        <div class="sub">Wszystkie wyniki przechowywane są lokalnie wyłącznie na Twoim komputerze</div>
        <div id="set-db-rows">${dbRowsHtml(cachedStatus)}</div>
        <div class="set-actions">
          <a class="btn ghost sm" href="/api/scans/export" download="agentguard-historia-skanow.json">Pobierz kopię (JSON)</a>
          <button type="button" class="btn ghost sm" onclick="resetPrefs()">Przywróć ustawienia</button>
          <button type="button" class="btn del" onclick="clearAllHistory()">Wyczyść historię</button>
        </div>
      </div>
    </div>`;

  fetchStatusAsync(forceStatus);
}

function setPref(key,val){
  prefs[key]=val;persistPrefs();
  if(key==="theme")applyAppearance();
  if(key==="mode")scanDraft.mode=val;
  renderSettings(false);
  setMsg("ok","Zapisano ustawienie.");
}
function toggleApiKeyVis(){
  const inp=$("#anim-api-key"), btn=$("#anim-api-toggle");
  if(!inp||!btn)return;
  const show=inp.type==="password";
  inp.type=show?"text":"password";
  btn.textContent=show?"Ukryj":"Pokaż";
}
function saveAnimApiKey(){
  const inp=$("#anim-api-key");
  if(!inp)return;
  const val=inp.value.trim();
  prefs.animApiKey=val;
  persistPrefs();
  renderSettings(false);
  setMsg("ok",val?"Zapisano klucz API lokalnie w przeglądarce.":"Wyczyszczono pole klucza API.");
}
function clearAnimApiKey(){
  prefs.animApiKey="";
  persistPrefs();
  renderSettings(false);
  setMsg("ok","Usunięto zapisany klucz API.");
}
async function togglePref(key,checked){
  if(key==="notify"&&checked&&"Notification" in window){
    if(Notification.permission==="default"){
      const perm=await Notification.requestPermission();
      if(perm!=="granted"){prefs.notify=false;persistPrefs();renderSettings(false);setMsg("err","Przeglądarka nie udzieliła zgody na powiadomienia.");return}
    }else if(Notification.permission==="denied"){prefs.notify=false;persistPrefs();renderSettings(false);return}
  }
  prefs[key]=!!checked;
  if(key==="ajax")scanDraft.ajax=!!checked;
  persistPrefs();
  if(key==="sound"&&checked)playDoneSound();
  setMsg("ok","Zapisano ustawienie.");
}
async function resetPrefs(){
  if(!await askConfirm({title:"Przywrócić ustawienia?",text:"Wygląd i opcje skanu wrócą do domyślnych.",ok:"Przywróć",danger:false}))return;
  prefs={...DEFAULT_PREFS};scanDraft.mode=prefs.mode;scanDraft.ajax=prefs.ajax;
  persistPrefs();applyAppearance();renderSettings(false);
  setMsg("ok","Przywrócono domyślne ustawienia aplikacji.");
}
async function clearAllHistory(){
  if(!await askConfirm({title:"Wyczyścić historię?",text:"Wszystkie zapisane skany zostaną usunięte. Tego nie da się cofnąć.",ok:"Wyczyść historię"}))return;
  try{
    const res=await api("/api/scans",{method:"DELETE"});
    current=null;cachedStatus=null;
    setMsg("ok",`Wyczyszczono historię (usunięto skanów: ${res.deleted_count}).`);
    renderSettings(true);updateChrome();
  }catch(err){setMsg("err",esc(err.message))}
}
async function startDockerNow(){
  const btn=$("#btn-start-docker");if(btn)btn.disabled=true;
  setMsg("info",'<span class="spin"></span><span>Uruchamiam Docker Desktop i przygotowuję silnik skanujący…</span>');
  try{
    cachedStatus=await api("/api/docker/start",{method:"POST"});
    setMsg("ok","Wszystko gotowe! Silnik skanujący działa poprawnie.");
    renderSettings(false);
  }catch(err){setMsg("err",esc(err.message));if(btn)btn.disabled=false}
}
async function deleteScan(e,id){
  e.stopPropagation();
  const target=e.currentTarget.closest(".row").querySelector("b").textContent.replace(/\s*otwarty$/,"");
  if(!await askConfirm({title:"Usunąć skan?",text:`Skan #${id} strony ${target} zniknie z historii.`,ok:"Usuń"}))return;
  try{
    await api("/api/scans/"+id,{method:"DELETE"});
    if(current&&current.id===id){
      const left=await api("/api/scans");
      current=left.length?await api("/api/scans/"+left[0].id):null;
    }
    cachedStatus=null;
    setMsg("ok",`Usunięto skan #${id} z historii.`);
    render();
  }catch(err){setMsg("err",esc(err.message))}
}
async function openScan(id){await load(id);go("dash")}

init();
</script>
</body>
</html>
"""
