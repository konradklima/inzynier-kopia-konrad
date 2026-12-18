"""Strona panelu WWW dla aplikacji Bezpieczna Strona w stylu iOS Liquid Glass.

Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych
z wykorzystaniem architektury wieloagentowej.
"""

PAGE = r"""<!doctype html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bezpieczna Strona</title>
<link id="tab-favicon-ico" rel="icon" href="/favicon.ico?v=3" sizes="any">
<link id="tab-favicon" rel="icon" type="image/png" sizes="64x64" href="/favicon.png?v=3">
<link rel="shortcut icon" type="image/png" href="/favicon.png?v=3">
<link rel="apple-touch-icon" sizes="64x64" href="/apple-touch-icon.png?v=3">
<link rel="mask-icon" href="/favicon.svg?v=3" color="#3d4c68">
<style>
:root{
  --fg:#0f172a;
  --muted:#64748b;
  --muted-strong:#334155;
  --glass-shell:rgba(255,255,255,.84);
  --glass-sidebar:rgba(246,249,255,.72);
  --glass-card:linear-gradient(145deg,rgba(255,255,255,.90) 0%,rgba(255,255,255,.72) 100%);
  --glass-card-solid:rgba(255,255,255,.88);
  --glass-subtle:rgba(255,255,255,.55);
  --glass-hover:rgba(255,255,255,.86);
  --glass-border:rgba(255,255,255,.84);
  --glass-border-soft:rgba(148,163,184,.24);
  --glass-highlight:rgba(255,255,255,.92);
  --glass-shadow:0 8px 20px rgba(15,23,42,.06),inset 0 1px 0 rgba(255,255,255,.88);
  --shell-shadow:0 16px 40px rgba(15,23,42,.11),0 2px 10px rgba(15,23,42,.05),inset 0 1px 0 rgba(255,255,255,.9);
  --blue:#465775;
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
  --yellow-text:#854d0e;
  --yellow-bg:rgba(234,179,8,.16);
  --yellow-line:rgba(234,179,8,.3);
  --green:#34c759;
  --green-text:#15803d;
  --green-bg:rgba(52,199,89,.14);
  --green-line:rgba(52,199,89,.32);
  --bar:rgba(100,116,139,.20);
  --ring-center:rgba(255,255,255,.92);
  --control-bg:rgba(238,243,252,.78);
  --control-bg-hover:rgba(230,238,250,.96);
  --control-input-bg:rgba(255,255,255,.96);
  --control-border:rgba(15,23,42,.15);
  --control-border-strong:rgba(15,23,42,.24);
  --inner-card-bg:rgba(241,245,252,.74);
  --inner-card-hover:rgba(234,241,252,.94);
}
html[data-theme="dark"]{
  color-scheme:dark;
  --fg:#f1f5f9;
  --muted:#94a3b8;
  --muted-strong:#cbd5e1;
  --glass-shell:rgba(13,19,34,.88);
  --glass-sidebar:rgba(9,13,24,.78);
  --glass-card:linear-gradient(145deg,rgba(32,43,68,.78) 0%,rgba(20,27,45,.66) 100%);
  --glass-card-solid:rgba(24,32,52,.86);
  --glass-subtle:rgba(255,255,255,.06);
  --glass-hover:rgba(255,255,255,.11);
  --glass-border:rgba(255,255,255,.14);
  --glass-border-soft:rgba(255,255,255,.09);
  --glass-highlight:rgba(255,255,255,.16);
  --glass-shadow:0 8px 22px rgba(0,0,0,.30),inset 0 1px 0 rgba(255,255,255,.12);
  --shell-shadow:0 18px 44px rgba(0,0,0,.48),0 2px 12px rgba(0,0,0,.32),inset 0 1px 0 rgba(255,255,255,.14);
  --blue:#b8c7e0;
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
  --yellow-text:#fde047;
  --yellow-bg:rgba(250,204,21,.16);
  --yellow-line:rgba(250,204,21,.3);
  --green:#30d158;
  --green-text:#6ee790;
  --green-bg:rgba(48,209,88,.16);
  --green-line:rgba(48,209,88,.32);
  --bar:rgba(203,213,225,.18);
  --ring-center:rgba(18,25,41,.94);
  --control-bg:rgba(255,255,255,.06);
  --control-bg-hover:rgba(255,255,255,.11);
  --control-input-bg:rgba(24,32,52,.86);
  --control-border:rgba(255,255,255,.15);
  --control-border-strong:rgba(255,255,255,.24);
  --inner-card-bg:rgba(255,255,255,.06);
  --inner-card-hover:rgba(255,255,255,.11);
}

*{box-sizing:border-box}
button,input,select,textarea{font-family:inherit;font-size:inherit;line-height:inherit}
html,body{min-height:100%}
body{
  margin:0;
  padding:clamp(10px,1.8vw,22px) clamp(10px,2vw,24px);
  font:14px/1.5 -apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","Inter","Segoe UI",Roboto,sans-serif;
  color:var(--fg);
  background:#e8f0fc;
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
  transition:color .2s;
  position:relative;
  overflow-x:hidden;
}
body::before{
  content:"";
  position:fixed;
  inset:0;
  z-index:-1;
  pointer-events:none;
  background:
    radial-gradient(circle at 12% 16%,rgba(147,197,253,.72) 0%,transparent 42%),
    radial-gradient(circle at 86% 14%,rgba(216,180,254,.68) 0%,transparent 44%),
    radial-gradient(circle at 78% 86%,rgba(167,243,208,.62) 0%,transparent 46%),
    radial-gradient(circle at 18% 84%,rgba(254,205,211,.6) 0%,transparent 42%),
    linear-gradient(135deg,#e8f0fc 0%,#eef2fb 50%,#e6f4f1 100%);
  transform:translateZ(0);
}
html[data-theme="dark"] body{background:#050814}
html[data-theme="dark"] body::before{
  background:
    radial-gradient(circle at 14% 18%,rgba(56,82,138,.36) 0%,transparent 44%),
    radial-gradient(circle at 86% 16%,rgba(104,76,166,.30) 0%,transparent 46%),
    radial-gradient(circle at 78% 84%,rgba(45,108,136,.24) 0%,transparent 46%),
    radial-gradient(circle at 16% 86%,rgba(130,62,102,.18) 0%,transparent 42%),
    linear-gradient(145deg,#050814 0%,#0a1024 55%,#070c1b 100%);
}
body.nav-open{overflow:hidden}

/* Główne szklane okno iOS Liquid Glass (bez ciężkiego pełnoekranowego blur) */
.shell{
  width:100%;
  max-width:min(1440px,100%);
  min-height:calc(100vh - 44px);
  margin:0 auto;
  background:var(--glass-shell);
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
  background:var(--control-bg);
  border:1px solid var(--control-border);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  font-size:11.5px;font-weight:600;color:var(--muted-strong);
  white-space:nowrap;
}
.tb-stop-btn{
  display:inline-flex;align-items:center;gap:5px;
  padding:5px 11px;border-radius:999px;
  background:var(--red-bg);color:var(--red-text);
  border:1px solid var(--red-line);
  font:inherit;font-size:11.5px;font-weight:650;cursor:pointer;
  white-space:nowrap;transition:background .14s,transform .12s,opacity .14s;
}
.tb-stop-btn:hover{background:rgba(255,59,48,.22);transform:translateY(-1px)}
.tb-stop-btn:disabled{opacity:.55;cursor:default;transform:none}
.tb-stop-btn svg{width:11px;height:11px;flex:none}
.pulse-dot{
  width:7px;height:7px;border-radius:50%;
  background:var(--green);
  box-shadow:0 0 0 3px rgba(52,199,89,.22);
  flex:none;
}
.pulse-dot.busy{
  background:var(--blue);
  box-shadow:0 0 0 3px rgba(148,176,220,.28);
  animation:pulseBusy 1.4s ease-in-out infinite;
}
@keyframes pulseBusy{
  0%,100%{transform:scale(1);opacity:1}
  50%{transform:scale(1.3);opacity:.65}
}

/* Przycisk rozsuwanego panelu mobilnego i tło szuflady */
.mob-menu-btn{
  display:none;align-items:center;gap:8px;
  padding:6px 12px 6px 10px;border-radius:999px;
  background:var(--control-bg);border:1px solid var(--control-border);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  color:var(--fg);font-size:12.5px;font-weight:650;cursor:pointer;
  transition:background .15s,border-color .15s,transform .12s;
  white-space:nowrap;flex:none;
}
.mob-menu-btn:hover{background:var(--control-bg-hover)}
.mob-menu-btn:active{transform:scale(.97)}
.mob-burger{display:flex;flex-direction:column;gap:3.5px;width:15px;flex:none}
.mob-burger i{
  display:block;height:2px;border-radius:2px;background:currentColor;
  transition:transform .22s cubic-bezier(.22,1,.36,1),opacity .18s;
}
.mob-burger i:nth-child(2){width:11px}
.mob-menu-btn[aria-expanded="true"] .mob-burger i:nth-child(1){transform:translateY(5.5px) rotate(45deg)}
.mob-menu-btn[aria-expanded="true"] .mob-burger i:nth-child(2){opacity:0}
.mob-menu-btn[aria-expanded="true"] .mob-burger i:nth-child(3){transform:translateY(-5.5px) rotate(-45deg)}
.mob-menu-lbl{max-width:120px;overflow:hidden;text-overflow:ellipsis}
.mob-menu-badge{
  min-width:18px;height:18px;padding:0 5px;border-radius:999px;
  display:inline-grid;place-items:center;font-size:10.5px;font-weight:750;
  background:var(--red-bg);color:var(--red-text);border:1px solid var(--red-line);
}
.mob-close-btn{
  display:none;width:30px;height:30px;border-radius:10px;padding:0;
  place-items:center;cursor:pointer;margin-left:auto;flex:none;
  background:var(--control-bg);border:1px solid var(--control-border);color:var(--muted-strong);
  font-size:18px;line-height:1;
}
.mob-close-btn:hover{background:var(--control-bg-hover);color:var(--fg)}
.nav-backdrop{
  display:none;position:fixed;inset:0;z-index:9500;
  background:rgba(15,23,42,.38);opacity:0;pointer-events:none;
  transition:opacity .24s ease;
}
html[data-theme="dark"] .nav-backdrop{background:rgba(2,6,18,.64)}
.mob-drawer-foot{display:none}

/* iPhone Dynamic Island (jasne szkło w trybie jasnym, ciemne szkło w trybie ciemnym) */
.dynamic-island{
  position:relative;
  display:inline-flex;align-items:center;justify-content:center;gap:10px;
  padding:7px 18px;
  border-radius:999px;
  background:linear-gradient(180deg,rgba(255,255,255,.95) 0%,rgba(244,248,255,.92) 100%);
  color:#0f172a;
  border:1px solid rgba(15,23,42,.12);
  box-shadow:0 6px 16px rgba(15,23,42,.08),inset 0 1px 0 rgba(255,255,255,.98);
  font-size:12.5px;font-weight:600;letter-spacing:.005em;
  cursor:pointer;
  transition:transform .16s ease,box-shadow .16s ease,background-color .16s ease;
  max-width:620px;min-width:0;overflow:hidden;
}
.dynamic-island:hover{
  transform:scale(1.02);
  background:linear-gradient(180deg,rgba(255,255,255,.98) 0%,rgba(246,249,255,.95) 100%);
  box-shadow:0 8px 20px rgba(15,23,42,.11),inset 0 1px 0 #fff;
}
html[data-theme="dark"] .dynamic-island{
  background:linear-gradient(180deg,rgba(16,22,38,.96) 0%,rgba(6,10,20,.98) 100%);
  color:#f8fafc;
  border-color:rgba(255,255,255,.18);
  box-shadow:0 8px 20px rgba(0,0,0,.44),inset 0 1px 0 rgba(255,255,255,.16);
}
html[data-theme="dark"] .dynamic-island:hover{
  background:linear-gradient(180deg,rgba(22,30,50,.98) 0%,rgba(8,12,24,.98) 100%);
  box-shadow:0 10px 24px rgba(0,0,0,.52),inset 0 1px 0 rgba(255,255,255,.22);
}
.di-dot{width:8px;height:8px;border-radius:50%;flex:none}
.di-dot.ok{background:#22c55e;box-shadow:0 0 8px rgba(34,197,94,.45)}
.di-dot.warn{background:#f59e0b;box-shadow:0 0 8px rgba(245,158,11,.45)}
.di-dot.bad{background:#ef4444;box-shadow:0 0 8px rgba(239,68,68,.45)}
.di-dot.blue{background:#2e5bff;box-shadow:0 0 8px rgba(46,91,255,.45)}
html[data-theme="dark"] .di-dot.ok{background:#34c759;box-shadow:0 0 10px #34c759}
html[data-theme="dark"] .di-dot.warn{background:#ff9f0a;box-shadow:0 0 10px #ff9f0a}
html[data-theme="dark"] .di-dot.bad{background:#ff453a;box-shadow:0 0 10px #ff453a}
html[data-theme="dark"] .di-dot.blue{background:#cbd5e1;box-shadow:0 0 10px rgba(203,213,225,.75)}
.di-main{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:0 1 auto;min-width:0}
.di-tag{
  padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;
  background:rgba(15,23,42,.06);color:#334155;white-space:nowrap;flex:none;
}
.di-tag.ok{background:var(--green-bg);color:var(--green-text)}
.di-tag.warn{background:var(--orange-bg);color:var(--orange-text)}
.di-tag.bad{background:var(--red-bg);color:var(--red-text)}
.di-tag.blue{background:rgba(46,91,255,.11);color:#234ce6}
html[data-theme="dark"] .di-tag{background:rgba(255,255,255,.14);color:#e2e8f0}
html[data-theme="dark"] .di-tag.ok{background:rgba(52,199,89,.24);color:#86efac}
html[data-theme="dark"] .di-tag.warn{background:rgba(255,159,10,.24);color:#fcd34d}
html[data-theme="dark"] .di-tag.bad{background:rgba(255,69,58,.26);color:#fca5a5}
html[data-theme="dark"] .di-tag.blue{background:rgba(226,232,240,.16);color:#e2e8f0}
.di-sep{color:var(--muted);opacity:.55;flex:none}
.di-sub{font-size:11.5px;color:var(--muted-strong);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;flex:0 1 auto;min-width:0;max-width:260px}
html[data-theme="dark"] .di-sep{color:#e2e8f0;opacity:.35}
html[data-theme="dark"] .di-sub{color:rgba(226,232,240,.74)}
.dynamic-island.scanning{
  border-color:rgba(46,91,255,.38);
  box-shadow:0 8px 24px rgba(46,91,255,.16),inset 0 1px 0 rgba(255,255,255,.95);
}
html[data-theme="dark"] .dynamic-island.scanning{
  border-color:rgba(91,140,255,.48);
  box-shadow:0 10px 28px rgba(46,91,255,.28),inset 0 1px 0 rgba(255,255,255,.18);
}
.dynamic-island.scanning::after{
  content:"";position:absolute;left:10px;right:10px;bottom:0;height:2.5px;border-radius:999px;
  background:linear-gradient(90deg,transparent 0%,#2e5bff 45%,#60a5fa 55%,transparent 100%);
  background-size:200% 100%;
  animation:diBeam 1.6s ease-in-out infinite;
  pointer-events:none;
}
html[data-theme="dark"] .dynamic-island.scanning::after{
  background:linear-gradient(90deg,transparent 0%,#5b8cff 45%,#93c5fd 55%,transparent 100%);
  background-size:200% 100%;
}
@keyframes diBeam{
  0%{background-position:150% 0}
  100%{background-position:-50% 0}
}

.tb-theme-btn{
  width:32px;height:32px;border-radius:50%;
  display:grid;place-items:center;cursor:pointer;
  background:var(--control-bg);
  border:1px solid var(--control-border);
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
  width:clamp(204px,18vw,248px);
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
  padding:20px clamp(16px,2.4vw,30px) 14px;
  display:flex;align-items:center;justify-content:space-between;
  gap:16px;flex-wrap:wrap;
}
.head-left{min-width:0}
header h1{font-size:21px;font-weight:750;letter-spacing:-.025em;margin:0;color:var(--fg)}
.sub{color:var(--muted-strong);font-size:12.5px;margin-top:3px;opacity:.88}
.head-actions{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.head-actions .btn{height:42px;padding:0 19px}
.head-actions .btn.ghost{font-size:14.25px;font-weight:650}
.head-actions .btn.ghost svg{width:15.5px;height:15.5px}

/* Przyciski (dopasowane do trybu jasnego i ciemnego) */
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:8px;
  background:#2e5bff;
  color:#fff;border:1px solid #2e5bff;
  border-radius:11px;padding:10px 19px;
  font:inherit;font-weight:650;font-size:13.5px;cursor:pointer;
  box-shadow:0 1px 2px rgba(15,23,42,.08);
  transition:transform .12s,box-shadow .15s,background .15s,border-color .15s;
  white-space:nowrap;text-decoration:none;
}
.btn svg{width:15px;height:15px;flex:none}
.btn:hover{background:#234ce6;border-color:#234ce6;box-shadow:0 2px 6px rgba(46,91,255,.22)}
.btn:active{transform:translateY(1px)}
.btn:disabled{opacity:.55;cursor:default;transform:none}
html[data-theme="dark"] .btn:not(.warn):not(.danger):not(.ghost):not(.del){
  background:#3b6dff;
  color:#fff;border:1px solid rgba(147,184,255,.28);
  box-shadow:0 2px 8px rgba(0,0,0,.32);
}
html[data-theme="dark"] .btn:not(.warn):not(.danger):not(.ghost):not(.del):hover{
  background:#4e7dff;border-color:rgba(167,199,255,.42);
  box-shadow:0 4px 12px rgba(59,109,255,.28);
}
.btn.warn{
  background:#e0640f;border-color:#e0640f;color:#fff;
  box-shadow:0 1px 2px rgba(15,23,42,.08);
}
.btn.warn:hover{background:#c8570b;border-color:#c8570b;box-shadow:0 2px 6px rgba(224,100,15,.22)}
html[data-theme="dark"] .btn.warn{background:#e56b16;border-color:rgba(255,186,128,.28);box-shadow:0 2px 8px rgba(0,0,0,.3)}
html[data-theme="dark"] .btn.warn:hover{background:#f07a24;border-color:rgba(255,196,144,.42)}
.btn.danger{
  background:#d93a3f;border-color:#d93a3f;color:#fff;
  box-shadow:0 1px 2px rgba(15,23,42,.08);
}
.btn.danger:hover{background:#c22f34;border-color:#c22f34;box-shadow:0 2px 6px rgba(217,58,63,.22)}
html[data-theme="dark"] .btn.danger{background:#e04348;border-color:rgba(255,148,152,.28);box-shadow:0 2px 8px rgba(0,0,0,.3)}
html[data-theme="dark"] .btn.danger:hover{background:#eb555a;border-color:rgba(255,166,170,.42)}
.btn.ghost{
  background:rgba(255,255,255,.86);
  color:#0f172a;border:1px solid #d5dbe6;
  box-shadow:0 1px 2px rgba(15,23,42,.04);
}
.btn.ghost:hover{background:rgba(248,250,252,.98);border-color:#b8c2d4;box-shadow:0 2px 5px rgba(15,23,42,.06)}
html[data-theme="dark"] .btn.ghost{
  background:rgba(255,255,255,.07);color:#f1f5f9;
  border:1px solid rgba(255,255,255,.18);
  box-shadow:0 1px 2px rgba(0,0,0,.22);
}
html[data-theme="dark"] .btn.ghost:hover{
  background:rgba(255,255,255,.13);border-color:rgba(255,255,255,.28);
  box-shadow:0 2px 6px rgba(0,0,0,.28);
}
.btn.sm{padding:6px 14px;font-size:12.5px;border-radius:9px}
.btn.del{
  background:transparent;color:var(--red-text);
  border:1px solid var(--red-line);border-radius:9px;
  padding:5px 13px;font-size:12px;font-weight:650;box-shadow:none;
}
.btn.del:hover{background:var(--red-bg);border-color:var(--red-line)}
.btn-wrap{
  white-space:normal;text-align:center;line-height:1.4;
  padding:13px 22px;border-radius:12px;width:100%;max-width:100%;overflow-wrap:break-word;
}

/* Szklany dymek powiadomień (Liquid Glass Toast — wyśrodkowany na dole, nigdy nie zasłania przycisków po prawej) */
.msg{
  position:fixed;left:50%;bottom:20px;z-index:9999;
  width:max-content;
  max-width:min(540px,calc(100vw - 32px));
  padding:12px 15px;border-radius:18px;
  font-size:13px;line-height:1.45;font-weight:500;
  display:flex;align-items:center;gap:11px;
  background:rgba(255,255,255,.96);color:var(--fg);
  border:1px solid rgba(15,23,42,.10);
  box-shadow:0 12px 28px rgba(15,23,42,.16),inset 0 1px 0 rgba(255,255,255,.95);
  opacity:0;transform:translate(-50%,16px) scale(.96);
  pointer-events:none;visibility:hidden;
  transition:opacity .2s ease,transform .22s cubic-bezier(.22,1,.36,1),visibility .2s;
}
html[data-theme="dark"] .msg{
  background:rgba(20,28,46,.96);color:#f1f5f9;
  border-color:rgba(255,255,255,.18);
  box-shadow:0 14px 32px rgba(0,0,0,.48),inset 0 1px 0 rgba(255,255,255,.18);
}
.msg.show{opacity:1;transform:translate(-50%,0) scale(1);pointer-events:auto;visibility:visible}
.msg.ok{border-color:var(--green-line)}
.msg.err{border-color:var(--red-line)}
.msg.info{border-color:var(--blue-line)}
.msg-ico{
  width:26px;height:26px;border-radius:50%;
  display:grid;place-items:center;flex:none;font-size:13px;font-weight:800;
}
.msg.ok .msg-ico{background:var(--green-bg);color:var(--green-text);border:1px solid var(--green-line)}
.msg.err .msg-ico{background:var(--red-bg);color:var(--red-text);border:1px solid var(--red-line)}
.msg.info .msg-ico{background:var(--blue-soft);color:var(--blue);border:1px solid var(--blue-line)}
.msg-body{flex:1;min-width:0;overflow-wrap:break-word;white-space:normal}
.msg.loading .msg-body{display:flex;align-items:center;gap:10px}
.msg-close{
  background:transparent;border:0;color:var(--muted);cursor:pointer;
  width:24px;height:24px;border-radius:50%;display:grid;place-items:center;flex:none;
  font-size:16px;line-height:1;padding:0;transition:background .14s,color .14s;
}
.msg-close:hover{background:var(--glass-subtle);color:var(--fg)}
.spin{
  display:inline-block;width:16px;height:16px;
  border:2px solid var(--blue-line);border-top-color:var(--blue);
  border-radius:50%;animation:spin .85s linear infinite;flex:none;
}
@keyframes spin{to{transform:rotate(360deg)}}

/* Główna przestrzeń treści */
section#view{padding:8px clamp(16px,2.4vw,30px) 52px;flex:1;min-width:0}
.scan-live-banner{
  margin-bottom:16px;padding:13px 16px;border-radius:16px;
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:11px;font-size:13px;line-height:1.45;
  background:var(--blue-soft);border:1px solid var(--blue-line);color:var(--fg);
}
.scan-live-info{display:flex;align-items:center;gap:11px;flex:1 1 260px;min-width:0}

/* Wspólna szklana powierzchnia (Glass Card) */
.glass{
  background:var(--glass-card);
  border:1px solid var(--glass-border);
  border-radius:20px;
  box-shadow:var(--glass-shadow);
  min-width:0;
  contain:layout style;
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
  background:var(--ring-center);
  box-shadow:0 6px 18px rgba(15,23,42,.10);
}
.score-svg{
  position:absolute;inset:0;width:100%;height:100%;
  transform:rotate(-90deg);pointer-events:none;
}
.score-svg circle{fill:none;stroke-width:9;stroke-linecap:round}
.score-svg .score-track{stroke:rgba(148,163,184,.24)}
.score-svg .score-arc{transition:stroke-dashoffset .55s cubic-bezier(.22,1,.36,1)}
.score-inner{position:relative;z-index:1;text-align:center;line-height:1}
.score-grade{font-size:22px;font-weight:650;letter-spacing:-.01em;line-height:1.1;color:var(--fg)}
.score-pts{font-size:11px;font-weight:650;color:var(--muted);margin-top:3px}

.hero-body{min-width:0}
.hero-kicker{
  display:inline-flex;align-items:center;gap:6px;
  padding:4px 11px;border-radius:999px;
  background:var(--control-bg);border:1px solid var(--control-border);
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
  background:var(--control-bg);border:1px solid var(--control-border);
  color:var(--fg);
}
.hchip.good{background:var(--green-bg);color:var(--green-text);border-color:var(--green-line)}
.hchip.warn{background:var(--orange-bg);color:var(--orange-text);border-color:var(--orange-line)}
.hchip.bad{background:var(--red-bg);color:var(--red-text);border-color:var(--red-line)}
.hchip.clickable{cursor:pointer;font-family:inherit;transition:transform .16s ease,filter .16s ease,box-shadow .16s ease}
.hchip.clickable:hover{transform:translateY(-1px);filter:brightness(1.06);box-shadow:0 6px 16px rgba(15,23,42,.12)}
.hchip.clickable:active{transform:translateY(0)}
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
  grid-template-columns:repeat(auto-fit,minmax(min(210px,100%),1fr));
  gap:14px;
}
.agent-card{
  padding:18px;
  display:flex;flex-direction:column;gap:8px;
  transition:transform .16s,box-shadow .16s;overflow:hidden;
}
.agent-card.clickable{cursor:pointer}
.agent-card.clickable:hover{transform:translateY(-2px);border-color:rgba(46,91,255,.32)}
html[data-theme="dark"] .agent-card.clickable:hover{border-color:rgba(91,140,255,.42)}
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
  overflow:hidden;text-overflow:ellipsis;
  background:var(--green-bg);color:var(--green-text);
}
.agent-name{font-size:13px;font-weight:700;color:var(--fg);margin-top:2px;overflow-wrap:break-word}
.agent-val{font-size:26px;font-weight:800;letter-spacing:-.03em;line-height:1.1;color:var(--fg)}
.agent-sub{font-size:12px;color:var(--muted-strong);line-height:1.4;overflow-wrap:break-word}

/* Dolny rząd Pulpitu: 4 Filary Ochrony + Trend historii */
.dash-split{
  display:grid;
  grid-template-columns:repeat(auto-fit,minmax(min(430px,100%),1fr));
  gap:16px;
  margin-top:18px;
}
.glass-panel{padding:20px 22px;display:flex;flex-direction:column;overflow:hidden}
.panel-head{display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:4px 10px;margin-bottom:14px;min-width:0}
.panel-head h3{margin:0;font-size:15.5px;font-weight:700;letter-spacing:-.01em;min-width:0;max-width:100%;overflow-wrap:break-word;line-height:1.35}
.panel-head small{font-size:12px;color:var(--muted);min-width:0;max-width:100%;overflow-wrap:break-word;line-height:1.35}

.pillars-grid{
  display:grid;
  grid-template-columns:repeat(auto-fit,minmax(min(205px,100%),1fr));
  gap:10px;
}
.pillar-tile{
  padding:14px 15px;border-radius:16px;
  background:var(--inner-card-bg);
  border:1px solid var(--control-border);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  cursor:pointer;
  transition:transform .14s,background .14s,border-color .14s;
  display:flex;flex-direction:column;gap:8px;min-width:0;overflow:hidden;
}
.pillar-tile:hover{transform:translateY(-2px);background:var(--inner-card-hover);border-color:var(--blue)}
.pillar-top{display:flex;align-items:center;justify-content:space-between;flex-wrap:nowrap;gap:8px;min-width:0}
.pillar-top .badge{white-space:normal;line-height:1.25;max-width:calc(100% - 18px);overflow-wrap:break-word}
.pillar-name{font-size:13.5px;font-weight:700;color:var(--fg);line-height:1.3;overflow-wrap:break-word}
.pillar-desc{font-size:12px;color:var(--muted-strong);line-height:1.35;overflow-wrap:break-word}
.pillar-dot{width:9px;height:9px;border-radius:50%;flex:none}
.pillar-dot.ok{background:var(--green);box-shadow:0 0 10px var(--green)}
.pillar-dot.warn{background:var(--orange);box-shadow:0 0 10px var(--orange)}
.pillar-dot.bad{background:var(--red);box-shadow:0 0 10px var(--red)}

/* Wykres słupkowy historii w szkle */
.chart-wrap{
  flex:1;display:flex;flex-direction:column;justify-content:flex-end;
  min-width:0;width:100%;overflow-x:auto;
  min-height:200px;padding-top:12px;
}
.bars{display:flex;gap:clamp(6px,1.4vw,16px);width:100%;align-items:flex-end;justify-content:center;padding:8px 8px 2px}
.bar-col{
  flex:1;max-width:72px;display:flex;flex-direction:column;align-items:center;gap:7px;
  justify-content:flex-end;cursor:pointer;min-width:0;
}
.bar-track{
  width:100%;height:165px;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;gap:5px;
  border-bottom:1px solid var(--glass-border-soft);padding-bottom:2px;
}
.bar-stick{
  width:100%;max-width:44px;border-radius:10px 10px 6px 6px;
  background:var(--bar);
  border:1px solid var(--glass-border);
  box-shadow:inset 0 1px 0 var(--glass-highlight);
  transition:transform .16s cubic-bezier(.22,1,.36,1),filter .16s ease;min-height:14px;
  position:relative;overflow:hidden;
  transform-origin:bottom center;
  animation:barGrow .68s cubic-bezier(.22,1,.36,1) var(--bar-delay,0ms) backwards;
}
.bar-stick::after{
  content:"";position:absolute;inset:0;
  background:linear-gradient(180deg,rgba(255,255,255,.32) 0%,rgba(255,255,255,0) 55%);
  pointer-events:none;
}
@keyframes barGrow{
  0%{transform:scaleY(0);opacity:.25}
  70%{opacity:1}
  100%{transform:scaleY(1);opacity:1}
}
@keyframes barNumFade{
  0%{transform:translateY(6px);opacity:0}
  100%{transform:translateY(0);opacity:1}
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
.bar-num{
  font-size:12px;font-weight:700;color:var(--fg);line-height:1.2;flex:none;
  animation:barNumFade .45s ease var(--bar-delay,0ms) backwards;
}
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
  background:var(--control-bg);
  border:1px solid var(--control-border);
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
  border:1px solid var(--control-border);
  background:var(--control-bg);
  color:var(--muted-strong);border-radius:999px;
  padding:6px 13px;font:inherit;font-size:12.5px;font-weight:550;cursor:pointer;
  transition:background-color .14s,border-color .14s,color .14s;
}
.fpill:hover{background:var(--control-bg-hover);border-color:var(--control-border-strong);color:var(--fg)}
.fpill.on{
  background:var(--fg);color:var(--ring-center);border-color:var(--fg);font-weight:650;
}
html[data-theme="dark"] .fpill.on{background:rgba(241,245,249,.92);color:#0f172a;border-color:rgba(255,255,255,.88)}
.fpill.cat-active{background:var(--blue-soft);color:var(--fg);border-color:var(--blue-line);font-weight:650}

.toolbar-right{display:flex;align-items:center;gap:10px;flex-wrap:wrap;max-width:100%}
.search-box{
  padding:8px 14px;border:1.5px solid var(--control-border);border-radius:999px;
  background:var(--control-input-bg);
  color:var(--fg);font:inherit;font-size:13px;outline:none;min-width:0;width:220px;max-width:100%;flex:1 1 180px;
  box-shadow:inset 0 1px 2px rgba(15,23,42,.05);
  transition:border-color .15s,box-shadow .15s;
}
.search-box:hover{border-color:var(--control-border-strong)}
.search-box:focus{border-color:#2e5bff;box-shadow:0 0 0 3px rgba(46,91,255,.14)}
html[data-theme="dark"] .search-box:focus{border-color:var(--blue);box-shadow:0 0 0 3px var(--blue-soft)}

/* Grupowanie wg podstrony */
.group-header{
  margin:18px 0 8px;
  display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:6px 10px;
  font-size:12.5px;font-weight:700;color:var(--muted-strong);
  padding:0 6px;
}
.group-header code{
  font-size:12.5px;color:var(--fg);background:var(--control-bg);
  padding:3px 10px;border-radius:999px;border:1px solid var(--control-border);max-width:100%;
}

/* Szklana lista wierszy */
.list{
  background:var(--glass-card);
  border:1px solid var(--glass-border);
  border-radius:20px;
  box-shadow:var(--glass-shadow);
  overflow:hidden;
}
.row{
  display:flex;gap:14px;align-items:center;
  padding:15px 18px;border-bottom:1px solid var(--glass-border-soft);
  cursor:pointer;transition:background-color .14s;
  content-visibility:auto;contain-intrinsic-size:auto 72px;
}
.row:last-child{border-bottom:0}
.row:hover{background:var(--glass-hover)}
.row.fixed{opacity:.64}
.row.fixed .t b{text-decoration:line-through;color:var(--muted-strong)}

.fix-check{
  width:24px;height:24px;border-radius:8px;
  border:1.8px solid var(--control-border-strong);
  background:var(--control-input-bg);
  display:grid;place-items:center;cursor:pointer;flex:none;
  color:transparent;transition:background-color .14s,border-color .14s,color .14s;padding:0;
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
.badge.noise{background:var(--control-bg);color:var(--muted-strong);border-color:var(--control-border)}
.badge.fp{background:var(--green-bg);color:var(--green-text);border-color:var(--green-line)}
.row.static{cursor:default}
.row.static:hover{background:transparent}
.group-head{
  padding:11px 18px;font-size:12.5px;font-weight:700;color:var(--muted-strong);
  background:var(--inner-card-bg);border-bottom:1px solid var(--glass-border-soft);
  display:flex;justify-content:space-between;align-items:center;gap:10px;
}
.group-head:not(:first-child){border-top:1px solid var(--glass-border-soft)}
.group-head b{
  padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:700;
  background:var(--control-input-bg);color:var(--fg);border:1px solid var(--control-border);
}
.older-scan{
  display:flex;align-items:center;gap:11px;flex-wrap:wrap;
  padding:12px 16px;margin-bottom:16px;border-radius:16px;
  background:var(--orange-bg);border:1px solid var(--orange-line);color:var(--orange-text);
  font-size:13px;font-weight:550;
}
.older-scan svg{width:17px;height:17px;flex:none}
.older-scan .btn{margin-left:auto}
.filtered-intro{
  display:flex;align-items:center;gap:18px;padding:18px 22px;margin-bottom:16px;
}
.filtered-intro .big{
  font-size:34px;font-weight:800;letter-spacing:-.03em;line-height:1;
  color:var(--green-text);flex:none;
}
.filtered-intro p{margin:0;font-size:13.5px;line-height:1.5;color:var(--muted-strong)}
.alerts-summary{
  display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-bottom:16px;
}
.as-item{
  padding:18px 20px;display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;
  cursor:pointer;transition:transform .14s,border-color .14s;
}
.as-item:hover{transform:translateY(-2px);border-color:rgba(46,91,255,.32)}
html[data-theme="dark"] .as-item:hover{border-color:rgba(91,140,255,.42)}
.as-item b{font-size:28px;font-weight:800;letter-spacing:-.03em;line-height:1}
.as-item.bad b{color:var(--red-text)}
.as-item.ok b{color:var(--green-text)}
.as-item span{font-size:13px;font-weight:600;color:var(--muted-strong)}
.chev{color:var(--muted);font-size:18px;line-height:1;transition:transform .12s;flex:none}
.row:hover .chev{transform:translateX(3px);color:var(--fg)}

.empty{padding:44px 24px;text-align:center;color:var(--muted-strong);font-size:14px}
.guide-steps{
  display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;
  max-width:780px;margin:20px auto 0;text-align:left;
}
.guide-step{
  background:var(--inner-card-bg);border:1px solid var(--control-border);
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
  border:1.5px solid var(--control-border);border-radius:14px;
  background:var(--control-input-bg);font:inherit;font-size:14px;outline:none;color:var(--fg);
  box-shadow:inset 0 1px 2px rgba(15,23,42,.06);
  transition:border-color .15s,box-shadow .15s;
}
.url-row input[type=text]:hover{border-color:var(--control-border-strong)}
.url-row input[type=text]:focus{border-color:#2e5bff;box-shadow:0 0 0 3px rgba(46,91,255,.15)}
html[data-theme="dark"] .url-row input[type=text]:focus{border-color:var(--blue);box-shadow:0 0 0 3px var(--blue-soft)}
.url-row.invalid input[type=text]{border-color:var(--red);box-shadow:0 0 0 3px var(--red-bg)}
.consent-box.invalid{border-color:var(--red);box-shadow:0 0 0 3px var(--red-bg)}
.field-error{
  display:none;margin-top:6px;font-size:12.5px;font-weight:600;color:var(--red-text);
}
.field-error.show{display:block}

.mode-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;align-items:stretch}
.mode-card{
  display:flex;flex-direction:column;align-items:flex-start;justify-content:flex-start;
  width:100%;min-width:0;
  background:var(--inner-card-bg);
  border:1.5px solid var(--control-border);
  border-radius:16px;padding:15px 16px;cursor:pointer;
  transition:border-color .15s,background .15s,transform .12s,box-shadow .15s;
  text-align:left;overflow:hidden;
  box-shadow:0 1px 2px rgba(15,23,42,.04),inset 0 1px 0 var(--glass-highlight);
}
.mode-card:hover{background:var(--inner-card-hover);border-color:var(--control-border-strong);transform:translateY(-1px)}
.mode-card.on{
  border-color:#2e5bff;background:rgba(46,91,255,.08);
  box-shadow:0 8px 22px rgba(46,91,255,.12),inset 0 1px 0 var(--glass-highlight);
}
html[data-theme="dark"] .mode-card.on{
  border-color:var(--blue);background:var(--blue-soft);
  box-shadow:0 10px 24px rgba(15,23,42,.22),inset 0 1px 0 var(--glass-highlight);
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
  margin-top:8px;padding:13px 15px;background:var(--inner-card-bg);
  border:1.5px solid var(--control-border);border-radius:14px;
}
.check-line{display:flex;gap:10px;align-items:flex-start;cursor:pointer;font-size:13px;line-height:1.45;color:var(--fg)}
.check-line > span{min-width:0;overflow-wrap:break-word}
.check-line input[type=checkbox]{accent-color:var(--blue);width:16px;height:16px;margin-top:2px;flex:none}
.check-detail{color:var(--muted-strong);font-size:12.5px}
.submit-bar{margin-top:14px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.scope-box{
  margin-top:10px;padding:14px 16px;background:var(--inner-card-bg);
  border:1.5px solid var(--control-border);border-radius:14px;
}
.scope-head{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.scope-head-title{font-size:13px;font-weight:700;color:var(--fg)}
.scope-head-sub{font-size:12px;color:var(--muted-strong);margin-top:2px}
.scope-tabs{display:inline-flex;gap:4px;padding:3px;border-radius:10px;background:var(--glass-subtle);border:1px solid var(--glass-border-soft)}
.scope-tab{
  border:0;background:transparent;color:var(--muted-strong);font:inherit;font-size:12px;font-weight:650;
  padding:5px 10px;border-radius:7px;cursor:pointer;transition:background .12s,color .12s;
}
.scope-tab.on{background:var(--glass-card-solid);color:var(--fg);box-shadow:0 2px 6px rgba(15,23,42,.1)}
.scope-tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px}
.scope-search{
  flex:1;min-width:160px;padding:7px 11px;border:1px solid var(--control-border);border-radius:9px;
  background:var(--control-input-bg);color:var(--fg);font:inherit;font-size:12.5px;outline:none;
}
.scope-search:focus{border-color:#2e5bff}
.scope-list{
  max-height:240px;overflow-y:auto;display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));
  gap:6px;padding-right:2px;
}
.scope-item{
  display:flex;align-items:flex-start;gap:8px;padding:8px 10px;border-radius:10px;
  border:1px solid var(--glass-border-soft);background:var(--glass-subtle);cursor:pointer;
  transition:background .12s,border-color .12s;min-width:0;
}
.scope-item:hover{background:var(--glass-hover);border-color:var(--control-border)}
.scope-item.on{border-color:#2e5bff;background:rgba(46,91,255,.08)}
html[data-theme="dark"] .scope-item.on{border-color:var(--blue);background:var(--blue-soft)}
.scope-item input[type=checkbox]{accent-color:var(--blue);width:15px;height:15px;margin-top:2px;flex:none}
.scope-item-body{min-width:0;flex:1}
.scope-item-title{font-size:12.5px;font-weight:650;color:var(--fg);line-height:1.3;overflow-wrap:anywhere}
.scope-item-meta{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:2px;font-size:11px;color:var(--muted)}
.scope-foot{
  margin-top:10px;padding-top:10px;border-top:1px solid var(--glass-border-soft);
  display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;font-size:12px;color:var(--muted-strong);
}
.scope-depth{
  padding:5px 10px;border-radius:9px;border:1px solid var(--control-border);
  background:var(--control-input-bg);color:var(--fg);font:inherit;font-size:12px;
}
.scope-depth-desc{
  margin-top:6px;font-size:12px;color:var(--muted);line-height:1.45;
}
.scope-error-box{
  padding:11px 13px;border-radius:11px;background:var(--orange-bg);border:1px solid var(--orange-line);
  color:var(--orange-text);font-size:12.5px;line-height:1.45;
  display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;
}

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
  background:var(--control-bg);border:1px solid var(--control-border);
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

/* Animowany schemat ataku + interaktywne laboratorium SQLi (z rxdevb:feat/panel-redesign) */
.scene{
  position:relative;border-radius:20px;min-height:300px;overflow:hidden;color:#e7ecf7;
  background:
    radial-gradient(600px 300px at 50% -20%,rgba(91,140,255,.28),transparent 70%),
    linear-gradient(180deg,#0e1424,#080b14);
  border:1px solid rgba(255,255,255,.14);
  box-shadow:0 18px 42px rgba(0,0,0,.28),inset 0 1px 0 rgba(255,255,255,.14);
  padding:18px 22px 20px;display:flex;flex-direction:column;gap:16px;min-width:0;
}
.scene::after{
  content:"";position:absolute;inset:0;pointer-events:none;opacity:.35;
  background-image:linear-gradient(rgba(255,255,255,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.04) 1px,transparent 1px);
  background-size:26px 26px;mask-image:radial-gradient(ellipse at 50% 40%,#000 30%,transparent 75%);
}
.scene > *{position:relative;z-index:1}
.scene-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.scene-kicker{font-size:11px;font-weight:650;letter-spacing:.1em;text-transform:uppercase;color:rgba(231,236,247,.72)}
.scene-replay{
  display:inline-flex;align-items:center;gap:6px;border:1px solid rgba(255,255,255,.18);background:rgba(255,255,255,.07);
  color:#e7ecf7;border-radius:9px;padding:5px 11px;font-size:12px;font-weight:600;cursor:pointer;transition:background .15s;
}
.scene-replay:hover{background:rgba(255,255,255,.14)}
.scene-replay svg{width:13px;height:13px}
.scene-tiles{display:grid;grid-template-columns:minmax(0,1fr) 24px minmax(0,1fr) 24px minmax(0,1fr) 24px minmax(0,1fr);gap:6px;align-items:center}
.scene-wire{
  position:relative;height:2px;width:100%;border-radius:2px;
  background:linear-gradient(90deg,rgba(255,255,255,.1),rgba(255,255,255,.24),rgba(255,255,255,.1));
  transition:background .25s;
}
.scene-wire.done{
  background:linear-gradient(90deg,rgba(91,140,255,.45),rgba(91,140,255,.85));
  box-shadow:0 0 8px rgba(91,140,255,.35);
}
.scene-wire.ok.done{
  background:linear-gradient(90deg,rgba(91,140,255,.5),rgba(52,211,153,.85));
  box-shadow:0 0 8px rgba(52,211,153,.35);
}
.scene-wire .packet{
  position:absolute;top:-4px;left:0;width:10px;height:10px;border-radius:50%;opacity:0;
  background:#60a5fa;box-shadow:0 0 12px #60a5fa,0 0 4px #fff;
}
.scene-wire.ok .packet{background:#34d399;box-shadow:0 0 12px #34d399,0 0 4px #fff}
.scene-wire.pulse .packet{animation:travel 1.1s cubic-bezier(.25,.1,.25,1) forwards}
.scene-tile{
  display:flex;flex-direction:column;align-items:flex-start;gap:7px;padding:11px 12px;border-radius:14px;
  border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.04);color:rgba(231,236,247,.82);
  cursor:pointer;text-align:left;transition:transform .14s,border-color .15s,background .15s,box-shadow .15s;min-width:0;
}
.scene-tile:hover{background:rgba(255,255,255,.09);border-color:rgba(255,255,255,.24);transform:translateY(-1px)}
.scene-tile.on{
  border-color:rgba(91,140,255,.75);background:rgba(91,140,255,.16);color:#fff;
  box-shadow:0 8px 20px rgba(46,91,255,.22),inset 0 1px 0 rgba(255,255,255,.22);
}
.scene-tile.ok.on{
  border-color:rgba(52,211,153,.7);background:rgba(16,185,129,.16);
  box-shadow:0 8px 20px rgba(16,185,129,.2),inset 0 1px 0 rgba(255,255,255,.2);
}
.scene-tile-top{display:flex;align-items:center;justify-content:space-between;width:100%;gap:6px}
.scene-tile-num{
  width:20px;height:20px;border-radius:7px;display:grid;place-items:center;font-size:11px;font-weight:750;
  background:rgba(255,255,255,.1);color:#e7ecf7;flex:none;
}
.scene-tile.on .scene-tile-num{background:rgba(91,140,255,.45);color:#fff}
.scene-tile.ok.on .scene-tile-num{background:rgba(16,185,129,.45);color:#fff}
.scene-tile-ico{width:18px;height:18px;opacity:.85;flex:none}
.scene-tile-ico svg{width:18px;height:18px;display:block}
.scene-tile-lbl{font-size:12px;font-weight:650;line-height:1.3;overflow-wrap:break-word;width:100%}
.scene-panel{
  border-radius:14px;border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.045);
  padding:14px 16px;display:flex;flex-direction:column;gap:10px;
  animation:scenePop .52s cubic-bezier(.16,1,.3,1);
}
@keyframes scenePop{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.scene-panel-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.scene-panel-title{font-size:14px;font-weight:700;color:#fff}
.scene-panel-tag{font-size:11px;font-weight:650;padding:2px 8px;border-radius:999px;background:rgba(255,255,255,.08);color:rgba(231,236,247,.82)}
.scene-panel-tag.warn{background:rgba(255,99,105,.18);color:#ffb3b6}
.scene-panel-tag.ok{background:rgba(16,185,129,.2);color:#86efac}
.scene-panel-text{margin:0;font-size:13px;line-height:1.55;color:rgba(231,236,247,.9)}
.scene-panel-text code{color:#ffd0d2;font-size:12px;background:rgba(255,255,255,.08);padding:1px 6px;border-radius:5px}
.scene-visual{
  border-radius:12px;border:1px solid rgba(255,255,255,.1);background:rgba(6,10,20,.65);
  padding:11px 12px;display:flex;flex-direction:column;gap:8px;
}
.scene-vis-card{
  position:relative;overflow:hidden;
  display:flex;align-items:center;gap:10px;padding:9px 12px;border-radius:10px;
  background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.1);
  font-size:12.5px;font-weight:550;line-height:1.4;color:#e7ecf7;min-width:0;
  animation:visStep .85s cubic-bezier(.16,1,.3,1) calc(var(--i,0) * 460ms + 180ms) backwards;
}
.scene-vis-card::after{
  content:"";position:absolute;inset:0;pointer-events:none;
  background:linear-gradient(105deg,transparent 25%,rgba(255,255,255,.11) 50%,transparent 75%);
  transform:translateX(-110%);
  animation:visSheen 1.15s ease-in-out calc(var(--i,0) * 460ms + 320ms) forwards;
}
.scene-vis-card span{min-width:0;overflow-wrap:break-word}
.scene-vis-card svg{
  width:17px;height:17px;flex:none;
  animation:visIco .7s cubic-bezier(.16,1,.3,1) calc(var(--i,0) * 460ms + 260ms) backwards;
}
.scene-vis-card.bad{background:rgba(255,99,105,.12);border-color:rgba(255,99,105,.3);color:#fecaca}
.scene-vis-card.warn{background:rgba(255,176,46,.12);border-color:rgba(255,176,46,.3);color:#fde68a}
.scene-vis-card.good{background:rgba(16,185,129,.14);border-color:rgba(52,211,153,.35);color:#a7f3d0}
@keyframes visStep{
  0%{opacity:0;transform:translateX(-18px)}
  100%{opacity:1;transform:none}
}
@keyframes visSheen{to{transform:translateX(120%)}}
@keyframes visIco{0%{transform:scale(.75);opacity:0}100%{transform:none;opacity:1}}
@media(max-width:760px){.scene-tiles{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.scene-wire{display:none}}
@keyframes travel{0%{left:0;opacity:0}12%{opacity:1}88%{opacity:1}100%{left:calc(100% - 12px);opacity:0}}
@media(max-width:520px){
  .scene{padding:14px 14px 16px}
}

/* Interaktywne laboratorium SQLi dopasowane do Liquid Glass */
.detail-grid:has(.lab){grid-template-columns:1fr}
.detail-grid:has(.lab) .det-card{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));column-gap:28px}
.detail-grid:has(.lab) .det-card h4{grid-column:1 / -1}
.detail-grid:has(.lab) .det-card .kv:nth-of-type(n+4){border-bottom:0}
.detail-grid:has(.lab) .det-card .conf-block{margin-top:0;padding-top:10px;border-top:0}
@media(max-width:900px){.detail-grid:has(.lab) .det-card{grid-template-columns:1fr}}
.lab{
  --lab-accent:#2e5bff;--lab-accent-soft:rgba(46,91,255,.11);--lab-accent-line:rgba(46,91,255,.28);
  --lab-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  position:relative;border-radius:20px;border:1px solid var(--glass-border);overflow:hidden;
  background:var(--glass-card);
  padding:18px 20px 20px;display:flex;flex-direction:column;gap:14px;
  box-shadow:var(--glass-shadow);container-type:inline-size;min-width:0;
}
html[data-theme="dark"] .lab{--lab-accent:#5b8cff;--lab-accent-soft:rgba(91,140,255,.16);--lab-accent-line:rgba(91,140,255,.32)}
.lab-head{display:flex;justify-content:space-between;align-items:flex-start;gap:10px 14px;flex-wrap:wrap}
.lab-kicker{display:inline-flex;align-items:center;gap:7px;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:var(--lab-accent)}
.lab-kicker::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--lab-accent);box-shadow:0 0 0 3px var(--lab-accent-soft)}
.lab-title{margin:5px 0 0;font-size:17px;font-weight:750;letter-spacing:-.02em;line-height:1.3;color:var(--fg)}
.lab-reset{
  display:inline-flex;align-items:center;gap:6px;border:1px solid var(--control-border);background:var(--control-input-bg);
  color:var(--muted-strong);border-radius:9px;padding:6px 11px;font:inherit;font-size:12px;font-weight:600;cursor:pointer;
}
.lab-reset svg{width:12px;height:12px}
.lab-go svg{width:15px;height:15px}
.lab-reset:hover{color:var(--fg);background:var(--control-bg-hover);border-color:var(--control-border-strong)}
.lab-steps{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px}
.lab-step{
  display:flex;align-items:center;gap:8px;min-width:0;border:1px solid var(--control-border);background:var(--inner-card-bg);
  color:var(--muted-strong);border-radius:12px;padding:7px 9px;font:inherit;font-size:12px;font-weight:600;cursor:pointer;text-align:left;
  transition:border-color .15s,background .15s,color .15s;
}
.lab-step span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.lab-step i{width:22px;height:22px;border-radius:8px;flex:none;display:grid;place-items:center;font-style:normal;font-size:11px;font-weight:750;background:var(--control-input-bg);border:1px solid var(--control-border);color:var(--muted-strong)}
.lab-step i svg{width:13px;height:13px}
.lab-step:hover{border-color:var(--lab-accent-line)}
.lab-step.now{border-color:var(--lab-accent);background:var(--lab-accent-soft);color:var(--lab-accent)}
.lab-step.now i{background:var(--lab-accent);border-color:transparent;color:#fff}
.lab-step.done{color:var(--green-text)}
.lab-step.done i{background:var(--green);border-color:transparent;color:#fff}
.lab-browser{border:1px solid var(--control-border);border-radius:14px;background:var(--control-input-bg);overflow:hidden;min-width:0}
.lab-bar{display:flex;align-items:center;gap:9px;padding:8px 12px;background:var(--inner-card-bg);border-bottom:1px solid var(--control-border)}
.lab-dots{display:flex;gap:5px;flex:none}
.lab-dots i{width:9px;height:9px;border-radius:50%;background:var(--control-border-strong)}
.lab-url{flex:1;min-width:0;font:12px var(--lab-mono);color:var(--muted);background:var(--control-input-bg);border:1px solid var(--control-border);border-radius:8px;padding:4px 10px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.lab-url b{color:var(--fg);font-weight:600}
.lab-url b.bad{color:var(--red-text)}
.lab-search{display:flex;gap:8px;padding:14px 14px 10px}
.lab-input{
  flex:1;min-width:0;padding:10px 14px;border:1.5px solid var(--control-border);border-radius:11px;
  font:13.5px var(--lab-mono);background:var(--control-input-bg);color:var(--fg);outline:none;transition:border-color .15s,box-shadow .15s;
}
.lab-input:focus{border-color:var(--lab-accent);box-shadow:0 0 0 3px var(--lab-accent-soft)}
.lab-presets{display:flex;gap:6px;flex-wrap:wrap;padding:0 14px 12px;align-items:center;font-size:12px;color:var(--muted)}
.lab-preset{border:1px dashed var(--control-border-strong);background:var(--inner-card-bg);border-radius:8px;padding:4px 9px;font:12px var(--lab-mono);cursor:pointer;color:var(--fg);max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lab-preset:hover{border-color:var(--lab-accent);color:var(--lab-accent)}
.lab-results{padding:0 14px 14px;min-height:118px}
.lab-wait{display:flex;align-items:center;justify-content:center;gap:9px;min-height:104px;border:1px dashed var(--control-border-strong);border-radius:12px;background:var(--inner-card-bg);color:var(--muted-strong);font-size:13px;text-align:center;padding:12px}
.lab-wait svg{width:18px;height:18px;flex:none}
.lab-loading{display:flex;flex-direction:column;gap:6px}
.lab-loading i{height:36px;border-radius:10px;background:linear-gradient(90deg,var(--glass-subtle),var(--glass-hover),var(--glass-subtle));background-size:200% 100%;animation:shimmer 1s linear infinite}
@keyframes shimmer{to{background-position:-200% 0}}
.lab-product{
  display:flex;justify-content:space-between;align-items:center;gap:10px;padding:9px 12px;margin-top:6px;
  border:1px solid var(--glass-border-soft);border-radius:10px;background:var(--glass-subtle);font-size:13px;animation:labPop .35s cubic-bezier(.2,.8,.2,1) both;
}
.lab-product:first-child{margin-top:0}
.lab-product b{font-weight:650}
.lab-product span{color:var(--muted-strong);font-variant-numeric:tabular-nums}
.lab-product.hidden-item{border-style:dashed;border-color:var(--orange-line);background:var(--orange-bg);color:var(--orange-text)}
.lab-product.hidden-item span{color:var(--orange-text)}
.lab-leak{border:1px solid var(--red-line);border-radius:12px;overflow:hidden;background:var(--red-bg);animation:labPop .3s both}
.lab-leak-head{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:8px 12px;font-size:12px;font-weight:700;color:var(--red-text)}
.lab-leak-head em{font-style:normal;font-size:11px;letter-spacing:.06em;text-transform:uppercase;background:var(--red);color:#fff;padding:2px 8px;border-radius:999px}
.lab-leak-row{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);gap:10px;padding:7px 12px;border-top:1px solid var(--red-line);font:12.5px var(--lab-mono);color:var(--fg);animation:labLeak .45s cubic-bezier(.2,.8,.2,1) both}
.lab-leak-row span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.lab-leak-row.cols{font-family:inherit;font-size:11px;font-weight:600;color:var(--red-text);letter-spacing:.04em;text-transform:uppercase;animation:none}
.lab-card{display:flex;gap:14px;align-items:center;padding:16px;border-radius:12px;animation:labPop .35s both}
.lab-card b.code{font:800 28px var(--lab-mono);letter-spacing:-.02em}
.lab-card strong{display:block;font-size:14px}
.lab-card span{font-size:12.5px;color:var(--muted-strong)}
.lab-card svg{width:30px;height:30px;flex:none}
.lab-card.error{background:var(--orange-bg);border:1px solid var(--orange-line);color:var(--orange-text)}
.lab-card.blocked{background:var(--green-bg);border:1px solid var(--green-line);color:var(--green-text)}
@keyframes labPop{from{opacity:0;transform:translateY(6px) scale(.98)}}
@keyframes labLeak{from{opacity:0;transform:translateX(-10px);background:rgba(229,72,77,.35)}}
.lab-grid{display:grid;grid-template-columns:minmax(0,1.08fr) 62px minmax(0,1fr);align-items:start}
.lab-backend{display:flex;flex-direction:column;min-width:0}
.lab-flow{align-self:center;display:flex;flex-direction:column;align-items:center;gap:6px;padding:0 6px;color:var(--muted);font-size:11px;font-weight:600}
.lab-flow-line{position:relative;display:block;width:100%;height:2px;background:repeating-linear-gradient(90deg,var(--glass-border-soft) 0 5px,transparent 5px 9px)}
.lab-flow-line i{position:absolute;top:-5px;left:-6px;width:12px;height:12px;border-radius:50%;opacity:0;background:var(--lab-accent);box-shadow:0 0 12px var(--lab-accent)}
.lab-flow.bad .lab-flow-line i{background:var(--red);box-shadow:0 0 12px var(--red)}
.lab.send .lab-flow-line i{animation:labSlide .45s ease-in forwards}
@keyframes labSlide{0%{left:-6px;opacity:0}20%{opacity:1}100%{left:calc(100% - 6px);opacity:0}}
.lab-pipe{display:flex;align-items:center;gap:12px;padding:0 4px;color:var(--muted);font-size:12px;font-weight:600}
.lab-pipe-line{position:relative;display:block;width:2px;height:30px;margin-left:26px;border-radius:2px;background:repeating-linear-gradient(180deg,var(--glass-border-soft) 0 5px,transparent 5px 9px)}
.lab-pipe-line i{position:absolute;left:-5px;top:-6px;width:12px;height:12px;border-radius:50%;opacity:0;background:var(--lab-accent);box-shadow:0 0 12px var(--lab-accent)}
.lab-pipe.bad .lab-pipe-line i{background:var(--red);box-shadow:0 0 12px var(--red)}
.lab.send .lab-pipe .lab-pipe-line i{animation:labDrop .45s ease-in .5s forwards}
.lab-backend .lab-protect{margin-top:12px}
@container (max-width:760px){
  .lab-grid{grid-template-columns:1fr}
  .lab-flow{flex-direction:row;align-self:stretch;justify-content:flex-start;gap:12px;padding:0 4px;font-size:12px}
  .lab-flow-line{width:2px;height:30px;margin-left:26px;background:repeating-linear-gradient(180deg,var(--glass-border-soft) 0 5px,transparent 5px 9px)}
  .lab-flow-line i{left:-5px;top:-6px}
  .lab.send .lab-flow-line i{animation-name:labDrop}
  .lab-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
}
@keyframes labDrop{0%{top:-6px;opacity:0}20%{opacity:1}100%{top:28px;opacity:0}}
.lab-sql{border-radius:14px;background:#0d1220;border:1px solid #1b2438;padding:12px 15px 13px;color:#c9d4ec;transition:box-shadow .3s}
.lab.send .lab-sql{box-shadow:0 0 0 3px rgba(91,140,255,.35)}
.lab-sql-top{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:7px;font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:#8a96b3;font-weight:650}
.lab-legend{display:flex;gap:10px;letter-spacing:0;text-transform:none;font-weight:500;flex-wrap:wrap}
.lab-legend span{display:inline-flex;align-items:center;gap:5px}
.lab-legend span::before{content:"";width:9px;height:9px;border-radius:3px}
.lab-legend .l-txt::before{background:#3ad37a}
.lab-legend .l-cmd::before{background:#ff6369}
.lab-code{margin:0;font:13px/1.65 var(--lab-mono);white-space:pre-wrap;word-break:break-word}
.lab-code .kw{color:#8fb0ff;font-weight:600}
.lab-code .txt{color:#86efac;background:rgba(58,211,122,.13);border-radius:4px;padding:1px 3px}
.lab-code .cmd{color:#ffc2c4;background:rgba(255,99,105,.22);border-radius:4px;padding:1px 3px;box-shadow:0 0 0 1px rgba(255,99,105,.45)}
.lab-code .par{color:#ffd590;font-weight:700}
.lab-code .cm{color:#6b7794}
.lab-db{display:flex;align-items:center;gap:14px;padding:12px 14px;border-radius:14px;border:1px solid var(--control-border);background:var(--control-input-bg);transition:border-color .3s,background .3s}
.lab-db-ico{width:48px;height:48px;border-radius:15px;flex:none;display:grid;place-items:center;background:var(--inner-card-bg);border:1px solid var(--control-border);color:var(--muted-strong);transition:all .3s}
.lab-db-ico svg{width:24px;height:24px}
.lab-db b{display:block;font-size:14px}
.lab-db span{font-size:12.5px;color:var(--muted-strong)}
.lab-db.ok .lab-db-ico{background:var(--green-bg);color:var(--green-text)}
.lab-db.warn{border-color:var(--orange-line)}
.lab-db.warn .lab-db-ico{background:var(--orange-bg);color:var(--orange-text)}
.lab-db.bad{border-color:var(--red-line);background:var(--red-bg)}
.lab-db.bad .lab-db-ico{background:var(--red);color:#fff;animation:labShake .5s}
.lab-db.safe{border-color:var(--green-line);background:var(--green-bg)}
.lab-db.safe .lab-db-ico{background:var(--green);color:#fff;animation:labShield .5s}
@keyframes labShake{20%{transform:translateX(-4px) rotate(-3deg)}40%{transform:translateX(4px) rotate(3deg)}60%{transform:translateX(-3px)}80%{transform:translateX(2px)}}
@keyframes labShield{0%{transform:scale(.6)}60%{transform:scale(1.12)}100%{transform:scale(1)}}
.lab-protect{
  display:flex;align-items:center;gap:11px;padding:10px 14px;border-radius:14px;border:1px solid var(--control-border);
  background:var(--control-input-bg);cursor:pointer;font-size:13px;transition:border-color .2s,background .2s;position:relative;
}
.lab-protect input{position:absolute;opacity:0;width:0;height:0}
.lab-switch{position:relative;width:40px;height:23px;border-radius:999px;background:rgba(148,163,184,.4);flex:none;transition:background .2s}
.lab-switch::after{content:"";position:absolute;top:3px;left:3px;width:17px;height:17px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.25);transition:transform .2s cubic-bezier(.3,.8,.3,1)}
.lab-protect input:checked + .lab-switch{background:var(--green)}
.lab-protect input:checked + .lab-switch::after{transform:translateX(17px)}
.lab-protect b{display:block;font-size:13px}
.lab-protect small{display:block;font-size:12px;color:var(--muted-strong)}
.lab-protect.on{border-color:var(--green-line);background:var(--green-bg)}
.lab-protect.on b{color:var(--green-text)}
.lab-explain{display:flex;gap:12px;align-items:flex-start;padding:13px 15px;border-radius:14px;font-size:13.5px;line-height:1.55;background:var(--inner-card-bg);border:1px solid var(--control-border);color:var(--fg)}
.lab-explain .lab-ex-ico{width:32px;height:32px;border-radius:10px;flex:none;display:grid;place-items:center;background:var(--control-input-bg);border:1px solid var(--control-border);color:var(--muted-strong)}
.lab-explain .lab-ex-ico svg{width:17px;height:17px}
.lab-explain .lab-ex-body{flex:1;min-width:0}
.lab-explain code{font-size:12px;background:var(--glass-card-solid);border:1px solid var(--glass-border-soft);padding:1px 5px;border-radius:5px;color:var(--fg)}
.lab-explain .btn{margin-top:10px}
.lab-explain.ok,.lab-explain.safe{background:var(--green-bg);border-color:var(--green-line)}
.lab-explain.ok .lab-ex-ico,.lab-explain.safe .lab-ex-ico{color:var(--green-text)}
.lab-explain.warn{background:var(--orange-bg);border-color:var(--orange-line)}
.lab-explain.warn .lab-ex-ico{color:var(--orange-text)}
.lab-explain.bad{background:var(--red-bg);border-color:var(--red-line)}
.lab-explain.bad .lab-ex-ico{color:var(--red-text)}
.lab-explain.finish{background:var(--lab-accent-soft);border-color:var(--lab-accent-line)}
.lab-explain.finish .lab-ex-ico{background:var(--lab-accent);color:#fff}
@media(max-width:640px){
  .lab{padding:14px}
  .lab-steps{grid-template-columns:repeat(2,minmax(0,1fr))}
  .lab-search{flex-wrap:wrap}
  .lab-search .btn{width:100%}
}
@media(prefers-reduced-motion:reduce){
  .lab *,.lab *::before,.lab *::after,.scene *,.scene *::before,.scene *::after{animation:none!important;transition:none!important}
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
.conf-val{font-weight:700;color:var(--fg);font-size:13px;flex:none}
.conf-meter{display:grid;grid-template-columns:repeat(4,1fr);gap:6px}
.conf-meter i{display:block;height:6px;border-radius:999px;background:var(--glass-border-soft);transform-origin:left center}
.conf-meter i.on{background:#2e5bff;animation:meterFill .42s cubic-bezier(.22,1,.36,1) var(--m-delay,0ms) backwards}
html[data-theme="dark"] .conf-meter i.on{background:#5b8cff}
.conf-ml-meta{
  display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;
  margin-top:9px;font-size:11.5px;font-weight:600;color:var(--muted-strong);
}
.conf-ml-tag{font-weight:650}
.conf-ml-tag.ok{color:var(--green-text)}
.conf-ml-tag.diff{color:var(--orange-text)}
@keyframes meterFill{
  0%{transform:scaleX(0);opacity:.3}
  100%{transform:scaleX(1);opacity:1}
}
@media(prefers-reduced-motion:reduce){
  .bar-stick,.bar-num,.conf-meter i.on{animation:none!important}
}

.impacts{display:flex;flex-wrap:wrap;gap:10px;margin-top:18px}
.impact-pill{
  display:inline-flex;align-items:center;gap:8px;
  background:var(--red-bg);color:var(--red-text);border:1px solid var(--red-line);
  border-radius:12px;
  padding:9px 15px;font-size:13px;font-weight:600;
}
.impact-pill svg{width:15px;height:15px;flex:none;opacity:.92}

.fix-banner{
  margin-top:20px;background:var(--green-bg);border:1px solid var(--green-line);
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
  background:var(--control-input-bg);border:1px solid var(--control-border);
  border-radius:15px;padding:16px 18px;min-width:0;overflow-wrap:break-word;
}
.fix-box h5{margin:0 0 7px;font-size:11.5px;letter-spacing:.06em;text-transform:uppercase;color:var(--green-text)}
.fix-box p{margin:0;font-size:13.5px;line-height:1.58;color:var(--fg);white-space:pre-wrap;overflow-wrap:break-word}
.fix-steps{margin:0;padding-left:18px;font-size:13.5px;line-height:1.62;color:var(--fg)}
.fix-steps li{margin-bottom:5px;overflow-wrap:break-word}
.fix-actions-row{margin-top:14px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.tech-details{
  margin-top:14px;background:var(--inner-card-bg);border:1px solid var(--control-border);
  border-radius:14px;padding:11px 15px;
}
.tech-details summary{cursor:pointer;font-size:12.5px;font-weight:650;color:var(--muted-strong);user-select:none}
.tech-meta{margin-top:10px;display:flex;gap:8px;flex-wrap:wrap}
.tech-chip{
  background:var(--control-input-bg);border:1px solid var(--control-border);border-radius:9px;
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
.settings-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;align-items:stretch}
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
  padding:7px 12px;border:1.5px solid var(--control-border);border-radius:11px;
  background:var(--control-input-bg);font:inherit;font-size:13px;color:var(--fg);
  max-width:100%;min-width:0;flex:0 1 auto;
  box-shadow:0 1px 2px rgba(15,23,42,.04);
  transition:border-color .15s,box-shadow .15s;
}
.set-select:hover{border-color:var(--control-border-strong)}
.set-select:focus{border-color:#2e5bff;box-shadow:0 0 0 3px rgba(46,91,255,.14);outline:none}
html[data-theme="dark"] .set-select:focus{border-color:var(--blue);box-shadow:0 0 0 3px var(--blue-soft)}
.set-actions{margin-top:auto;padding-top:14px;display:flex;gap:10px;flex-wrap:wrap}

/* Segmented control (iOS glass pill) */
.seg{
  display:inline-flex;flex-wrap:wrap;align-items:center;flex:0 1 auto;
  background:var(--control-bg);border:1px solid var(--control-border);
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
  background:var(--control-input-bg);color:var(--fg);font-weight:650;
  box-shadow:0 2px 8px rgba(15,23,42,.12),0 0 0 1px rgba(15,23,42,.06);
}
html[data-theme="dark"] .seg button.on{
  background:var(--glass-card-solid);
  box-shadow:0 3px 10px rgba(15,23,42,.12),inset 0 1px 0 var(--glass-highlight);
}

/* Przełącznik iOS */
.switch{position:relative;display:inline-block;width:46px;height:26px;flex:none;cursor:pointer}
.switch input{opacity:0;width:0;height:0;position:absolute}
.switch span{
  position:absolute;inset:0;border-radius:999px;
  background:rgba(100,116,139,.34);border:1px solid var(--control-border);
  transition:background .18s;
}
.switch span::after{
  content:"";position:absolute;top:2px;left:2px;width:20px;height:20px;
  border-radius:50%;background:#fff;box-shadow:0 2px 6px rgba(0,0,0,.22);
  transition:transform .18s cubic-bezier(.34,1.3,.64,1);
}
.switch input:checked + span{background:var(--green);border-color:transparent}
.switch input:checked + span::after{transform:translateX(20px)}

/* Szklane okna dialogowe (Liquid Glass Modal) */
.modal{
  position:fixed;inset:0;z-index:10000;
  display:grid;place-items:center;padding:20px;
  background:rgba(15,23,42,.38);
  opacity:0;transition:opacity .18s ease;
}
html[data-theme="dark"] .modal{background:rgba(2,6,18,.66)}
.modal[hidden]{display:none}
.modal.show{opacity:1}
.modal-card{
  width:100%;max-width:440px;padding:24px;border-radius:22px;
  background:rgba(255,255,255,.97);color:var(--fg);
  border:1px solid rgba(15,23,42,.10);
  box-shadow:0 18px 44px rgba(15,23,42,.22),inset 0 1px 0 #fff;
  transform:translateY(8px) scale(.97);transition:transform .18s cubic-bezier(.22,1,.36,1);
}
html[data-theme="dark"] .modal-card{
  background:rgba(18,25,42,.97);color:#f1f5f9;
  border-color:rgba(255,255,255,.18);
  box-shadow:0 20px 48px rgba(0,0,0,.58),inset 0 1px 0 rgba(255,255,255,.16);
}
.modal.show .modal-card{transform:translateY(0) scale(1)}
.modal-ico{
  width:42px;height:42px;border-radius:13px;display:grid;place-items:center;margin-bottom:14px;
  background:var(--blue-soft);color:#2e5bff;border:1px solid var(--blue-line);
}
html[data-theme="dark"] .modal-ico{color:#5b8cff}
.modal-ico.danger{background:var(--red-bg);color:var(--red-text);border-color:var(--red-line)}
.modal-ico.good{background:var(--green-bg);color:var(--green-text);border-color:var(--green-line)}
.modal-card.wide{max-width:560px}
.diff-list{margin-top:14px;display:flex;flex-direction:column;gap:8px;max-height:52vh;overflow-y:auto;padding-right:2px}
.diff-sec{font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;color:var(--muted-strong);margin:8px 0 2px}
.diff-sec:first-child{margin-top:0}
.diff-row{
  display:flex;align-items:center;gap:10px;
  padding:11px 14px;border-radius:14px;
  background:var(--inner-card-bg);border:1px solid var(--control-border);
  text-align:left;width:100%;font-family:inherit;color:var(--fg);
}
.diff-row.clickable{cursor:pointer;transition:transform .15s ease,border-color .15s ease,background .15s ease}
.diff-row.clickable:hover{transform:translateY(-1px);border-color:var(--blue-line);background:var(--inner-card-hover)}
.diff-row-body{flex:1;min-width:0}
.diff-row-title{font-size:13.5px;font-weight:650;color:var(--fg);line-height:1.3;overflow-wrap:anywhere}
.diff-row-path{font-size:12px;color:var(--muted-strong);margin-top:2px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.diff-row-tag{font-size:11.5px;font-weight:650;padding:3px 9px;border-radius:999px;flex:none}
.diff-row-tag.new{background:var(--red-bg);color:var(--red-text);border:1px solid var(--red-line)}
.diff-row-tag.gone{background:var(--green-bg);color:var(--green-text);border:1px solid var(--green-line)}
.diff-row-arrow{color:var(--muted);flex:none;font-size:14px}
.modal-ico svg{width:20px;height:20px}
.modal-card h3{margin:0 0 6px;font-size:17px;font-weight:750;letter-spacing:-.015em;color:var(--fg)}
.modal-card p{margin:0;font-size:13.5px;line-height:1.5;color:var(--muted-strong)}
.modal-card textarea{
  width:100%;min-height:170px;margin-top:14px;padding:12px 14px;border-radius:14px;
  border:1.5px solid var(--control-border);background:var(--control-input-bg);color:var(--fg);
  font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;resize:vertical;outline:none;
}
.modal-actions{margin-top:20px;display:flex;justify-content:flex-end;gap:10px;flex-wrap:wrap}

/* Karty ML oraz pasek ponownego skanu */
.rescan-pill{
  display:flex;align-items:center;gap:10px;
  padding:10px 14px;border-radius:14px;margin-bottom:16px;
  background:var(--blue-soft);border:1px solid var(--blue-line);
  color:var(--fg);font-size:12.5px;line-height:1.45;
}
.rescan-pill svg{width:16px;height:16px;flex:none;color:#2e5bff}
html[data-theme="dark"] .rescan-pill svg{color:var(--blue)}
.rescan-pill > span{min-width:0;flex:1}

.ml-metrics-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:10px 0 4px}
.ml-metric-box{
  background:var(--inner-card-bg);border:1px solid var(--control-border);
  border-radius:12px;padding:10px 12px;font-size:12.5px;
}
.ml-metric-box b{display:block;font-size:11.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted-strong);margin-bottom:4px}
.ml-metric-val{font-size:16px;font-weight:750;color:var(--fg)}
.ml-metric-cmp{font-size:11.5px;color:var(--muted-strong);margin-top:2px}

/* Responsywność */
@media(max-width:1160px){
  .settings-grid,.mode-grid,.detail-grid{grid-template-columns:1fr}
  .hero-glass{grid-template-columns:auto minmax(0,1fr)}
  .hero-cta{grid-column:1 / -1;flex-direction:row;align-items:center}
}
@media(max-width:980px){
  .fix-grid,.guide-steps,.ml-metrics-grid{grid-template-columns:1fr}
}
@media(max-width:900px){
  body{padding:0}
  .shell{
    border-radius:0;border:0;min-height:100vh;
    background:rgba(244,247,255,.94);
  }
  html[data-theme="dark"] .shell{background:rgba(9,13,26,.95)}
  .titlebar{padding:0 12px;gap:8px;position:sticky;top:0;z-index:9000;background:rgba(244,247,255,.96)}
  html[data-theme="dark"] .titlebar{background:rgba(11,16,30,.96)}
  .tb-left,.tb-right{flex:0 0 auto}
  .tb-agent-pill{display:none}
  .mob-menu-btn{display:inline-flex}
  .mob-close-btn{display:inline-grid}
  .nav-backdrop{display:block}
  .nav-backdrop.show{opacity:1;pointer-events:auto}
  .workspace{flex-direction:column}
  aside#app-sidebar{
    position:fixed;top:0;left:0;bottom:0;z-index:9600;
    width:min(300px,84vw);
    padding:18px 16px 20px;
    background:rgba(245,248,255,.97);
    border-right:1px solid var(--glass-border);
    box-shadow:0 16px 36px rgba(15,23,42,.24);
    transform:translateX(-105%);
    transition:transform .24s cubic-bezier(.22,1,.36,1);
    overflow-y:auto;
  }
  html[data-theme="dark"] aside#app-sidebar{
    background:rgba(12,17,31,.97);
    box-shadow:0 16px 40px rgba(0,0,0,.58);
  }
  aside#app-sidebar.mobile-open{transform:translateX(0)}
  .brand{padding:2px 4px 16px;margin-bottom:10px}
  .brand-row{width:100%}
  .brand-full{display:block!important;margin-top:8px}
  aside#app-sidebar nav{display:flex;flex-direction:column;gap:6px;overflow:visible}
  aside#app-sidebar nav a{white-space:normal;padding:11px 13px;font-size:14px}
  .mob-drawer-foot{
    display:flex;align-items:center;justify-content:space-between;gap:10px;
    margin-top:auto;padding-top:16px;border-top:1px solid var(--glass-border-soft);
    font-size:12px;color:var(--muted-strong);
  }
  header,section#view{padding-left:16px;padding-right:16px}
  .msg{left:16px;right:16px;bottom:16px;width:auto;max-width:none;transform:translateY(16px) scale(.96)}
  .msg.show{transform:translateY(0) scale(1)}
  .hero-glass{grid-template-columns:1fr;text-align:center;padding:20px 18px}
  .score-ring{margin:0 auto}
  .hero-chips,.hero-cta{justify-content:center}
  .di-sep,.di-sub{display:none}
  .dynamic-island{min-width:0;max-width:100%;padding:6px 12px}
  .row{flex-wrap:wrap;gap:10px 12px}
  .row .t{min-width:180px}
  .row-actions{margin-left:auto}
}
@media(max-width:640px){
  .agents-grid,.pillars-grid,.alerts-summary{grid-template-columns:1fr}
  .dynamic-island{padding:6px 11px;font-size:12px;gap:6px}
  .mob-menu-lbl{max-width:86px}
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
  .titlebar,aside,.head-actions,.msg,.modal,.crumb,.fix-actions-row,.fix-check,.older-scan{display:none!important}
  .fix-body{display:block!important}
  header{padding:0 0 12px;border-bottom:1px solid #ddd}
  section#view{padding:16px 0 0}
}
</style>
</head>
<body>
<div class="shell">
  <div class="titlebar">
    <div class="tb-left">
      <button type="button" class="mob-menu-btn" id="mobile-menu-btn" aria-label="Otwórz menu nawigacji" aria-expanded="false" onclick="toggleMobileNav()">
        <span class="mob-burger" aria-hidden="true"><i></i><i></i><i></i></span>
        <span class="mob-menu-lbl" id="mob-menu-lbl">Menu</span>
        <span class="mob-menu-badge" id="mob-menu-badge" style="display:none">0</span>
      </button>
      <span class="tb-agent-pill" id="tb-agent-pill">
        <span class="pulse-dot" id="tb-pulse"></span>
        <span id="tb-agent-text">System gotowy</span>
      </span>
      <button type="button" class="tb-stop-btn" id="tb-stop-btn" style="display:none" onclick="cancelActiveScan()" title="Przerwij trwający skan">
        <svg viewBox="0 0 16 16" fill="currentColor"><rect x="3" y="3" width="10" height="10" rx="2"/></svg>
        <span id="tb-stop-label">Przerwij</span>
      </button>
    </div>

    <button type="button" class="dynamic-island" id="dynamic-island" style="display:none" onclick="onIslandClick()" title="Kliknij, aby przejść między Pulpitem a zakładką Zacznij naprawę"></button>

    <div class="tb-right">
      <button type="button" class="tb-theme-btn" id="tb-theme-btn" onclick="quickToggleTheme()" title="Przełącz tryb jasny / ciemny"></button>
    </div>
  </div>

  <div class="workspace">
    <div class="nav-backdrop" id="nav-backdrop" onclick="closeMobileNav()"></div>
    <aside id="app-sidebar" aria-label="Nawigacja główna">
      <div class="brand" onclick="go('dash')" title="Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej.">
        <div class="brand-row">
          <span class="brand-badge">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 3l7 3v5c0 4.8-3.1 8.5-7 10-3.9-1.5-7-5.2-7-10V6l7-3z"/>
              <path d="M9.2 12.2l1.9 1.9 3.9-4"/>
            </svg>
          </span>
          <span>Bezpieczna Strona</span>
          <button type="button" class="mob-close-btn" id="mobile-close-btn" aria-label="Zamknij menu" onclick="event.stopPropagation();closeMobileNav()">×</button>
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
      <div class="mob-drawer-foot">
        <span id="mob-drawer-status">System gotowy</span>
        <button type="button" class="btn ghost sm" onclick="quickToggleTheme()">Zmień motyw</button>
      </div>
    </aside>

    <main>
      <header id="page-header">
        <div class="head-left">
          <h1 id="title">Pulpit</h1>
          <div class="sub" id="subtitle">Ocena bezpieczeństwa strony i raport skanowania</div>
        </div>
        <div class="head-actions" id="head-actions"></div>
      </header>

      <section id="view"></section>
    </main>
  </div>
</div>
<div class="msg" id="msg" role="status" aria-live="polite"></div>
<div class="modal" id="modal" hidden></div>
<input type="file" id="pdf-import-input" accept=".pdf,application/pdf" hidden onchange="handlePdfImport(this)">

<script>
const APP_SHORT="Bezpieczna Strona";
const APP_FULL="Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej.";
const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

let current=null, view="dash", detailIdx=0;
let threatFilter="all", threatStatusFilter="all", threatPillar="", threatGroup="priority", threatQuery="";
let polling=null, liveJob=null, cachedStatus=null, statusLoading=false, statusRetryTimer=null;
let cachedMlInfo=null, mlInfoLoading=false, historyList=[];
let scanDraft={url:"",mode:"baseline",ajax:false,spiderMin:0,scanMin:0,rescanFromId:null,consent:false,scopeMode:"all",discovered:null,discoveredFor:"",selectedSections:[],depth:3,discovering:false,discoverError:"",sectionQuery:""};

/* 4 Filary ochrony strony na Pulpicie (mapowanie kategorii) */
const PILLARS=[
  {id:"crypto",name:"Szyfrowanie i logowanie",desc:"HTTPS, certyfikat SSL oraz ochrona sesji i ciasteczek",cats:["transport","cookies"],ico:"lock"},
  {id:"browser",name:"Ochrona przeglądarki",desc:"Nagłówki CSP, clickjacking oraz ochrona przed obcymi domenami",cats:["headers","clickjacking","cross_site"],ico:"shield"},
  {id:"code",name:"Aktualność i kod strony",desc:"Aktualizacje komponentów, ochrona bazy danych i skryptów",cats:["outdated","injection","xss","third_party"],ico:"code"},
  {id:"privacy",name:"Prywatność zasobów",desc:"Ukryte pliki, brak wycieków informacji i bezpieczne linki",cats:["files","info_leak","redirect","other"],ico:"eye"},
];

/* Oznaczone jako naprawione (lokalna checklista w przeglądarce per skan) */
function loadFixedMap(){
  try{return JSON.parse(localStorage.getItem("bezpieczna_strona_fixed")||"{}")}catch(_){return{}}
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
  try{localStorage.setItem("bezpieczna_strona_fixed",JSON.stringify(fixedMap))}catch(_){}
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
    const raw=localStorage.getItem("bezpieczna_strona_prefs");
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
scanDraft.spiderMin=prefs.spiderMin||0;
scanDraft.scanMin=prefs.scanMin||0;
function persistPrefs(){try{localStorage.setItem("bezpieczna_strona_prefs",JSON.stringify(prefs))}catch(_){}}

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
  const onSysChange=()=>{if(prefs.theme==="system"){applyAppearance();updateIsland()}};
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
let titleFlashTimer=null;
function flashTabTitle(msg){
  try{
    if(!document.hidden)return;
    const orig=document.title;
    let on=false;
    clearInterval(titleFlashTimer);
    titleFlashTimer=setInterval(()=>{
      if(!document.hidden){clearInterval(titleFlashTimer);titleFlashTimer=null;document.title=orig;return}
      on=!on;
      document.title=on?`🔔 ${msg}`:orig;
    },1100);
    window.addEventListener("focus",()=>{
      clearInterval(titleFlashTimer);titleFlashTimer=null;document.title=orig;
    },{once:true});
  }catch(_){}
}
async function sendSystemNotificationFallback(title,body){
  try{
    await api("/api/notify",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({title,body}),
    });
  }catch(_){}
}
function sendDoneNotification(target){
  if(!prefs.notify)return;
  const title=`${APP_SHORT} — skan zakończony`;
  const body=`Sprawdzanie strony ${cleanHost(target)} zostało ukończone. Kliknij, aby zobaczyć wyniki.`;
  flashTabTitle(`Skan zakończony (${cleanHost(target)})`);
  let sentBrowser=false;
  try{
    if("Notification" in window&&Notification.permission==="granted"){
      new Notification(title,{body});
      sentBrowser=true;
    }
  }catch(_){}
  if(!sentBrowser){
    sendSystemNotificationFallback(title,body);
  }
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
  const x=f&&f.ml_explanation;
  const cap=s=>s?s.charAt(0).toUpperCase()+s.slice(1):"";
  let level=CONF_LEVEL[f.confidence]||2;
  let valLabel=cap(f.confidence||"średnia");
  let metaHtml="";
  if(x&&x.used_model&&typeof x.confidence_pct==="number"){
    const pct=Math.max(0,Math.min(100,x.confidence_pct));
    if(pct>=90){level=4;valLabel=`Bardzo wysoka · ${pct}%`}
    else if(pct>=75){level=3;valLabel=`Wysoka · ${pct}%`}
    else if(pct>=55){level=2;valLabel=`Średnia · ${pct}%`}
    else{level=1;valLabel=`Niska · ${pct}%`}
    const src=x.source==="ml_safety_guard"?"Model ML (ochrona)":"Model ML";
    const cmp=x.agrees_with_rules
      ? `<span class="conf-ml-tag ok">Zgodny z regułami</span>`
      : `<span class="conf-ml-tag diff">Korekta względem reguł</span>`;
    metaHtml=`<div class="conf-ml-meta"><span>${src}</span>${cmp}</div>`;
  }else if(x){
    metaHtml=`<div class="conf-ml-meta"><span>Reguły eksperckie</span><span class="conf-ml-tag ok">Ocena standardowa</span></div>`;
  }
  return `<div class="conf-block">
    <div class="conf-head"><span class="kv-k">Pewność wykrycia</span><span class="conf-val">${esc(valLabel)}</span></div>
    <div class="conf-meter">${[1,2,3,4].map(k=>`<i class="${k<=level?"on":""}" style="--m-delay:${(k-1)*75}ms"></i>`).join("")}</div>
    ${metaHtml}
  </div>`;
}

/* ======================================================
   WIZUALIZACJE ZAGROŻEŃ (silnik z rxdevb:feat/panel-redesign)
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
const SCENE_FIX_HINT={
  xss:"Strona powinna zamieniać znaki specjalne (np. < i >) na zwykły tekst oraz blokować obce skrypty.",
  files:"Plik powinien być niedostępny z zewnątrz (serwer zwraca komunikat „brak dostępu”) albo całkowicie usunięty.",
  redirect:"Strona powinna pozwalać na przekierowanie wyłącznie pod zaufane adresy z własnej listy.",
  clickjacking:"Strona wysyła w nagłówku zakaz wyświetlania jej w ramce na innych witrynach.",
  cookies:"Ciasteczko sesji dostaje flagi ochronne: nie da się go odczytać skryptem i nie wycieka poza szyfrowane połączenie.",
  cross_site:"Każdy ważny formularz wymaga jednorazowego tokenu potwierdzającego, że wysłał go zalogowany użytkownik.",
  outdated:"Oprogramowanie zostaje zaktualizowane do aktualnej wersji bez znanych luk bezpieczeństwa.",
  headers:"Serwer dodaje brakujący nagłówek ochronny, dzięki czemu przeglądarka sama pilnuje reguł bezpieczeństwa.",
  info_leak:"Serwer ukrywa numery wersji i szczegóły techniczne w odpowiedziach wysyłanych do przeglądarki.",
  third_party:"Zewnętrzny skrypt ma przypisaną sumę kontrolną (SRI) albo jest ładowany bezpośrednio z własnego serwera.",
  transport:"Cały ruch działa wyłącznie po szyfrowanym HTTPS, a zwykłe HTTP automatycznie przekierowuje na HTTPS.",
  other:"Po zastosowaniu zalecanej zmiany skan nie wykrywa już tego problemu pod tym adresem.",
};
let activeScene=null;
function sceneStepsFor(f){
  const story=ATTACK_STORY[f.category]||ATTACK_STORY.other;
  const pi=paramInfo(f);
  const impacts=categoryImpacts(f.category);
  const impact=impacts[0];
  const where=formatPlace(stripParam(f.path));
  const fill=s=>esc(s)
    .replace("{gdzie}",where==="strona główna"?"stronie głównej":`zakładce ${esc(where)}`)
    .replace("{w}",pi?` (${esc(pi.loc)})`:"");
  const result=impact[1].charAt(0).toLowerCase()+impact[1].slice(1);
  const fixSummary=SCENE_FIX_HINT[f.category]||SCENE_FIX_HINT.other;
  const plainType=categoryPlainType(f.category);
  return [
    {
      label:"Co widzi atakujący",
      ico:"incognito",
      tag:"Krok 1 · Rozpoznanie",
      tagCls:"",
      title:"1. Co robi lub widzi atakujący",
      text:fill(story[0]),
      cards:[
        {ico:"incognito",cls:"bad",text:"Kto działa: nieuprawniona osoba szuka słabych punktów"},
        {ico:"search",cls:"warn",text:`Cel obserwacji: ${plainType}`},
      ],
    },
    {
      label:"Słaby punkt",
      ico:"globe",
      tag:"Krok 2 · Problem na stronie",
      tagCls:"warn",
      title:"2. Na czym polega błąd na stronie",
      text:fill(story[1]),
      cards:[
        {ico:"globe",cls:"",text:`Gdzie: ${where==="strona główna"?"strona główna":where}`},
        {ico:categoryIconName(f.category),cls:"warn",text:`Problem: ${f.title||plainType}`},
      ],
    },
    {
      label:"Co się stanie",
      ico:impact[0]||"shield",
      tag:"Krok 3 · Skutek",
      tagCls:"warn",
      title:`3. Skutek: ${result}`,
      text:`Jeśli problem pozostanie na stronie, może doprowadzić do takich skutków:`,
      cards:impacts.map(x=>({ico:x[0]||"shield",cls:"bad",text:x[1]})),
    },
    {
      label:"Po naprawie",
      ico:"checkBox",
      tag:"Krok 4 · Bezpiecznie",
      tagCls:"ok",
      title:"4. Jak działa strona po naprawie",
      text:esc(fixSummary),
      cards:[
        {ico:"shield",cls:"good",text:"Ochrona włączona — luka jest zamknięta"},
        {ico:"checkBox",cls:"good",text:"Próba wykorzystania błędu zostaje zablokowana"},
      ],
    },
  ];
}
function categoryIconName(cat){
  return ({injection:"db",xss:"code",files:"file",redirect:"link",clickjacking:"frame",cookies:"cookie",cross_site:"send",outdated:"clock",headers:"shield",info_leak:"eye",third_party:"code",transport:"lock"})[cat]||"shield";
}
function renderScenePanel(step){
  const cardsHtml=step.cards.map((c,idx)=>`<div class="scene-vis-card ${c.cls}" style="--i:${idx}">${ICONS[c.ico]||ICONS.shield}<span>${esc(c.text)}</span></div>`).join("");
  return `
    <div class="scene-panel-head">
      <div class="scene-panel-title">${esc(step.title)}</div>
      <span class="scene-panel-tag ${step.tagCls}">${esc(step.tag)}</span>
    </div>
    <p class="scene-panel-text">${step.text}</p>
    <div class="scene-visual">${cardsHtml}</div>`;
}
function attackScene(f){
  stopSceneTour();
  activeScene={steps:sceneStepsFor(f),idx:0,timer:null};
  const tiles=activeScene.steps.map((s,idx)=>{
    const tile=`<button type="button" class="scene-tile ${idx===3?"ok":""} ${idx===0?"on":""}" onclick="selectSceneStep(${idx},true)">
      <div class="scene-tile-top">
        <span class="scene-tile-num">${idx+1}</span>
        <span class="scene-tile-ico">${ICONS[s.ico]||ICONS.shield}</span>
      </div>
      <span class="scene-tile-lbl">${esc(s.label)}</span>
    </button>`;
    const wire=idx<3?`<div class="scene-wire ${idx===2?"ok":""}" data-wire="${idx}"><i class="packet"></i></div>`:"";
    return tile+wire;
  }).join("");
  return `<div class="scene" id="threat-animation-slot" data-category="${esc(f.category||"other")}" data-rule="${esc(f.rule_id||"")}">
    <div class="scene-head">
      <span class="scene-kicker">Zobacz, jak to działa · kliknij kafelek</span>
      <button type="button" class="scene-replay" id="scene-tour-btn" onclick="playScene()">${ICONS.refresh} Pokaż po kolei</button>
    </div>
    <div class="scene-tiles" id="scene-tiles">${tiles}</div>
    <div class="scene-panel" id="scene-panel">${renderScenePanel(activeScene.steps[0])}</div>
  </div>`;
}
function stopSceneTour(){
  if(activeScene&&activeScene.timer){
    clearInterval(activeScene.timer);
    activeScene.timer=null;
  }
  const btn=$("#scene-tour-btn");
  if(btn)btn.innerHTML=`${ICONS.refresh} Pokaż po kolei`;
}
function selectSceneStep(idx,manual=false){
  if(!activeScene||!activeScene.steps[idx])return;
  if(manual)stopSceneTour();
  const prev=activeScene.idx;
  activeScene.idx=idx;
  document.querySelectorAll("#scene-tiles .scene-tile").forEach((el,k)=>el.classList.toggle("on",k===idx));
  document.querySelectorAll("#scene-tiles .scene-wire").forEach((w,k)=>{
    w.classList.toggle("done",k<idx);
    w.classList.remove("pulse");
    if(idx>prev&&k>=prev&&k<idx){
      void w.offsetWidth;
      w.classList.add("pulse");
    }
  });
  const panel=$("#scene-panel");
  if(panel){
    panel.innerHTML=renderScenePanel(activeScene.steps[idx]);
    panel.style.animation="none";void panel.offsetWidth;panel.style.animation="";
  }
}
function playScene(){
  if(!activeScene)return;
  if(activeScene.timer){stopSceneTour();return}
  selectSceneStep(0,false);
  const btn=$("#scene-tour-btn");
  if(btn)btn.textContent="Zatrzymaj pokaz";
  activeScene.timer=setInterval(()=>{
    if(!$("#scene-panel")||!activeScene){stopSceneTour();return}
    const next=activeScene.idx+1;
    if(next>=activeScene.steps.length){stopSceneTour();return}
    selectSceneStep(next,false);
  },3200);
}

const LABS={injection:{render:sqlLabHtml,start:sqlLabStart}};
function threatVisual(f){return LABS[f.category]?LABS[f.category].render(f):attackScene(f)}
function startThreatVisual(f){
  if(LABS[f.category]){stopSceneTour();LABS[f.category].start(f)}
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
  v.innerHTML=`${olderScanBanner()}
    <div class="glass filtered-intro">
      <b class="big">${r.length}</b>
      <p>${total?Math.round(r.length/total*100):0}% ostrzeżeń program uznał za nieistotne. Nie musisz się nimi zajmować.</p>
    </div>
    <div class="list">${r.length
      ?sorted.map(([reason,items])=>`<div class="group-head"><span>${esc(capital(reason))}</span><b>${items.length}</b></div>${items.map(filteredRow).join("")}`).join("")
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

/* Okna dialogowe w stylu Liquid Glass zamiast systemowych okien przeglądarki. */
function openModal(html,cls=""){
  const m=$("#modal");
  m.innerHTML=`<div class="modal-card ${cls}" role="dialog" aria-modal="true" aria-labelledby="modal-title">${html}</div>`;
  m.hidden=false;
  requestAnimationFrame(()=>m.classList.add("show"));
  return m;
}
function closeModal(){
  const m=$("#modal");
  m.classList.remove("show");
  setTimeout(()=>{m.hidden=true;m.innerHTML=""},180);
}
function askConfirm({title,text,ok="Usuń",cancel="Anuluj",danger=true}){
  return new Promise(resolve=>{
    const m=openModal(`<div class="modal-ico ${danger?"danger":""}">${danger?ICONS.trash:ICONS.info}</div>
      <h3 id="modal-title">${esc(title)}</h3><p>${esc(text)}</p>
      <div class="modal-actions"><button type="button" class="btn ghost" data-answer="0">${esc(cancel)}</button><button type="button" class="btn ${danger?"danger":""}" data-answer="1">${esc(ok)}</button></div>`);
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
  const finish=()=>{document.removeEventListener("keydown",onKey);closeModal()};
  const onKey=e=>{if(e.key==="Escape")finish()};
  document.addEventListener("keydown",onKey);
  m.onclick=e=>{if(e.target===m||e.target.closest("[data-close]"))finish()};
  const area=m.querySelector("textarea");area.focus();area.select();
}
function showTrendDiff(){
  const prev=current&&current.previous;
  if(!prev)return;
  const added=(current.real||[]).map((f,idx)=>({f,idx})).filter(x=>x.f.is_new===true);
  const resolved=current.resolved||[];
  const diff=(current.real||[]).length-prev.real;
  const icoCls=diff>0?"danger":(diff<0?"good":"");
  const ico=diff<0?ICONS.check:(diff>0?ICONS.shield:ICONS.info);
  let title="Zmiany od poprzedniego skanu";
  if(diff>0&&added.length)title=`Nowe zagrożenia (${added.length})`;
  else if(diff<0&&resolved.length)title=`Zagrożenia, które zniknęły (${resolved.length})`;
  const both=added.length>0&&resolved.length>0;
  const renderAdded=()=>added.map(({f,idx})=>`<button type="button" class="diff-row clickable" data-open-detail="${idx}" title="Kliknij, aby otworzyć szczegóły zagrożenia">
    <span class="badge ${f.tier}">${esc(f.label)}</span>
    <div class="diff-row-body"><div class="diff-row-title">${esc(f.title)}</div><div class="diff-row-path">${esc(formatPlace(stripParam(f.path)))}</div></div>
    <span class="diff-row-tag new">Nowe</span>
    <span class="diff-row-arrow">→</span>
  </button>`).join("");
  const renderResolved=()=>resolved.map(f=>`<div class="diff-row">
    <span class="badge ${f.tier}">${esc(f.label)}</span>
    <div class="diff-row-body"><div class="diff-row-title">${esc(f.title)}</div><div class="diff-row-path">${esc(formatPlace(stripParam(f.path)))}</div></div>
    <span class="diff-row-tag gone">Zniknęło</span>
  </div>`).join("");
  let sections="";
  if(diff<0){
    if(resolved.length)sections+=(both?`<div class="diff-sec">Zniknęły (${resolved.length})</div>`:"")+renderResolved();
    if(added.length)sections+=(both?`<div class="diff-sec">Pojawiły się nowe (${added.length})</div>`:"")+renderAdded();
  }else{
    if(added.length)sections+=(both?`<div class="diff-sec">Nowe zagrożenia (${added.length})</div>`:"")+renderAdded();
    if(resolved.length)sections+=(both?`<div class="diff-sec">Zniknęły (${resolved.length})</div>`:"")+renderResolved();
  }
  if(!sections)sections=`<div class="empty" style="padding:18px">Brak szczegółowych zmian do wyświetlenia.</div>`;
  const m=openModal(`<div class="modal-ico ${icoCls}">${ico}</div>
    <h3 id="modal-title">${esc(title)}</h3>
    <p>Porównanie ze skanem #${prev.id} (${esc(fmtRelative(prev.created_at))}).</p>
    <div class="diff-list">${sections}</div>
    <div class="modal-actions">
      ${resolved.length?`<button type="button" class="btn ghost" data-open-prev="${prev.id}">Otwórz skan #${prev.id}</button>`:""}
      <button type="button" class="btn" data-close>Zamknij</button>
    </div>`,"wide");
  const finish=()=>{document.removeEventListener("keydown",onKey);closeModal()};
  const onKey=e=>{if(e.key==="Escape")finish()};
  document.addEventListener("keydown",onKey);
  m.onclick=e=>{
    if(e.target===m||e.target.closest("[data-close]"))return finish();
    const det=e.target.closest("[data-open-detail]");
    if(det){const idx=Number(det.dataset.openDetail);finish();go("detail",idx);return}
    const op=e.target.closest("[data-open-prev]");
    if(op){const id=Number(op.dataset.openPrev);finish();openScan(id);return}
  };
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
  v.innerHTML=`${olderScanBanner()}
    <div class="alerts-summary">
      <div class="glass as-item bad" onclick="openThreatsBy('all')"><b>${real.length}</b><span>do naprawy</span></div>
      <div class="glass as-item ok" onclick="go('filtered')"><b>${dropped.length}</b><span>odrzucone jako nieistotne</span></div>
    </div>
    <div class="list">
      <div class="group-head"><span>Do naprawy</span><b>${real.length}</b></div>
      ${real.map((f,i)=>threatRow(f,i)).join("")||'<div class="empty">Nic do naprawy.</div>'}
      <div class="group-head"><span>Odrzucone</span><b>${dropped.length}</b></div>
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
  upload:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>',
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
      "Włącz w plikach cookie flagi HttpOnly, Secure oraz SameSite — przeglądarka automatycznie ochroni sesję przed kradzieżą.",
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
      "To zazwyczaj kilka linijek w ustawieniach serwera WWW — nie wymaga przebudowy strony."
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
  const isLoading=kind==="info"&&/class=["']spin["']/.test(html);
  const ico=kind==="ok"?'<span class="msg-ico">✓</span>':(kind==="err"?'<span class="msg-ico">!</span>':(kind==="info"&&!isLoading?'<span class="msg-ico">i</span>':""));
  const closeBtn='<button type="button" class="msg-close" onclick="clearMsg()" aria-label="Zamknij powiadomienie">×</button>';
  m.innerHTML=`${ico}<div class="msg-body">${html}</div>${closeBtn}`;
  m.className="msg show "+kind+(isLoading?" loading":"");
  m.onmouseenter=()=>{if(!isLoading){clearTimeout(msgTimer);msgTimer=null}};
  m.onmouseleave=()=>{if(msgKind==="ok")scheduleMsgHide(2200);else if(msgKind==="info"&&!isLoading)scheduleMsgHide(2600);else if(msgKind==="err")scheduleMsgHide(3500)};
  if(kind==="ok")scheduleMsgHide(3600);
  else if(kind==="info"&&!isLoading)scheduleMsgHide(5000);
  else if(kind==="err")scheduleMsgHide(6000);
}
function clearMsg(){
  clearTimeout(msgTimer);msgTimer=null;msgKind="";
  const m=$("#msg");if(m)m.className="msg";
}
async function api(path,opt){const r=await fetch(path,opt);const d=await r.json();if(!r.ok)throw new Error(d.error||"Wystąpił nieoczekiwany błąd.");return d}

function openMobileNav(){
  const sb=$("#app-sidebar"), bd=$("#nav-backdrop"), btn=$("#mobile-menu-btn");
  if(!sb)return;
  sb.classList.add("mobile-open");
  if(bd)bd.classList.add("show");
  if(btn)btn.setAttribute("aria-expanded","true");
  document.body.classList.add("nav-open");
}
function closeMobileNav(){
  const sb=$("#app-sidebar"), bd=$("#nav-backdrop"), btn=$("#mobile-menu-btn");
  if(sb)sb.classList.remove("mobile-open");
  if(bd)bd.classList.remove("show");
  if(btn)btn.setAttribute("aria-expanded","false");
  document.body.classList.remove("nav-open");
}
function toggleMobileNav(){
  const sb=$("#app-sidebar");
  if(sb&&sb.classList.contains("mobile-open"))closeMobileNav();
  else openMobileNav();
}
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeMobileNav()});
window.addEventListener("resize",()=>{if(window.innerWidth>900)closeMobileNav()});

document.querySelectorAll("nav a").forEach(a=>a.onclick=()=>go(a.dataset.view));

function go(v,extra){
  closeMobileNav();
  view=v;
  if(v==="detail"&&typeof extra==="number")detailIdx=extra;
  if(v==="scan"&&typeof extra==="string")scanDraft.url=cleanHost(extra);
  if(v==="threats"&&typeof extra==="string"){threatPillar=extra;threatFilter="all"}
  else if(v!=="threats"&&v!=="detail"){threatPillar=""}
  document.querySelectorAll("nav a").forEach(a=>a.classList.toggle("on",a.dataset.view===(({detail:"threats",filtered:"dash",alerts:"dash"})[v]||v)));
  render();
}

function _originForRescan(target){
  try{
    const raw=String(target||"").trim();
    const withProto=/^https?:\/\//i.test(raw)?raw:("http://"+raw);
    const u=new URL(withProto);
    return u.origin.replace(/host\.docker\.internal/i,"localhost");
  }catch(_){return ""}
}
function openNewScan(prefillUrl="",fromScan=null){
  const src=(fromScan&&typeof fromScan==="object")?fromScan:null;
  const rawUrl=src?(src.target||prefillUrl):prefillUrl;
  const opts=(src&&src.options&&typeof src.options==="object")?src.options:{};
  scanDraft.url=rawUrl?cleanHost(rawUrl):"";
  scanDraft.mode=(src&&MODE_META[src.mode])?src.mode:(MODE_META[prefs.mode]?prefs.mode:"baseline");
  scanDraft.ajax=(typeof opts.ajax==="boolean")?opts.ajax:!!prefs.ajax;
  scanDraft.spiderMin=(typeof opts.spider_minutes==="number"&&opts.spider_minutes>0)?opts.spider_minutes:(prefs.spiderMin||0);
  scanDraft.scanMin=(typeof opts.max_scan_minutes==="number"&&opts.max_scan_minutes>0)?opts.max_scan_minutes:(prefs.scanMin||0);
  scanDraft.rescanFromId=src&&src.id?src.id:null;
  scanDraft.discoverError="";
  scanDraft.sectionQuery="";
  if(Array.isArray(opts.sections)&&opts.sections.length>0){
    const origin=_originForRescan(rawUrl);
    const secUrls=opts.sections.map(s=>{
      const str=String(s||"/");
      if(/^https?:\/\//i.test(str))return str.replace(/host\.docker\.internal/i,"localhost");
      return origin+(str.startsWith("/")?str:("/"+str));
    });
    scanDraft.scopeMode="selected";
    scanDraft.depth=Number(opts.depth)||3;
    scanDraft.selectedSections=[...new Set(secUrls)];
    scanDraft.discovered={
      total:scanDraft.selectedSections.length,
      from_sitemap:false,
      sections:scanDraft.selectedSections.map(u=>{
        let p="/";
        try{p=new URL(u).pathname||"/"}catch(_){}
        const seg=p==="/"?"Strona główna":p.replace(/^\/|\/$/g,"");
        return {url:u,path:p,label:seg||"Dział",count:1,in_menu:true};
      }),
    };
    scanDraft.discoveredFor=scanDraft.url;
  }else{
    scanDraft.scopeMode="all";
    scanDraft.discovered=null;
    scanDraft.discoveredFor="";
    scanDraft.selectedSections=[];
    scanDraft.depth=3;
  }
  go("scan");
  setTimeout(()=>{const inp=$("#url");if(inp){inp.focus();if(rawUrl)inp.select()}},30);
}

function fmtElapsed(sec){
  const s=Math.max(0,Math.floor(sec||0));
  const h=Math.floor(s/3600), m=Math.floor((s%3600)/60), r=s%60;
  const pad=n=>String(n).padStart(2,"0");
  return h>0?`${h}:${pad(m)}:${pad(r)}`:`${pad(m)}:${pad(r)}`;
}
function liveScanMetrics(j){
  const elapsedSec=typeof j.elapsed_sec==="number"
    ? j.elapsed_sec
    : (j.started_ts?Math.max(0,Math.floor(Date.now()/1000-j.started_ts)):0);
  return {elapsed:fmtElapsed(elapsedSec)};
}
function liveBannerTextHtml(j){
  const modeName=(MODE_META[j.mode]||MODE_META.baseline).short;
  const {elapsed}=liveScanMetrics(j);
  const st=j.status?` — ${esc(j.status)}`:"";
  return `Sprawdzam stronę <b>${esc(cleanHost(j.target))}</b> (${modeName}) · <b>${elapsed}</b>${st} Możesz swobodnie przeglądać inne zakładki — wyniki pojawią się automatycznie.`;
}
function liveBannerHtml(j){
  const stopping=!!j.cancelling;
  return `<div class="scan-live-info"><span class="spin"></span><span id="scan-live-text">${liveBannerTextHtml(j)}</span></div>
    <button type="button" class="btn danger sm" id="scan-live-stop" onclick="cancelActiveScan()" ${stopping?"disabled":""}>${stopping?"Przerywanie…":"Przerwij skan"}</button>`;
}
function updateLiveBanner(j){
  const liveBox=$("#scan-live-banner");
  if(!liveBox)return;
  liveBox.style.display="flex";
  const txt=$("#scan-live-text"), stopBtn=$("#scan-live-stop");
  if(!txt||!stopBtn){
    liveBox.innerHTML=liveBannerHtml(j);
    return;
  }
  const nextTxt=liveBannerTextHtml(j);
  if(txt.innerHTML!==nextTxt)txt.innerHTML=nextTxt;
  const stopping=!!j.cancelling;
  stopBtn.disabled=stopping;
  stopBtn.textContent=stopping?"Przerywanie…":"Przerwij skan";
}
async function cancelActiveScan(){
  if(!liveJob||liveJob.state!=="running"||liveJob.cancelling)return;
  const host=cleanHost(liveJob.target);
  const ok=await askConfirm({
    title:"Przerwać trwający skan?",
    text:`Skanowanie strony ${host} zostanie natychmiast zatrzymane, a częściowe wyniki nie zostaną zapisane.`,
    ok:"Przerwij skan",
    cancel:"Kontynuuj skan",
    danger:true,
  });
  if(!ok||!liveJob||liveJob.state!=="running")return;
  try{
    liveJob.cancelling=true;
    liveJob.status="Przerywanie skanowania…";
    updateIsland();
    updateLiveBanner(liveJob);
    await api("/api/scan/cancel",{method:"POST"});
    setMsg("info",'<span class="spin"></span><span>Przerywanie skanowania i zatrzymywanie kontenera…</span>');
  }catch(err){
    if(liveJob)liveJob.cancelling=false;
    updateIsland();
    setMsg("err",esc(err.message));
  }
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
      setTabStatus("scanning");
      updateLiveBanner(j);
    }else{
      clearInterval(polling);polling=null;
      liveJob=null;
      updateIsland();
      const liveBox=$("#scan-live-banner");
      if(liveBox)liveBox.style.display="none";
      if(j.state==="done"){
        setTabStatus("done");
        if(prefs.sound)playDoneSound();
        sendDoneNotification(j.target);
        setMsg("ok","Skan zakończony — zaktualizowano Pulpit.");
        cachedStatus=null;
        await load(j.scan_id);
        fetchStatusAsync(true);
        go("dash");
      }else if(j.state==="cancelled"){
        setTabStatus("idle");
        setMsg("ok","Skanowanie zostało przerwane.");
      }else if(j.state==="error"){
        setTabStatus("error");
        setMsg("err",esc(j.error));
      }else{
        setTabStatus("idle");
        clearMsg();
      }
    }
  };
  tick();polling=setInterval(tick,1500);
}

/* Animacja tytułu i ikony karty przeglądarki (Bezpieczna Strona + przechodzące kropeczki i radar podczas skanu) */
const TAB_TITLE_BASE="Bezpieczna Strona";
const TAB_SCAN_FRAMES=[
  "Bezpieczna Strona ●○○ Trwa skanowanie",
  "Bezpieczna Strona ○●○ Trwa skanowanie",
  "Bezpieczna Strona ○○● Trwa skanowanie",
  "Bezpieczna Strona ○●○ Trwa skanowanie",
];
let tabAnimTimer=null, tabResetTimer=null, tabFrame=0, tabState="idle", tabResetOnVisible=false;
const _favCache={};
function _applyFaviconHref(pngHref,icoHref){
  const el=$("#tab-favicon"), ico=$("#tab-favicon-ico");
  if(el&&el.getAttribute("href")!==pngHref)el.href=pngHref;
  const targetIco=icoHref||pngHref;
  if(ico&&ico.getAttribute("href")!==targetIco)ico.href=targetIco;
}
function _setFavicon(svg){
  if(!svg){_applyFaviconHref("/favicon.png?v=3","/favicon.ico?v=3");return}
  if(!_favCache[svg]){
    _favCache[svg]="data:image/svg+xml;charset=utf-8,"+encodeURIComponent(svg);
  }
  _applyFaviconHref(_favCache[svg],_favCache[svg]);
}
function _favIdle(){return null}
function _favScan(step){
  const deg=(step%4)*90;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="18" fill="#1e3a8a"/><circle cx="32" cy="32" r="18" fill="none" stroke="rgba(255,255,255,.22)" stroke-width="5"/><g transform="rotate(${deg} 32 32)"><path d="M32 14 A18 18 0 0 1 50 32" fill="none" stroke="#60a5fa" stroke-width="5.5" stroke-linecap="round"/><circle cx="50" cy="32" r="4" fill="#fff"/></g><circle cx="32" cy="32" r="4.5" fill="#93c5fd"/></svg>`;
}
function _favDone(){
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="18" fill="#16a34a"/><path d="M20 33l8 8 16-18" fill="none" stroke="#fff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}
function _favError(){
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="18" fill="#dc2626"/><path d="M32 19v16" stroke="#fff" stroke-width="6" stroke-linecap="round"/><circle cx="32" cy="45" r="3.6" fill="#fff"/></svg>`;
}
function setTabStatus(state){
  if(state==="scanning"&&tabState==="scanning")return;
  clearInterval(tabAnimTimer);tabAnimTimer=null;
  clearTimeout(tabResetTimer);tabResetTimer=null;
  tabResetOnVisible=false;
  tabState=state;
  if(state==="scanning"){
    tabFrame=0;
    if(reducedMotion()){
      document.title=`${TAB_TITLE_BASE} · Trwa skanowanie`;
      _setFavicon(_favScan(0));
      return;
    }
    const step=()=>{
      document.title=TAB_SCAN_FRAMES[tabFrame%TAB_SCAN_FRAMES.length];
      _setFavicon(_favScan(tabFrame));
      tabFrame++;
    };
    step();
    tabAnimTimer=setInterval(step,1200);
  }else if(state==="done"){
    document.title=`${TAB_TITLE_BASE} ✓ Skan gotowy`;
    _setFavicon(_favDone());
    if(document.hidden)tabResetOnVisible=true;
    else tabResetTimer=setTimeout(()=>setTabStatus("idle"),7000);
  }else if(state==="error"){
    document.title=`${TAB_TITLE_BASE} ⚠ Błąd skanu`;
    _setFavicon(_favError());
    if(document.hidden)tabResetOnVisible=true;
    else tabResetTimer=setTimeout(()=>setTabStatus("idle"),6000);
  }else{
    document.title=TAB_TITLE_BASE;
    _setFavicon(_favIdle());
  }
}
document.addEventListener("visibilitychange",()=>{
  if(!document.hidden&&tabResetOnVisible){
    tabResetOnVisible=false;
    clearTimeout(tabResetTimer);
    tabResetTimer=setTimeout(()=>setTabStatus("idle"),3500);
  }
});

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
  if(liveJob){go("scan");return}
  if(!current){openNewScan();return}
  if(view==="dash")go("threats");
  else go("dash");
}

function updateIsland(){
  const island=$("#dynamic-island"), pulse=$("#tb-pulse"), agentTxt=$("#tb-agent-text");
  const stopBtn=$("#tb-stop-btn"), stopLbl=$("#tb-stop-label"), mobSt=$("#mob-drawer-status");
  if(!island)return;
  if(liveJob&&liveJob.state==="running"){
    const modeName=(MODE_META[liveJob.mode]||MODE_META.baseline).short;
    const subText=liveJob.status||modeName;
    const stopping=!!liveJob.cancelling;
    const {elapsed}=liveScanMetrics(liveJob);
    if(pulse)pulse.className="pulse-dot busy";
    if(agentTxt)agentTxt.textContent=stopping?"Przerywanie…":"Trwa skanowanie";
    if(mobSt)mobSt.textContent=stopping?"Przerywanie…":"Trwa skanowanie";
    if(stopBtn){stopBtn.style.display="inline-flex";stopBtn.disabled=stopping}
    if(stopLbl)stopLbl.textContent=stopping?"Przerywanie…":"Przerwij";
    island.style.display="";
    island.classList.add("scanning");
    island.title=`Skanowanie w toku: ${cleanHost(liveJob.target)} (${elapsed}) — ${subText}`;
    const nextIsland=`
      <span class="di-dot blue"></span>
      <span class="di-main">Sprawdzam ${esc(cleanHost(liveJob.target))}</span>
      <span class="di-tag blue">${stopping?"Przerywanie":elapsed}</span>
      <span class="di-sep">·</span>
      <span class="di-sub">${esc(subText)}</span>`;
    if(island.dataset.lastHtml!==nextIsland){
      island.dataset.lastHtml=nextIsland;
      island.innerHTML=nextIsland;
    }
    return;
  }
  island.dataset.lastHtml="";
  if(stopBtn){stopBtn.style.display="none";stopBtn.disabled=false}
  if(stopLbl)stopLbl.textContent="Przerwij";
  island.classList.remove("scanning");
  island.title="Kliknij, aby przejść między Pulpitem a zakładką Zacznij naprawę";
  if(pulse)pulse.className="pulse-dot";
  if(agentTxt)agentTxt.textContent="System gotowy";
  if(mobSt)mobSt.textContent="System gotowy";

  if(view==="detail"&&current&&current.real[detailIdx]){
    const f=current.real[detailIdx];
    const done=isFixed(current.id,f);
    const tone=done?"ok":(f.tier==="high"?"bad":(f.tier==="medium"?"warn":"warn"));
    const shortPlace=formatPlace(stripParam(f.path));
    island.style.display="";
    island.title=`${categoryPlainType(f.category)} — ${formatPlace(f.path)}`;
    island.innerHTML=`
      <span class="di-dot ${tone}"></span>
      <span class="di-main">${esc(categoryPlainType(f.category))}</span>
      <span class="di-tag ${tone}">${done?"Naprawione":esc(f.tier_label)}</span>
      <span class="di-sep">·</span>
      <span class="di-sub">${esc(shortPlace)}</span>`;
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
    island.style.display="";
    island.innerHTML=`
      <span class="di-dot blue"></span>
      <span class="di-main">Ustawienia</span>`;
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
  const mobLbl=$("#mob-menu-lbl");
  if(mobLbl)mobLbl.textContent=({
    dash:"Pulpit",threats:"Naprawa",scan:"Nowy skan",history:"Historia",
    settings:"Ustawienia",detail:"Szczegóły",filtered:"Odrzucone",alerts:"Alerty"
  })[view]||"Menu";

  const badge=$("#nav-threat-badge"), mobBadge=$("#mob-menu-badge");
  if(current){
    const remaining=Math.max(0,current.real.length-fixedCountFor(current));
    badge.style.display="inline-block";
    badge.textContent=remaining;
    badge.classList.toggle("zero",remaining===0);
    if(mobBadge){
      mobBadge.style.display=remaining>0?"inline-grid":"none";
      mobBadge.textContent=remaining;
    }
  }else{
    badge.style.display="none";
    if(mobBadge)mobBadge.style.display="none";
  }

  updateIsland();

  if(view==="detail"){
    sub.style.display="none";
    actions.innerHTML=current?`<a class="btn ghost" href="/api/scans/${current.id}/report.pdf" download>Eksport PDF</a>`:"";
  }else if(view==="scan"){
    sub.style.display="block";
    sub.textContent="Wpisz adres strony, wybierz tryb skanu i uruchom";
    actions.innerHTML="";
  }else if(view==="history"){
    sub.style.display="block";
    sub.textContent="Wszystkie skany z raportem HTML, eksportem i importem PDF";
    actions.innerHTML=`<button type="button" class="btn ghost" onclick="triggerPdfImport()">${ICONS.upload} Importuj z PDF</button><button type="button" class="btn" onclick="openNewScan()">${ICONS.plus} Nowy skan</button>`;
  }else if(view==="settings"){
    sub.style.display="block";
    sub.textContent="Ustawienia skanowania, silnika, modelu ML i danych";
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
    actions.innerHTML=current?`<button type="button" class="btn ghost" onclick="copyAllPlan()">${ICONS.copy} Kopiuj listę zadań</button><a class="btn ghost" href="/api/scans/${current.id}/report.pdf" download>PDF</a>`:"";
  }else{
    sub.style.display="block";
    sub.textContent=current?`${cleanHost(current.target)} · ${scanLabel(current)}`:"Dodaj pierwszą stronę, żeby ją sprawdzić";
    actions.innerHTML=current
      ? `<button type="button" class="btn ghost" onclick="openNewScan()">${ICONS.plus} Dodaj stronę</button>
         <button type="button" class="btn" id="btn-rescan" onclick="openNewScan(current.target, current)">${ICONS.refresh} Skanuj ponownie</button>`
      : `<button type="button" class="btn ghost" onclick="triggerPdfImport()">${ICONS.upload} Importuj z PDF</button>
         <button type="button" class="btn" onclick="openNewScan()">${ICONS.plus} Dodaj stronę</button>`;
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
        <div class="guide-step"><span class="step-num">2</span><b>Sprawdź Pulpit</b><span>Zobaczysz ocenę A–F, podsumowanie skanu i obszary z problemami</span></div>
        <div class="guide-step"><span class="step-num">3</span><b>Zacznij naprawę</b><span>Odhaczaj kolejne zadania albo wyślij opis informatykowi</span></div>
      </div>
      <div style="margin-top:22px;display:flex;justify-content:center;gap:10px;flex-wrap:wrap">
        <button type="button" class="btn" onclick="openNewScan()">${ICONS.plus} Rozpocznij pierwszy skan</button>
        <button type="button" class="btn ghost" onclick="triggerPdfImport()">${ICONS.upload} Importuj raport PDF</button>
      </div>
    </div>`;
    return;
  }
  if(view==="dash")return renderDash(v);
  if(view==="threats")return renderThreats(v);
  if(view==="detail")return renderDetail(v,detailIdx);
  if(view==="filtered")return renderFiltered(v);
  if(view==="alerts")return renderAlerts(v);
}

/* Obliczenie Indeksu Bezpieczeństwa (0–100 pkt) + ocena A+..F */
function computeHealth(scan){
  const active=scan.real.filter(f=>!isFixed(scan.id,f));
  const high=active.filter(f=>f.tier==="high").length;
  const med=active.filter(f=>f.tier==="medium").length;
  const low=active.filter(f=>f.tier==="low").length;
  const score=Math.max(8,Math.min(100,100-high*22-med*9-low*4));
  if(score>=92)return{score,grade:"A+",color:"#34c759",headline:"Świetna kondycja bezpieczeństwa",desc:"Strona jest bardzo dobrze zabezpieczona — nie znaleźliśmy żadnych pilnych zagrożeń."};
  if(score>=80)return{score,grade:"A",color:"#34c759",headline:"Dobra kondycja strony",desc:"Wykryto wyłącznie drobne rzeczy, które warto poprawić przy okazji."};
  if(score>=65)return{score,grade:"B",color:"#38b2ac",headline:"Stabilnie, ale warto wzmocnić ochronę",desc:"Brak poważnych dziur, jednak kilka ważnych ustawień warto poprawić w najbliższym czasie."};
  if(score>=45)return{score,grade:"C",color:"#ff9500",headline:"Strona wymaga uwagi",desc:"Wykryliśmy istotne braki w ochronie strony. Kliknij „Zacznij naprawę”, aby szybko wdrożyć poprawki."};
  return{score,grade:"D",color:"#ff3b30",headline:"Wysokie ryzyko — działaj pilnie",desc:"Wykryto poważne zagrożenia, które mogą narazić odwiedzających lub dane strony. Zacznij od pozycji Pilnych."};
}

/* ======================================================
   TAB 1: PULPIT KONDYCJI & ARCHITEKTURA WIELOAGENTOWA
   (Zero duplikacji listy zagrożeń — tylko kondycja, agenty, filary i trend!)
   ====================================================== */
function renderDash(v){
  const r=current.real, totalReal=r.length;
  const doneCount=fixedCountFor(current);
  const remaining=Math.max(0,totalReal-doneCount);
  const rawTotal=current.total_alerts??(totalReal+(current.noise_count||0));
  const noisePct=rawTotal>0?Math.round(((current.noise_count||0)/rawTotal)*100):0;
  const health=computeHealth(current);
  const pathsCount=current.unique_paths_count||new Set(r.map(f=>f.path)).size||1;
  const isHttps=String(current.target||"").toLowerCase().startsWith("https://");

  /* Trend porównania z poprzednim skanem TEJ SAMEJ strony */
  const hist=current.history||[];
  const sameSitePrev=("previous" in current)?current.previous:hist.filter(x=>cleanHost(x.target)===cleanHost(current.target)&&x.id<current.id).slice(-1)[0];
  let trendChip=`<span class="hchip">Pierwszy skan tej strony</span>`;
  if(sameSitePrev){
    const diff=totalReal-sameSitePrev.real;
    const addedCount=r.filter(f=>f.is_new===true).length;
    const resolvedCount=(current.resolved||[]).length;
    const hasChanges=diff!==0||addedCount>0||resolvedCount>0;
    if(diff<0)trendChip=`<button type="button" class="hchip good clickable" onclick="showTrendDiff()" title="Kliknij, aby zobaczyć zagrożenia, które zniknęły">↓ ${Math.abs(diff)} mniej niż poprzednio</button>`;
    else if(diff>0)trendChip=`<button type="button" class="hchip bad clickable" onclick="showTrendDiff()" title="Kliknij, aby zobaczyć nowe zagrożenia">↑ +${diff} więcej niż poprzednio</button>`;
    else if(hasChanges)trendChip=`<button type="button" class="hchip clickable" onclick="showTrendDiff()" title="Kliknij, aby zobaczyć listę zmian">Bez zmian liczbowo (${addedCount} nowe, ${resolvedCount} zniknęły)</button>`;
    else trendChip=`<span class="hchip">Bez zmian od ostatniego skanu</span>`;
  }

  /* 4 Filary ochrony strony */
  const pillarCards=PILLARS.map(p=>{
    const items=r.filter(f=>p.cats.includes(f.category||"other")&&!isFixed(current.id,f));
    const highCount=items.filter(f=>f.tier==="high").length;
    const medCount=items.filter(f=>f.tier==="medium").length;
    const state=items.length===0?"ok":(highCount>0?"bad":"warn");
    let label="Chronione";
    let badgeCls="ok";
    if(highCount>0){
      label=highCount===items.length?`Pilne (${highCount})`:`Pilne (${highCount}) · razem ${items.length}`;
      badgeCls="high";
    }else if(medCount>0){
      label=`Do poprawy (${items.length})`;
      badgeCls="medium";
    }else if(items.length>0){
      label=`Warto poprawić (${items.length})`;
      badgeCls="low";
    }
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
    ? recentHist.map((x,idx)=>{
        const isAct=x.id===current.id;
        const hPx=Math.max(14,Math.round((x.real/maxH)*138));
        return `<div class="bar-col ${isAct?"active":""} ${x.real===0?"clean":""}" style="--bar-delay:${idx*65}ms" onclick="openScan(${x.id})" title="Skan #${x.id} (${esc(cleanHost(x.target))}) — ${x.real} zagrożeń">
          <div class="bar-track">
            <span class="bar-num">${x.real}</span>
            <div class="bar-stick" style="height:${hPx}px"></div>
          </div>
          <span class="bar-lbl">${esc(barLabel(x,recentHist))}</span>
        </div>`;
      }).join("")
    : `<div class="empty" style="padding:18px">Brak historii skanów</div>`;

  const ringCirc=2*Math.PI*46;
  const targetOffset=ringCirc*(1-Math.max(0,Math.min(100,health.score))/100);
  v.innerHTML=`${olderScanBanner()}
    <div class="glass hero-glass">
      <div class="score-ring" id="dash-score-ring">
        <svg class="score-svg" viewBox="0 0 104 104" aria-hidden="true">
          <circle class="score-track" cx="52" cy="52" r="46"/>
          <circle class="score-arc" id="dash-score-arc" cx="52" cy="52" r="46" stroke="${health.color}" stroke-dasharray="${ringCirc.toFixed(1)}" stroke-dashoffset="${ringCirc.toFixed(1)}"/>
        </svg>
        <div class="score-inner">
          <div class="score-grade">${health.grade}</div>
          <div class="score-pts" id="dash-score-pts">${health.score}/100 pkt</div>
        </div>
      </div>

      <div class="hero-body">
        <div class="hero-kicker">Indeks bezpieczeństwa · ${esc(cleanHost(current.target))}</div>
        <h2 class="hero-title">${esc(health.headline)}</h2>
        <p class="hero-desc">${esc(health.desc)}</p>
        <div class="hero-chips">
          ${trendChip}
          <span class="hchip good">Odfiltrowano ${noisePct}% szumu (${current.noise_count} alarmów)</span>
          ${current.ml_summary?`<span class="hchip">${current.ml_summary.classifier_used==="ml"?"Klasyfikator: Model ML (XAI)":"Klasyfikator: Reguły"}</span>`:""}
          ${current.ml_summary&&current.ml_summary.model_ready&&(current.ml_summary.extra_noise_filtered>0||current.ml_summary.disagreed_count>0)
            ? `<span class="hchip good">ML vs reguły: ${current.ml_summary.extra_noise_filtered>0?`-${current.ml_summary.extra_noise_filtered} zbędnych alarmów`:`${current.ml_summary.disagreed_count} skorygowanych ocen`}</span>`:""}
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
      <span>Kliknij kafelek, aby zobaczyć szczegóły</span>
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
        <div class="agent-sub">${remaining>0?"Czeka na Ciebie w zakładce „Zacznij naprawę” →":"Wszystko zostało już oznaczone jako naprawione!"}</div>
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
          <small>Kliknij słupek, aby otworzyć dany skan</small>
        </div>
        <div class="chart-wrap">
          <div class="bars">${barsHtml}</div>
        </div>
      </div>
    </div>`;
  animateScoreRing(targetOffset);
}
function animateScoreRing(targetOffset){
  const arc=$("#dash-score-arc");
  if(!arc)return;
  if(reducedMotion()){arc.style.strokeDashoffset=targetOffset.toFixed(1);return}
  requestAnimationFrame(()=>{arc.style.strokeDashoffset=targetOffset.toFixed(1)});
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
  return `<div class="row ${done?"fixed":""}" onclick="go('detail',${i})" title="Kliknij, aby zobaczyć szczegóły i instrukcję naprawy">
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

function buildThreatListHtml(){
  const r=current.real;
  const total=r.length;
  const activePillarObj=PILLARS.find(p=>p.id===threatPillar);
  const q=threatQuery.trim().toLowerCase();
  const filtered=r.map((f,idx)=>({f,idx,done:isFixed(current.id,f)})).filter(({f,done})=>{
    if(activePillarObj&&!activePillarObj.cats.includes(f.category||"other"))return false;
    if(threatFilter!=="all"&&f.tier!==threatFilter)return false;
    if(threatStatusFilter==="todo"&&done)return false;
    if(threatStatusFilter==="done"&&!done)return false;
    if(q&&!`${f.title} ${f.name} ${f.path} ${categoryPlainType(f.category)}`.toLowerCase().includes(q))return false;
    return true;
  });
  if(!filtered.length){
    return `<div class="list"><div class="empty">${total===0?"Brak zagrożeń — Twoja strona jest czysta!":"Brak zadań pasujących do wybranych filtrów."}</div></div>`;
  }
  if(threatGroup==="path"){
    const byPath={};
    filtered.forEach(item=>{
      const p=formatPlace(item.f.path?item.f.path.replace(/\s*\[.*\]$/,""):"/");
      if(!byPath[p])byPath[p]=[];
      byPath[p].push(item);
    });
    return Object.entries(byPath).map(([place,items])=>`
      <div class="group-header">
        <code>${esc(place)}</code>
        <span>${pluralZadania(items.length)}</span>
      </div>
      <div class="list">${items.map(({f,idx})=>threatRow(f,idx)).join("")}</div>
    `).join("");
  }
  return `<div class="list">${filtered.map(({f,idx})=>threatRow(f,idx)).join("")}</div>`;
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
  const pill=(key,label)=>`<button type="button" class="fpill ${threatFilter===key?"on":""}" onclick="setThreatFilter('${key}')">${label} (${counts[key]})</button>`;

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
        <input type="search" id="threat-search" name="threat-search" class="search-box" placeholder="Szukaj zadania lub ścieżki…" value="${esc(threatQuery)}" oninput="setThreatQuery(this.value)">
      </div>
    </div>

    <div id="threat-list-wrap">${buildThreatListHtml()}</div>`;
}

function setThreatFilter(k){threatFilter=k;renderThreats($("#view"))}
function setThreatStatus(k){threatStatusFilter=k;renderThreats($("#view"))}
function setThreatGroup(g){threatGroup=g;renderThreats($("#view"))}
function clearThreatPillar(){threatPillar="";renderThreats($("#view"))}
function setThreatQuery(val){
  threatQuery=val;
  const wrap=$("#threat-list-wrap");
  if(wrap)wrap.innerHTML=buildThreatListHtml();
  else renderThreats($("#view"));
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
    navigator.clipboard.writeText(lines).then(()=>setMsg("ok",`Skopiowano listę zadań (${todo.length}) — możesz wkleić ją informatykowi.`));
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
  const running=!!(liveJob&&liveJob.state==="running");
  const rescanPill=scanDraft.rescanFromId
    ? `<div class="rescan-pill">${ICONS.refresh}<span><b>Ponowny skan na podstawie skanu #${scanDraft.rescanFromId}</b> — automatycznie przywrócono wybrany tryb, opcje${scanDraft.selectedSections.length?` oraz działy (${scanDraft.selectedSections.length})`:""}.</span></div>`
    : "";
  v.innerHTML=`
    <div class="scan-live-banner" id="scan-live-banner" style="display:${running?"flex":"none"}">
      ${running?liveBannerHtml(liveJob):""}
    </div>
    <div class="glass scan-card">
      ${rescanPill}
      <form id="form" autocomplete="off" novalidate>
        <input type="hidden" id="mode" value="${mode}">

        <div class="step-label"><span class="step-num">1</span> Wpisz adres strony internetowej</div>
        <div class="url-row">
          <input type="text" id="url" value="${esc(scanDraft.url)}" placeholder="np. mojafirma.pl, https://sklep.pl albo localhost:3000" spellcheck="false" required oninput="onScanUrlInput(this.value)">
        </div>
        <div class="field-error" id="url-error"></div>
        ${renderScopeBox()}

        <div class="step-label"><span class="step-num">2</span> Wybierz tryb skanu</div>
        <div class="mode-grid">
          <button type="button" class="mode-card ${mode==="baseline"?"on":""}" onclick="selectScanMode('baseline')">
            <div class="mode-card-top"><b>Szybki przegląd</b><span class="mode-tag safe">Bez obciążenia · ~2 min</span></div>
            <p>Ogląda stronę jak zwykły użytkownik i sprawdza ustawienia. Niczego nie zmienia.</p>
          </button>
          <button type="button" class="mode-card ${mode==="focused"?"on":""}" onclick="selectScanMode('focused')">
            <div class="mode-card-top"><b>Dokładny przegląd</b><span class="mode-tag med">Dokładny · ~15–45 min</span></div>
            <p>Sprawdza też formularze, bazy danych, SSTI/SSRF, prywatne pliki i aplikacje SPA (AJAX).</p>
          </button>
          <button type="button" class="mode-card ${mode==="full"?"on":""}" onclick="selectScanMode('full')">
            <div class="mode-card-top"><b>Pełny przegląd</b><span class="mode-tag hard">Maksymalny · ~45–90 min</span></div>
            <p>Uruchamia wszystkie reguły aktywne na każdej znalezionej podstronie i formularzu.</p>
          </button>
        </div>

        <div class="attack-preview ${meta.level}">
          ${meta.level==="safe"?ICONS.info:ICONS.shield}
          <div><b>${esc(meta.previewTitle)}</b>${esc(meta.previewBody)}</div>
        </div>

        <div class="opts ${mode!=="baseline"?"show":""}">
          <label class="check-line">
            <input type="checkbox" id="ajax" ${scanDraft.ajax?"checked":""} onchange="scanDraft.ajax=this.checked">
            <span><b>Sprawdź też dynamiczne zakładki</b> <span class="check-detail">(dla sklepów i aplikacji — skan potrwa kilka minut dłużej)</span></span>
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
          <button class="${meta.btnClass}" id="go" type="submit" ${running?"disabled":""}>${esc(meta.btnText)}</button>
        </div>
      </form>
    </div>`;

  $("#form").onsubmit=submitScanForm;
}
function onScanUrlInput(val){
  scanDraft.url=val;
  fieldOk("url");
  if((scanDraft.discovered||scanDraft.discoverError)&&scanDraft.discoveredFor!==val.trim()){
    scanDraft.discovered=null;
    scanDraft.discoverError="";
    scanDraft.selectedSections=[];
    scanDraft.scopeMode="all";
    const box=$("#scope-wrap");
    if(box)box.outerHTML=renderScopeBox();
  }
}
const DEPTH_DESC={
  1:"Sprawdzimy wyłącznie stronę startową każdego zaznaczonego działu — bez wchodzenia w dalsze linki wewnątrz działu.",
  2:"Sprawdzimy główne strony zaznaczonych działów oraz podstrony bezpośrednio z nich dostępne (np. podkategorie lub oferty).",
  3:"Sprawdzimy całe zaznaczone działy: podkategorie, formularze oraz strony szczegółowe (np. produkty, artykuły).",
  5:"Sprawdzimy zaznaczone działy bardzo szczegółowo, przechodząc także przez starsze archiwa i głębiej położone podstrony.",
};
function setScopeDepth(val){
  scanDraft.depth=Number(val)||3;
  const el=$("#scope-depth-desc");
  if(el)el.textContent=DEPTH_DESC[scanDraft.depth]||DEPTH_DESC[3];
}
function plPages(n){
  if(n===1)return "1 podstrona";
  const m10=n%10, m100=n%100;
  if(m10>=2&&m10<=4&&(m100<12||m100>14))return `${n} podstrony`;
  return `${n} podstron`;
}
function renderScopeBox(){
  const d=scanDraft.discovered;
  let subHtml="Sprawdzimy wszystkie podstrony pod tym adresem. Przy dużych stronach (np. sklepach, portalach) możesz przełączyć na wybrane działy, żeby skan trwał krócej.";
  let bodyHtml="";
  if(scanDraft.scopeMode==="selected"){
    if(scanDraft.discovering){
      subHtml="Szukamy działów na tej stronie…";
      bodyHtml=`<div style="display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--muted-strong);padding:6px 2px"><span class="spin"></span><span>Sprawdzam strukturę strony (to potrwa kilka sekund)…</span></div>`;
    }else if(scanDraft.discoverError){
      subHtml="Nie udało się pobrać listy działów.";
      bodyHtml=`<div class="scope-error-box">
        <span>${esc(scanDraft.discoverError)}</span>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <button type="button" class="btn ghost sm" onclick="discoverSiteSections()">Spróbuj ponownie</button>
          <button type="button" class="btn sm" onclick="setScopeMode('all')">Skanuj całą stronę</button>
        </div>
      </div>`;
    }else if(!d){
      subHtml="Pobierz listę działów ze strony, żeby zaznaczyć tylko te, które chcesz sprawdzić.";
      bodyHtml=`<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
        <button type="button" class="btn ghost sm" id="btn-discover" onclick="discoverSiteSections()">Pobierz listę działów ze strony</button>
      </div>`;
    }else{
      subHtml=`Znaleźliśmy na stronie <b>${d.sections.length}</b> działów (${plPages(d.total)}). Zaznacz te, które chcesz sprawdzić.`;
      const sel=new Set(scanDraft.selectedSections);
      const q=(scanDraft.sectionQuery||"").trim().toLowerCase();
      const visible=d.sections.filter(s=>!q||s.label.toLowerCase().includes(q));
      const hasMenu=d.sections.some(s=>s.in_menu);
      const itemsHtml=visible.length?visible.map((s,idx)=>{
        const checked=sel.has(s.url);
        return `<label class="scope-item ${checked?"on":""}">
          <input type="checkbox" id="sec-cb-${idx}" name="sections" ${checked?"checked":""} onchange="toggleSection(${esc(JSON.stringify(s.url))},this.checked)">
          <div class="scope-item-body">
            <div class="scope-item-title">${esc(s.label)}</div>
            <div class="scope-item-meta">${plPages(s.count)}</div>
          </div>
        </label>`;
      }).join(""):`<div style="font-size:12px;color:var(--muted);padding:8px">Nie znaleziono działu o takiej nazwie.</div>`;
      bodyHtml=`
        <div class="scope-tools">
          ${d.sections.length>6?`<input type="search" id="scope-search" name="scope-search" class="scope-search" placeholder="Szukaj działu po nazwie…" value="${esc(scanDraft.sectionQuery)}" oninput="filterSectionsList(this.value)">`:""}
          <button type="button" class="btn ghost sm" onclick="selectAllSections(true)">Zaznacz wszystkie</button>
          <button type="button" class="btn ghost sm" onclick="selectAllSections(false)">Odznacz</button>
          ${hasMenu?`<button type="button" class="btn ghost sm" onclick="selectMenuSections()">Główne z menu</button>`:""}
          <button type="button" class="btn ghost sm" onclick="discoverSiteSections()">Odśwież listę</button>
        </div>
        <div class="scope-list">${itemsHtml}</div>
        <div class="scope-foot">
          <span>Wybrano: <b id="scope-count">${sel.size}</b> z ${d.sections.length}</span>
          <label style="display:flex;align-items:center;gap:6px">
            <span>Co dokładnie sprawdzić w działach:</span>
            <select class="scope-depth" id="scope-depth" onchange="setScopeDepth(this.value)">
              <option value="1" ${scanDraft.depth===1?"selected":""}>Tylko główne strony działów</option>
              <option value="2" ${scanDraft.depth===2?"selected":""}>Działy i bezpośrednie podstrony</option>
              <option value="3" ${scanDraft.depth===3?"selected":""}>Całe wybrane działy (zalecane)</option>
              <option value="5" ${scanDraft.depth===5?"selected":""}>Wszystkie podstrony i archiwa działów</option>
            </select>
          </label>
        </div>
        <div class="scope-depth-desc" id="scope-depth-desc">${esc(DEPTH_DESC[scanDraft.depth]||DEPTH_DESC[3])}</div>`;
    }
  }
  return `<div id="scope-wrap">
    <div class="scope-box">
      <div class="scope-head">
        <div>
          <div class="scope-head-title">Co chcesz sprawdzić?</div>
          <div class="scope-head-sub">${subHtml}</div>
        </div>
        <div class="scope-tabs">
          <button type="button" class="scope-tab ${scanDraft.scopeMode==="all"?"on":""}" onclick="setScopeMode('all')">Cała strona (domyślnie)</button>
          <button type="button" class="scope-tab ${scanDraft.scopeMode==="selected"?"on":""}" onclick="setScopeMode('selected')">Tylko wybrane działy</button>
        </div>
      </div>
      ${bodyHtml}
    </div>
    <div class="field-error" id="scope-error"></div>
  </div>`;
}
function setScopeMode(m){
  scanDraft.scopeMode=m;
  fieldOk("scope");
  const wrap=$("#scope-wrap");
  if(wrap)wrap.outerHTML=renderScopeBox();
  if(m==="selected"&&!scanDraft.discovered&&!scanDraft.discovering&&$("#url")&&$("#url").value.trim()){
    discoverSiteSections();
  }
}
function toggleSection(url,checked){
  const set=new Set(scanDraft.selectedSections);
  if(checked)set.add(url); else set.delete(url);
  scanDraft.selectedSections=[...set];
  fieldOk("scope");
  const wrap=$("#scope-wrap");
  if(wrap)wrap.outerHTML=renderScopeBox();
}
function selectAllSections(all){
  const d=scanDraft.discovered;
  if(!d)return;
  scanDraft.selectedSections=all?d.sections.map(s=>s.url):[];
  fieldOk("scope");
  const wrap=$("#scope-wrap");
  if(wrap)wrap.outerHTML=renderScopeBox();
}
function selectMenuSections(){
  const d=scanDraft.discovered;
  if(!d)return;
  scanDraft.selectedSections=d.sections.filter(s=>s.in_menu||s.path==="/").map(s=>s.url);
  fieldOk("scope");
  const wrap=$("#scope-wrap");
  if(wrap)wrap.outerHTML=renderScopeBox();
}
function filterSectionsList(q){
  scanDraft.sectionQuery=q;
  const wrap=$("#scope-wrap");
  if(wrap){
    wrap.outerHTML=renderScopeBox();
    const inp=document.querySelector(".scope-search");
    if(inp){inp.focus();inp.setSelectionRange(q.length,q.length);}
  }
}
async function discoverSiteSections(){
  fieldOk("url");fieldOk("scope");
  const raw=$("#url").value.trim();
  if(!raw){fieldError("url","Wpisz adres strony, np. mojafirma.pl.");$("#url").focus();return}
  scanDraft.scopeMode="selected";
  scanDraft.discovering=true;
  scanDraft.discoverError="";
  const wrap=$("#scope-wrap");
  if(wrap)wrap.outerHTML=renderScopeBox();
  try{
    const data=await api("/api/discover",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:raw})});
    scanDraft.discovered=data;
    scanDraft.discoveredFor=raw;
    scanDraft.selectedSections=[];
    scanDraft.sectionQuery="";
  }catch(err){
    scanDraft.discovered=null;
    scanDraft.discoveredFor=raw;
    scanDraft.discoverError=err.message||"Nie udało się pobrać listy działów.";
    if(/adres|port|http/i.test(err.message))fieldError("url",err.message);
  }finally{
    scanDraft.discovering=false;
    const w=$("#scope-wrap");
    if(w)w.outerHTML=renderScopeBox();
  }
}
function selectScanMode(mode){
  scanDraft.mode=mode;
  if(mode==="focused"||mode==="full")scanDraft.ajax=true;
  renderNewScan($("#view"));
}
async function submitScanForm(e){
  e.preventDefault();
  fieldOk("url");fieldOk("consent");fieldOk("scope");
  if(!$("#url").value.trim()){fieldError("url","Wpisz adres strony, np. mojafirma.pl.");$("#url").focus();return}
  if(scanDraft.discovered&&scanDraft.scopeMode==="selected"&&scanDraft.selectedSections.length===0){
    fieldError("scope","Zaznacz przynajmniej jeden dział z listy albo wybierz „Całą stronę”.");
    return;
  }
  if(!$("#consent").checked){fieldError("consent","Zaznacz zgodę, żeby rozpocząć skan.");return}
  try{
    const payload={
      url:$("#url").value,
      mode:scanDraft.mode,
      consent:true,
      ajax:!!scanDraft.ajax,
    };
    if(scanDraft.discovered&&scanDraft.scopeMode==="selected"&&scanDraft.selectedSections.length>0){
      payload.sections=scanDraft.selectedSections;
      payload.depth=scanDraft.depth||3;
    }
    const spMin=scanDraft.spiderMin>0?scanDraft.spiderMin:prefs.spiderMin;
    const scMin=scanDraft.scanMin>0?scanDraft.scanMin:prefs.scanMin;
    if(spMin>0)payload.spider_minutes=spMin;
    if(scMin>0)payload.max_scan_minutes=scMin;
    await api("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    scanDraft.rescanFromId=null;
    setMsg("ok","Rozpoczęto skanowanie — postęp widać na górnym pasku. Możesz swobodnie przeglądać inne zakładki.");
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
    navigator.clipboard.writeText(lines).then(()=>setMsg("ok","Skopiowano gotową wiadomość — możesz ją wkleić w mailu lub na czacie dla informatyka."));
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
    <div class="crumb" style="justify-content:space-between">
      <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap">
        <button type="button" onclick="go('threats')">Zacznij naprawę</button>
        <span>/</span>
        <b>${esc(f.title)}</b>
      </div>
      <button type="button" class="btn ghost sm" onclick="go('threats')">← Wróć do listy zadań</button>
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
            <h5>W prostych słowach — na czym polega problem?</h5>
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
  historyList=list;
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
            <button class="btn ghost sm" type="button" onclick="rescanHistoryItem(event,${s.id})" title="Skanuj ponownie z tymi samymi opcjami">${ICONS.refresh} Ponów</button>
            <a class="btn ghost sm" href="/api/scans/${s.id}/report.html" target="_blank" title="Otwórz pełny raport HTML">HTML</a>
            <a class="btn ghost sm" href="/api/scans/${s.id}/report.pdf" download title="Pobierz raport PDF (można go później zaimportować)">PDF</a>
            <button class="btn del" type="button" onclick="deleteScan(event,${s.id})">Usuń</button>
          </div>
        </div>`).join(""):'<div class="empty">Brak zapisanych skanów. Uruchom <b>Nowy skan</b> albo kliknij <b>Importuj z PDF</b>, żeby wczytać gotowy raport.</div>'}
    </div>`;
}
function rescanHistoryItem(e,id){
  if(e)e.stopPropagation();
  const item=historyList.find(s=>s.id===id);
  if(!item)return;
  openNewScan(item.target,item);
}
function triggerPdfImport(){
  const inp=$("#pdf-import-input");
  if(!inp)return;
  inp.value="";
  inp.click();
}
async function handlePdfImport(inp){
  const file=inp&&inp.files&&inp.files[0];
  if(!file)return;
  setMsg("info",`<span class="spin"></span><span>Importuję skan z pliku <b>${esc(file.name)}</b>…</span>`);
  try{
    const buf=await file.arrayBuffer();
    const res=await api("/api/scans/import-pdf",{
      method:"POST",
      headers:{"Content-Type":"application/pdf"},
      body:buf,
    });
    cachedStatus=null;
    await load(res.scan_id);
    fetchStatusAsync(true);
    go("dash");
    if(res.duplicate){
      setMsg("info",`Ten skan strony <b>${esc(cleanHost(res.target))}</b> jest już w historii — otwarto istniejący wpis.`);
    }else{
      setMsg("ok",`Zaimportowano skan strony <b>${esc(cleanHost(res.target))}</b> z pliku PDF (${pluralZadania(res.real_count)} do naprawy).`);
    }
  }catch(err){
    setMsg("err",esc(err.message));
  }finally{
    inp.value="";
  }
}

/* ======================================================
   TAB 5: USTAWIENIA (NATYCHMIASTOWE, BEZ CZEKANIA NA DOCKER)
   ====================================================== */
function statusRowsHtml(st){
  if(!st){
    return `
      <div class="set-row"><div>Program Docker<span class="set-row-sub">Sprawdzanie w tle…</span></div><span class="badge medium">…</span></div>
      <div class="set-row"><div>Praca w tle<span class="set-row-sub">Włącza się samoczynnie przy starcie skanu</span></div><span class="badge medium">…</span></div>
      <div class="set-row"><div>Moduł skanowania<span class="set-row-sub">Narzędzie, które sprawdza stronę</span></div><span class="badge medium">…</span></div>`;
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
      <div>Moduł skanowania<span class="set-row-sub">Narzędzie, które sprawdza stronę</span></div>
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
function dbActionsHtml(st){
  const hasScans=!!(st&&st.scans_count>0);
  return `
    <button type="button" class="btn ghost sm" onclick="triggerPdfImport()">Importuj z PDF</button>
    ${hasScans?`<a class="btn ghost sm" href="/api/scans/export" download="bezpieczna-strona-historia-skanow.json">Pobierz kopię (JSON)</a>`:""}
    <button type="button" class="btn ghost sm" onclick="resetPrefs()">Przywróć ustawienia</button>
    ${hasScans?`<button type="button" class="btn del" onclick="clearAllHistory()">Wyczyść historię</button>`:""}`;
}
function mlRowsHtml(info){
  if(!info){
    return `<div class="set-row"><div>Status modelu ML<span class="set-row-sub">Pobieranie metryk uczenia maszynowego…</span></div><span class="badge medium">…</span></div>`;
  }
  const cv=info.cv;
  const tst=info.test;
  return `
    <div class="set-row">
      <div>Status wytrenowanego modelu<span class="set-row-sub">${esc(info.algorithm||"Drzewo decyzyjne")}</span></div>
      <span class="badge ${info.model_ready?"ok":"medium"}">${info.model_ready?"Gotowy (aktywny)":(info.sklearn_available?"Nie wytrenowano":"Brak scikit-learn")}</span>
    </div>
    <div class="set-row">
      <div>Zbiór wiedzy i reguł<span class="set-row-sub">Aplikacje uczące: ${info.train_apps&&info.train_apps.length?esc(info.train_apps.join(", ")):"brak"}</span></div>
      <span class="badge ok">${info.known_rules_count||0} reguł · ${info.labeled_count||0} próbek</span>
    </div>
    ${(cv||tst)?`<div class="ml-metrics-grid">
      ${cv?`<div class="ml-metric-box"><b>Walidacja krzyżowa (${cv.apps.length} aplikacje)</b><div class="ml-metric-val">${cv.model.accuracy}% trafności</div><div class="ml-metric-cmp">Reguły: ${cv.rules.accuracy}% · Macro F1: ${cv.model.macro_f1} vs ${cv.rules.macro_f1}</div></div>`:""}
      ${tst?`<div class="ml-metric-box"><b>Test końcowy (${esc(tst.apps.join(", "))})</b><div class="ml-metric-val">${tst.model.accuracy}% trafności</div><div class="ml-metric-cmp">Reguły: ${tst.rules.accuracy}% · Macro F1: ${tst.model.macro_f1} vs ${tst.rules.macro_f1}</div></div>`:""}
    </div>`:""}`;
}
async function fetchMlInfoAsync(force=false){
  if(mlInfoLoading||(cachedMlInfo&&!force))return;
  mlInfoLoading=true;
  try{
    cachedMlInfo=await api("/api/ml/info"+(force?"?fresh=1":""));
    const box=$("#set-ml-rows");if(box)box.innerHTML=mlRowsHtml(cachedMlInfo);
  }catch(_){}
  finally{mlInfoLoading=false}
}
async function trainMlNow(){
  const btn=$("#btn-train-ml");if(btn)btn.disabled=true;
  setMsg("info",'<span class="spin"></span><span>Trenuję drzewo decyzyjne (ML) na oznaczonych próbkach…</span>');
  try{
    cachedMlInfo=await api("/api/ml/train",{method:"POST"});
    const box=$("#set-ml-rows");if(box)box.innerHTML=mlRowsHtml(cachedMlInfo);
    setMsg("ok","Model uczenia maszynowego (ML / XAI) został pomyślnie przetrenowany.");
  }catch(err){setMsg("err",esc(err.message))}
  finally{if(btn)btn.disabled=false}
}
async function fetchStatusAsync(force=false){
  if(statusLoading||(cachedStatus&&!force))return;
  statusLoading=true;
  clearTimeout(statusRetryTimer);statusRetryTimer=null;
  try{
    cachedStatus=await api("/api/status"+(force?"?fresh=1":""));
    const eng=$("#set-engine-rows");if(eng)eng.innerHTML=statusRowsHtml(cachedStatus);
    const dbBox=$("#set-db-rows");if(dbBox)dbBox.innerHTML=dbRowsHtml(cachedStatus);
    const dbAct=$("#set-db-actions");if(dbAct)dbAct.innerHTML=dbActionsHtml(cachedStatus);
    if(view==="settings"&&cachedStatus&&cachedStatus.docker_found&&!cachedStatus.docker_running){
      statusRetryTimer=setTimeout(()=>fetchStatusAsync(true),5000);
    }
  }catch(_){}
  finally{statusLoading=false}
}

function renderSettings(forceStatus=false){
  const v=$("#view");
  const sw=(key,checked,extra="")=>`<label class="switch"><input type="checkbox" id="set-${key}" name="set-${key}" ${checked?"checked":""} onchange="togglePref('${key}',this.checked)" ${extra}><span></span></label>`;

  const notifSupported="Notification" in window;

  v.innerHTML=`
    <div class="settings-grid" style="margin-top:6px">
      <div class="glass set-card">
        <h3>Skanowanie i powiadomienia</h3>
        <div class="sub">Stosowane automatycznie w zakładce Nowy skan</div>

        <div class="set-row">
          <div>Domyślny tryb skanu<span class="set-row-sub">Na start polecamy Szybki przegląd</span></div>
          <select class="set-select" id="set-mode" name="set-mode" onchange="setPref('mode',this.value)">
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
          <select class="set-select" id="set-spider-min" name="set-spider-min" onchange="setPref('spiderMin',Number(this.value))">
            <option value="0" ${prefs.spiderMin===0?"selected":""}>Domyślny (wg trybu: 2–8 min)</option>
            <option value="1" ${prefs.spiderMin===1?"selected":""}>Szybki (1 min)</option>
            <option value="3" ${prefs.spiderMin===3?"selected":""}>Dokładniejszy (3 min)</option>
            <option value="5" ${prefs.spiderMin===5?"selected":""}>Bardzo dokładny (5 min)</option>
            <option value="8" ${prefs.spiderMin===8?"selected":""}>Głęboki (8 min)</option>
          </select>
        </div>

        <div class="set-row">
          <div>Limit czasu dokładnego skanu<span class="set-row-sub">Dotyczy dokładnego i pełnego przeglądu</span></div>
          <select class="set-select" id="set-scan-min" name="set-scan-min" onchange="setPref('scanMin',Number(this.value))">
            <option value="0" ${prefs.scanMin===0?"selected":""}>Domyślny (wg trybu: 45–90 min)</option>
            <option value="5" ${prefs.scanMin===5?"selected":""}>Krótki (5 min)</option>
            <option value="15" ${prefs.scanMin===15?"selected":""}>Średni (15 min)</option>
            <option value="30" ${prefs.scanMin===30?"selected":""}>Długi (30 min)</option>
            <option value="60" ${prefs.scanMin===60?"selected":""}>Wyczerpujący (60 min)</option>
          </select>
        </div>

        <div class="set-row">
          <div>Dźwięk po zakończeniu skanu<span class="set-row-sub">Delikatny sygnał po zakończeniu (<a href="javascript:void(0)" onclick="playDoneSound()" style="color:var(--fg);text-decoration:underline;text-underline-offset:2px;font-weight:550">odsłuchaj</a>)</span></div>
          ${sw("sound",prefs.sound)}
        </div>

        <div class="set-row">
          <div>Powiadomienie na pulpicie<span class="set-row-sub">${notifSupported&&Notification.permission==="granted"?"Aktywne w przeglądarce — dymek po zakończeniu skanu":"Pokaże dymek systemowy po zakończeniu skanu"} (<a href="javascript:void(0)" onclick="testDesktopNotification()" style="color:var(--fg);text-decoration:underline;text-underline-offset:2px;font-weight:550">wyślij test</a>)</span></div>
          <label class="switch"><input type="checkbox" id="set-notify" name="set-notify" ${prefs.notify?"checked":""} onclick="toggleNotifyPref(this)"><span></span></label>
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
        <div class="set-actions" id="set-db-actions">${dbActionsHtml(cachedStatus)}</div>
      </div>

      <div class="glass set-card">
        <h3>Model uczenia maszynowego (ML / XAI)</h3>
        <div class="sub">Klasyfikuje wykrycia na realne zagrożenia i szum oraz generuje wyjaśnienia decyzji</div>
        <div id="set-ml-rows">${mlRowsHtml(cachedMlInfo)}</div>
        <div class="set-actions">
          <button type="button" class="btn sm" id="btn-train-ml" onclick="trainMlNow()">Przetrenuj model ML</button>
        </div>
      </div>
    </div>`;

  fetchStatusAsync(forceStatus);
  fetchMlInfoAsync(forceStatus);
}

function setPref(key,val){
  prefs[key]=val;persistPrefs();
  if(key==="theme"){applyAppearance();updateIsland()}
  if(key==="mode")scanDraft.mode=val;
  renderSettings(false);
  setMsg("ok","Zapisano ustawienie.");
}
function requestNotificationPermissionSync(){
  if(!("Notification" in window))return Promise.resolve("unsupported");
  if(Notification.permission==="granted")return Promise.resolve("granted");
  if(Notification.permission==="denied")return Promise.resolve("denied");
  try{
    const maybe=Notification.requestPermission();
    if(maybe&&typeof maybe.then==="function"){
      return maybe.then(p=>p||Notification.permission,()=>Notification.permission);
    }
    return Promise.resolve(maybe||Notification.permission);
  }catch(_){
    return new Promise(resolve=>{
      try{Notification.requestPermission(p=>resolve(p||Notification.permission))}
      catch(__){resolve(Notification.permission)}
    });
  }
}
function testDesktopNotification(){
  const title=`${APP_SHORT} — test powiadomień`;
  const body="Powiadomienia działają poprawnie. Otrzymasz taki komunikat po zakończeniu skanu.";
  if("Notification" in window&&Notification.permission==="granted"){
    try{new Notification(title,{body});setMsg("ok","Wysłano testowe powiadomienie w przeglądarce.");return}catch(_){}
  }
  sendSystemNotificationFallback(title,body);
  setMsg("ok","Wysłano testowe powiadomienie systemowe na pulpit.");
}
function toggleNotifyPref(inputEl){
  const checked=!!(inputEl&&inputEl.checked);
  if(!checked){
    prefs.notify=false;persistPrefs();renderSettings(false);
    setMsg("ok","Powiadomienia na pulpicie zostały wyłączone.");
    return;
  }
  const permPromise=requestNotificationPermissionSync();
  permPromise.then(perm=>{
    prefs.notify=true;
    persistPrefs();
    renderSettings(false);
    if(perm==="granted"){
      try{new Notification(`${APP_SHORT} — powiadomienia włączone`,{body:"Otrzymasz powiadomienie, gdy skanowanie się zakończy."})}catch(_){}
      setMsg("ok","Powiadomienia na pulpicie zostały włączone.");
    }else{
      sendSystemNotificationFallback(`${APP_SHORT} — powiadomienia włączone`,"Otrzymasz systemowe powiadomienie na pulpicie po zakończeniu skanu.");
      setMsg("ok","Powiadomienia na pulpicie zostały włączone (tryb systemowy).");
    }
  });
}
async function togglePref(key,checked){
  if(key==="notify"){toggleNotifyPref({checked});return}
  prefs[key]=!!checked;
  if(key==="ajax")scanDraft.ajax=!!checked;
  persistPrefs();
  if(key==="sound"&&checked)playDoneSound();
  setMsg("ok","Zapisano ustawienie.");
}
async function resetPrefs(){
  if(!await askConfirm({title:"Przywrócić ustawienia?",text:"Opcje skanu i powiadomień wrócą do domyślnych.",ok:"Przywróć",danger:false}))return;
  prefs={...DEFAULT_PREFS};scanDraft.mode=prefs.mode;scanDraft.ajax=prefs.ajax;
  persistPrefs();applyAppearance();updateIsland();renderSettings(false);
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
