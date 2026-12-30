const APP_SHORT="Bezpieczna Strona";
const APP_FULL="Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej";
const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

let current=null, view="dash", detailIdx=0;
let threatFilter="all", threatStatusFilter="todo", threatPage=null, threatGroup="priority", chosenGroup="priority", threatQuery="", learnCat="", justFixed=-1, segSpot={};
let polling=null, liveJob=null, cachedStatus=null, statusLoading=false, statusRetryTimer=null;
let historyList=[];
let scanDraft={url:"",mode:"baseline",ajax:false,spiderMin:0,scanMin:0,rescanFromId:null,consent:false,scopeMode:"all",discovered:null,discoveredFor:"",selectedSections:[],depth:3,discovering:false,discoverError:"",sectionQuery:""};

/* Naprawione problemy: zapisane w przeglądarce, osobno dla każdego skanu */
function loadFixedMap(){
  try{return JSON.parse(localStorage.getItem("bezpieczna_strona_fixed")||"{}")}catch(_){return{}}
}
let fixedMap=loadFixedMap();
function fixKey(scanId,f){return `${scanId}:${f.rule_id||f.id}:${f.path||""}`}
function isFixed(scanId,f){return !!fixedMap[fixKey(scanId,f)]}
function setFixed(scanId,f,done){
  if(done)fixedMap[fixKey(scanId,f)]=f.tier;
  else delete fixedMap[fixKey(scanId,f)];
  saveFixedMap();
}
function toggleFixed(e,idx){
  if(e)e.stopPropagation();
  if(!current||!current.real[idx])return;
  const f=current.real[idx], done=!isFixed(current.id,f), order=view==="threats"?visibleThreats().map(x=>x.idx):[], at=order.indexOf(idx);
  setFixed(current.id,f,done);
  justFixed=done?idx:-1;
  updateChrome();
  bump($("#nav-threat-badge"));
  if(view==="threats")setMsg("ok",done?`Oznaczono jako naprawione. <button type="button" class="link-btn" onclick="clearMsg();undoFixed(${current.id},${idx})">Cofnij</button>`:"Problem wrócił na listę do zrobienia.");
  if(view==="threats")refreshThreats(order[at+1]??order[at-1]);
  else if(view==="detail")paintProblem();
  else if(view==="alerts")renderAlerts($("#view"));
  justFixed=-1;
}
function undoFixed(scanId,idx){if(current.id===scanId)toggleFixed(null,idx)}
function saveFixedMap(){try{localStorage.setItem("bezpieczna_strona_fixed",JSON.stringify(fixedMap))}catch(_){}}
/* Usuwa oznaczenia skasowanego skanu, a bez numeru wszystkie. */
function forgetFixed(scanId){
  Object.keys(fixedMap).forEach(k=>{if(scanId===undefined||k.startsWith(scanId+":"))delete fixedMap[k]});
  saveFixedMap();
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
  folded:false,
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
  $("#app").classList.toggle("folded",prefs.folded);
  const fold=$("#fold-btn");
  fold.title=prefs.folded?"Rozwiń menu":"Zwiń menu";
  fold.setAttribute("aria-label",fold.title);
  const tBtn=$("#tb-theme-btn");
  if(tBtn){
    tBtn.innerHTML=effectiveTheme==="dark"
      ?'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>'
      :'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';
    tBtn.title=effectiveTheme==="dark"?"Włącz tryb jasny":"Włącz tryb ciemny";
    tBtn.setAttribute("aria-label",tBtn.title);
  }
}
function quickToggleTheme(){
  const cur=document.documentElement.getAttribute("data-theme")==="dark"?"dark":"light";
  setTheme(cur==="dark"?"light":"dark");
}
function setTheme(theme){
  prefs.theme=theme;
  persistPrefs();
  const change=()=>{applyAppearance();if(view==="settings")paintThemePicker();updateStatusBar()};
  if(!document.startViewTransition||reducedMotion())return change();
  const r=$("#tb-theme-btn").getBoundingClientRect(), x=r.left+r.width/2, y=r.top+r.height/2;
  const radius=Math.hypot(Math.max(x,innerWidth-x),Math.max(y,innerHeight-y));
  document.startViewTransition(change).ready.then(()=>{
    document.documentElement.animate(
      {clipPath:[`circle(0 at ${x}px ${y}px)`,`circle(${radius}px at ${x}px ${y}px)`]},
      {duration:480,easing:"cubic-bezier(.4,0,.2,1)",pseudoElement:"::view-transition-new(root)"});
  }).catch(()=>{});
}
