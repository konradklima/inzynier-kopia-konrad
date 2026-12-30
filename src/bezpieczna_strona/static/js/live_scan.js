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
const LIVE_STEPS=[
  ["Łączenie ze stroną","Uruchamia skaner i sprawdza, czy strona odpowiada."],
  ["Szukanie podstron","Otwiera linki tak jak odwiedzający i zapisuje znalezione adresy."],
  ["Sprawdzanie odpowiedzi","Czyta nagłówki, ciasteczka i ustawienia, które wysyła serwer."],
  ["Próby ataków","Wpisuje przykładowe dane w formularze i patrzy, jak strona reaguje."],
  ["Podsumowanie","Odrzuca fałszywe alarmy i układa problemy od najważniejszych."],
];
const liveSteps=j=>j.total_steps===4?LIVE_STEPS.filter((_,k)=>k!==3):LIVE_STEPS;
function scanArt(url){
  return `<div class="scan-art" aria-hidden="true"><div class="scr-bar">${ICONS.globe}<span>${esc(url)}</span></div>
    <div class="scan-page"><i></i><i></i><i></i><i></i><i></i><i></i><span class="scan-line"></span></div></div>`;
}
function liveTimeText(j){
  const {elapsed}=liveScanMetrics(j);
  return j.expected_sec?`${elapsed}, ${j.total_steps===5&&!j.recheck?"najdłużej":"zwykle do"} ${fmtMinutes(Math.max(1,Math.round(j.expected_sec/60)))}`:elapsed;
}
function liveStepsHtml(j){
  const now=(j.step||1)-1;
  return liveSteps(j).map(([name,desc],k)=>`<li class="${k<now?"done":k===now?"now":""}"><i>${k<now?ICONS.check:k===now?'<span class="spin"></span>':k+1}</i><div><b>${name}</b>${k===now?`<small>${desc}</small>`:""}</div></li>`).join("");
}
function liveLogHtml(j){
  return [...(j.log||[])].reverse().map((e,k)=>`<li class="${k?"":"new"}"><time>${fmtElapsed(e.at)}</time><span>${esc(e.text)}</span></li>`).join("")||"<li><time>00:00</time><span>Skan się zaczyna</span></li>";
}
function liveHtml(j){
  const host=cleanHost(j.target), stopping=!!j.cancelling;
  return splitHtml(`<div class="live" id="live">
      ${scanArt(host)}
      <div>
        <h2>${j.recheck?"Sprawdzam poprawkę na":"Sprawdzam"} ${esc(host)}</h2>
        <p class="live-status" id="live-status">${esc(j.status||"")}</p>
        <div class="live-num"><b id="live-pct">${j.progress||0}%</b><span id="live-time">${liveTimeText(j)}</span></div>
        <div class="live-track"><div class="live-fill" id="live-fill" style="width:${j.progress||0}%"></div></div>
        <button type="button" class="btn ghost" id="live-stop" onclick="cancelActiveScan()" ${stopping?"disabled":""}>${stopping?"Przerywam…":"Przerwij skan"}</button>
      </div>
    </div>
    <section class="sec"><div class="sec-head"><h2>Dziennik skanu</h2></div><ul class="live-log box" id="live-log" data-last="${esc(JSON.stringify(j.log||[]))}">${liveLogHtml(j)}</ul></section>`,
    `${paneSection(j.mode?modeLabel(j.mode):"Etapy",`<ol class="live-steps" id="live-steps" data-step="${j.step||1}">${liveStepsHtml(j)}</ol>`)}
    <section class="pane-sec"><p class="pane-note">Możesz przejść do innych widoków albo zminimalizować okno. ${j.recheck?"Wynik pojawi się przy sprawdzanym problemie.":"Skan działa dalej, a po zakończeniu otworzą się wyniki."}</p><p class="pane-note">Komputer nie uśpi się sam do końca skanu. Nie zamykaj tylko klapy laptopa.</p></section>`);
}
function updateLive(j){
  if(view!=="scan")return;
  if(!$("#live"))return render();
  $("#live-status").textContent=j.status||"";
  $("#live-pct").textContent=`${j.progress||0}%`;
  $("#live-fill").style.width=`${j.progress||0}%`;
  $("#live-time").textContent=liveTimeText(j);
  const steps=$("#live-steps"), log=$("#live-log"), stop=$("#live-stop"), entries=JSON.stringify(j.log||[]);
  if(steps.dataset.step!==String(j.step||1)){steps.dataset.step=j.step||1;steps.innerHTML=liveStepsHtml(j)}
  if(log.dataset.last!==entries){log.dataset.last=entries;log.innerHTML=liveLogHtml(j)}
  stop.disabled=!!j.cancelling;
  stop.textContent=j.cancelling?"Przerywam…":"Przerwij skan";
}
/* Po skanie: co wyszło i dokąd iść dalej. Z poprzednim skanem porównujemy tylko ten sam rodzaj. */
function announceScan(){
  const left=openProblems().length, prev=current.previous, diff=prev&&prev.mode===current.mode?current.real.length-prev.real:0;
  const change=diff?`, o ${Math.abs(diff)} ${diff>0?"więcej":"mniej"} niż poprzednio`:"";
  setMsg("ok",`<b class="msg-title">Skan strony ${esc(cleanHost(current.target))} jest gotowy</b><span>${left?`Do naprawy: ${countProblems(left)}${change}.`:"Nie ma nic do naprawy."}</span>
    ${left?`<button type="button" class="link-btn" onclick="clearMsg();openThreatsBy('todo')">Otwórz listę</button>`:""}`);
}
async function cancelActiveScan(){
  if(!liveJob||liveJob.state!=="running"||liveJob.cancelling)return;
  const host=cleanHost(liveJob.target);
  const ok=await askConfirm({
    title:liveJob.recheck?"Przerwać sprawdzanie?":"Przerwać skan?",
    text:liveJob.recheck?"Wynik tego sprawdzenia nie zostanie zapisany.":`Dotychczasowe wyniki dla ${host} nie zostaną zapisane.`,
    ok:liveJob.recheck?"Przerwij":"Przerwij skan",
    cancel:liveJob.recheck?"Sprawdzaj dalej":"Skanuj dalej",
    danger:true,
  });
  if(!ok||!liveJob||liveJob.state!=="running")return;
  try{
    liveJob.cancelling=true;
    liveJob.status="Zatrzymywanie skanera…";
    updateStatusBar();
    updateLive(liveJob);
    await api("/api/scan/cancel",{method:"POST"});
    setMsg("info",'<span class="spin"></span><span>Zatrzymuję skaner…</span>');
  }catch(err){
    if(liveJob)liveJob.cancelling=false;
    updateStatusBar();
    setMsg("err",esc(err.message));
  }
}

function poll(){
  clearInterval(polling);
  const tick=async()=>{
    const j=await api("/api/job");
    liveJob=j.state==="running"?j:null;
    updateStatusBar();
    const rescanBtn=$("#btn-rescan");
    if(rescanBtn)rescanBtn.disabled=j.state==="running";
    if(j.state==="running"){
      setTabStatus("scanning");
      updateLive(j);
      updateRecheck();
    }else{
      clearInterval(polling);polling=null;
      liveJob=null;
      updateStatusBar();
      if(j.state!=="done"){if(view==="scan")render();else updateRecheck()}
      if(j.state==="done"&&j.recheck){
        setTabStatus("done");
        await finishRecheck(j);
        if(view==="scan")render();
      }else if(j.state==="done"){
        if(j.automatic){await finishAutomatic(j);return}
        setTabStatus("done");
        if(prefs.sound)playDoneSound();
        sendDoneNotification(j.target);
        cachedStatus=null;
        await load(j.scan_id);
        fetchStatusAsync(true);
        go("dash");
        announceScan();
      }else if(j.state==="cancelled"){
        setTabStatus("idle");
        setMsg("ok",j.recheck?"Sprawdzanie przerwane.":"Skan przerwany.");
      }else if(j.state==="error"){
        setTabStatus("error");
        setMsg("err",`${j.automatic?`Automatyczny skan strony ${esc(cleanHost(j.target))} się nie udał. `:""}${esc(j.error)}`);
      }else{
        setTabStatus("idle");
        clearMsg();
      }
    }
  };
  tick();polling=setInterval(tick,1500);
}

/* Tytuł i ikona karty przeglądarki pokazują stan skanu */
const TAB_TITLE_BASE="Bezpieczna Strona";
let tabAnimTimer=null, tabResetTimer=null, tabFrame=0, tabState="idle", tabResetOnVisible=false;
const _favCache={};
function _applyFaviconHref(pngHref,icoHref){
  const el=$("#tab-favicon"), ico=$("#tab-favicon-ico");
  if(el&&el.getAttribute("href")!==pngHref)el.href=pngHref;
  const targetIco=icoHref||pngHref;
  if(ico&&ico.getAttribute("href")!==targetIco)ico.href=targetIco;
}
function _setFavicon(svg){
  if(!svg){_applyFaviconHref("/favicon.png?v=5","/favicon.ico?v=5");return}
  if(!_favCache[svg]){
    _favCache[svg]="data:image/svg+xml;charset=utf-8,"+encodeURIComponent(svg);
  }
  _applyFaviconHref(_favCache[svg],_favCache[svg]);
}
function _favIdle(){return null}
function _favScan(step){
  const deg=(step%4)*90;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="18" fill="#0d0f0e"/><circle cx="32" cy="32" r="18" fill="none" stroke="#3b423f" stroke-width="5"/><g transform="rotate(${deg} 32 32)"><path d="M32 14 A18 18 0 0 1 50 32" fill="none" stroke="#4cc268" stroke-width="5.5" stroke-linecap="round"/></g></svg>`;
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
    document.title=`Trwa skan · ${TAB_TITLE_BASE}`;
    _setFavicon(_favScan(0));
    if(!reducedMotion())tabAnimTimer=setInterval(()=>_setFavicon(_favScan(++tabFrame)),1200);
  }else if(state==="done"){
    document.title=`Skan gotowy · ${TAB_TITLE_BASE}`;
    _setFavicon(_favDone());
    if(document.hidden)tabResetOnVisible=true;
    else tabResetTimer=setTimeout(()=>setTabStatus("idle"),7000);
  }else if(state==="error"){
    document.title=`Błąd skanu · ${TAB_TITLE_BASE}`;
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
