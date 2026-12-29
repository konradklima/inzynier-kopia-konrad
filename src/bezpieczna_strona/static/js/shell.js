async function load(id){[current,historyList]=await Promise.all([api("/api/scans/"+id),api("/api/scans")])}

async function init(){
  applyAppearance();
  const scans=await api("/api/scans");
  if(scans.length)await Promise.all([load(scans[0].id),loadWatches()]);
  render();
  fetchStatusAsync(false);
  const j=await api("/api/job");
  announcedScan=j.scan_id;
  if(j.state==="running")poll();
}

function onStatusClick(){
  if(liveJob&&liveJob.recheck){openRecheck(liveJob.recheck);return}
  if(liveJob){go("scan");return}
  if(!current){openNewScan();return}
  if(view==="dash")go("threats");
  else go("dash");
}

async function openRecheck({scan_id,rank}){
  if(!current||current.id!==scan_id)await load(scan_id);
  problemTab="fix";
  go("detail",Math.max(0,current.real.findIndex(f=>f.rank===rank)));
}

/* Pasek na dole: postęp trwającego skanu, a gdy nic nie działa, stan otwartej strony. */
function updateStatusBar(){
  const main=$("#status-main"), stop=$("#status-stop"), running=!!liveJob&&liveJob.state==="running", stopping=running&&!!liveJob.cancelling;
  stop.hidden=!running;
  stop.disabled=stopping;
  stop.textContent=stopping?"Przerywam…":"Przerwij";
  $("#status-bar").classList.toggle("scanning",running);
  $("#status-progress").style.width=running?`${liveJob.progress||0}%`:"0";
  let html="Nie ma jeszcze żadnego skanu";
  main.title=current?"":"Zacznij nowy skan";
  if(running){
    main.title=liveJob.recheck?"Otwórz sprawdzany problem":"Otwórz trwający skan";
    html=`<i class="dot"></i><b>${esc(cleanHost(liveJob.target))}</b><span class="status-time">${liveScanMetrics(liveJob).elapsed}</span><span>${esc(liveJob.status||"Trwa skan")}</span>`;
  }else if(current){
    const {name,tier}=scanProtection(current), left=current.real.length-fixedCountFor(current), earlier=untestedLeft(current).length;
    main.title=view==="dash"?"Otwórz listę do naprawy":"Wróć na pulpit";
    html=`<i class="dot ${tier}"></i><b>${esc(cleanHost(current.target))}</b><span>Ochrona ${name}, ${left>0?`${left} do naprawy`:earlier?`${earlier} z wcześniejszego skanu`:"nic do naprawy"}</span>`;
  }
  if(main.dataset.html!==html){main.dataset.html=html;main.innerHTML=html}
  const st=cachedStatus;
  $("#status-side").innerHTML=!st?"":st.docker_running&&st.zap_image_ready?'<i class="dot ok"></i>Skaner gotowy'
    :`<i class="dot"></i>${st.docker_found?st.docker_running?"Skaner pobierze się przy skanie":"Docker wyłączony":"Brak Dockera"}`;
}

const VIEW_TITLES={
  dash:"Pulpit",threats:"Do naprawy",learn:"Jak działają ataki",scan:"Nowy skan",history:"Historia",settings:"Ustawienia",
  detail:"Szczegóły problemu",domain:"Domena",filtered:"Odrzucone ostrzeżenia",alerts:"Wszystkie ostrzeżenia",
};
const VIEW_PARENT={detail:"threats",filtered:"dash",alerts:"dash"};
const SITE_VIEWS=new Set(["dash","threats","detail","domain","filtered","alerts"]);
function headerFor(){
  const none={title:VIEW_TITLES[view]||"Pulpit",sub:"",actions:""};
  if(view==="scan"&&liveJob&&liveJob.state==="running")return {...none,title:"Trwa skan"};
  if(view==="history")return {...none,actions:`<button type="button" class="btn ghost" onclick="triggerPdfImport()">${ICONS.upload} Importuj z PDF</button><button type="button" class="btn" onclick="openNewScan()">${ICONS.plus} Nowy skan</button>`};
  if(view==="learn"&&learnCat)return {...none,title:storyFor(learnExample(learnCat)).title};
  if(!current||!SITE_VIEWS.has(view))return none;
  const sub=scanLabel(current);
  if(view==="detail"){
    const f=current.real[detailIdx];
    return f?{...none,title:threatTitle(f)}:none;
  }
  if(view==="threats")return {...none,sub,actions:`<button type="button" class="btn ghost" id="share-btn" aria-haspopup="menu" onclick="showShareMenu(this)">${ICONS.upload} Udostępnij<i class="caret"></i></button>`};
  if(view==="domain")return {...none,actions:current.domain.check?domainButton("Sprawdź jeszcze raz"):""};
  if(view==="dash")return {...none,sub,actions:`<button type="button" class="btn ghost" id="btn-rescan" onclick="openNewScan(current.target, current)">${ICONS.refresh} Skanuj ponownie</button>`};
  return {...none,sub};
}
function setSubtitle(text){$("#subtitle").textContent=text}
function updateChrome(){
  const h=headerFor(), onSite=!!current&&SITE_VIEWS.has(view);
  $("#title").textContent=h.title;
  setSubtitle(h.sub);
  $("#head-actions").innerHTML=h.actions;
  const site=$("#site-link"), parent=view==="learn"&&learnCat?"learn":current&&VIEW_PARENT[view], back=$("#back-link");
  site.hidden=!onSite;
  if(onSite)site.textContent=cleanHost(current.target);
  back.hidden=!parent;
  if(parent){
    back.textContent=VIEW_TITLES[parent];
    back.onclick=()=>go(parent);
  }

  const badge=$("#nav-threat-badge"), left=current?current.real.length-fixedCountFor(current):0;
  badge.hidden=!left;
  badge.textContent=left;
  $('nav a[data-view="domain"]').hidden=!(current&&current.domain.name);
  $("#foot-scans").textContent=historyList.length?countScans(historyList.length):"Brak skanów";
  $("#nav-sites").innerHTML=navSitesHtml();
  updateStatusBar();
  placeNavMark();
}
function placeNavMark(){
  const on=$("nav a.on"), nav=$("nav");
  if(on){nav.style.setProperty("--nav-y",on.offsetTop+"px");nav.style.setProperty("--nav-h",on.offsetHeight+"px")}
}
function toggleSidebar(){
  prefs.folded=!prefs.folded;
  persistPrefs();applyAppearance();placeNavMark();
}

function render(){
  story=null;lab=null;
  updateChrome();
  const v=$("#view");
  if(view==="scan")return renderNewScan(v);
  if(view==="history")return renderHistory(v);
  if(view==="settings")return renderSettings(false);
  if(view==="learn")return renderLearn(v);
  if(!current){
    v.innerHTML=`<div class="empty">
      ${scanArt("mojafirma.pl")}
      <h2>Nie ma jeszcze żadnego skanu</h2>
      <p>Podaj adres strony, a program sprawdzi jej zabezpieczenia i pokaże, co trzeba naprawić. Możesz też wczytać raport PDF z wcześniejszego skanu.</p>
      <div class="empty-actions">
        <button type="button" class="btn" onclick="openNewScan()">${ICONS.plus} Nowy skan</button>
        <button type="button" class="btn ghost" onclick="triggerPdfImport()">${ICONS.upload} Importuj z PDF</button>
        <button type="button" class="btn ghost" onclick="go('learn')">Zobacz, jak działają ataki</button>
      </div>
    </div>`;
    return;
  }
  if(view==="dash")return renderDash(v);
  if(view==="threats")return renderThreats(v);
  if(view==="detail")return renderDetail(v,detailIdx);
  if(view==="domain")return renderDomain(v);
  if(view==="filtered")return renderFiltered(v);
  if(view==="alerts")return renderAlerts(v);
}
