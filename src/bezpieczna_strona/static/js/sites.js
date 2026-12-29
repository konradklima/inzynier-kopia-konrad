/* Twoje strony: stan każdej skanowanej strony i jej automatyczne sprawdzanie */
const WATCH_CHOICES=[[0,"Wyłączony"],[1,"Codziennie"],[7,"Co tydzień"],[30,"Co miesiąc"]];
const BEATS=16, NAV_SITES=5;
let watches=[], announcedScan=null;

async function loadWatches(){watches=await api("/api/watches")}
const watchFor=target=>watches.find(w=>w.target===target);
function fmtNext(t){
  const d=new Date(t), days=Math.round((new Date(d).setHours(0,0,0,0)-new Date().setHours(0,0,0,0))/864e5);
  const time=d.toLocaleTimeString("pl-PL",{hour:"2-digit",minute:"2-digit"});
  if(d<=new Date())return "za chwilę";
  return days===0?`dziś ${time}`:days===1?`jutro ${time}`:`${d.toLocaleDateString("pl-PL",{day:"numeric",month:"long"})}, ${time}`;
}
function watchHtml(target){
  const watch=watchFor(target), every=watch?watch.every_days:0;
  const note=!watch?"Skanujesz tylko ręcznie":watch.problem?`Ostatnia próba się nie udała, następna ${fmtNext(watch.next_at)}`:`Następny ${fmtNext(watch.next_at)}`;
  return `<div class="watch" data-target="${esc(target)}">
    <label><span>Automatyczny skan</span><select class="set-select" name="watch" onchange="setWatch(this)">${WATCH_CHOICES.map(([days,name])=>`<option value="${days}" ${days===every?"selected":""}>${name}</option>`).join("")}</select></label>
    <span class="watch-note ${watch&&watch.problem?"bad":""}" title="${esc(watch?watch.problem:"")}">${note}</span></div>`;
}
async function setWatch(select){
  const box=select.closest(".watch"), target=box.dataset.target, days=Number(select.value), wasOn=!!watchFor(target);
  const agreed=!days||wasOn||await askConfirm({
    title:`Sprawdzać ${cleanHost(target)} automatycznie?`,
    text:"Program będzie robił szybki przegląd, bez ataków, i powie Ci o nowych ważnych problemach. Działa to tylko wtedy, gdy panel jest uruchomiony. Włącz to dla strony, która należy do Ciebie albo na której sprawdzanie masz zgodę.",
    ok:"Włącz",danger:false,
  });
  try{
    if(agreed)watches=await api("/api/watches",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({target,every_days:days,consent:true})});
    if(agreed&&wasOn!==!!days)setMsg("ok",days?"Automatyczny skan jest włączony.":"Automatyczny skan jest wyłączony.");
  }catch(err){setMsg("err",esc(err.message))}
  if(box.isConnected)box.outerHTML=watchHtml(target);
}

/* Jeden słupek na skan: im wyższy, tym lepsza ochrona. */
function beatsHtml(scans){
  const list=scans.slice(0,BEATS).reverse();
  return `<div class="beats">${'<i class="beat none"></i>'.repeat(BEATS-list.length)}${list.map(s=>{
    const p=siteProtection(s), text=`Skan #${s.id}, ${fmtRelative(s.created_at)}: ochrona ${p.name}`;
    return `<button type="button" class="beat ${p.tier}" style="--level:${p.step}" onclick="openScan(${s.id})" title="${esc(text)}" aria-label="${esc(text)}"><i></i></button>`;
  }).join("")}</div>`;
}
function siteCardHtml(scans){
  const [last]=scans, p=siteProtection(last), left=todoCount(last);
  return `<div class="site-card">
    <button type="button" class="site-head" onclick="openScan(${last.id})">
      ${shieldHtml(p,"small")}
      <span><b>${esc(cleanHost(last.target))}</b><span>Ochrona ${p.name}, ${left?`${left} do naprawy`:"nic do naprawy"}</span></span>
    </button>
    <div>${beatsHtml(scans)}<div class="beats-key"><span>${countScans(scans.length)}</span><span>ostatni ${esc(fmtAgo(last.created_at))}</span></div></div>
    ${watchHtml(last.target)}
  </div>`;
}
const countScans=n=>`${n} ${plural(n,"skan","skany","skanów")}`;
/* Skany każdej strony od najnowszego, strony od ostatnio skanowanej. */
function scansBySite(){
  const sites=new Map();
  historyList.forEach(s=>sites.set(s.target,[...(sites.get(s.target)||[]),s]));
  return [...sites.values()];
}
const sitesHtml=()=>`<div class="sites box">${scansBySite().map(siteCardHtml).join("")}</div>`;
/* Skanowane strony w menu, pod pulpitem */
function navSitesHtml(){
  const sites=scansBySite();
  return `${sites.slice(0,NAV_SITES).map(([last])=>{
    const p=siteProtection(last), host=cleanHost(last.target);
    return `<button type="button" class="${current&&current.target===last.target?"on":""}" onclick="openScan(${last.id})" title="${esc(host)}: ochrona ${p.name}"><i class="dot ${p.tier}"></i><span>${esc(host)}</span></button>`;
  }).join("")}${sites.length>NAV_SITES?`<button type="button" class="more" onclick="go('history')">Wszystkie (${sites.length})</button>`:""}`;
}

/* Skan włączony przez program zaczyna się bez kliknięcia, więc co jakiś czas trzeba o niego zapytać. */
async function lookForAutomaticScan(){
  if(polling||document.hidden)return;
  const j=await api("/api/job").catch(()=>null);
  if(!j||polling)return;
  if(j.state==="running")poll();
  else if(j.state==="done"&&j.automatic&&j.scan_id!==announcedScan)await finishAutomatic(j);
}
setInterval(lookForAutomaticScan,20000);
async function finishAutomatic(j){
  announcedScan=j.scan_id;
  setTabStatus("idle");
  await loadWatches();
  if(view==="scan"){await openScan(j.scan_id);return}
  setMsg("ok",`<b class="msg-title">Automatyczny skan strony ${esc(cleanHost(j.target))} jest gotowy</b><button type="button" class="link-btn" onclick="clearMsg();openScan(${j.scan_id})">Otwórz wyniki</button>`);
  if(current)await load(current.id);
  if(view==="history"||view==="dash")render();
  else updateChrome();
}
