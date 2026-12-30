function impactList(cat){
  return `<ul class="impact-list">${categoryImpacts(cat).map(([ico,text])=>`<li>${ICONS[ico]||ICONS.shield}<span>${esc(text)}</span></li>`).join("")}</ul>`;
}
function reducedMotion(){return !!(window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches)}
function showFix(){
  if($("#problem"))setProblemTab("fix");
  const card=$("#fix-card");
  if(!card)return;
  card.scrollIntoView({behavior:reducedMotion()?"auto":"smooth",block:"nearest"});
  card.animate([{backgroundColor:"var(--accent-soft)"},{backgroundColor:"transparent"}],{duration:1400,easing:"ease-out"});
}

/* Odrzucone ostrzeżenia razem z powodem */
const REJECTED_BY=[["agent","Odrzucił agent"],["ml","Odrzucił model ML"],["rules","Odrzuciły reguły"]];
function rejectedBy(f){
  if(f.check&&f.check.result==="refuted")return "agent";
  return current.options&&current.options.classifier==="ml"&&f.ml_explanation&&f.ml_explanation.used_model?"ml":"rules";
}
function rejectionReason(f){
  const x=f.ml_explanation;
  if(rejectedBy(f)==="ml")return `Model jest pewny w ${x.confidence_pct}%.${x.agrees_with_rules?"":" Same reguły by to zostawiły."}`;
  return f.reason.charAt(0).toUpperCase()+f.reason.slice(1);
}
function renderFiltered(v){
  const r=current.filtered||[];
  const total=r.length+current.real.length;
  const groups=REJECTED_BY.map(([key,name])=>[name,r.filter(f=>rejectedBy(f)===key)]).filter(([,items])=>items.length);
  v.innerHTML=`${scanBanners()}
    <p class="lead">Program odrzucił ${r.length} z ${total} ostrzeżeń (${total?Math.round(r.length/total*100):0}%). Nie wymagają naprawy.</p>
    <div class="list">${r.length
      ?groups.map(([name,items])=>`<div class="group-head"><span>${name}</span><span>${items.length}</span></div>${items.map(filteredRow).join("")}`).join("")
      :'<div class="empty">Nic nie zostało odrzucone.</div>'}</div>`;
}
function filteredRow(f){
  const pi=paramInfo(f);
  const checked=rejectedBy(f)==="agent"&&f.check.steps.length;
  return `<div class="row static ${checked?"checked":""}">
    <div class="row-ico">${categoryIcon(f.category)}</div>
    <div class="t"><b>${esc(f.name)}</b><span class="row-sub">${placeHtml(f.path)}${pi?` · ${esc(pi.label)}`:""}</span><span class="row-sub">${esc(rejectionReason(f))}</span>
      ${checked?agentStepsHtml(f.check):""}</div>
    <span class="badge">${esc(f.verdict)}</span>
  </div>`;
}

const baseName=p=>String(p||"").split(/[\\/]/).pop();
function scanLabel(s){return `${s.mode?modeLabel(s.mode)+" · ":""}${fmtRelative(s.created_at)}`}
function openThreatsBy(kind,tier="all"){
  resetThreatFilters();
  threatFilter=tier;threatStatusFilter=kind;
  go("threats");
}
function olderScanBanner(){
  if(!current||!current.latest_id||current.latest_id===current.id)return "";
  const when=[modeLabel(current.mode),fmtRelative(current.created_at)].filter(Boolean).join(", ");
  return `<div class="older-scan">${ICONS.clock}<span>To starszy skan (${esc(when)}).</span><button type="button" class="btn ghost sm" onclick="openScan(${current.latest_id})">Otwórz najnowszy</button></div>`;
}

function outagesBanner(){
  const n=Number(current&&current.options&&current.options.outages);
  if(!n)return "";
  return `<div class="older-scan">${ICONS.alert}<span>Podczas skanu strona ${n} ${plural(n,"raz","razy","razy")} przestała odpowiadać. Skaner czekał, aż wróci, ale część testów mogła się nie udać.</span></div>`;
}
function untestedBanner(){
  const n=current?untestedLeft(current).length:0, saidByPlan=view==="dash"&&!openProblems().length;
  if(!n||saidByPlan)return "";
  const id=current.untested.scan_id;
  return `<div class="older-scan">${ICONS.info}<span>Ten skan nie wysyłał ataków, więc nie sprawdził ${n} ${n===1?"problemu":"problemów"} ze skanu #${id}. Nadal mogą być na stronie i obniżają poziom ochrony.</span><button type="button" class="btn ghost sm" onclick="openScan(${id})">Otwórz skan #${id}</button></div>`;
}
/* Skaner kończy na limicie bez słowa, a wtedy brak problemu może znaczyć tylko brak czasu. */
function outOfTimeBanner(){
  const limit=Number(current&&current.options&&current.options.out_of_time), longer=ATTACK_LIMITS.find(n=>n>limit);
  if(!limit)return "";
  return `<div class="older-scan">${ICONS.clock}<span>Skan doszedł do limitu (${fmtMinutes(limit)}), więc nie zdążył zrobić wszystkich prób ataków. Na stronie mogą być jeszcze inne problemy.</span>${longer?`<button type="button" class="btn ghost sm" onclick="scanLonger(${longer})">Skanuj z limitem ${fmtMinutes(longer)}</button>`:""}</div>`;
}
const scanLonger=minutes=>openNewScan(current.target,{...current,options:{...current.options,max_scan_minutes:minutes}});
/* Zapora odpowiada wtedy odmową na wszystko, więc brak problemów nie znaczy, że strona jest bezpieczna. */
function refusedBanner(){
  const pct=Number(current&&current.options&&current.options.refused_pct);
  if(!pct)return "";
  return `<div class="older-scan">${ICONS.shield}<span>Zapora strony blokowała skaner przez około ${pct}% czasu. Dobrze, że działa, ale skan mógł przez to nie zauważyć części problemów. Administrator strony może na czas skanu dodać Twój adres IP do wyjątków.</span></div>`;
}
/* Bez podstron wynik wygląda dobrze tylko dlatego, że skaner prawie niczego nie obejrzał. */
function noPagesBanner(){
  if(!current||!current.options||current.options.addresses!==0)return "";
  return `<div class="older-scan">${ICONS.alert}<span>Skaner nie znalazł podstron. Sprawdził tylko stronę główną i kilka typowych adresów, więc na reszcie strony mogą być inne problemy.</span></div>`;
}
const scanBanners=()=>olderScanBanner()+noPagesBanner()+untestedBanner()+outagesBanner()+refusedBanner()+outOfTimeBanner();

let onModalClosed=null;
/* `onClick` dostaje kliknięcia w oknie. Zamykanie (tło, Esc, [data-close]) jest wspólne dla wszystkich okien. */
function openModal(html,{cls="",onClick,onClose}={}){
  const m=$("#modal"), opener=document.activeElement;
  m.innerHTML=`<div class="modal-card ${cls}" role="dialog" aria-modal="true" aria-labelledby="modal-title">${html}</div>`;
  m.hidden=false;
  requestAnimationFrame(()=>m.classList.add("show"));
  m.onclick=e=>{
    if(e.target===m||e.target.closest("[data-close]"))closeModal();
    else if(onClick)onClick(e);
  };
  onModalClosed=()=>{
    if(opener&&opener.isConnected)opener.focus({preventScroll:true});
    if(onClose)onClose();
  };
  m.querySelector("[data-focus],[data-close]").focus({preventScroll:true});
  return m;
}
function closeModal(){
  if(!onModalClosed)return;
  const m=$("#modal"), closed=onModalClosed;
  onModalClosed=null;
  m.classList.remove("show");
  // W tym czasie mogło się otworzyć następne okno.
  setTimeout(()=>{if(!onModalClosed){m.hidden=true;m.innerHTML=""}},180);
  closed();
}
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeModal()});

function askConfirm({title,text,ok="Usuń",cancel="Anuluj",danger=true}){
  return new Promise(resolve=>{
    openModal(`<h3 id="modal-title">${esc(title)}</h3><p>${esc(text)}</p>
      <div class="modal-actions"><button type="button" class="btn ghost" data-close>${esc(cancel)}</button><button type="button" class="btn ${danger?"danger":""}" data-ok data-focus>${esc(ok)}</button></div>`,{
      onClick:e=>{if(e.target.closest("[data-ok]")){resolve(true);closeModal()}},
      onClose:()=>resolve(false),
    });
  });
}
function showTextDialog(title,text){
  const m=openModal(`<h3 id="modal-title">${esc(title)}</h3>
    <p>Zaznacz tekst i skopiuj go.</p><textarea readonly data-focus>${esc(text)}</textarea>
    <div class="modal-actions"><button type="button" class="btn" data-close>Zamknij</button></div>`);
  m.querySelector("textarea").select();
}
function showTrendDiff(){
  const prev=current&&current.previous;
  if(!prev)return;
  const added=(current.real||[]).map((f,idx)=>({f,idx})).filter(x=>x.f.is_new===true);
  const resolved=current.resolved||[];
  const row=(f,idx)=>{
    const inner=`${idx===undefined?`<span class="gone">${ICONS.check}</span>`:`<i class="ring ${f.tier}"></i>`}<span class="diff-row-body"><span class="diff-row-title">${esc(threatTitle(f))}</span><br><span class="diff-row-path">${esc(formatPlace(f.path))}</span></span><span class="badge ${f.tier}">${esc(f.tier_label)}</span>`;
    return idx===undefined?`<div class="diff-row">${inner}</div>`:`<button type="button" class="diff-row clickable" data-open-detail="${idx}">${inner}</button>`;
  };
  const group=(title,rows)=>rows.length?`<div class="diff-sec">${title} <span class="counter">${rows.length}</span></div><div class="box">${rows.join("")}</div>`:"";
  const sections=group("Nowe",added.map(({f,idx})=>row(f,idx)))+group("Już ich nie ma",resolved.map(f=>row(f)))
    ||'<div class="empty">Lista problemów się nie zmieniła.</div>';
  openModal(`<h3 id="modal-title">Zmiany od poprzedniego skanu</h3>
    <p>Porównanie ze skanem #${prev.id} (${esc(fmtRelative(prev.created_at))}).</p>
    <div class="diff-list">${sections}</div>
    <div class="modal-actions">
      ${resolved.length?`<button type="button" class="btn ghost" data-open-prev>Otwórz skan #${prev.id}</button>`:""}
      <button type="button" class="btn" data-close>Zamknij</button>
    </div>`,{cls:"wide",onClick:e=>{
    const problem=e.target.closest("[data-open-detail]");
    if(problem){closeModal();go("detail",Number(problem.dataset.openDetail))}
    else if(e.target.closest("[data-open-prev]")){closeModal();openScan(prev.id)}
  }});
}
function fieldError(name,message){
  const box=$(`#${name}-error`), field=$(`#${name}`);
  if(box){box.textContent=message||"";box.classList.toggle("show",!!message)}
  const wrap=field&&field.closest(".url-row,.consent-box");
  if(wrap)wrap.classList.toggle("invalid",!!message);
}
function fieldOk(name){fieldError(name,"")}

/* Do naprawy i odrzucone na jednej liście */
function renderAlerts(v){
  const real=current.real, dropped=current.filtered||[];
  v.innerHTML=`${scanBanners()}
    <div class="list">
      <div class="group-head"><span>Do naprawy</span><span>${real.length}</span></div>
      ${real.map((f,i)=>threatRow(f,i)).join("")||'<div class="empty">Nic do naprawy.</div>'}
      <div class="group-head"><span>Odrzucone</span><span>${dropped.length}</span></div>
      ${dropped.map(filteredRow).join("")||'<div class="empty">Nic nie zostało odrzucone.</div>'}
    </div>`;
}
