/* Do naprawy: lista w zwijanych grupach, a obok wybrany problem */
const THREAT_GROUPS=[["priority","Według wagi","Od pilnych do mniej ważnych"],["plan","Według planu","Problemy, które usuwa ta sama zmiana"],["path","Według podstron","Miejsca, w których jest problem"]];
const TIER_NAMES=[["high","Pilne"],["medium","Ważne"],["low","Mniej ważne"]];
const FEW_PROBLEMS=8;
let openGroups=null;
/* Układ wybrany z listy zostaje, a ten otwarty z planu naprawy działa tylko do wyjścia z listy. */
function resetThreatFilters(){
  threatFilter="all";threatPage=null;threatQuery="";threatStatusFilter="todo";threatGroup=chosenGroup;openGroups=null;
}

/* Drugi wiersz ma odróżniać podobne problemy, więc zamiast nazwy reguły pokazuje nagłówek albo ciasteczko. */
function formatRowSub(f){
  const pi=paramInfo(f), what=pi?pi.label:f.name!==threatTitle(f)?f.name:"";
  return [threatGroup==="path"&&view==="threats"?"":placeHtml(f.path),esc(what)].filter(Boolean).join(" · ");
}
function threatRow(f,i){
  const done=isFixed(current.id,f), just=done&&i===justFixed?" just":"", on=view==="threats"&&i===detailIdx;
  const label=done?'<span class="badge ok">Naprawione</span>':f.tier==="low"||threatGroup==="priority"&&view==="threats"?"":`<span class="badge ${f.tier}">${esc(f.tier_label)}</span>`;
  return `<div class="row problem ${done?"fixed":""}${just}${on?" on":""}" data-problem="${i}" onclick="openProblem(${i})">
    <button type="button" class="fix-check ${f.tier} ${done?"on":""}${just}" onclick="toggleFixed(event,${i})" aria-pressed="${done}" aria-label="Oznacz jako naprawione" title="${esc(f.tier_label)}. ${done?"Kliknij, żeby cofnąć oznaczenie":"Kliknij, żeby oznaczyć jako naprawione"}">
      ${ICONS.check}
    </button>
    <div class="t">
      <b>${esc(threatTitle(f))}</b> ${label}
      <span class="row-sub">${formatRowSub(f)}</span>
    </div>
    ${isProven(f)?`<span class="proven" title="Agent powtórzył atak i potwierdził ten problem">${ICONS.check}Potwierdzone</span>`:""}
  </div>`;
}

const threatPlace=({f})=>stripParam(f.path);
const isFiltered=()=>!!(threatQuery.trim()||threatPage||threatFilter!=="all");
function matchingThreats(status=threatStatusFilter){
  const q=threatQuery.trim().toLowerCase();
  return current.real.map((f,idx)=>({f,idx,done:isFixed(current.id,f)})).filter(({f,done})=>
    (!threatPage||threatPage.ranks.includes(f.rank))
    &&(threatFilter==="all"||f.tier===threatFilter)
    &&done===(status==="done")
    &&(!q||`${f.title} ${f.name} ${f.path} ${f.param||""} ${categoryPlainType(f.category)}`.toLowerCase().includes(q)));
}
function threatGroups(){
  const rows=matchingThreats(), group=(key,title,items,step)=>({key,title,items,step});
  const groups=threatGroup==="plan"?current.plan.map(step=>group(step.key,step.title,rows.filter(({f})=>step.ranks.includes(f.rank)),step))
    :threatGroup==="path"?[...new Set(rows.map(threatPlace))].map(place=>group(place,formatPlace(place),rows.filter(x=>threatPlace(x)===place)))
    :TIER_NAMES.map(([tier,name])=>group(tier,name,rows.filter(({f})=>f.tier===tier)));
  const shown=groups.filter(g=>g.items.length), all=isFiltered()||rows.length<=FEW_PROBLEMS;
  return shown.map((g,k)=>({...g,open:openGroups?openGroups.has(g.key):all||k===0||threatGroup==="priority"&&g.key!=="low"}));
}
/* Problemy w tej samej kolejności co na ekranie, razem ze zwiniętymi */
const visibleThreats=()=>threatGroups().flatMap(g=>g.items);

function groupHtml({key,title,items,step,open}){
  const todo=items.filter(x=>!x.done), ready=step&&configurable(todo.map(({f})=>f)).length;
  const action=(icon,name,call)=>`<button type="button" class="icon-btn" onclick="${call}" aria-label="${name}" title="${name}">${ICONS[icon]}</button>`;
  return `<section class="group ${open?"open":""}" data-key="${esc(key)}" ${step?`id="plan-${step.key}"`:""}>
    <div class="group-row">
      <button type="button" class="group-toggle" onclick="toggleThreatGroup(this)" aria-expanded="${open}">${ICONS.next}<span class="t"><b>${esc(title)}</b> <span class="counter">${items.length}</span></span></button>
      ${ready?action("code","Gotowe wpisy do wklejenia",`showServerConfig('${step.key}')`):""}
      <span class="group-sev" aria-hidden="true">${sevBar(countTiers(items.map(({f})=>f)))}</span>
    </div>
    ${open?`<div class="group-list">${items.map(({f,idx})=>threatRow(f,idx)).join("")}</div>`:""}
  </section>`;
}
function threatListHtml(groups){
  const total=current.real.length, fixed=fixedCountFor(current);
  if(groups.length)return groups.map(groupHtml).join("");
  if(!total)return blankHtml("shield","Nie ma nic do naprawy","Skaner nie znalazł problemów na tej stronie.");
  if(threatStatusFilter==="done"&&!fixed)return blankHtml("check","Nic nie jest jeszcze naprawione","Kliknij kółko przy problemie, a przejdzie na tę listę.");
  const done=(title,text,button)=>`<div class="blank"><span class="done-mark">${ICONS.check}</span><b>${title}</b><p>${text}</p>${button}</div>`;
  if(threatStatusFilter==="todo"&&fixed===total)return done("Wszystko naprawione","Nowy skan pokaże, czy poprawki działają.",'<button type="button" class="btn" onclick="openNewScan(current.target, current)">Skanuj ponownie</button>');
  if(threatStatusFilter==="todo"&&matchingThreats("done").length)return done("Te problemy są już naprawione",`Na całej liście ${total-fixed===1?"został":"zostało"} jeszcze ${countProblems(total-fixed)}.`,'<button type="button" class="btn ghost" onclick="openThreatsBy(\'todo\')">Pokaż pozostałe</button>');
  return blankHtml("search","Żaden problem nie pasuje","Zmień szukany tekst albo wagę problemu.");
}

function renderThreats(v){
  if(!current.real.length){v.innerHTML=`${scanBanners()}<div class="box">${threatListHtml([])}</div>`;return}
  const counts=countTiers(current.real), option=(value,name,now,note="")=>`<option value="${value}" ${note?`data-note="${note}"`:""} ${value===now?"selected":""}>${name}</option>`;
  const state=(key,name)=>`<button type="button" data-status="${key}" onclick="setThreatStatus('${key}')">${name} <span class="counter"></span></button>`;
  v.innerHTML=splitHtml(`${scanBanners()}
    <label class="search-field">${ICONS.search}<input type="search" id="threat-search" name="threat-search" placeholder="Szukaj problemu, adresu albo nagłówka" aria-label="Szukaj problemu, adresu albo nagłówka" value="${esc(threatQuery)}" oninput="setThreatQuery(this.value)"></label>
    <div class="box">
      <div class="box-head list-head">
        <div class="state-tabs" role="group" aria-label="Stan problemu">${state("todo","Do zrobienia")}${state("done","Naprawione")}</div>
        ${threatPage?`<button type="button" class="btn quiet sm" onclick="clearThreatPage()" title="Pokaż wszystkie podstrony">Tylko ${esc(threatPage.name)} ×</button>`:""}
        <select class="set-select plain" id="threat-tier" aria-label="Waga problemu" onchange="setThreatFilter(this.value)">
          ${option("all","Każda waga",threatFilter)}${TIER_NAMES.map(([t,name])=>option(t,`${name} (${counts[t]})`,threatFilter)).join("")}</select>
        <select class="set-select plain" id="threat-group" aria-label="Układ listy" onchange="setThreatGroup(this.value)">
          ${THREAT_GROUPS.map(([key,name,note])=>option(key,name,threatGroup,note)).join("")}</select>
      </div>
      <div class="prog-track" title="Naprawione problemy"><div class="prog-fill" id="prog-fill" style="width:${progressPct()}%"></div></div>
      <div id="threat-list-wrap"></div>
    </div>`,"","problem");
  refreshThreats();
}
function progressPct(){return current.real.length?Math.round(100*fixedCountFor(current)/current.real.length):0}
/* Po odhaczeniu zmieniamy tylko pasek i listę, żeby pasek mógł się płynnie przesunąć.
   Gdy wybrany problem znika z listy, jego miejsce zajmuje sąsiedni. */
function refreshThreats(neighbour){
  const rows=visibleThreats(), shown=i=>rows.some(x=>x.idx===i);
  if(rows.length&&!shown(detailIdx))detailIdx=shown(neighbour)?neighbour:rows[0].idx;
  if(!threatGroups().some(g=>g.open))openGroups=null;
  paintThreatList();
  paintProblem(rows.length>0);
}
function paintThreatList(){
  const fixed=fixedCountFor(current), numbers={todo:current.real.length-fixed,done:fixed};
  document.querySelectorAll("[data-status]").forEach(b=>{
    const on=b.dataset.status===threatStatusFilter;
    b.classList.toggle("on",on);
    b.setAttribute("aria-pressed",on);
    b.querySelector(".counter").textContent=numbers[b.dataset.status];
  });
  $("#prog-fill").style.width=progressPct()+"%";
  $("#threat-list-wrap").innerHTML=threatListHtml(threatGroups());
}
const rememberGroups=()=>{openGroups=new Set(threatGroups().filter(g=>g.open).map(g=>g.key))};
function toggleThreatGroup(button){
  const {key}=button.closest(".group").dataset;
  rememberGroups();
  if(!openGroups.delete(key))openGroups.add(key);
  paintThreatList();
  const again=[...document.querySelectorAll(".group")].find(g=>g.dataset.key===key);
  again.querySelector(".group-toggle").focus({preventScroll:true});
}

/* Obok listy jest miejsce na szczegóły, a na wąskim ekranie otwierają się osobno. */
function openProblem(i){
  if(view==="threats"&&hasSidePane())selectProblem(i);
  else go("detail",i);
}
function selectProblem(i){
  detailIdx=i;
  const group=threatGroups().find(g=>g.items.some(x=>x.idx===i));
  if(group&&!group.open){rememberGroups();openGroups.add(group.key);paintThreatList()}
  document.querySelectorAll(".row.problem").forEach(row=>row.classList.toggle("on",Number(row.dataset.problem)===i));
  paintProblem();
}
/* Lista bez filtrów, gdy otwarty problem do nich nie pasuje, na przykład otwarty z porównania skanów. */
function problemOrder(){
  const shown=visibleThreats().map(x=>x.idx);
  return shown.includes(detailIdx)?shown:current.real.map((_,i)=>i);
}
function stepProblem(by){
  const order=problemOrder(), next=order[order.indexOf(detailIdx)+by];
  if(next===undefined)return;
  if(view==="detail"){go("detail",next);return}
  selectProblem(next);
  const row=$(".row.problem.on");
  if(row)row.scrollIntoView({block:"nearest"});
}
document.addEventListener("keydown",e=>{
  const by={ArrowDown:1,ArrowUp:-1}[e.key];
  if(!by||view!=="threats"||!hasSidePane()||onModalClosed||e.altKey||e.metaKey||e.ctrlKey||/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName))return;
  e.preventDefault();
  stepProblem(by);
});

/* Po zmianie filtrów grupy otwierają się od nowa: wszystkie pasujące albo pierwsza. */
function setThreatFilter(k){threatFilter=k;openGroups=null;refreshThreats()}
function setThreatStatus(k){threatStatusFilter=k;openGroups=null;refreshThreats()}
function setThreatGroup(g){threatGroup=chosenGroup=g;openGroups=null;refreshThreats()}
function clearThreatPage(){threatPage=null;openGroups=null;renderThreats($("#view"))}
function setThreatQuery(val){threatQuery=val;openGroups=null;refreshThreats()}

function showShareMenu(button){
  const ready=configurable(openProblems().map(({f})=>f)).length;
  showMenu(button,[
    {icon:"download",name:"Pobierz raport PDF",note:"Cały skan w jednym pliku",pick:downloadPdf},
    {icon:"copy",name:"Kopiuj listę problemów",note:"Do wklejenia w e-mailu albo zgłoszeniu",pick:copyAllPlan},
    ...(ready?[{icon:"code",name:"Gotowe wpisy",note:"Do ustawień serwera i domeny",pick:()=>showServerConfig()}]:[]),
  ]);
}
function downloadPdf(){
  const link=document.createElement("a");
  link.href=`/api/scans/${current.id}/report.pdf`;
  link.download="";
  link.click();
}

function copyAllPlan(){
  if(!current)return;
  const todo=current.real.filter(f=>!isFixed(current.id,f));
  if(!todo.length){setMsg("ok","Lista jest pusta, wszystko jest oznaczone jako naprawione.");return}
  const lines=[
    `Problemy do naprawy na stronie ${cleanHost(current.target)}: ${todo.length}`,
    ...todo.map((f,i)=>`${i+1}. [${f.tier_label.toUpperCase()}] ${threatTitle(f)}\n   Gdzie: ${publicPlace(f)}${f.param?` (parametr: ${f.param})`:""}\n   Technicznie: ${f.name}${f.cwe?` (CWE-${f.cwe})`:""}\n   Jak naprawić: ${f.solution||"Sprawdź ustawienia bezpieczeństwa."}`),
  ].join("\n\n");
  copyText(lines,`Skopiowano listę (${countProblems(todo.length)}).`,"Lista do naprawy");
}
