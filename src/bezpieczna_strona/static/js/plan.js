/* Plan naprawy: zmiany do zrobienia zamiast długiej listy problemów */
function planSteps(){
  const open=openProblems(), all=countTiers(current.real), left=countTiers(open.map(x=>x.f));
  let before=protectionWithUntested(current,left,all);
  return current.plan.map(step=>({...step,items:open.filter(({f})=>step.ranks.includes(f.rank))})).filter(s=>s.items.length).map(step=>{
    step.items.forEach(({f})=>left[f.tier]--);
    const after=protectionWithUntested(current,left,all), better=after.step>before.step;
    before=after;
    return {...step,after,better};
  });
}
const isReady=items=>configurable(items.map(({f})=>f)).length===items.length;
const planHead=(note="",action="")=>`<div class="sec-head"><h2>Plan naprawy</h2><span class="sec-note">${note}</span>${action}</div>`;
function planHtml(){
  const steps=planSteps(), n=openProblems().length;
  if(!steps.length&&untestedLeft(current).length)return earlierHtml();
  if(!steps.length)return `${planHead()}<div class="box blank"><span class="done-mark">${ICONS.check}</span><b>Nie ma nic do naprawy</b><p>Po zmianach na stronie zrób nowy skan, żeby to potwierdzić.</p></div>`;
  const note=`${steps.length===1?"Jedna zmiana usuwa":`${steps.length} ${plural(steps.length,"zmiana usuwa","zmiany usuwają","zmian usuwa")}`} ${n===1?"ten problem":`wszystkie ${n} ${plural(n,"problem","problemy","problemów")}`}`;
  return `${planHead(note,`<button type="button" class="link-btn" onclick="openThreatsBy('todo')">Cała lista</button>`)}
    <div class="box"><div class="plan-cols box-head" aria-hidden="true"><span>Zmiana</span><span>Problemy</span><span>Ochrona po zmianie</span></div>
    <ol class="plan">${steps.map((s,k)=>`<li><button type="button" class="plan-step" onclick="openPlanStep('${s.key}')">
      <span class="plan-no">${k+1}</span>
      <span class="t"><b>${esc(s.title)}</b><small>${esc(s.who)}${isReady(s.items)?", gotowe do wklejenia":""}</small></span>
      <span class="plan-gain"><b>${s.items.length}</b>${sevBar(countTiers(s.items.map(({f})=>f)))}</span>
      <span class="plan-level ${s.better?"better":""}">${shieldHtml(s.after,"tiny")}${s.after.name}</span>
    </button></li>`).join("")}</ol></div>`;
}
/* Szybki skan nie sprawdza problemów znalezionych atakami, więc brak kroków nie znaczy, że wszystko gra. */
function earlierHtml(){
  const {scan_id}=current.untested, left=untestedLeft(current);
  return `${planHead()}<p class="sec-lead">Do naprawy ${left.length===1?"został":"zostały"} ${countProblems(left.length)} ze skanu #${scan_id}:</p>
    <ul class="plain-list">${[...new Set(left.map(f=>categoryPlainType(f.category)))].map(t=>`<li>${esc(t)}</li>`).join("")}</ul>
    <div class="plan-earlier"><button type="button" class="btn sm" onclick="openScan(${scan_id})">Zobacz plan ze skanu #${scan_id}</button><button type="button" class="btn ghost sm" onclick="openNewScan(current.target,{...current,mode:'focused'})">Zrób dokładny przegląd</button></div>`;
}
function openPlanStep(key){
  threatGroup="plan";threatFilter="all";threatStatusFilter="todo";threatQuery="";openGroups=new Set([key]);
  const first=current.real.findIndex(f=>planProblems(key).includes(f));
  if(first>=0)detailIdx=first;
  go("threats");
  const group=$(`#plan-${key}`);
  if(group)group.scrollIntoView({block:"nearest",behavior:reducedMotion()?"auto":"smooth"});
}
const planProblems=key=>openProblems().map(({f})=>f).filter(f=>current.plan.find(s=>s.key===key).ranks.includes(f.rank));
function copyPlanStep(key){
  const step=current.plan.find(s=>s.key===key), list=planProblems(key), server=configLines(list,configServer);
  const text=[
    `Cześć, na stronie ${cleanHost(current.target)} trzeba zrobić jedną zmianę: ${step.title.charAt(0).toLowerCase()+step.title.slice(1)}.`,
    `Usuwa ona ${list.length===1?"ten problem":"te problemy"}:`,
    list.map(f=>`- ${threatTitle(f)}\n  Gdzie: ${publicPlace(f)}\n  Technicznie: ${f.name}${f.cwe?` (CWE-${f.cwe})`:""}`).join("\n"),
    server.length?`Wpis do konfiguracji ${SERVERS[configServer]}:\n${server.join("\n")}`:"",
    ...dnsRecords(list).map(r=>`Rekord DNS (TXT):\nNazwa: ${r.name}\nWartość: ${r.value}`),
  ].filter(Boolean).join("\n\n");
  copyText(text,"Skopiowano wiadomość.","Wiadomość");
}
