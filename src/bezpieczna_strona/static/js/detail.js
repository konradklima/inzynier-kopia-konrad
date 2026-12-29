/* Szczegóły problemu */
function copyDevMessage(i){
  const f=current&&current.real[i];
  if(!f)return;
  const lines=[
    `Cześć, skan strony ${cleanHost(current.target)} w programie ${APP_SHORT} wykrył problem (${f.tier_label.toLowerCase()}).`,
    ``,
    `Problem: ${threatTitle(f)}`,
    `Gdzie: ${publicPlace(f)}${f.param?` (parametr: ${f.param})`:""}`,
    `Nazwa techniczna: ${f.name}${f.cwe?` (CWE-${f.cwe})`:""}`,
    f.owasp&&f.owasp!=="-"?`OWASP: ${f.owasp}`:null,
    ``,
    `Jak naprawić:`,
    f.hint||f.solution||"Sprawdź ustawienia zabezpieczeń pod tym adresem.",
    f.config&&f.config.nginx.length?`\nWpis do konfiguracji ${SERVERS[configServer]}:\n${f.config[configServer].join("\n")}`:null,
    ...dnsRecords([f]).map(r=>`\nRekord DNS (TXT):\nNazwa: ${r.name}\nWartość: ${r.value}`),
  ].filter(x=>x!==null).join("\n");
  copyText(lines,"Skopiowano wiadomość.","Wiadomość dla informatyka");
}

/* Ponowne sprawdzenie jednego problemu */
const isRechecked=(j,f)=>!!(j&&j.recheck&&j.recheck.scan_id===current.id&&j.recheck.rank===f.rank);
function recheckHtml(f){
  if(isRechecked(liveJob,f)){
    return `<span class="recheck-text"><span class="spin"></span><span><b>Sprawdzam ten problem</b><small>${esc(liveJob.status||"")}</small></span></span>
      <button type="button" class="btn ghost sm" onclick="cancelActiveScan()" ${liveJob.cancelling?"disabled":""}>${liveJob.cancelling?"Przerywam…":"Przerwij"}</button>`;
  }
  const r=f.recheck, places=n=>`${n} ${plural(n,"miejscu","miejscach","miejscach")}`;
  const [tone,icon,title,text]=!r?["","refresh","Masz już poprawkę?","Skaner sprawdzi tylko ten jeden problem."]
    :r.places_left?["bad","alert","Problem nadal występuje",`Widać go co najmniej w ${places(r.places_left)}. Sprawdzono ${fmtRelative(r.checked_at)}.`]
    :["ok","check","Skaner nie znalazł już tego problemu",`Sprawdzono ${fmtRelative(r.checked_at)}.`];
  return `<span class="recheck-text ${tone}">${ICONS[icon]}<span><b>${title}</b><small>${text}</small></span></span>
    <button type="button" class="btn ghost sm" onclick="startRecheck()" ${liveJob?'disabled title="Poczekaj, aż skończy się trwający skan"':""}>${r?"Sprawdź jeszcze raz":"Sprawdź, czy naprawione"}</button>`;
}
function updateRecheck(){
  const box=$("#recheck"), f=current&&current.real[detailIdx];
  if(!box||!f)return;
  const html=recheckHtml(f);
  if(box.dataset.html!==html){box.dataset.html=html;box.innerHTML=html}
}
async function startRecheck(){
  const f=current.real[detailIdx];
  try{
    await api(`/api/scans/${current.id}/findings/${f.rank}/recheck`,{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    poll();
  }catch(err){setMsg("err",esc(err.message))}
}
/* Wynik sprawdzenia sam ustawia albo cofa oznaczenie „naprawione". */
async function finishRecheck(j){
  const shown=!!current&&current.id===j.scan_id;
  if(shown)await load(j.scan_id);
  const f=shown&&current.real.find(x=>x.rank===j.recheck.rank);
  if(f){
    setFixed(current.id,f,!j.places_left);
    updateChrome();
    if(view==="threats")refreshThreats();
    else paintProblem();
  }
  setMsg(j.places_left?"err":"ok",j.places_left?"Sprawdzone: problem nadal występuje.":"Sprawdzone: skaner nie znalazł już tego problemu.");
}

/* Kroki agenta weryfikującego: co wysłał i jak odpowiedziała strona */
function agentStepsHtml(check){
  if(!check.steps.length)return "";
  return `<ol class="agent-steps">${check.steps.map((s,k)=>`<li class="${s.failed?"failed":""}" style="animation-delay:${k*110}ms">
    <span>${esc(s.title)}</span>${s.sent?`<code>${esc(s.sent)}</code>`:"<span></span>"}<span class="agent-answer">${esc(s.answer)}</span></li>`).join("")}</ol>`;
}
const AGENT_SAYS={confirmed:"potwierdził atak",uncertain:"nie rozstrzygnął",refuted:"odrzucił"};
function agentHtml(f){
  const c=f.check;
  if(!c)return "";
  const title={confirmed:"Agent potwierdził ten problem",uncertain:"Agent nie rozstrzygnął tego ostrzeżenia"}[c.result]||"Agent odrzucił to ostrzeżenie";
  const dropped=c.refuted_places?` Sprawdził ${c.places} ${plural(c.places,"miejsce","miejsca","miejsc")}, a ${c.refuted_places} odrzucił jako fałszywy alarm.`:"";
  return `<section class="sec"><div class="sec-head"><h2>${title}</h2></div><p class="sec-lead">${esc(c.reason)}${dropped}</p>${agentStepsHtml(c)}</section>`;
}

/* Panel problemu, ten sam obok listy i obok historii ataku */
const PROBLEM_TABS=[["fix","Jak naprawić"],["risk","Skutki"],["tech","Szczegóły techniczne"]];
let problemTab="fix";
function setProblemTab(key){problemTab=key;paintProblem();slideSegments()}
const problemTabHtml={
  fix:(f,i)=>`<section class="pane-sec" id="fix-card">
      ${f.hint?`<p class="fix-hint">${esc(f.hint)}</p>`:""}<ol class="fix-steps">${categoryPlainSteps(f.category,f.solution).map(s=>`<li>${esc(s)}</li>`).join("")}</ol>
      <button type="button" class="btn ghost sm" onclick="copyDevMessage(${i})" title="Gotowy opis dla osoby, która zajmuje się stroną">${ICONS.copy} Kopiuj wiadomość</button>
      ${f.config?`<div class="config-box">${configHtml([f])}</div>`:""}
    </section>
    <section class="pane-sec recheck" id="recheck" aria-live="polite">${recheckHtml(f)}</section>`,
  risk:f=>{
    const sure=confidence(f);
    return `<section class="pane-sec">${impactList(f.category)}</section><section class="pane-sec">${factRows([
      ["Rodzaj",esc(categoryPlainType(f.category))],
      ["Pewność",`${esc(sure.label)}${sure.source?`<small>${esc(sure.source)}</small>`:""}`],
      f.check&&["Agent",AGENT_SAYS[f.check.result]||""],
    ])}</section>`;
  },
  tech:f=>{
    const pi=paramInfo(f);
    const rows=[["Alert skanera",f.name],pi&&[pi.kind,f.param],["Ryzyko",f.severity],["Pewność skanera",f.confidence],["Liczba wystąpień",f.occurrences],
      ["CWE",f.cwe?`CWE-${f.cwe}`:""],["OWASP",f.owasp!=="-"?f.owasp:""]].filter(row=>row&&row[1]);
    const code=(title,text)=>text?paneSection(title,`<pre class="evidence-pre">${esc(text)}</pre>`):"";
    return `<section class="pane-sec"><div class="fact-box">${factRows(rows.map(([name,value])=>[esc(name),esc(value)]))}</div></section>
      ${code("Wysłano",f.attack)}${code("Odpowiedź serwera",f.evidence)}
      ${f.solution?paneSection("Zalecenie",`<p>${esc(f.solution)}</p>`):""}`;
  },
};
function problemPaneHtml(i){
  const f=current.real[i], done=isFixed(current.id,f), order=problemOrder(), at=order.indexOf(i);
  const step=(by,icon,name)=>`<button type="button" class="icon-btn" onclick="stepProblem(${by})" aria-label="${name}" title="${name}" ${order[at+by]===undefined?"disabled":""}>${ICONS[icon]}</button>`;
  return `<div class="pane-top"><span>Problem ${at+1} z ${order.length}</span>${step(-1,"back","Poprzedni problem")}${step(1,"next","Następny problem")}</div>
    <section class="pane-sec first">
      <h2 class="pane-title">${esc(threatTitle(f))}</h2>
      <p class="pane-meta"><span class="badge ${done?"ok":f.tier}">${done?"Naprawione":esc(f.tier_label)}</span>${placeHtml(f.path)}</p>
      <p>${esc(f.description)}</p>
      <div class="pane-actions">
        ${view==="detail"?"":`<button type="button" class="btn" onclick="go('detail',${i})">Zobacz, jak działa atak</button>`}
        <button type="button" class="btn ghost" onclick="toggleFixed(null,${i})">${done?"Cofnij oznaczenie":"Oznacz jako naprawione"}</button>
      </div>
    </section>
    <div class="tabs pane-tabs" data-seg="problem" role="tablist">${PROBLEM_TABS.map(([key,name])=>`<button type="button" role="tab" class="${problemTab===key?"on":""}" aria-selected="${problemTab===key}" onclick="setProblemTab('${key}')">${name}</button>`).join("")}</div>
    ${problemTabHtml[problemTab](f,i)}`;
}
function paintProblem(any=true){
  const pane=$("#problem"), f=current&&current.real[detailIdx];
  if(!pane)return;
  const same=pane.dataset.shown===String(detailIdx), top=pane.scrollTop;
  pane.dataset.shown=detailIdx;
  pane.innerHTML=any&&f?problemPaneHtml(detailIdx):'<p class="pane-empty">Tu pojawi się problem wybrany z listy.</p>';
  pane.scrollTop=same?top:0;
  const config=pane.querySelector(".config-box");
  if(config)config.onclick=e=>onConfigClick(e,config,[f]);
}
function renderDetail(v,i){
  const f=current.real[i];
  if(!f){go("threats");return}
  v.innerHTML=splitHtml(`${threatVisual(f)}${agentHtml(f)}`,"","problem");
  paintProblem();
  startThreatVisual(f);
}
