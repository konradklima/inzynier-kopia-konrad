/* Nowy skan: po lewej formularz, po prawej to, co się wydarzy */
const MODES=["baseline","focused","full"];
/* 1 to „tak”, 0 to „nie”, a tekst pokazuje się wprost. Kolejność jak w MODES. */
const MODE_COMPARE=[
  ["Podstrony i linki",1,1,1],
  ["Szyfrowanie, ciasteczka i nagłówki",1,1,1],
  ["Pliki i panele widoczne dla każdego",1,1,1],
  ["Próby ataków w formularzach i adresach",0,"wybrane","wszystkie"],
  ["Obciążenie strony","małe","średnie","duże"],
];
const scanLimit=()=>scanDraft.scanMin||prefs.scanMin;
function limitHtml(mode){
  const {limit}=MODE_META[mode];
  if(!limit)return "";
  const option=(value,name)=>`<option value="${value}" ${value===scanLimit()?"selected":""}>${name}</option>`;
  return `<div class="limit-row"><label for="scan-limit">Limit czasu prób ataków<span class="check-detail">Skan skończy się wcześniej, jeśli sprawdzi wszystko. Duża strona potrzebuje więcej czasu.</span></label>
    <select class="set-select" id="scan-limit" onchange="setScanLimit(Number(this.value))">${option(0,`Domyślny (${fmtMinutes(limit)})`)}${ATTACK_LIMITS.map(n=>option(n,fmtMinutes(n))).join("")}</select></div>`;
}
function setScanLimit(minutes){
  scanDraft.scanMin=minutes;
  repaintScanForm();
}
function modeTableHtml(mode){
  const cell=value=>`<span class="mode-cell">${value===1?ICONS.check:value===0?'<i class="no"></i>':value}</span>`;
  return `<div class="modes">
    <div class="mode-names" aria-hidden="true"><span></span>${MODE_COMPARE.map(([name])=>`<span>${name}</span>`).join("")}</div>
    ${MODES.map((key,k)=>{
      const m=MODE_META[key];
      return `<button type="button" class="mode-card ${mode===key?"on":""}" aria-pressed="${mode===key}" aria-label="${m.label}, ${modeTime(key,scanLimit())}. ${m.desc}" onclick="selectScanMode('${key}')">
        <span class="mode-top"><b>${m.label}</b><span class="mode-time">${modeTime(key,scanLimit())}</span></span>${MODE_COMPARE.map(row=>cell(row[k+1])).join("")}</button>`;
    }).join("")}
  </div>`;
}
function scanSideHtml(mode){
  const m=MODE_META[mode], attacks=mode!=="baseline", sites=scansBySite().slice(0,5).map(([last])=>last);
  return `${paneSection(m.label,`<p>${m.desc}</p>${factRows([
      ["Czas",modeTime(mode,scanLimit())],
      ["Próby ataków",attacks?"tak":"nie"],
      ["Ślady na stronie",attacks?"mogą zostać wpisy testowe":"żadnych"],
    ])}`)}
    ${paneSection("Jak przebiega",`<ol class="live-steps plain">${LIVE_STEPS.filter((_,k)=>attacks||k!==3).map(([name,desc],k)=>`<li><i>${k+1}</i><div><b>${name}</b><small>${desc}</small></div></li>`).join("")}</ol>`)}
    ${sites.length?paneSection("Ostatnio skanowane",`<div class="count-rows">${sites.map(last=>{
      const host=cleanHost(last.target);
      return `<button type="button" data-host="${esc(host)}" onclick="pickScanSite(this.dataset.host)" title="Wpisz ten adres do formularza"><span>${esc(host)}</span><small>${esc(fmtAgo(last.created_at))}</small></button>`;
    }).join("")}</div>`):""}`;
}
function pickScanSite(host){
  $("#url").value=host;
  onScanUrlInput(host);
  $("#url").focus();
}
function renderNewScan(v){
  if(liveJob&&liveJob.state==="running"){v.innerHTML=liveHtml(liveJob);return}
  const mode=MODE_META[scanDraft.mode]?scanDraft.mode:"baseline", {note}=MODE_META[mode], picked=scanDraft.selectedSections.length;
  v.innerHTML=splitHtml(`
    <form id="form" class="scan-form" autocomplete="off" novalidate>
      ${scanDraft.rescanFromId?`<div class="rescan-pill">${ICONS.refresh}<span>Ustawienia skopiowane ze skanu #${scanDraft.rescanFromId}${picked?`, razem z wybranymi działami (${picked})`:""}.</span></div>`:""}
      <input type="hidden" id="mode" value="${mode}">
      <fieldset>
        <label class="field-label" for="url">Adres strony</label>
        <div class="url-row">${ICONS.globe}<input type="text" id="url" value="${esc(scanDraft.url)}" placeholder="np. mojafirma.pl albo localhost:3000" spellcheck="false" required oninput="onScanUrlInput(this.value)"></div>
        <div class="field-error" id="url-error"></div>
        ${renderScopeBox()}
      </fieldset>
      <fieldset>
        <legend>Rodzaj skanu</legend>
        ${modeTableHtml(mode)}
        ${note?`<p class="mode-note">${ICONS.info}<span>${note}</span></p>`:""}
        ${limitHtml(mode)}
      </fieldset>
      <fieldset class="checks">
        ${note?`<label class="check-line">
          <input type="checkbox" id="ajax" ${scanDraft.ajax?"checked":""} onchange="scanDraft.ajax=this.checked">
          <span>Sprawdź też treść wczytywaną przez skrypty<span class="check-detail">Dla sklepów i aplikacji zrobionych np. w React lub Angular. Skan potrwa kilka minut dłużej.</span></span>
        </label>`:""}
        <label class="check-line consent-box">
          <input type="checkbox" id="consent" ${scanDraft.consent?"checked":""} onchange="scanDraft.consent=this.checked;fieldOk('consent')" required>
          <span>Mam zgodę na skanowanie tej strony<span class="check-detail">Strona należy do mnie albo zgodził się na to jej właściciel.</span></span>
        </label>
        <div class="field-error" id="consent-error"></div>
      </fieldset>
      <button class="btn" id="go" type="submit">Rozpocznij skan</button>
    </form>`,scanSideHtml(mode));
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
  1:"Tylko strony startowe zaznaczonych działów.",
  2:"Strony startowe działów i podstrony, do których prowadzą z nich linki.",
  3:"Całe działy razem z podkategoriami, formularzami i stronami produktów lub artykułów.",
  5:"Całe działy razem ze starymi archiwami i głęboko położonymi podstronami.",
};
function setScopeDepth(val){
  scanDraft.depth=Number(val)||3;
  const el=$("#scope-depth-desc");
  if(el)el.textContent=DEPTH_DESC[scanDraft.depth]||DEPTH_DESC[3];
}
function renderScopeBox(){
  const d=scanDraft.discovered, selected=scanDraft.scopeMode==="selected";
  let hint="Przy dużej stronie wybór działów skraca skan.";
  let body="";
  if(selected){
    if(scanDraft.discovering){
      hint="";
      body=`<div class="lab-wait"><span class="spin"></span><span class="scope-hint">Szukam działów na stronie…</span></div>`;
    }else if(scanDraft.discoverError){
      hint="";
      body=`<div class="scope-error-box">
        <span>${esc(scanDraft.discoverError)}</span>
        <div class="btn-group">
          <button type="button" class="btn ghost sm" onclick="discoverSiteSections()">Spróbuj ponownie</button>
          <button type="button" class="btn ghost sm" onclick="setScopeMode('all')">Skanuj całą stronę</button>
        </div>
      </div>`;
    }else if(!d){
      hint="Najpierw wpisz adres, potem pobierz listę działów.";
      body=`<button type="button" class="btn ghost sm" id="btn-discover" onclick="discoverSiteSections()">Pobierz listę działów</button>`;
    }else{
      const sel=new Set(scanDraft.selectedSections);
      const q=(scanDraft.sectionQuery||"").trim().toLowerCase();
      const visible=d.sections.filter(s=>!q||s.label.toLowerCase().includes(q));
      hint=`Znalezione działy: ${d.sections.length} (${countPages(d.total)}).`;
      const items=visible.map((s,idx)=>`<label class="scope-item ${sel.has(s.url)?"on":""}">
          <input type="checkbox" id="sec-cb-${idx}" name="sections" ${sel.has(s.url)?"checked":""} onchange="toggleSection(${esc(JSON.stringify(s.url))},this.checked)">
          <span><span class="scope-item-title">${esc(s.label)}</span><br><span class="scope-item-meta">${countPages(s.count)}</span></span>
        </label>`).join("")||'<span class="scope-hint">Nie ma działu o takiej nazwie.</span>';
      const depths={1:"tylko strony startowe",2:"strony startowe i ich podstrony",3:"całe działy (zalecane)",5:"całe działy z archiwami"};
      body=`
        <div class="scope-tools">
          ${d.sections.length>6?`<input type="search" id="scope-search" name="scope-search" class="scope-search" placeholder="Szukaj działu" aria-label="Szukaj działu" value="${esc(scanDraft.sectionQuery)}" oninput="filterSectionsList(this.value)">`:""}
          <button type="button" class="btn ghost sm" onclick="selectAllSections(true)">Zaznacz wszystkie</button>
          <button type="button" class="btn ghost sm" onclick="selectAllSections(false)">Odznacz</button>
          ${d.sections.some(s=>s.in_menu)?`<button type="button" class="btn ghost sm" onclick="selectMenuSections()">Tylko z menu</button>`:""}
          <button type="button" class="btn ghost sm" onclick="discoverSiteSections()">Odśwież</button>
        </div>
        <div class="scope-list">${items}</div>
        <div class="scope-foot">
          <span>Wybrano <b id="scope-count">${sel.size}</b> z ${d.sections.length}</span>
          <label>Zakres
            <select class="set-select" id="scope-depth" onchange="setScopeDepth(this.value)">
              ${Object.entries(depths).map(([k,text])=>`<option value="${k}" ${scanDraft.depth===Number(k)?"selected":""}>${text}</option>`).join("")}
            </select>
          </label>
        </div>
        <div class="scope-depth-desc" id="scope-depth-desc">${esc(DEPTH_DESC[scanDraft.depth]||DEPTH_DESC[3])}</div>`;
    }
  }
  return `<div id="scope-wrap" class="scope">
    <div class="scope-head">
      <div class="seg">
        <button type="button" class="${selected?"":"on"}" onclick="setScopeMode('all')">Cała strona</button>
        <button type="button" class="${selected?"on":""}" onclick="setScopeMode('selected')">Wybrane działy</button>
      </div>
      <span class="scope-hint">${hint}</span>
    </div>
    ${body?`<div class="scope-body">${body}</div>`:""}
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
  repaintScanForm();
}
function repaintScanForm(){
  const top=$(".pane").scrollTop;
  renderNewScan($("#view"));
  $(".pane").scrollTop=top;
}
async function submitScanForm(e){
  e.preventDefault();
  fieldOk("url");fieldOk("consent");fieldOk("scope");
  if(!$("#url").value.trim()){fieldError("url","Wpisz adres strony, np. mojafirma.pl.");$("#url").focus();return}
  if(scanDraft.discovered&&scanDraft.scopeMode==="selected"&&scanDraft.selectedSections.length===0){
    fieldError("scope","Zaznacz co najmniej jeden dział albo wybierz „Cała strona”.");
    return;
  }
  if(!$("#consent").checked){fieldError("consent","Bez zgody właściciela nie można rozpocząć skanu.");return}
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
    if(spMin>0)payload.spider_minutes=spMin;
    if(scanLimit()>0)payload.max_scan_minutes=scanLimit();
    await api("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    scanDraft.rescanFromId=null;
    poll();
  }catch(err){
    if(/adres|port|http/i.test(err.message))fieldError("url",err.message);
    else setMsg("err",esc(err.message));
  }
}
