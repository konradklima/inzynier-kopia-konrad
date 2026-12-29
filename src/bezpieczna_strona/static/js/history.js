/* Historia: strony, a pod nimi lista skanów z filtrami */
let historySite="", historyMode="";
function fmtDuration(sec){
  const m=Math.floor(sec/60), h=Math.floor(m/60);
  return h?`${h} godz. ${m%60} min`:m?`${m} min ${sec%60} s`:`${sec} s`;
}
function historyRow(s){
  const left=tiersLeft(s), open=left.high+left.medium+left.low, p=siteProtection(s), untested=untestedLeft(s).length;
  const level={high:"high",medium:"medium",low:"ok",ok:"ok"}[p.tier];
  return `<div class="row" onclick="openScan(${s.id})">
    ${shieldHtml(p,"small")}
    <div class="t">
      <b>${esc(cleanHost(s.target))}</b> <span class="badge ${level}">Ochrona ${p.name}</span>${current&&current.id===s.id?' <span class="badge">Otwarty</span>':""}
      <span class="row-sub"><b>Skan #${s.id}</b> · ${s.mode?modeLabel(s.mode):"Wczytany z raportu"} · ${open?`${open} do naprawy`:"nic do naprawy"}${untested?` i ${untested} ze skanu #${s.untested.scan_id}`:""}${scanDiffHtml(s,historyList)}</span>
    </div>
    <div class="hist-sev" title="${TIERS.map(t=>tierText(t,left[t])).join(", ")}">${sevBar(left)}</div>
    <div class="hist-when"><span title="${esc(new Date(s.created_at).toLocaleString("pl-PL"))}">${ICONS.calendar}${esc(fmtAgo(s.created_at))}</span>${s.duration_sec?`<span title="Czas trwania">${ICONS.timer}${fmtDuration(s.duration_sec)}</span>`:""}</div>
    <button type="button" class="icon-btn" onclick="showScanMenu(event,this,${s.id})" aria-haspopup="menu" aria-label="Działania dla skanu #${s.id}" title="Działania">${ICONS.more}</button>
  </div>`;
}
async function renderHistory(v){
  const [list]=await Promise.all([api("/api/scans"),loadWatches()]);
  if(view!=="history")return;
  historyList=list;
  if(!list.some(s=>s.target===historySite))historySite="";
  if(!list.length){v.innerHTML=`<div class="box">${blankHtml("clock","Nie ma zapisanych skanów","Zrób nowy skan albo zaimportuj raport PDF.")}</div>`;return}
  const option=(value,name,now)=>`<option value="${esc(value)}" ${value===now?"selected":""}>${esc(name)}</option>`;
  v.innerHTML=`<h2 class="section-title">Twoje strony</h2>${sitesHtml()}
    <h2 class="section-title">Wszystkie skany</h2>
    <div class="list">
      <div class="box-head list-head"><b class="list-count" id="history-count"></b>
        <select class="set-select plain" id="history-site" aria-label="Strona" onchange="historySite=this.value;paintHistory()">${option("","Każda strona",historySite)}${scansBySite().map(([last])=>option(last.target,cleanHost(last.target),historySite)).join("")}</select>
        <select class="set-select plain" id="history-mode" aria-label="Rodzaj skanu" onchange="historyMode=this.value;paintHistory()">${option("","Każdy rodzaj",historyMode)}${MODES.map(m=>option(m,modeLabel(m),historyMode)).join("")}</select>
      </div>
      <div id="history-rows"></div>
    </div>`;
  paintHistory();
}
function paintHistory(){
  const rows=historyList.filter(s=>(!historySite||s.target===historySite)&&(!historyMode||s.mode===historyMode));
  $("#history-count").textContent=countScans(rows.length);
  $("#history-rows").innerHTML=rows.map(historyRow).join("")||blankHtml("search","Żaden skan nie pasuje","Wybierz inną stronę albo inny rodzaj skanu.");
}
function showScanMenu(e,button,id){
  e.stopPropagation();
  const report=(kind,name)=>{const link=document.createElement("a");link.href=`/api/scans/${id}/report.${kind}`;Object.assign(link,name);link.click()};
  showMenu(button,[
    {icon:"refresh",name:"Skanuj ponownie",note:"Z tymi samymi ustawieniami",pick:()=>rescanHistoryItem(null,id)},
    {icon:"file",name:"Otwórz raport HTML",note:"W nowej karcie",pick:()=>report("html",{target:"_blank"})},
    {icon:"download",name:"Pobierz raport PDF",note:"Można go potem zaimportować",pick:()=>report("pdf",{download:""})},
    {icon:"trash",name:"Usuń skan",danger:true,pick:()=>deleteScan(id)},
  ]);
}
/* Różnica względem poprzedniego takiego samego skanu tej strony (lista jest od najnowszego). */
function scanDiffHtml(s,list){
  const prev=list.slice(list.indexOf(s)+1).find(x=>x.target===s.target&&x.mode===s.mode);
  const d=prev?s.real-prev.real:0;
  return d?` · <span class="hist-diff ${d>0?"up":"down"}">${Math.abs(d)} ${d>0?"więcej":"mniej"} niż w #${prev.id}</span>`:"";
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
  setMsg("info",`<span class="spin"></span><span>Importuję <b>${esc(file.name)}</b>…</span>`);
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
      setMsg("info",`Ten skan strony <b>${esc(cleanHost(res.target))}</b> był już w historii, więc go otwarto.`);
    }else{
      setMsg("ok",`Zaimportowano skan strony <b>${esc(cleanHost(res.target))}</b> (do naprawy: ${res.real_count}).`);
    }
  }catch(err){
    setMsg("err",esc(err.message));
  }finally{
    inp.value="";
  }
}
async function deleteScan(id){
  const scan=historyList.find(s=>s.id===id);
  if(!await askConfirm({title:"Usunąć skan?",text:`Skan #${id} strony ${scan?cleanHost(scan.target):""} zniknie z historii.`,ok:"Usuń"}))return;
  try{
    await api("/api/scans/"+id,{method:"DELETE"});
    forgetFixed(id);
    historyList=historyList.filter(s=>s.id!==id);
    if(current&&current.id===id){
      current=null;
      if(historyList.length)await load(historyList[0].id);
    }
    cachedStatus=null;
    setMsg("ok",`Usunięto skan #${id}.`);
    render();
  }catch(err){setMsg("err",esc(err.message))}
}
async function openScan(id){await load(id);go("dash")}
