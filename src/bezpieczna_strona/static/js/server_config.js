/* Gotowe wpisy do konfiguracji serwera */
const SERVERS={nginx:"nginx",apache:"Apache"};
let configServer="nginx";
const configurable=list=>list.filter(f=>f.config);
const forServer=list=>list.filter(f=>f.config&&f.config.nginx.length);
/* Kilka problemów może potrzebować tego samego wpisu. Reguły dla pojedynczych adresów idą na koniec. */
const isAddressRule=line=>/^(location|<Location)/.test(line);
const configLines=(list,key)=>[...new Set(forServer(list).flatMap(f=>f.config[key]))].sort((a,b)=>isAddressRule(a)-isAddressRule(b));
const dnsRecords=list=>configurable(list).flatMap(f=>f.config.dns);
function dnsHtml(list){
  const records=dnsRecords(list);
  if(!records.length)return "";
  return `<div class="config-part"><div class="config-head"><div><h2>${records.length===1?"Gotowy rekord":"Gotowe rekordy"} DNS</h2><small>Dodaj w panelu firmy, w której kupiono domenę. Typ rekordu: TXT.</small></div></div>
    ${records.map((r,k)=>`<div class="dns-record"><dl><dt>Nazwa</dt><dd>${esc(r.name)}</dd><dt>Wartość</dt><dd>${esc(r.value)}</dd></dl>
      <button type="button" class="btn ghost sm" data-copy-dns="${k}">${ICONS.copy} Kopiuj wartość</button></div>`).join("")}
    <ul class="config-notes">${[...new Set(records.map(r=>r.note))].map(n=>`<li>${esc(n)}</li>`).join("")}</ul></div>`;
}
const configHtml=list=>(forServer(list).length?serverHtml(list):"")+dnsHtml(list);
function serverHtml(list){
  const notes=configLines(list,"notes");
  const lines=configLines(list,configServer).flatMap(rule=>rule.split("\n"));
  return `<div class="config-part"><div class="config-head">
      <div><h2>Gotowy wpis dla serwera</h2><small>${configServer==="nginx"?"Wklej w bloku server { }":"Wklej w konfiguracji strony (VirtualHost)"}, a potem wczytaj konfigurację od nowa.</small></div>
    </div>
    <div class="config-code box">
      <div class="config-bar">
        <div class="seg sm" role="group" aria-label="Rodzaj serwera">${Object.entries(SERVERS).map(([k,name])=>`<button type="button" class="${k===configServer?"on":""}" data-server="${k}" aria-pressed="${k===configServer}">${name}</button>`).join("")}</div>
        <span class="config-added">+${lines.length}</span>
        <button type="button" class="icon-btn" data-copy-config aria-label="Kopiuj wpis" title="Kopiuj wpis">${ICONS.copy}</button>
      </div>
      <pre>${lines.map(line=>`<span>${esc(line)}</span>`).join("")}</pre></div>
    ${notes.length?`<ul class="config-notes">${notes.map(n=>`<li>${esc(n)}</li>`).join("")}</ul>`:""}</div>`;
}
function onConfigClick(e,box,list){
  const server=e.target.closest("[data-server]");
  if(server){configServer=server.dataset.server;box.innerHTML=configHtml(list);return}
  const record=e.target.closest("[data-copy-dns]");
  if(record){copyText(dnsRecords(list)[record.dataset.copyDns].value,"Skopiowano rekord.","Rekord DNS");return}
  if(e.target.closest("[data-copy-config]"))copyText(configLines(list,configServer).join("\n"),"Skopiowano wpis.","Wpis dla serwera");
}
function copyText(text,done,title){
  if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(text).then(()=>setMsg("ok",done));
  else showTextDialog(title,text);
}
function showServerConfig(step=""){
  const open=step?planProblems(step):openProblems().map(({f})=>f), solved=configurable(open).length;
  const m=openModal(`<h3 id="modal-title">Gotowe wpisy</h3>
    <p>Usuwają ${solved} z ${open.length} ${plural(open.length,"problemu","problemów","problemów")}.${solved<open.length?" Resztę trzeba poprawić w kodzie strony.":""}</p>
    <div class="config-box">${configHtml(open)}</div>
    <div class="modal-actions"><button type="button" class="btn ghost" data-close>Zamknij</button></div>`,
    {cls:"wide",onClick:e=>onConfigClick(e,m.querySelector(".config-box"),open)});
}
