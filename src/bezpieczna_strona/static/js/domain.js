/* Domena: podobne adresy, lista ostrzeżeń CERT Polska i data, do której domena jest opłacona */
const DAY=864e5, SOON_DAYS=30;
let domainBusy=false;
const fmtDay=t=>new Date(t).toLocaleDateString("pl-PL",{day:"numeric",month:"long",year:"numeric"});
const daysTo=t=>Math.ceil((new Date(t)-new Date())/DAY);
const strangers=c=>c.similar.filter(a=>!a.same_server);
const countAddresses=n=>`${n} ${plural(n,"podobny adres","podobne adresy","podobnych adresów")}`;

function domainFacts(c){
  const others=strangers(c).length, days=c.expires?daysTo(c.expires):null, mark=(tone,text)=>`<span class="mark ${tone}">${text}</span>`;
  return factRows([
    ["Lista ostrzeżeń",c.listed===null?"nie udało się pobrać":c.listed?mark("high","domena jest na liście"):mark("ok","nie ma jej tam")],
    ["Podobne adresy",others?mark("medium",`${others} ${plural(others,"cudzy","cudze","cudzych")}`):mark("ok","brak cudzych")],
    ["Opłacona do",days===null?"rejestr nie podaje":mark(days<=SOON_DAYS?"high":"ok",fmtDay(c.expires))],
  ]);
}
const domainButton=label=>`<button type="button" class="btn ghost" onclick="checkDomain()" ${domainBusy?"disabled":""}>${domainBusy?'<span class="spin"></span> Sprawdzam…':label}</button>`;
const domainStart=()=>`<p class="sec-lead">Program sprawdzi, czy ktoś ma adres łudząco podobny do Twojego, czy strona jest na liście ostrzeżeń CERT Polska i do kiedy domena jest opłacona. Pyta tylko publiczne rejestry.</p>${domainButton("Sprawdź domenę")}`;
/* Sekcja na pulpicie, tylko dla stron z własną domeną */
function domainPanelHtml(){
  const {name,check}=current.domain;
  if(!name)return "";
  return `<div id="domain-panel">${paneSection("Domena",check?domainFacts(check):domainStart(),check?`<button type="button" class="link-btn" onclick="go('domain')">Szczegóły</button>`:"")}</div>`;
}
async function checkDomain(){
  if(domainBusy)return;
  const id=current.id, repaint=()=>{if(current&&current.id===id&&(view==="domain"||view==="dash")){if(view==="domain")render();else{const p=$("#domain-panel");if(p)p.outerHTML=domainPanelHtml()}}};
  domainBusy=true;repaint();
  try{
    const check=await api(`/api/scans/${id}/domain`,{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    if(current&&current.id===id)current.domain.check=check;
  }catch(err){setMsg("err",esc(err.message))}
  domainBusy=false;repaint();
}

/* Zaznacza w podobnym adresie to, czym różni się od prawdziwego. */
function markDifference(own,other){
  let start=0, end=0;
  while(start<Math.min(own.length,other.length)&&own[start]===other[start])start++;
  while(end<Math.min(own.length,other.length)-start&&own[own.length-1-end]===other[other.length-1-end])end++;
  const middle=other.slice(start,other.length-end);
  return `${esc(other.slice(0,start))}${middle?`<mark>${esc(middle)}</mark>`:'<mark class="gap"></mark>'}${esc(other.slice(other.length-end))}`;
}
function addressRow(c,a){
  return `<li><span class="address">${markDifference(c.shown,a.shown)}</span><span class="address-how">${esc(a.trick)}</span>
    <span class="address-tags">${a.warned?'<span class="badge high">na liście ostrzeżeń</span>':""}${a.site?'<span class="badge">ma stronę</span>':""}${a.mail?'<span class="badge">odbiera pocztę</span>':""}${!a.site&&!a.mail?'<span class="address-how">nic pod nim nie działa</span>':""}</span></li>`;
}
function copyAddresses(){
  copyText(strangers(current.domain.check).map(a=>a.name).join("\n"),"Skopiowano adresy.","Podobne adresy");
}
function renderDomain(v){
  const {name,check:c}=current.domain;
  if(!name){go("dash");return}
  if(!c){v.innerHTML=`<section class="sec first"><div class="sec-head"><h2>${esc(name)}</h2></div>${domainStart()}</section>`;return}
  const others=strangers(c), own=c.similar.filter(a=>a.same_server), label=esc(c.shown.split(".")[0]);
  v.innerHTML=splitHtml(`<section class="sec first">
      <div class="sec-head"><h2>${others.length?`${countAddresses(others.length)} ${plural(others.length,"należy","należą","należy")} do kogoś innego`:"Podobne adresy"}</h2>${others.length?`<button type="button" class="link-btn" onclick="copyAddresses()">Kopiuj adresy</button>`:""}</div>
      <p class="sec-lead">${others.length?"Klient może się pomylić i trafić pod taki adres albo dostać z niego e-mail. Większość to zwykłe strony innych firm, więc sprawdź tylko te, których nie znasz.":`Program sprawdził ${c.checked} adresów podobnych do Twojego. Nikt inny ich nie zarejestrował.`}</p>
      ${others.length?`<ul class="addresses">${others.map(a=>addressRow(c,a)).join("")}</ul>`:""}
    </section>
    ${own.length?`<section class="sec"><div class="sec-head"><h2>Pewnie Twoje adresy</h2></div><p class="sec-lead">Prowadzą na ten sam serwer: ${own.map(a=>esc(a.shown)).join(", ")}.</p></section>`:""}
    ${c.impostors_total?`<section class="sec"><div class="sec-head"><h2>Nazwa „${label}” na liście ostrzeżeń</h2></div>
      <p class="sec-lead">CERT Polska uznał te adresy za niebezpieczne${c.impostors_total>c.impostors.length?`. Pierwsze ${c.impostors.length} z ${c.impostors_total}`:""}:</p>
      <ul class="plain-list">${c.impostors.map(x=>`<li>${esc(x)}</li>`).join("")}</ul></section>`:""}`,
    `${paneSection(esc(c.shown),domainFacts(c))}
    ${paneSection("Co możesz zrobić",`<ol class="fix-steps">
      ${c.free.length?`<li>Zarejestruj wolne adresy, zanim zrobi to ktoś inny: <b>${c.free.map(esc).join(", ")}</b>. Mogą prowadzić na Twoją stronę.</li>`:""}
      <li>Jeśli któryś adres udaje Twoją firmę, zgłoś go na <a href="https://incydent.cert.pl" target="_blank" rel="noreferrer">incydent.cert.pl</a>. CERT Polska może dopisać go do listy ostrzeżeń, z której korzystają operatorzy.</li>
      <li>Włącz w panelu domeny automatyczne odnawianie. Wygasłą domenę może kupić ktoś inny.</li></ol>`)}
    <section class="pane-sec"><p class="pane-note">Sprawdzono ${esc(fmtRelative(c.checked_at))}. Pytania poszły do serwerów DNS, rejestru domen i listy hole.cert.pl. Program nie otwierał podobnych stron.</p></section>`);
}
