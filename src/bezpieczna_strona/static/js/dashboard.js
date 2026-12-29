/* Pulpit */
function protectionText(p){
  const n=untestedLeft(current).length;
  if(n&&!openProblems().length)return `Ten skan nie znalazł nic nowego, ale nie sprawdził ${n===1?"problemu znalezionego":`${n} problemów znalezionych`} wcześniej atakami. Czy nadal ${n===1?"jest":"są"} na stronie, pokaże dokładny przegląd.`;
  if(p.tier==="high")return `Pilne problemy ułatwiają włamanie, więc zacznij od nich. Po ich naprawie ochrona będzie ${p.next}.`;
  if(p.tier==="medium")return `Nie ma nic pilnego, ale są ważne poprawki. Po nich ochrona będzie ${p.next}.`;
  if(p.tier==="low")return `Zostały drobne poprawki. Po nich ochrona będzie ${p.next}.`;
  if(current.real.length)return "Wszystkie problemy z tego skanu są oznaczone jako naprawione. Nowy skan to potwierdzi.";
  return current.mode==="baseline"?"Szybki przegląd nic nie znalazł. Nie wysyła on ataków, więc zrób jeszcze dokładny.":"Skaner nie znalazł nic do naprawy.";
}
function trendHtml(){
  const prev=current.previous;
  if(!prev)return "To pierwszy skan tej strony.";
  const diff=current.real.length-prev.real;
  const changed=diff!==0||current.real.some(f=>f.is_new===true)||(current.resolved||[]).length>0;
  if(!changed)return "Bez zmian od poprzedniego skanu.";
  const other=prev.mode&&prev.mode!==current.mode?` (${modeLabel(prev.mode).toLowerCase()})`:"";
  const text=diff===0?"Tyle samo problemów co poprzednio, ale innych"
    :`O ${countProblems(Math.abs(diff))} ${diff>0?"więcej":"mniej"} niż w poprzednim skanie${other}`;
  return `<button type="button" class="link-btn ${diff>0?"bad":diff<0?"good":""}" onclick="showTrendDiff()">${text}</button>`;
}
function historyBarsHtml(){
  const list=(current.history||[]).slice(-6);
  const max=Math.max(1,...list.map(x=>x.real));
  const bars=list.map((x,k)=>{
    const c=x.tiers||{high:0,medium:0,low:x.real};
    return `<button type="button" class="bar-col ${x.id===current.id?"active":""}" onclick="openScan(${x.id})" aria-label="Skan #${x.id}: ${countProblems(x.real)}">
      <span class="bar-tip"><b>Skan #${x.id}</b><span>${esc(fmtRelative(x.created_at))}${x.mode?`, ${modeLabel(x.mode).toLowerCase()}`:""}</span>
        ${TIERS.map(t=>`<span class="sev-key"><i class="sev ${t}"></i>${tierText(t,c[t])}</span>`).join("")}</span>
      <span class="bar-track">
        <span class="bar-num">${x.real}</span>
        <span class="bar-stack" style="height:calc((100% - 24px)*${(x.real/max).toFixed(3)});animation-delay:${k*70}ms">${TIERS.filter(t=>c[t]).map(t=>`<i class="sev ${t}" style="flex:${c[t]}"></i>`).join("")}</span>
      </span>
      <span class="bar-lbl">${esc(barLabel(x,list))}</span>
    </button>`;
  }).join("");
  return `<div class="bars">${bars}</div>${list.length<2?'<p class="bar-hint">Po następnym skanie zobaczysz tu, co się zmieniło.</p>':""}`;
}
/* Co się stało z ostrzeżeniami: skaner je zgłasza, agent powtarza ataki, model odrzuca szum. */
function alertsHtml(){
  const total=current.real.length, noise=current.noise_count||0, agent=current.agent;
  const byModel=current.options&&current.options.classifier==="ml", count=n=>`<span data-count="${n}">${n}</span>`;
  const row=(name,value,onclick)=>`<button type="button" onclick="${onclick}"><span>${name}</span><b>${value}</b></button>`;
  return `<div class="count-rows">
    ${row("Zgłosił skaner i audyt",count(total+noise),"go('alerts')")}
    ${agent?row("Agent potwierdził ataki",count(agent.confirmed),"go('alerts')")+row("Agent odrzucił",count(agent.refuted),"go('filtered')"):""}
    ${row(byModel?"Model ML odrzucił":"Reguły odrzuciły",count(noise-(agent?agent.refuted:0)),"go('filtered')")}
    ${row("Zostało do naprawy",count(total-fixedCountFor(current)),"openThreatsBy('todo')")}
  </div>`;
}
function scanFactsHtml(){
  return factRows([
    ["Rodzaj",esc(modeLabel(current.mode))||"wczytany z raportu"],
    ["Data",esc(fmtRelative(current.created_at))],
    ["Czas trwania",current.duration_sec?fmtElapsed(current.duration_sec):""],
    ["Znalezione linki",current.options&&current.options.addresses?fmtNumber(current.options.addresses):""],
    ["Podstrony z ostrzeżeniami",current.pages.list.length||""],
  ]);
}
/* Podsumowanie skanu: poziom ochrony, a pod nim liczby, które otwierają swoje listy */
function levelHtml(){
  const left=countTiers(openProblems().map(x=>x.f)), protection=scanProtection(current), fixed=fixedCountFor(current);
  const cell=(n,name,icon,onclick)=>`<button type="button" ${n?"":"disabled"} onclick="${onclick}"><b>${icon}<span data-count="${n}">${n}</span></b><small>${name}</small></button>`;
  const names={high:left.high===1?"Pilny":"Pilne",medium:left.medium===1?"Ważny":"Ważne",low:left.low===1?"Mniej ważny":"Mniej ważne"};
  return `<section class="box overview">
    <div class="level ${protection.tier}">
      ${shieldHtml(protection,"big")}
      <div>
        <h2 class="level-title">Ochrona strony jest ${protection.name}</h2>
        <p>${protectionText(protection)}</p>
        ${levelMeterHtml(protection)}
        <div class="level-trend">${trendHtml()}</div>
      </div>
    </div>
    <div class="overview-cells">
      ${TIERS.map(t=>cell(left[t],names[t],`<i class="ring ${t}"></i>`,`openThreatsBy('todo','${t}')`)).join("")}
      ${cell(fixed,"Naprawione",ICONS.check,"openThreatsBy('done')")}
    </div>
  </section>`;
}
/* Od wersji 2.17 ZAP podaje najwyżej 5 przykładów problemu, który dotyczy całej strony. */
function mapNote(){
  const {addresses:found,crawl_cut:cut}=current.options||{};
  const time=cut?` W ${cut} ${plural(cut,"minutę","minuty","minut")} nie zdążył otworzyć wszystkich, więc na mapie może brakować podstron. Dłuższe szukanie włączysz w Ustawieniach.`:"";
  return `${found?`Skaner znalazł ${fmtNumber(found)} ${plural(found,"link","linki","linków")}, razem z plikami i adresami innych stron.${time} `:""}Mapa pokazuje podstrony z ostrzeżeniami, a przy problemie całej strony tylko kilka przykładów.`;
}
function renderDash(v){
  const legend=TIERS.map((t,k)=>`<span class="sev-key"><i class="sev ${t}"></i>${["Pilne","Ważne","Mniej ważne"][k]}</span>`).join("");
  v.innerHTML=splitHtml(
    `${scanBanners()}
    ${levelHtml()}
    <section class="sec">${planHtml()}</section>
    ${current.pages.list.length?`<section class="sec">
      <div class="sec-head"><h2>Mapa strony</h2><span class="sev-keys">${legend}<span class="sev-key"><i class="sev rest"></i>Bez problemów</span></span></div>
      <p class="sec-lead">${mapNote()}</p>
      ${pageMapHtml()}
    </section>`:""}
    ${profileHtml(current.profile)}`,
    `${paneSection(`Skan #${current.id}`,scanFactsHtml())}
    ${current.real.length+(current.noise_count||0)?paneSection("Ostrzeżenia",alertsHtml()):""}
    ${paneSection("Historia skanów",historyBarsHtml())}
    ${paneSection("Automatyczny skan",watchHtml(current.target))}
    ${domainPanelHtml()}`);
  fitMapDots();
  v.querySelectorAll("[data-count]").forEach(countUp);
}
