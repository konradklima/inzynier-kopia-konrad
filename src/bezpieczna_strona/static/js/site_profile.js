/* Co już działa i jakie inne firmy są obecne na stronie */
const COMPANIES_SHOWN=8;
function profileHtml(profile){
  if(!profile)return "";
  return goodHtml(profile.good)+companiesHtml(profile.companies);
}
function goodHtml(good){
  if(!good.length)return "";
  return `<section class="sec">
    <div class="sec-head"><h2>Co już działa</h2><span class="sec-note">Bez rzeczy, których nie da się sprawdzić automatycznie, jak siła haseł</span></div>
    <ul class="good-list">${good.map(text=>`<li>${ICONS.check}<span>${esc(text)}</span></li>`).join("")}</ul>
  </section>`;
}
function companiesHtml(companies){
  if(!companies.length)return `<section class="sec"><div class="sec-head"><h2>Inne firmy na Twojej stronie</h2></div>
    <p class="sec-lead">Na odwiedzonych podstronach nie ma elementów z innych firm. Nikt obcy nie dostaje stąd informacji o Twoich klientach.</p></section>`;
  const shown=companies.slice(0,COMPANIES_SHOWN), hidden=companies.length-shown.length, code=companies.filter(c=>c.runs_code).length;
  const row=c=>`<li title="${esc(`${c.host}: ${c.purpose||"nieznane przeznaczenie"}`)}"><span class="map-name">${esc(c.name)}</span><span class="company-for">${esc(c.purpose||"nieznane przeznaczenie")}</span>${c.runs_code?'<span class="badge">program</span>':""}</li>`;
  return `<section class="sec">
    <div class="sec-head"><h2>Inne firmy na Twojej stronie</h2><button type="button" class="link-btn" onclick="go('learn','third_party')">Czym to grozi</button></div>
    <p class="sec-lead">Gdy klient otwiera Twoją stronę, jego przeglądarka łączy się też z tymi firmami.${code?` ${code===1?"Jedna z nich uruchamia":`${code} z nich ${plural(code,"uruchamia","uruchamiają","uruchamia")}`} tam swój program, więc sprawdź, czy ${code===1?"jest potrzebna":"wszystkie są potrzebne"}. Taki program może sam dołączać kolejne firmy, których tu nie widać.`:""}</p>
    <div class="map-box"><div class="page-map companies">
      <div class="map-root">${ICONS.globe}<b>Twoja strona</b></div>
      ${mapLinksHtml(shown.map(c=>c.runs_code?"code":""))}
      <ul>${shown.map(row).join("")}</ul>
    </div></div>
    ${hidden?`<p class="map-more">i jeszcze ${hidden} ${plural(hidden,"firma","firmy","firm")}</p>`:""}
  </section>`;
}
