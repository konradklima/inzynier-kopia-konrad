/* Mapa podstron: działy strony, a w każdym kropka na podstronę w kolorze najpilniejszego problemu */
const MAP_ROW=44, MAP_SECTIONS=8, MAP_DOTS=40, DOT_STEP=20, MORE_WIDTH=34;
function pageMapSections(){
  const open=new Map(openProblems().map(({f})=>[f.rank,f.tier]));
  const sections=new Map();
  current.pages.list.forEach(({path,ranks})=>{
    const parts=path.split("/").filter(Boolean), key=parts.length>1||(parts.length&&path.endsWith("/"))?`/${parts[0]}`:"/";
    const left=ranks.filter(r=>open.has(r)), tier=TIERS.find(t=>left.some(r=>open.get(r)===t))||"rest";
    if(!sections.has(key))sections.set(key,{key,pages:[],problems:new Set()});
    const section=sections.get(key);
    section.pages.push({path,tier,ranks:left});
    left.forEach(r=>section.problems.add(r));
  });
  const order=[...TIERS,"rest"], weight=p=>order.indexOf(p.tier);
  sections.forEach(s=>{s.pages.sort((a,b)=>weight(a)-weight(b)||a.path.localeCompare(b.path));s.tier=s.pages[0].tier});
  const main=sections.get("/");
  sections.delete("/");
  const rest=[...sections.values()].sort((a,b)=>weight(a)-weight(b)||b.problems.size-a.problems.size||b.pages.length-a.pages.length);
  const shown=[...(main?[main]:[]),...rest].slice(0,MAP_SECTIONS);
  return {shown,hidden:rest.length+(main?1:0)-shown.length};
}
/* Kropek jest tyle, ile mieści się w jednym wierszu, a resztę podaje liczba. Dwa wiersze kropek rozsuwałyby listę i linie obok. */
function fitMapDots(){
  document.querySelectorAll(".map-dots").forEach(box=>{
    const dots=[...box.querySelectorAll(".map-dot")], total=Number(box.dataset.total), room=box.clientWidth;
    const all=dots.length===total&&total*DOT_STEP-4<=room, fit=all?total:Math.max(1,Math.min(dots.length,Math.floor((room-MORE_WIDTH)/DOT_STEP)));
    dots.forEach((dot,k)=>{dot.hidden=k>=fit});
    box.querySelector("small").textContent=fit<total?`+${total-fit}`:"";
  });
}
new ResizeObserver(fitMapDots).observe($("#view"));
/* Linie od strony do każdego wiersza listy obok */
function mapLinksHtml(tones){
  const height=tones.length*MAP_ROW, middle=height/2;
  return `<svg class="map-links" viewBox="0 0 100 ${height}" preserveAspectRatio="none" style="height:${height}px" aria-hidden="true">${tones.map((tone,k)=>{
    const y=(k+.5)*MAP_ROW;
    return `<path class="${tone}" pathLength="1" style="animation-delay:${k*50}ms" d="M0 ${middle}C45 ${middle} 45 ${y} 100 ${y}"/>`;
  }).join("")}</svg>`;
}
function pageMapHtml(){
  const {shown,hidden}=pageMapSections();
  const everywhere=openProblems().filter(({f})=>current.pages.everywhere.includes(f.rank));
  const dot=(p,k)=>{
    const text=`${p.path==="/"?"Strona główna":p.path}: ${p.ranks.length?countProblems(p.ranks.length):"bez problemów"}`;
    return p.ranks.length
      ?`<button type="button" class="map-dot sev ${p.tier}" style="animation-delay:${200+k*22}ms" data-page="${esc(p.path)}" aria-label="${esc(text)}"><span class="map-tip">${esc(text)}</span></button>`
      :`<span class="map-dot sev rest" style="animation-delay:${200+k*22}ms"><span class="map-tip">${esc(text)}</span></span>`;
  };
  const row=s=>`<li>
      <span class="map-name" title="${esc(s.key)}">${s.key==="/"?"Strona główna":`<code>${esc(s.key)}</code>`}</span>
      <span class="map-dots" data-total="${s.pages.length}">${s.pages.slice(0,MAP_DOTS).map(dot).join("")}<small></small></span>
      <span class="map-count">${s.problems.size?countProblems(s.problems.size):"bez problemów"}</span>
    </li>`;
  return `<div class="map-box"><div class="page-map" onclick="onPageMapClick(event)">
      <button type="button" class="map-root ${worstTier(countTiers(everywhere.map(x=>x.f)))}" ${everywhere.length?"data-everywhere":"disabled"}>
        ${ICONS.globe}<b>Cała strona</b><span>${countPages(current.pages.list.length)} z ostrzeżeniami</span><span>${everywhere.length?`Wspólne: ${countProblems(everywhere.length)}`:"Bez wspólnych problemów"}</span>
      </button>
      ${mapLinksHtml(shown.map(s=>s.tier))}
      <ul>${shown.map(row).join("")}</ul>
    </div></div>
    ${hidden?`<p class="map-more">i jeszcze ${hidden} ${plural(hidden,"dział","działy","działów")} z mniej pilnymi problemami albo bez nich</p>`:""}`;
}
function onPageMapClick(e){
  const el=e.target.closest("[data-page],[data-everywhere]");
  if(!el)return;
  const page=current.pages.list.find(p=>p.path===el.dataset.page);
  openThreatsBy("todo");
  threatPage=page?{name:page.path==="/"?"Strona główna":page.path,ranks:page.ranks}:{name:"Cała strona",ranks:current.pages.everywhere};
  renderThreats($("#view"));
}
