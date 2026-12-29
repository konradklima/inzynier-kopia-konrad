/* Szukaj lub przejdź: jedno pole do widoków, stron, problemów i ataków. Otwiera się przyciskiem w nagłówku albo klawiszem „/”. */
const SEARCH_VIEWS=[
  ["dash","Pulpit","shield"],["threats","Do naprawy","check"],["domain","Domena","globe"],["scan","Nowy skan","plus"],
  ["history","Historia","clock"],["learn","Jak działają ataki","eye"],["settings","Ustawienia","contrast"],
];
const SEARCH_LIMIT=6;
const plainLetters=text=>String(text).toLowerCase().replaceAll("ł","l").normalize("NFD").replace(/[\u0300-\u036f]/g,"");

function searchItems(){
  const hidden=new Set(current?current.domain.name?[]:["domain"]:["dash","threats","domain"]);
  return [
    ["Przejdź do",SEARCH_VIEWS.filter(([key])=>!hidden.has(key)).map(([key,name,icon])=>({name,icon,pick:()=>go(key)}))],
    ["Strony",scansBySite().map(([last])=>({name:cleanHost(last.target),note:`ochrona ${siteProtection(last).name}`,dot:siteProtection(last).tier,pick:()=>openScan(last.id)}))],
    ["Problemy na tej stronie",(current?openProblems():[]).map(({f,idx})=>({name:threatTitle(f),note:formatPlace(f.path),more:`${f.name} ${f.param||""}`,dot:`tier ${f.tier}`,pick:()=>{problemTab="fix";go("detail",idx)}}))],
    ["Ataki krok po kroku",LEARN_CATS.map(cat=>({name:plainText(storyFor(learnExample(cat)).title),more:categoryPlainType(cat),icon:"eye",pick:()=>go("learn",cat)}))],
    ["Ustawienia",SETTINGS_TABS.map(([key,name,icon])=>({name,icon,pick:()=>{settingsTab=key;go("settings")}}))],
  ];
}
/* Bez wpisanego tekstu wystarczą widoki i strony. */
function findItems(text){
  const words=plainLetters(text).split(/\s+/).filter(Boolean), groups=searchItems();
  if(!words.length)return groups.slice(0,2);
  return groups.map(([title,items])=>[title,items.filter(x=>{
    const all=plainLetters(`${x.name} ${x.note||""} ${x.more||""}`);
    return words.every(w=>all.includes(w));
  })]).filter(([,items])=>items.length);
}
function openSearch(){
  if(onModalClosed)return;
  closeMenu();
  let shown=[], at=0;
  const m=openModal(`<h3 id="modal-title" class="hidden-title">Szukaj lub przejdź</h3>
    <label class="palette-field">${ICONS.search}<input type="text" data-focus placeholder="Szukaj lub przejdź do…" aria-label="Szukaj lub przejdź do" autocomplete="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="palette-list"><kbd>Esc</kbd></label>
    <div class="palette-list" id="palette-list" role="listbox"></div>`,{cls:"palette",onClick:e=>{
    const row=e.target.closest("[data-k]");
    if(row)pick(Number(row.dataset.k));
  }});
  const field=m.querySelector("input"), list=m.querySelector(".palette-list");
  const pick=k=>{const item=shown[k];if(item){closeModal();item.pick()}};
  const mark=k=>{
    at=Math.max(0,Math.min(k,shown.length-1));
    list.querySelectorAll("[data-k]").forEach((row,n)=>row.setAttribute("aria-selected",n===at));
    const row=list.querySelector('[aria-selected="true"]');
    if(row)row.scrollIntoView({block:"nearest"});
  };
  const paint=()=>{
    shown=[];
    const row=x=>`<button type="button" tabindex="-1" role="option" data-k="${shown.push(x)-1}">${x.dot?`<i class="dot ${x.dot}"></i>`:ICONS[x.icon]}<span>${esc(x.name)}</span>${x.note?`<small>${esc(x.note)}</small>`:""}</button>`;
    list.innerHTML=findItems(field.value).map(([title,items])=>`<h4>${title}</h4>${items.slice(0,SEARCH_LIMIT).map(row).join("")}${items.length>SEARCH_LIMIT?`<p>i ${items.length-SEARCH_LIMIT} więcej, wpisz coś dokładniej</p>`:""}`).join("")
      ||blankHtml("search","Nic nie pasuje","Szukaj po nazwie problemu, adresie albo rodzaju ataku.");
    mark(0);
  };
  field.oninput=paint;
  field.onkeydown=e=>{
    const next={ArrowDown:at+1,ArrowUp:at-1}[e.key];
    if(next!==undefined){e.preventDefault();mark(next)}
    if(e.key==="Enter"){e.preventDefault();pick(at)}
  };
  list.onpointermove=e=>{const row=e.target.closest("[data-k]");if(row&&Number(row.dataset.k)!==at)mark(Number(row.dataset.k))};
  paint();
}
document.addEventListener("keydown",e=>{
  const typing=/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName), slash=e.key==="/"&&!typing&&!e.metaKey&&!e.ctrlKey&&!e.altKey;
  if(!slash&&!((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==="k"))return;
  e.preventDefault();
  openSearch();
});
