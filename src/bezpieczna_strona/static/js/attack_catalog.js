/* ---- Lista ataków: od najłatwiejszych do zrozumienia. Każdy można obejrzeć także bez wykrytego problemu ---- */
const LEARN_CATS=["mail","transport","redirect","clickjacking","files","xss","injection","cookies","cross_site","third_party","outdated","headers","info_leak","other"];
const LEARN_SAMPLE={
  injection:{path:"/szukaj",param:"q",attack:"'("},xss:{path:"/buty"},files:{path:"/kopia/zamowienia.csv"},redirect:{path:"/przejdz",param:"url"},
  clickjacking:{path:"/bony"},cookies:{path:"/konto",param:"sesja",rule_id:"10010"},cross_site:{path:"/konto"},outdated:{evidence:"PHP/5.5.9"},
  headers:{rule_id:"10038",path:"/zamowienie"},info_leak:{evidence:"Apache/2.4.7"},third_party:{path:"/platnosc"},transport:{path:"/logowanie"},mail:{},other:{},
};
const learnFinds=cat=>current?openProblems().filter(({f})=>f.category===cat):[];
const learnSample=cat=>({sample:true,category:cat,path:"/",uri:"",...LEARN_SAMPLE[cat]});
const learnExample=cat=>(learnFinds(cat)[0]||{f:learnSample(cat)}).f;

/* Co otwarty skan mówi o danym ataku. „Nie sprawdzano” to nie to samo co „nie znaleziono”. */
function attackState(cat){
  const unchecked=cat==="mail"?!/\.[a-z]{2,}$/i.test(simHost()):current.mode==="baseline"&&["injection","xss"].includes(cat);
  if(learnFinds(cat).length)return "found";
  if(untestedLeft(current).some(f=>f.category===cat))return "earlier";
  if(current.real.some(f=>f.category===cat))return "fixed";
  return unchecked?"unchecked":"absent";
}

/* Zapowiedź na karcie: pierwsza klatka ataku, w której coś leci między postaciami. */
function lessonPreview(def){
  const frame=storyFrames(def).find(x=>x.chapter==="attack"&&x.go&&x.go[2]==="bad"), who=html=>/class="actor (\w+)"/.exec(html)[1];
  const [left,right,to,text]=def.preview||[who(frame.l),who(frame.r),...frame.go], between=frame.mid&&frame.mid[0]==="evil"&&!def.preview;
  return `<span class="preview">${AVATARS[left]}<span class="hop ${to} bad"><span class="hop-text">${esc(text)}</span><span class="hop-line"><i></i></span></span>${between?AVATARS.evil:""}${AVATARS[right]}</span>`;
}
function renderLearn(v){
  if(learnCat)return renderLesson(v,learnCat);
  const card=cat=>{
    const n=learnFinds(cat), def=storyFor(learnExample(cat));
    return `<button type="button" class="lesson" onclick="go('learn','${cat}')">${lessonPreview(def)}
      <b>${def.title}</b><p>${esc(def.effect)}</p>
      ${n.length?`<small><span class="badge ${n[0].f.tier}">${esc(n[0].f.tier_label)}</span>${n.length>1?countProblems(n.length):""}</small>`:""}</button>`;
  };
  const group=(title,cats)=>cats.length?`<h2 class="lessons-title">${title}</h2><div class="lessons">${cats.map(card).join("")}</div>`:"";
  const lead='<p class="lead">Wybierz atak i zobacz krok po kroku, co robi oszust, a co widzi klient. Przykłady są ze zwykłego sklepu internetowego.</p>';
  if(!current){v.innerHTML=lead+group("Od najprostszych",LEARN_CATS);return}
  const titles={
    found:"Twoja strona ma te problemy",
    earlier:`Znalezione w skanie #${current.untested&&current.untested.scan_id}, w tym niesprawdzane`,
    unchecked:"Niesprawdzane w tym skanie",
    fixed:"Oznaczone jako naprawione",
    absent:"Nieznalezione na Twojej stronie",
  };
  v.innerHTML=lead+Object.entries(titles).map(([state,title])=>group(title,LEARN_CATS.filter(cat=>attackState(cat)===state))).join("");
}

const plainText=html=>{const box=document.createElement("div");box.innerHTML=html;return box.textContent};
function learnMessage(f){
  const place=f.sample?"":`\nMiejsce znalezione przez skaner: ${publicPlace(f)}`;
  return `Cześć, sprawdź proszę jedną rzecz na ${current?`stronie ${cleanHost(current.target)}`:"naszej stronie"}: ${categoryPlainType(f.category).toLowerCase()}.${place}\n\n${storyFor(f).tech.map(plainText).join("\n")}`;
}
function renderLesson(v,cat){
  const own=learnFinds(cat), f=learnExample(cat), k=LEARN_CATS.indexOf(cat), next=LEARN_CATS[(k+1)%LEARN_CATS.length];
  v.innerHTML=splitHtml(threatVisual(f),`
    ${paneSection("Czym to grozi",impactList(cat))}
    <section class="pane-sec" id="fix-card">
      <div class="sec-head"><h2>Co z tym zrobić</h2><button type="button" class="btn quiet sm" onclick="copyText($('.ready-message').textContent,'Skopiowano wiadomość.','Wiadomość dla informatyka')">${ICONS.copy} Kopiuj wiadomość</button></div>
      <p class="fix-hint">To zadanie dla osoby, która opiekuje się stroną. Możesz wysłać jej tę wiadomość:</p>
      <blockquote class="ready-message">${esc(learnMessage(f))}</blockquote>
    </section>
    ${own.length?paneSection("Na Twojej stronie",`<p>Przykład jest z Twojego skanu: ${esc(formatPlace(f.path))}</p><button type="button" class="btn ghost sm" onclick="go('detail',${own[0].idx})">Otwórz ten problem</button>`):""}
    <section class="pane-sec"><button type="button" class="next-lesson" onclick="go('learn','${next}')"><span><small>Następny atak</small><b>${storyFor(learnExample(next)).title}</b></span>${ICONS.next}</button></section>`);
  startThreatVisual(f);
}
