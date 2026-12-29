/* ---- Odtwarzacz historii ---- */
const CHAPTERS=[["normal","Zwykły dzień"],["attack","Atak"],["safe","Z ochroną"]];
let story=null;
/* Brak SameSite nie pozwala ukraść ciasteczka, tylko wysłać je z obcej strony, stąd inna historia. */
const storyKind=f=>f.category==="cookies"&&f.rule_id==="10054"?"cross_site":STORIES[f.category]?f.category:"other";
const storyFor=f=>STORIES[storyKind(f)](f);

/* Klatka bez l albo r zostawia postać z poprzedniej klatki, a ostatnia porównuje oba zakończenia. */
function storyFrames(def){
  const frames=[];
  CHAPTERS.forEach(([chapter])=>{
    let last={};
    def[chapter].forEach((step,n)=>{
      last={chapter,n,t:step.t,go:step.go,mid:step.mid,l:step.l||last.l,r:step.r||last.r,newL:!!step.l,newR:!!step.r};
      frames.push(last);
    });
  });
  frames.push({chapter:"safe",n:def.safe.length,t:"Tak różni się zakończenie.",compare:true});
  return frames;
}

/* W dziale o atakach trzeba powiedzieć, czy to przykład, czy problem z otwartego skanu. */
function storyOrigin(f){
  if(!current)return "";
  const text={
    found:"Twoja strona ma ten problem. To nie znaczy, że ktoś się włamał",
    earlier:`Znaleziono w skanie #${current.untested&&current.untested.scan_id}. Otwarty skan tego nie sprawdzał`,
    fixed:"Przykład. Ten problem jest oznaczony jako naprawiony",
    absent:"Przykład. Skan nie znalazł tego na Twojej stronie",
    unchecked:f.category==="mail"?"Przykład. Pod adresem lokalnym nie da się sprawdzić poczty":"Przykład. Szybki przegląd nie szuka tego ataku",
  }[attackState(f.category)];
  return `<span class="badge ${f.sample?"":f.tier}">${text}</span>`;
}
function threatVisual(f){
  const def=storyFor(f);
  return `<div class="story" id="threat-animation-slot" data-category="${esc(f.category||"other")}" data-rule="${esc(f.rule_id||"")}">
    <div class="story-intro">
      ${view==="learn"?storyOrigin(f):`<h2>${def.title}</h2>`}
      <p>${esc(def.lead)} <b>${esc(def.effect)}</b></p>
    </div>
    <div class="story-chapters" id="story-chapters"></div>
    <div class="story-main">
      <div class="story-text">
        <ol id="story-steps" aria-live="polite"></ol>
        <div class="story-nav" id="story-nav"></div>
      </div>
      <div class="picture" id="story-picture"></div>
    </div>
    <div class="story-foot">
      <span>To tylko pokaz. Program niczego nie wysyła do Twojej strony.</span>
      <details class="story-tech"><summary>Szczegóły techniczne</summary>${def.tech.map(t=>`<p>${t}</p>`).join("")}</details>
    </div>
    ${f.category==="injection"?sqlLabHtml(f):""}
  </div>`;
}
function startThreatVisual(f){
  const def=storyFor(f);
  story={def,frames:storyFrames(def),at:0,seen:0};
  storyPaint();
  if(f.category==="injection")sqlLabStart(f);
}
function storyGo(k){
  if(!story||k<0||k>=story.frames.length)return;
  story.at=k;story.seen=Math.max(story.seen,k);
  storyPaint();
}
const chapterStart=chapter=>story.frames.findIndex(x=>x.chapter===chapter);

function storyPaint(){
  const {frames,at,seen}=story, now=frames[at], next=frames[at+1];
  $("#story-chapters").innerHTML=CHAPTERS.map(([id,name])=>{
    const all=frames.filter(x=>x.chapter===id), first=chapterStart(id);
    return `<button type="button" class="${id} ${id===now.chapter?"now":""}" onclick="storyGo(${first})" ${id===now.chapter?'aria-current="step"':""}>
      <span>${name}</span><i>${all.map((_,k)=>`<b class="${first+k===at?"at":first+k<=seen?"seen":""}"></b>`).join("")}</i></button>`;
  }).join("");
  const first=chapterStart(now.chapter);
  $("#story-steps").innerHTML=frames.map((x,k)=>x.chapter!==now.chapter?"":`<li class="${k===at?"now":k<at?"past":"later"}"><button type="button" onclick="storyGo(${k})"><i>${k-first+1}</i><span>${x.t}</span></button></li>`).join("");
  $("#story-nav").innerHTML=`<button type="button" class="btn ghost" onclick="storyGo(${at-1})" ${at?"":"disabled"}>Wstecz</button>
    ${next?`<button type="button" class="btn" id="story-next" onclick="storyGo(${at+1})">${next.chapter===now.chapter?"Dalej":{attack:"Dalej: atak",safe:"Dalej: z ochroną"}[next.chapter]}</button>`
      :`<button type="button" class="btn" id="story-next" onclick="showFix()">Co z tym zrobić</button>`}`;
  const picture=$("#story-picture");
  picture.className=`picture ${now.compare?"compare":now.mid?"with-mid":""}`;
  picture.innerHTML=now.compare?compareHtml():frameHtml(now);
}

/* Odbiorca reaguje dopiero wtedy, gdy strzałka do niego dojdzie. */
function frameHtml({l,r,newL,newR,go,mid}){
  const [to,text,tone="",stop]=go||[], cls=(side,fresh)=>`side ${fresh?"fresh":""} ${to===side?"late":""}`;
  const hop=go?`<div class="hop ${to} ${tone} ${stop?"stop":""}"><span class="hop-text">${esc(text)}</span><span class="hop-line"><i>${stop?GUARD:""}</i></span></div>`:"";
  const person=mid?`<div class="mid-person ${mid[2]||""}">${AVATARS[mid[0]]}<b>${CAST[mid[0]][0]}</b><p>${esc(mid[1])}</p></div>`:"";
  return `<div class="${cls("l",newL)}">${l}</div><div class="between">${hop}${person}</div><div class="${cls("r",newR)}">${r}</div>`;
}
function compareHtml(){
  const [bad,good]=story.def.end, [question,answer]=story.def.ask;
  return `<div class="ending bad">${ICONS.alert}<b>Bez ochrony</b><p>${esc(bad)}</p></div>
    <div class="ending good">${ICONS.check}<b>Z ochroną</b><p>${esc(good)}</p></div>
    <div class="faq"><b>${esc(question)}</b><p>${esc(answer)}</p></div>`;
}

document.addEventListener("keydown",e=>{
  const step={ArrowRight:1,ArrowLeft:-1}[e.key];
  if(!step||!story||e.altKey||e.metaKey||e.ctrlKey||!$("#story-picture")||/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName))return;
  storyGo(story.at+step);
});
