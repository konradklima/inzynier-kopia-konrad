/* Poziom ochrony strony: decyduje najpilniejszy nienaprawiony problem, jak najsłabsze ogniwo */
const TIERS=["high","medium","low"];
const TIER_WORDS={high:["pilny","pilne","pilnych"],medium:["ważny","ważne","ważnych"],low:["mniej ważny","mniej ważne","mniej ważnych"]};
const tierText=(tier,n)=>`${n} ${plural(n,...TIER_WORDS[tier])}`;
const countTiers=list=>Object.fromEntries(TIERS.map(t=>[t,list.filter(f=>f.tier===t).length]));
const openProblems=()=>current.real.map((f,idx)=>({f,idx})).filter(({f})=>!isFixed(current.id,f));
const worstTier=c=>TIERS.find(t=>c[t])||"ok";
const LEVELS=[["high","słaba"],["medium","średnia"],["low","dobra"],["ok","bardzo dobra"]];
const levelName=tier=>LEVELS.find(([t])=>t===tier)[1];
function protectionFor(left,all=left){
  const tier=worstTier(left), step=LEVELS.findIndex(([t])=>t===tier)+1;
  return {
    tier,step,name:levelName(tier),
    next:tier==="ok"?"":levelName(worstTier({...left,[tier]:0})),
    toNext:tier==="ok"?0:1-left[tier]/all[tier],
  };
}
/* Szybki skan nie wysyła ataków, więc problemy znalezione wcześniej atakami nadal obniżają ochronę. */
const untestedLeft=scan=>scan.untested?scan.untested.problems.filter(f=>!isFixed(scan.untested.scan_id,f)):[];
function protectionWithUntested(scan,left,all){
  const extra=countTiers(untestedLeft(scan)), add=c=>Object.fromEntries(TIERS.map(t=>[t,c[t]+extra[t]]));
  return protectionFor(add(left),add(all));
}
const scanProtection=scan=>protectionWithUntested(scan,countTiers(scan.real.filter(f=>!isFixed(scan.id,f))),countTiers(scan.real));
/* To samo dla skanu z listy, na której są tylko liczby problemów. */
const siteProtection=s=>protectionWithUntested(s,tiersLeft(s),s.tiers);
const todoCount=s=>Object.values(tiersLeft(s)).reduce((a,b)=>a+b,0)+untestedLeft(s).length;
function shieldHtml(p,cls=""){
  const outline="M50 3 93 18v40c0 29-18 50-43 60C25 108 7 87 7 58V18z";
  return `<svg class="shield ${p.tier} ${cls}" viewBox="0 0 100 121" aria-hidden="true" style="--empty:${(100-(p.step+p.toNext)*25).toFixed(1)}%">
    <path class="shield-back" d="${outline}"/><path class="shield-fill" d="${outline}"/>
    <path class="shield-lines" d="M7 32.500h86M7 61h86M19 90h62"/><path class="shield-edge" d="${outline}"/>
    ${p.tier==="ok"?'<path class="shield-check" d="M31 60l13 13 26-28"/>':""}</svg>`;
}
function levelMeterHtml(p){
  return `<div class="levels" role="img" aria-label="Poziom ochrony: ${p.name}, ${p.step} z 4">${LEVELS.map(([,name],k)=>
    `<span class="${k+1===p.step?"now":""}"><i style="--fill:${k<p.step?1:k===p.step?p.toNext:0}"></i>${name}</span>`).join("")}</div>`;
}
/* Lista skanów zna tylko liczby, więc naprawione odejmujemy według wagi zapisanej przy odhaczeniu. */
function tiersLeft(s){
  const left={...s.tiers}, prefix=s.id+":";
  Object.entries(fixedMap).forEach(([k,tier])=>{if(k.startsWith(prefix)&&left[tier]>0)left[tier]--});
  return left;
}
function sevBar(counts,rest=0){
  return `<span class="sev-bar">${[...TIERS.map(t=>[t,counts[t]]),["rest",rest]].filter(([,n])=>n>0).map(([t,n])=>`<i class="sev ${t}" style="flex:${n}"></i>`).join("")||'<i class="sev ok" style="flex:1"></i>'}</span>`;
}
