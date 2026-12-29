const MODE_META={
  baseline:{
    label:"Szybki przegląd",time:"ok. 1 min",
    desc:"Otwiera publiczne podstrony i sprawdza ustawienia: szyfrowanie, ciasteczka, nagłówki. Niczego nie zmienia na stronie.",
    note:"",
  },
  focused:{
    label:"Dokładny przegląd",time:"15–45 min",
    desc:"Oprócz tego, co szybki, wpisuje przykładowe dane w formularze i wyszukiwarkę i sprawdza, jak strona reaguje.",
    note:"Ten skan może chwilowo spowolnić stronę.",
  },
  full:{
    label:"Pełny przegląd",time:"45–90 min",
    desc:"Próbuje wszystkich ataków, które zna skaner, na każdej znalezionej podstronie i w każdym formularzu.",
    note:"Ten skan mocno obciąża serwer i może zostawić wpisy w formularzach. Najlepiej uruchom go na kopii strony.",
  },
};
const modeLabel=m=>MODE_META[m]?MODE_META[m].label:"";

function plural(n,one,few,many){
  if(n===1)return one;
  const m10=n%10,m100=n%100;
  return m10>=2&&m10<=4&&(m100<12||m100>14)?few:many;
}
const countProblems=n=>`${n} ${plural(n,"problem","problemy","problemów")}`;
const countPages=n=>`${n} ${plural(n,"podstrona","podstrony","podstron")}`;
const stripParam=path=>(path||"/").replace(/\s*\[.*\]$/,"");
const isHome=path=>stripParam(path)==="/";
const formatPlace=path=>isHome(path)?"Strona główna":stripParam(path);
const placeHtml=path=>isHome(path)?"Strona główna":`<code>${esc(stripParam(path))}</code>`;
/* Kategoria „inne” ma zbyt ogólny tytuł, więc pokazujemy nazwę samego alertu. */
const threatTitle=f=>f.category==="other"&&f.name?f.name:f.title;
const COOKIE_RULES=new Set(["10010","10011","10054","90033"]);
const HEADER_CATEGORIES=new Set(["headers","clickjacking"]);
function paramInfo(f,param,method){
  let p=(param??f.param)||"";
  if(!p)return null;
  const m=(method||f.method||"GET").toUpperCase();
  const header=n=>({kind:"Nagłówek",label:`nagłówek „${n}”`,loc:`nagłówku „${n}”`});
  if(/^header\s+/i.test(p))return header(p.replace(/^header\s+/i,""));
  if(COOKIE_RULES.has(f.rule_id))return{kind:"Ciasteczko",label:`ciasteczko „${p}”`,loc:`ciasteczku „${p}”`};
  if(f.rule_id==="120000")return{kind:"Klucz w przeglądarce",label:`klucz „${p}” w sessionStorage`,loc:`kluczu „${p}”`};
  if(HEADER_CATEGORIES.has(f.category)||/^(x-|content-|cross-origin|strict-transport|permissions-|referrer-|cache-control$|server$)/i.test(p))return header(p);
  if(m==="POST")return{kind:"Pole formularza",label:`pole formularza „${p}”`,loc:`polu formularza „${p}”`};
  return{kind:"Parametr w adresie",label:`parametr „${p}”`,loc:`parametrze „${p}”`};
}

const isProven=f=>!!f.check&&f.check.result==="confirmed";
function confidence(f){
  const x=f.ml_explanation;
  if(isProven(f))return {label:"potwierdzone przez agenta",source:"Agent powtórzył atak i porównał odpowiedzi."};
  if(x&&x.used_model&&typeof x.confidence_pct==="number")return {
    label:`${Math.max(0,Math.min(100,x.confidence_pct))}% według modelu ML`,
    source:x.agrees_with_rules?"Reguły dają ten sam wynik.":"Same reguły dałyby inny wynik.",
  };
  return {label:f.confidence||"średnia",source:x?"Oceniły reguły, bo model nie zna tego typu problemu.":""};
}
