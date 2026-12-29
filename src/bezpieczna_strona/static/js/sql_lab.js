/* ---- Laboratorium SQL injection: własny tekst w wyszukiwarce i to, co z niego dostaje baza ---- */
const LAB_PRODUCTS=[["Buty do biegania","249 zł"],["Buty trekkingowe","329 zł"],["Kurtka przeciwdeszczowa","199 zł"],["Plecak 30 l","159 zł"],["Czapka zimowa","49 zł"]];
const LAB_HIDDEN=[["Bon rabatowy -100% (ukryty)","0 zł"],["Produkt testowy (ukryty)","1 zł"]];
const LAB_CUSTOMERS=[["anna.k@example.com","ul. Lipowa 4"],["marek.n@example.com","ul. Polna 11"],["ola.w@example.com","ul. Długa 2"],["piotr.z@example.com","ul. Leśna 7"]];
const LAB_UNION="' UNION SELECT email, adres FROM klienci--";
const LAB_TRUE="' OR 1=1--";
let lab=null;

function sqlLabHtml(f){
  const pi=paramInfo(f), base=`${simHost()}${stripParam(f.path)}?${(pi&&f.param)||"q"}=`;
  const preset=(label,k)=>`<button type="button" class="lab-preset" onclick="labPreset(${k})">${label}</button>`;
  return `<details class="lab" id="sql-lab"><summary>Dla ciekawych: wpisz własny tekst i zobacz, co dostaje baza danych</summary>
    <div class="lab-grid">
      <div class="lab-browser">
        <div class="lab-bar"><span class="lab-url" id="lab-url" data-base="${esc(base)}"></span></div>
        <div class="lab-search">
          <input class="lab-input" id="lab-input" spellcheck="false" autocomplete="off" aria-label="Wyszukiwarka sklepu" oninput="labType(this.value)" onkeydown="if(event.key==='Enter')labRun()">
          <button type="button" class="btn" id="lab-go" onclick="labRun()">${ICONS.search} Szukaj</button>
        </div>
        <div class="lab-presets">Wstaw: ${preset("zwykłe słowo",0)}${preset("test skanera",1)}${preset("wszystkie produkty",2)}${preset("dane klientów",3)}</div>
        <div class="lab-results" id="lab-results"></div>
      </div>
      <div class="lab-backend">
        <div class="lab-sql">
          <div class="lab-sql-top"><span>Co strona wysyła do bazy</span><span class="lab-legend"><span class="l-txt">szukany tekst</span><span class="l-cmd">polecenie oszusta</span></span></div>
          <pre class="lab-code" id="lab-sql"></pre>
        </div>
        <label class="lab-protect" id="lab-protect">
          <span class="switch"><input type="checkbox" id="lab-protect-input" onchange="labProtect(this.checked)"><span></span></span>
          <span><b>Ochrona w tym przykładzie</b><small id="lab-protect-note"></small></span>
        </label>
        <div class="lab-explain" id="lab-explain" aria-live="polite"></div>
      </div>
    </div></details>`;
}
function sqlLabStart(f){
  const place=(f.places&&f.places[0])||{}, probe=place.attack||f.attack||"'(";
  lab={presets:["buty",probe,LAB_TRUE,LAB_UNION],probe,sample:!!f.sample,evidence:place.evidence||f.evidence||"",input:"",protect:false,outcome:null,running:false};
  labPreset(0);
}
function labType(val){lab.input=val;lab.outcome=null;labPaint()}
function labPreset(k){$("#lab-input").value=lab.presets[k];labType(lab.presets[k])}
function labProtect(on){lab.protect=on;lab.outcome=null;labPaint()}
function labMatches(text){
  const q=text.trim().toLowerCase();
  return q?LAB_PRODUCTS.filter(([name])=>name.toLowerCase().includes(q)):[];
}
function labOutcome(input,protect){
  const s=input.toLowerCase(), quote=/['"]/.test(s);
  if(protect||!quote)return labMatches(input).length?"products":(quote?"blocked":"empty");
  if(/union\s+(all\s+)?select/.test(s))return "leak";
  if(/\bor\b\s*('?\w+'?)\s*=\s*\1/.test(s)||/\bor\s+true\b/.test(s))return "all";
  return "error";
}
function labSqlHtml(){
  const kw=w=>`<span class="kw">${w}</span>`, text=lab.input;
  const head=`${kw("SELECT")} nazwa, cena ${kw("FROM")} produkty\n${kw("WHERE")} nazwa ${kw("LIKE")} `;
  if(lab.protect)return `${head}<span class="par">?</span>\n<span class="cm">-- tekst wysłany osobno:</span> <span class="txt">"%${esc(text)}%"</span>`;
  const cut=text.search(/['"]/);
  const part=cut<0?`<span class="txt">${esc(text)}</span>`
    :`${cut>0?`<span class="txt">${esc(text.slice(0,cut))}</span>`:""}<span class="cmd">${esc(text.slice(cut))}</span>`;
  return `${head}'%${part}%'`;
}
function labResultsHtml(o){
  if(lab.running)return `<div class="lab-wait"><span class="spin"></span></div>`;
  if(!o)return `<div class="lab-wait">Tu pojawi się to, co strona pokaże po kliknięciu „Szukaj”.</div>`;
  const items=products=>products.map(([n,p])=>`<div class="lab-product${LAB_HIDDEN.some(h=>h[0]===n)?" hidden-item":""}"><b>${esc(n)}</b><span>${esc(p)}</span></div>`).join("");
  if(o==="products")return items(labMatches(lab.input));
  if(o==="all")return items([...LAB_PRODUCTS,...LAB_HIDDEN]);
  if(o==="error")return note("bad","Błąd serwera 500","Strona nie poradziła sobie z zapytaniem.");
  if(o==="leak")return table(["E-mail","Adres"],LAB_CUSTOMERS);
  return `<div class="lab-wait">Brak produktów dla „${esc(lab.input)}”.</div>`;
}
function labExplain(o){
  const found=lab.sample?"":` Tak skaner wykrył błąd na ${esc(simHost())}: wysłał <code>${esc(lab.probe)}</code> i dostał ${lab.evidence?`„${esc(lab.evidence)}”`:"błąd serwera"}.`;
  return {
    products:["ok","Strona wstawiła słowo do zapytania, a baza oddała pasujące produkty."],
    empty:["","Zwykłe zapytanie. Baza nie ma takich produktów."],
    error:["warn",`Apostrof zepsuł zapytanie. To znak, że tekst z wyszukiwarki trafia prosto do polecenia.${found}`],
    leak:["bad","Dopisane polecenie zadziałało i baza oddała dane klientów."],
    all:["bad","Warunek <code>1=1</code> jest zawsze prawdziwy, więc baza oddała wszystko, także ukryte produkty."],
    blocked:["safe","Baza dostała polecenie i tekst osobno. Szukała produktu o takiej nazwie i nic nie znalazła."],
  }[o];
}
function labPaint(){
  const o=lab.outcome, bad=!lab.protect&&/['"]/.test(lab.input), url=$("#lab-url"), box=$("#lab-explain");
  const [tone,text]=o?labExplain(o):["","Kliknij „Szukaj”, żeby wysłać zapytanie do bazy."];
  url.innerHTML=`${esc(url.dataset.base)}<b class="${bad?"bad":""}">${esc(encodeURIComponent(lab.input))}</b>`;
  $("#lab-sql").innerHTML=labSqlHtml();
  $("#lab-results").innerHTML=labResultsHtml(o);
  $("#lab-protect").classList.toggle("on",lab.protect);
  $("#lab-protect-note").textContent=lab.protect?"Tekst trafia do bazy osobno od polecenia.":"Tekst jest wklejany prosto do polecenia.";
  box.className=`lab-explain ${tone}`;
  box.innerHTML=text;
}
function labRun(){
  if(!lab||lab.running)return;
  const run=lab;
  lab.running=true;lab.outcome=null;
  labPaint();
  setTimeout(()=>{
    if(lab!==run||!$("#lab-sql"))return;
    lab.running=false;
    lab.outcome=labOutcome(lab.input,lab.protect);
    labPaint();
  },reducedMotion()?0:450);
}
