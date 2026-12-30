/* Ustawienia. Stan Dockera i modelu dochodzi w tle, żeby widok otwierał się od razu. */
const settingRow=(name,sub,control)=>`<div class="set-row"><div>${name}${sub?`<span class="set-row-sub">${sub}</span>`:""}</div><div class="set-ctl">${control}</div></div>`;
const stateHtml=(tone,text)=>`<span class="state ${tone}">${text}</span>`;
function statusRowsHtml(st){
  const wait=stateHtml("","Sprawdzam…");
  const ready=st&&st.docker_running&&st.zap_image_ready;
  return settingRow("Docker",st&&st.docker_path?esc(st.docker_path):"Program, w którym działa skaner",
      !st?wait:st.docker_found?stateHtml("ok","Zainstalowany"):stateHtml("bad","Nie znaleziono"))
    +settingRow("Silnik Dockera","Włącza się sam, gdy zaczynasz skan",
      !st?wait:st.docker_running?stateHtml("ok","Działa"):stateHtml("warn","Wyłączony"))
    +settingRow("Obraz skanera","Pobiera się sam przy pierwszym skanie, a potem co dwa tygodnie szuka nowszej wersji",
      !st?wait:st.zap_image_ready?stateHtml("ok","Pobrany"):stateHtml("warn","Niepobrany"))
    +(st&&st.docker_found&&!ready?settingRow("Przygotuj skaner teraz","Uruchamia Dockera i pobiera obraz, żeby pierwszy skan zaczął się szybciej",
      '<button type="button" class="btn ghost sm" id="btn-start-docker" onclick="startDockerNow()">Uruchom</button>'):"");
}
function dbRowsHtml(st){
  const has=!!(st&&st.scans_count>0);
  const sub=st?`${countScans(st.scans_count)} w pliku ${esc(baseName(st.db_path))}, ostrzeżeń: ${st.findings_count}`:"Sprawdzam…";
  return `<div class="box">${settingRow("Kopia historii",sub,has?'<a class="btn ghost sm" href="/api/scans/export" download="bezpieczna-strona-historia-skanow.json">Pobierz JSON</a>':"")}
      ${settingRow("Import skanu","Wczytuje raport PDF zapisany wcześniej w tym programie",'<button type="button" class="btn ghost sm" onclick="triggerPdfImport()">Importuj z PDF</button>')}</div>
    <h3>Przywracanie i usuwanie</h3>
    <div class="box danger">${settingRow("Ustawienia domyślne","Cofa wszystkie zmiany w ustawieniach. Historia skanów zostaje",'<button type="button" class="btn del sm" onclick="resetPrefs()">Przywróć</button>')}
      ${has?settingRow("Wyczyść historię","Usuwa wszystkie zapisane skany. Tego nie da się cofnąć",'<button type="button" class="btn del sm" onclick="clearAllHistory()">Wyczyść</button>'):""}</div>`;
}
async function fetchStatusAsync(force=false){
  if(statusLoading||(cachedStatus&&!force))return;
  statusLoading=true;
  clearTimeout(statusRetryTimer);statusRetryTimer=null;
  try{
    cachedStatus=await api("/api/status"+(force?"?fresh=1":""));
    updateStatusBar();
    const eng=$("#set-engine-rows");if(eng)eng.innerHTML=statusRowsHtml(cachedStatus);
    const dbBox=$("#set-db-rows");if(dbBox)dbBox.innerHTML=dbRowsHtml(cachedStatus);
    if(view==="settings"&&cachedStatus&&cachedStatus.docker_found&&!cachedStatus.docker_running){
      statusRetryTimer=setTimeout(()=>fetchStatusAsync(true),5000);
    }
  }catch(_){}
  finally{statusLoading=false}
}

const SETTINGS_TABS=[["look","Wygląd","contrast"],["scan","Skanowanie","search"],["notify","Powiadomienia","bell"],["engine","Skaner","shield"],["data","Dane","db"],["about","O programie","info"]];
let settingsTab="look";
function openSettingsTab(key){settingsTab=key;renderSettings(false)}
const settingsSwitch=(key,label,handler)=>`<label class="switch"><input type="checkbox" id="set-${key}" name="set-${key}" aria-label="${label}" ${prefs[key]?"checked":""} ${handler}><span></span></label>`;
function settingsSelect(id,key,options,number){
  return `<select class="set-select" id="${id}" name="${id}" onchange="setPref('${key}',${number?"Number(this.value)":"this.value"})">
    ${options.map(([value,name,note])=>`<option value="${value}" ${note?`data-note="${note}"`:""} ${prefs[key]===value?"selected":""}>${name}</option>`).join("")}</select>`;
}
/* Każdy dział zwraca opis i treść */
const SETTINGS_PAGES={
  look:()=>["Motyw działa tylko w tej przeglądarce.",'<div id="set-theme"></div>'],
  scan:()=>{
    const minutes=(...list)=>[[0,"Domyślny"],...list.map(n=>[n,fmtMinutes(n)])];
    return ["Od tych wartości zaczyna formularz nowego skanu.",`<div class="box">
      ${settingRow("Rodzaj skanu","",settingsSelect("set-mode","mode",MODES.map(k=>[k,MODE_META[k].label,modeTime(k)])))}
      ${settingRow("Treść wczytywana przez skrypty","Dla sklepów i aplikacji zrobionych np. w React lub Angular",settingsSwitch("ajax","Treść wczytywana przez skrypty",`onchange="togglePref('ajax',this.checked)"`))}
      ${settingRow("Limit szukania podstron","Domyślnie od 2 do 8 minut, zależnie od rodzaju skanu",settingsSelect("set-spider-min","spiderMin",minutes(1,3,5,8,15,30),true))}
      ${settingRow("Limit prób ataków",`Domyślnie ${fmtMinutes(MODE_META.focused.limit)} w dokładnym przeglądzie i ${fmtMinutes(MODE_META.full.limit)} w pełnym. Skan kończy się wcześniej, gdy sprawdzi wszystko`,settingsSelect("set-scan-min","scanMin",minutes(...ATTACK_LIMITS),true))}</div>`];
  },
  notify:()=>["Program może dać znać, że skan się skończył, gdy robisz coś innego.",`<div class="box">
      ${settingRow("Dźwięk","Krótki sygnał po zakończeniu skanu",`<button type="button" class="btn ghost sm" onclick="playDoneSound()">Odsłuchaj</button>${settingsSwitch("sound","Dźwięk",`onchange="togglePref('sound',this.checked)"`)}`)}
      ${settingRow("Powiadomienie na ekranie","Pokazuje się także wtedy, gdy panel jest schowany",`<button type="button" class="btn ghost sm" onclick="testDesktopNotification()">Wyślij próbne</button>${settingsSwitch("notify","Powiadomienie na ekranie",'onclick="toggleNotifyPref(this)"')}`)}</div>`],
  engine:()=>["Strony sprawdza OWASP ZAP uruchomiony w Dockerze na tym komputerze.",`<div class="box" id="set-engine-rows">${statusRowsHtml(cachedStatus)}</div>`],
  data:()=>["Wyniki skanów są zapisane tylko na tym komputerze.",`<div id="set-db-rows">${dbRowsHtml(cachedStatus)}</div>`],
  about:()=>["Projekt inżynierski, Cyberbezpieczeństwo, UKEN Kraków.",`<div class="box">${settingRow("Temat pracy",APP_FULL,"")}${settingRow("Autorzy","Rudolf Baranko, Dawid Hamryszczak, Konrad Klima","")}</div>`],
};
function renderSettings(forceStatus=false){
  const [text,html]=SETTINGS_PAGES[settingsTab](), name=SETTINGS_TABS.find(([key])=>key===settingsTab)[1];
  $("#view").innerHTML=`<div class="settings">
    <div class="set-tabs" role="tablist" aria-label="Działy ustawień">${SETTINGS_TABS.map(([key,tab,icon])=>`<button type="button" role="tab" class="${key===settingsTab?"on":""}" aria-selected="${key===settingsTab}" onclick="openSettingsTab('${key}')">${ICONS[icon]}${tab}</button>`).join("")}</div>
    <section class="set-page"><h2>${name}</h2><p>${text}</p>${html}</section>
  </div>`;
  $(".set-tabs .on").scrollIntoView({block:"nearest",inline:"center"});
  paintThemePicker();
  fetchStatusAsync(forceStatus);
}

const THEMES=[["light","Jasny"],["dark","Ciemny"],["system","Systemowy"]];
const SHOT_COLORS={
  light:{shell:"#eef0ef",side:"#e4e8e6",card:"#f8f9f8",line:"#cdd5d1",text:"#4d5954",dim:"#b9c3be",accent:"#1f7f3e"},
  dark:{shell:"#0d0f0e",side:"#070808",card:"#151918",line:"#2c322f",text:"#aeb9b3",dim:"#3d4541",accent:"#34a853"},
};
/* Miniatura pulpitu: menu, tarcza z poziomem ochrony i lista problemów */
function themeShot(name){
  const c=SHOT_COLORS[name], bar=(x,y,w,fill)=>`<rect x="${x}" y="${y}" width="${w}" height="4" rx="2" fill="${fill}"/>`;
  return `<path fill="${c.shell}" d="M0 0h240v132H0z"/><path fill="${c.side}" d="M0 0h58v132H0z"/><path d="M58.5 0v132M58 18.5h182" stroke="${c.line}"/>
    ${bar(10,8,30,c.text)}${[28,40,52,64].map((y,k)=>bar(12,y,[30,34,26,32][k],k?c.dim:c.text)).join("")}<rect x="6" y="25" width="2" height="10" rx="1" fill="${c.accent}"/>
    ${bar(68,7,46,c.text)}<path d="M76 27l8 3.500v5.500c0 5-3.500 8.500-8 10-4.500-1.500-8-5-8-10v-5.500z" fill="${c.accent}"/>
    ${bar(92,29,74,c.text)}${[92,113,134,155].map((x,k)=>bar(x,39,18,k<3?c.accent:c.dim)).join("")}
    <rect x="68.5" y="56.5" width="160" height="66" rx="4" fill="${c.card}" stroke="${c.line}"/><path d="M69 73.500h159M69 90.500h159M69 106.500h159" stroke="${c.line}"/>
    ${[63,80,97,113].map((y,k)=>`<circle cx="78" cy="${y+2}" r="3" fill="none" stroke="${k?c.dim:c.accent}" stroke-width="1.500"/>${bar(88,y,[86,64,98,72][k],k?c.dim:c.text)}`).join("")}`;
}
function paintThemePicker(){
  const box=$("#set-theme");
  if(!box)return;
  const shot=key=>`<svg viewBox="0 0 240 132" aria-hidden="true">${key==="system"?`${themeShot("light")}<clipPath id="shot-half"><path d="M240 0v132H96L144 0z"/></clipPath><g clip-path="url(#shot-half)">${themeShot("dark")}</g>`:themeShot(key)}</svg>`;
  box.innerHTML=`<div class="themes">${THEMES.map(([key,name])=>`<button type="button" class="theme ${prefs.theme===key?"on":""}" aria-pressed="${prefs.theme===key}" onclick="setTheme('${key}')">${shot(key)}<span><i class="radio"></i>${name}</span></button>`).join("")}</div>`;
}

function setPref(key,val){
  prefs[key]=val;persistPrefs();
  scanDraft[key]=val;
}
function requestNotificationPermissionSync(){
  if(!("Notification" in window))return Promise.resolve("unsupported");
  if(Notification.permission==="granted")return Promise.resolve("granted");
  if(Notification.permission==="denied")return Promise.resolve("denied");
  try{
    const maybe=Notification.requestPermission();
    if(maybe&&typeof maybe.then==="function"){
      return maybe.then(p=>p||Notification.permission,()=>Notification.permission);
    }
    return Promise.resolve(maybe||Notification.permission);
  }catch(_){
    return new Promise(resolve=>{
      try{Notification.requestPermission(p=>resolve(p||Notification.permission))}
      catch(__){resolve(Notification.permission)}
    });
  }
}
function testDesktopNotification(){
  const title=`${APP_SHORT}: próba`;
  const body="Tak będzie wyglądać powiadomienie po zakończeniu skanu.";
  if("Notification" in window&&Notification.permission==="granted"){
    try{new Notification(title,{body});setMsg("ok","Wysłano próbne powiadomienie.");return}catch(_){}
  }
  sendSystemNotificationFallback(title,body);
  setMsg("ok","Wysłano próbne powiadomienie.");
}
function toggleNotifyPref(inputEl){
  const checked=!!(inputEl&&inputEl.checked);
  if(!checked){
    prefs.notify=false;persistPrefs();renderSettings(false);
    return;
  }
  const permPromise=requestNotificationPermissionSync();
  permPromise.then(perm=>{
    prefs.notify=true;
    persistPrefs();
    renderSettings(false);
    if(perm!=="granted")setMsg("info","Przeglądarka blokuje powiadomienia, więc wyśle je system.");
  });
}
async function togglePref(key,checked){
  if(key==="notify"){toggleNotifyPref({checked});return}
  prefs[key]=!!checked;
  if(key==="ajax")scanDraft.ajax=!!checked;
  persistPrefs();
  if(key==="sound"&&checked)playDoneSound();
}
async function resetPrefs(){
  if(!await askConfirm({title:"Przywrócić ustawienia domyślne?",text:"Zmienią się opcje skanu, powiadomienia i motyw. Historia skanów zostanie.",ok:"Przywróć",danger:false}))return;
  prefs={...DEFAULT_PREFS};["mode","ajax","spiderMin","scanMin"].forEach(k=>{scanDraft[k]=prefs[k]});
  persistPrefs();applyAppearance();updateStatusBar();renderSettings(false);
  setMsg("ok","Przywrócono ustawienia domyślne.");
}
async function clearAllHistory(){
  if(!await askConfirm({title:"Wyczyścić historię?",text:"Usuniesz wszystkie zapisane skany. Tego nie da się cofnąć.",ok:"Wyczyść historię"}))return;
  try{
    const res=await api("/api/scans",{method:"DELETE"});
    current=null;historyList=[];cachedStatus=null;
    forgetFixed();
    setMsg("ok",`Usunięte skany: ${res.deleted_count}.`);
    renderSettings(true);updateChrome();
  }catch(err){setMsg("err",esc(err.message))}
}
async function startDockerNow(){
  const btn=$("#btn-start-docker");if(btn)btn.disabled=true;
  setMsg("info",'<span class="spin"></span><span>Uruchamiam Dockera i skaner…</span>');
  try{
    cachedStatus=await api("/api/docker/start",{method:"POST"});
    setMsg("ok","Skaner jest gotowy.");
    renderSettings(false);
  }catch(err){setMsg("err",esc(err.message));if(btn)btn.disabled=false}
}
