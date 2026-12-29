/* Podpis słupka: data, a gdy wszystkie skany są z jednego dnia, godzina. */
function barLabel(x,list){
  const day=t=>fmtShortDate(t);
  const sameDay=list.every(y=>day(y.created_at)===day(x.created_at));
  const d=new Date(x.created_at);
  if(sameDay&&!isNaN(d))return d.toLocaleTimeString("pl-PL",{hour:"2-digit",minute:"2-digit"});
  return day(x.created_at)||("#"+x.id);
}

function cleanHost(u){
  return String(u||"").replace(/^https?:\/\//i,"").replace(/\/+$/,"").replace(/^host\.docker\.internal/i,"localhost");
}
/* Skaner w kontenerze widzi localhost pod inną nazwą. Na ekranie i w kopiowanych tekstach ma być zwykły adres. */
const publicUri=f=>String(f.uri||f.path).replace(/host\.docker\.internal/i,"localhost");
const aboutDomain=f=>String(f.uri||"").startsWith("dns:");
const publicPlace=f=>aboutDomain(f)?`DNS domeny ${f.path}`:publicUri(f);
function fmtRelative(t){
  const d=new Date(t);
  if(isNaN(d))return t||"";
  const now=new Date();
  const sameDay=d.getFullYear()===now.getFullYear()&&d.getMonth()===now.getMonth()&&d.getDate()===now.getDate();
  const hm=d.toLocaleTimeString("pl-PL",{hour:"2-digit",minute:"2-digit"});
  if(sameDay)return `dziś ${hm}`;
  return d.toLocaleString("pl-PL",{day:"2-digit",month:"short",hour:"2-digit",minute:"2-digit"});
}
function fmtAgo(t){
  const d=new Date(t), minutes=Math.floor((Date.now()-d)/6e4), hm=d.toLocaleTimeString("pl-PL",{hour:"2-digit",minute:"2-digit"});
  const days=Math.round((new Date().setHours(0,0,0,0)-new Date(d).setHours(0,0,0,0))/864e5);
  if(isNaN(d)||minutes<0||days>1)return fmtRelative(t);
  if(days===1)return `wczoraj ${hm}`;
  return minutes<1?"przed chwilą":minutes<60?`${minutes} min temu`:`${Math.floor(minutes/60)} godz. temu`;
}
function fmtShortDate(t){
  const d=new Date(t);
  if(isNaN(d))return "";
  return d.toLocaleDateString("pl-PL",{day:"2-digit",month:"2-digit"});
}
const ICONS={
  calendar:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="5.500" width="16" height="14.500" rx="2"/><path d="M4 10.500h16M8.500 3v4M15.500 3v4"/></svg>',
  timer:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="13.500" r="7.500"/><path d="M12 9.500v4l2.500 1.500M9.500 2.800h5"/></svg>',
  more:'<svg viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="1.800"/><circle cx="12" cy="12" r="1.800"/><circle cx="19" cy="12" r="1.800"/></svg>',
  trash:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9.500 7V4.500h5V7M6.500 7l.8 12.500h9.400L17.500 7M10.500 11v5M13.500 11v5"/></svg>',
  bell:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M6 16.500V11a6 6 0 0 1 12 0v5.500l1.500 1.500h-15zM10 20.500h4"/></svg>',
  contrast:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.500"/><path d="M12 3.500v17a8.500 8.500 0 0 0 0-17z" fill="currentColor"/></svg>',
  back:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 18 9 12 15 6"/></svg>',
  next:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>',
  download:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
  upload:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>',
  search:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="16.5" y1="16.5" x2="21" y2="21"/></svg>',
  mail:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><polyline points="3 7 12 13 21 7"/></svg>',
  code:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/><line x1="14" y1="4" x2="10" y2="20"/></svg>',
  eye:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  db:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5"/><path d="M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3"/></svg>',
  lock:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  shield:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.8-3.1 8.5-7 10-3.9-1.5-7-5.2-7-10V6l7-3z"/><line x1="12" y1="9" x2="12" y2="13"/><circle cx="12" cy="16" r=".6" fill="currentColor"/></svg>',
  file:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><polyline points="14 3 14 8 19 8"/></svg>',
  clock:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/></svg>',
  user:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="19" y1="8" x2="19" y2="14"/><line x1="22" y1="11" x2="16" y2="11"/></svg>',
  link:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>',
  globe:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="3" y1="12" x2="21" y2="12"/><path d="M12 3a14 14 0 0 1 0 18 14 14 0 0 1 0-18z"/></svg>',
  check:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
  alert:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4 2.8 20h18.4z"/><path d="M12 10v4.5M12 17.3v.1"/></svg>',
  plus:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
  refresh:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>',
  copy:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  info:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="16" x2="12" y2="12"/><circle cx="12" cy="8.5" r=".6" fill="currentColor"/></svg>',
};

function categoryIcon(cat){
  const map={injection:"db",xss:"code",files:"file",redirect:"link",clickjacking:"shield",cookies:"lock",cross_site:"user",mail:"mail",outdated:"clock",headers:"shield",info_leak:"eye",third_party:"code",transport:"globe",other:"shield"};
  return ICONS[map[cat]||"shield"];
}
function categoryPlainType(cat){
  const map={
    injection:"Włamanie do bazy danych",xss:"Złośliwy kod na stronie",files:"Dostęp do prywatnych plików",
    redirect:"Fałszywe przekierowanie",clickjacking:"Ukryte przyciski na stronie",cookies:"Słaba ochrona logowania",
    cross_site:"Podszycie pod użytkownika",outdated:"Przestarzałe oprogramowanie",headers:"Brak zasad dla przeglądarki",
    info_leak:"Ujawnione informacje",third_party:"Dodatki z innych firm",transport:"Brak pełnego szyfrowania",mail:"Fałszywe e-maile od firmy",
    other:"Błąd w ustawieniach strony"
  };
  return map[cat]||"Problem z konfiguracją";
}
function categoryImpacts(cat){
  const map={
    injection:[["db","Wyciek bazy klientów"],["user","Przejęcie kont"],["lock","Usunięcie lub zmiana danych"]],
    xss:[["lock","Kradzież logowania"],["user","Przejęcie konta odwiedzającego"],["code","Podmiana treści na stronie"]],
    files:[["file","Odczyt prywatnych plików"],["lock","Wyciek haseł i kluczy"],["eye","Podgląd kodu strony"]],
    redirect:[["link","Przekierowanie na fałszywą stronę"],["lock","Wyłudzenie haseł"],["user","Przejęcie kont klientów"]],
    clickjacking:[["shield","Nieświadome kliknięcia"],["user","Niechciane akcje na koncie"],["lock","Wyłudzenie zgód"]],
    cookies:[["lock","Kradzież sesji"],["user","Przejęcie konta"],["clock","Dostęp bez logowania"]],
    cross_site:[["user","Działania w imieniu klienta"],["lock","Zmiana danych na koncie"],["mail","Wyciek prywatnych danych"]],
    outdated:[["shield","Włamanie przez znaną lukę"],["user","Przejęcie kontroli nad stroną"],["file","Wyciek danych z serwera"]],
    headers:[["code","Łatwiejsze wstrzyknięcie kodu"],["shield","Przejęcie kliknięć"],["lock","Słabsza ochrona odwiedzających"]],
    info_leak:[["eye","Podpowiedź dla atakującego"],["shield","Ułatwienie dalszych ataków"],["file","Ujawnienie ustawień"]],
    third_party:[["code","Podmiana skryptu przez obcą stronę"],["lock","Kradzież danych z formularzy"],["user","Utrata kontroli nad treścią"]],
    transport:[["globe","Podsłuch danych w Wi‑Fi"],["lock","Kradzież haseł w sieci"],["shield","Podmiana zawartości strony"]],
    mail:[["mail","Fałszywe faktury do klientów"],["lock","Wyłudzenie haseł od pracowników"],["alert","Własne e-maile trafiają do spamu"]],
    other:[["shield","Słabsza ochrona strony"],["eye","Łatwiejsze przygotowanie ataku"]],
  };
  return map[cat]||map.other;
}
function categoryPlainSteps(cat,fallback){
  const map={
    injection:[
      "Używaj zapytań parametryzowanych (prepared statements). Wtedy baza nie potraktuje wpisu z formularza jak polecenia.",
      "Dodaj sprawdzanie danych wpisywanych w formularzach.",
      "Ogranicz konto bazy danych do tabel, których strona potrzebuje."
    ],
    xss:[
      "Koduj treści wpisywane przez użytkowników przed wyświetleniem, żeby przeglądarka traktowała je jak zwykły tekst.",
      "Włącz nagłówek Content-Security-Policy (CSP), który blokuje uruchamianie nieznanych skryptów.",
      "Po poprawce uruchom skan ponownie i sprawdź, czy problem zniknął."
    ],
    files:[
      "Usuń z publicznego katalogu strony kopie zapasowe, stare pliki i pliki konfiguracyjne.",
      "Wyłącz w ustawieniach serwera listowanie katalogów, czyli podgląd plików w folderze.",
      "Zablokuj dostęp z internetu do plików, które mają być widoczne tylko dla administratora."
    ],
    redirect:[
      "Nie bierz adresu przekierowania wprost z linku, który kliknął użytkownik.",
      "Pozwól przekierowywać tylko w obrębie własnej domeny."
    ],
    clickjacking:["Włącz w ustawieniach serwera ochronę przed osadzaniem strony w obcych ramkach (nagłówki X-Frame-Options lub CSP frame-ancestors)."],
    cookies:[
      "Ustaw w ciasteczkach flagi HttpOnly, Secure i SameSite.",
      "Sprawdź, czy numer sesji nie pojawia się w adresie URL."
    ],
    cross_site:[
      "Dodaj jednorazowe kody ochronne (tokeny CSRF) do wszystkich formularzy, które zmieniają dane lub wysyłają zamówienia.",
      "Ogranicz CORS do adresów, którym ufasz."
    ],
    outdated:[
      "Zaktualizuj oprogramowanie serwera, CMS lub używane wtyczki do najnowszej, wspieranej wersji.",
      "Usuń nieużywane wtyczki i motywy, które nie dostają już poprawek bezpieczeństwa.",
      "Ustaw sobie przypomnienie, żeby raz w miesiącu sprawdzać aktualizacje."
    ],
    headers:[
      "Dodaj w ustawieniach serwera brakujące nagłówki bezpieczeństwa (CSP, X-Content-Type-Options, Permissions-Policy).",
      "Zwykle to kilka linijek, a kod strony zostaje bez zmian."
    ],
    info_leak:[
      "Ukryj w ustawieniach serwera dokładne numery wersji używanego oprogramowania (np. PHP, Apache, Nginx).",
      "Wyłącz pokazywanie szczegółowych komunikatów błędów dla zwykłych odwiedzających stronę."
    ],
    third_party:[
      "Sprawdź, które zewnętrzne skrypty (czcionki, widżety, biblioteki) są potrzebne, a resztę usuń.",
      "Do pozostałych dodaj sumy kontrolne (atrybut integrity) albo wgraj je na własny serwer."
    ],
    transport:[
      "Włącz HTTPS na całej stronie i ustaw przekierowanie z http:// na https://.",
      "Dodaj nagłówek HSTS. Dzięki niemu przeglądarka zawsze łączy się ze stroną po HTTPS."
    ],
    mail:[
      "Spisz wszystko, co wysyła e-maile z Twojej domeny: pocztę, sklep, newsletter, faktury.",
      "Dodaj rekord SPF z tymi usługami i rekord DMARC. Poproś też dostawcę poczty o włączenie podpisu DKIM.",
      "Zmiana w DNS bywa widoczna dopiero po kilku godzinach. Potem sprawdź ten problem ponownie."
    ],
  };
  if(map[cat])return map[cat];
  return fallback?[fallback]:["Znajdź w ustawieniach serwera to, co opisuje problem, i zmień na bezpieczną wartość.","Po zmianie uruchom skan ponownie i sprawdź, czy problem zniknął."];
}
