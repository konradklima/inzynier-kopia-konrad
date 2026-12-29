/* ---- Historie: co dokładnie się dzieje w każdym ataku ----
   Klatka: t - zdanie, l i r - lewa i prawa postać (bez podania zostaje poprzednia),
   go - co i w którą stronę leci: [strona, opis, ton, "stop" gdy nie dociera], mid - kto stoi pośrodku: [postać, co mówi, ton].
   ask - częste pytanie: [pytanie, odpowiedź]. preview - obrazek na liście, gdy pierwsza klatka ataku myli. tech - część dla informatyka. */
const code=text=>`<code>${esc(text)}</code>`;
const shopDomain=()=>{const host=simHost().replace(/^www\./,"");return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(host)?host:"twoj-sklep.example"};
const evidenceOf=(f,max=120)=>(f.evidence||"").trim().slice(0,max);
const SECRET=/passw|pwd|has[lł]o|secret|api[_-]?key/i;
const SECRET_VALUE=/((?:passw\w*|pwd|has[lł]o|secret\w*|api[_-]?key)["']?\s*(?:=>|[=:,])\s*["']?)[^"'\s;)]+/gi;
const STORIES={
  mail(f){
    const domain=aboutDomain(f)?f.path:shopDomain(), from=`biuro@${domain}`;
    const gap={"INZ-028":"DMARC tej domeny prosi tylko o raport","INZ-030":"SPF tej domeny wpuszcza każdy serwer","INZ-031":"SPF tej domeny jest zapisany z błędem"}[f.rule_id]||"Domena nie ma kompletu rekordów SPF i DMARC";
    const compose=(account,text,cls)=>screen("nowa wiadomość",`${field("Od",esc(from),cls)}${field("Do","anna@example.com")}<p>${text}</p>${list([["file",`Konto do wpłaty: ${account}`,cls]])}`);
    const inbox=(html,opt)=>screen("poczta Anny",html,opt);
    const invoice=(account,extra="",tone="")=>inbox(letter(from,"Faktura 12/2026",`<p>Do zapłaty: 1 480 zł<br>${account}</p>`,tone)+extra,{tone});
    const empty=inbox('<p class="s-empty">Brak nowych wiadomości</p>');
    return {
      title:"Jak ktoś wysyła fakturę jako Twoja firma",
      lead:"Oszust wysyła e-mail, który wygląda, jakby przyszedł z Twojej firmy.",
      effect:"Klient płaci na konto oszusta i jest przekonany, że zapłacił Tobie.",
      normal:[
        {t:"Wysyłasz Annie fakturę.",l:firm(compose("Twoja firma","Dzień dobry, przesyłam fakturę.")),r:anna(empty)},
        {t:"Anna widzi Twój adres i płaci na Twoje konto.",go:["r","faktura","ok"],r:anna(invoice("Konto: Twoja firma",note("safe","Zapłacono 1 480 zł","Pieniądze dostała Twoja firma.")))},
      ],
      attack:[
        {t:"Oszust pisze podobną wiadomość. W polu „Od” wpisuje Twój adres, bo można tam wpisać cokolwiek.",l:evil(compose("oszusta","Dzień dobry, zmieniliśmy numer konta.","hot")),r:anna(empty)},
        {t:"Poczta Anny sprawdza, kto może wysyłać z Twojego adresu. Twoja firma nigdzie tego nie podała, więc poczta przepuszcza wiadomość.",go:["r","fałszywa faktura","bad"],mid:["box","Nie wiem, czy to prawdziwy nadawca. Przepuszczam.","bad"]},
        {t:"Anna widzi znajomy adres i płaci. Pieniądze trafiają do oszusta.",r:anna(invoice("Konto: oszust",note("bad","Zapłacono 1 480 zł","Pieniądze dostał oszust."),"bad"))},
      ],
      safe:[
        {t:"Tym razem Twoja firma podała publicznie, z jakich miejsc naprawdę wysyła pocztę. Oszust próbuje tak samo jak wcześniej.",l:evil(compose("oszusta","Dzień dobry, zmieniliśmy numer konta.","hot")),r:anna(empty)},
        {t:"Poczta Anny sprawdza tę listę, nie znajduje na niej oszusta i odrzuca wiadomość.",go:["r","fałszywa faktura","safe","stop"],mid:["box","Tego nadawcy nie ma na liście. Odrzucam.","safe"]},
      ],
      end:["Anna płaci 1 480 zł oszustowi.","Fałszywa faktura nie dociera do Anny."],
      ask:["Czy oszust musiał włamać się do Twojej poczty?","Nie. Wystarczyło wpisać Twój adres w polu „Od”. Dlatego zmiana hasła do poczty tu nie pomoże."],
      tech:[`${esc(gap)}. Potrzebne są rekordy SPF i DMARC w DNS domeny ${code(domain)} oraz podpis DKIM u dostawcy poczty.`,"Część skrzynek odrzuca takie wiadomości także bez DMARC, ale bez tych rekordów nie ma na to gwarancji."],
    };
  },

  transport(f){
    const url=simHost()+simPath(f), login=net=>anna(screen(url,`<h4>Zaloguj się</h4>${field("E-mail","anna@example.com")}${field("Hasło","kotek12")}${click("Zaloguj")}`,{net}));
    const inside=net=>anna(account(url,{net,tone:"safe"}));
    return {
      title:"Jak ktoś podgląda hasło w kawiarni",
      lead:"Anna loguje się przez Wi-Fi w kawiarni, a strona wysyła hasło bez szyfrowania, czyli jako zwykły tekst.",
      effect:"Każdy w tej samej sieci może odczytać hasło Anny i wejść na jej konto.",
      normal:[
        {t:"Anna loguje się w domu. Wpisuje hasło i klika „Zaloguj”.",l:login("open"),r:site(says("Czekam, aż ktoś się zaloguje."))},
        {t:"Hasło dochodzi do strony, a strona wpuszcza Annę.",go:["r","hasło: kotek12"],l:inside("open"),r:site(says("Hasło się zgadza. Wpuszczam.","ok"))},
      ],
      attack:[
        {t:"Teraz Anna siedzi w kawiarni. Oszust jest w tej samej sieci Wi-Fi.",l:login("open"),r:site(says("Czekam, aż ktoś się zaloguje.")),mid:["evil","Czytam wszystko, co idzie przez tę sieć."]},
        {t:"Hasło idzie przez sieć jako zwykły tekst. Oszust czyta je tak samo łatwo jak Twoja strona.",go:["r","hasło: kotek12","bad"],mid:["evil","Widzę: kotek12","bad"],r:site(says("Hasło się zgadza. Wpuszczam."))},
        {t:"Później oszust sam loguje się hasłem Anny. Strona nie widzi różnicy.",go:["r","hasło: kotek12","bad"],l:evil(account(url,{net:"open",tone:"bad"})),r:site(says("Hasło się zgadza. Wpuszczam.","bad"))},
      ],
      safe:[
        {t:"Ta sama kawiarnia, ale strona szyfruje połączenie. Przy adresie jest kłódka.",l:login("lock"),r:site(says("Czekam, aż ktoś się zaloguje.")),mid:["evil","Czytam wszystko, co idzie przez tę sieć."]},
        {t:"Oszust nadal podsłuchuje, ale widzi tylko przypadkowe znaki.",go:["r","x9#fT2!qL0z","safe"],mid:["evil","Nic z tego nie rozumiem.","safe"],l:inside("lock"),r:site(says("Tylko ja umiem to odczytać. Hasło się zgadza.","ok"))},
      ],
      end:["Oszust zna hasło Anny i wchodzi na jej konto.","Oszust widzi przypadkowe znaki i nic z nimi nie zrobi."],
      ask:["Czy dłuższe hasło ochroniłoby Annę?","Nie. Bez szyfrowania widać każde hasło, także bardzo długie."],
      tech:["Strona działa po HTTP albo pozwala wrócić z HTTPS na HTTP. Potrzebny jest certyfikat, przekierowanie z http:// na https:// i nagłówek Strict-Transport-Security (HSTS)."],
    };
  },

  redirect(f){
    const p=simPath(f), param=(f.param||"").replace(/^header\s+/i,"")||"url", fake="twoj-sklep-logowanie.example", url=simHost()+p;
    const link=(to,bad)=>`<div class="s-link"><span class="mine">${esc(url)}?${esc(param)}=</span><span class="${bad?"theirs":"mine"}">${esc(to)}</span></div>`;
    const mail=(who,subject,to,bad)=>anna(screen("poczta Anny",letter(who,subject,`${link(to,bad)}<p class="s-legend"><i class="mine"></i>Twój adres${bad?'<i class="theirs"></i>adres oszusta':""}</p>`)));
    const fakeLogin=value=>anna(screen(fake,`<h4>Zaloguj się</h4>${field("E-mail","anna@example.com")}${field("Hasło",value)}${value?click("Zaloguj"):button("Zaloguj")}`,{foreign:true,tone:"bad"}));
    return {
      title:"Jak link do Twojej strony prowadzi na fałszywą",
      preview:["anna","evil","r","hasło: kotek12"],
      lead:"Oszust wysyła link, który zaczyna się od Twojego adresu, a kończy na jego stronie.",
      effect:"Klient ufa linkowi, bo zna Twój adres, i podaje hasło oszustowi.",
      normal:[
        {t:"Anna dostaje od Ciebie link do promocji i klika go.",l:mail(`newsletter@${shopDomain()}`,"Nowa promocja","/promocje"),r:site(says("Czekam, aż ktoś otworzy stronę."))},
        {t:"Strona sama przenosi ją do promocji.",go:["l","przejdź do promocji","ok"],l:anna(screen(simHost()+"/promocje",`<h4>Promocje</h4>${list([["file","Buty trekkingowe -30%"],["file","Plecak 30 l -20%"]])}`,{tone:"safe"})),r:site(says("To moja podstrona. Przenoszę.","ok"))},
      ],
      attack:[
        {t:"Oszust wysyła Annie wiadomość z linkiem. Początek linku to naprawdę Twój adres.",l:mail("pomoc@powiadomienia.example","Potwierdź swoje konto",fake,true),r:site(says("Czekam, aż ktoś otworzy stronę."))},
        {t:"Anna klika. Najpierw trafia do Ciebie, a Twoja strona przenosi ją tam, gdzie każe końcówka linku.",go:["r","kliknięty link"],r:site(says("Nie sprawdzam, dokąd prowadzi link. Przenoszę.","bad"))},
        {t:"Otwiera się strona oszusta. Wygląda jak Twoja, inny jest tylko adres u góry.",go:["l","przejdź na obcą stronę","bad"],l:fakeLogin("")},
        {t:"Anna loguje się jak zwykle. Hasło dostaje oszust.",go:["r","hasło: kotek12","bad"],l:fakeLogin("kotek12"),r:evil(says("Mam hasło Anny.","bad"))},
      ],
      safe:[
        {t:"Ten sam link, ale strona sprawdza, dokąd prowadzi końcówka.",go:["r","kliknięty link"],l:mail("pomoc@powiadomienia.example","Potwierdź swoje konto",fake,true),r:site(says("To nie jest mój adres. Nie przenoszę.","ok"))},
        {t:"Anna zostaje na Twojej stronie i dowiaduje się, że link był podejrzany.",l:anna(screen(url,note("plain","Uwaga na ten link","Prowadził na obcą stronę, więc zostajesz w sklepie."),{tone:"safe"}))},
      ],
      end:["Anna wpisuje hasło na stronie oszusta.","Anna zostaje na Twojej stronie."],
      ask:["Czy Anna mogła zauważyć oszustwo?","Tak. Zmienił się adres u góry przeglądarki. Link zaczynał się jednak od Twojego adresu, więc nie miała powodu go sprawdzać."],
      tech:[`Parametr ${code(param)} przyjmuje dowolny adres (open redirect). Przekierowuj tylko w obrębie własnej domeny albo pod adresy z listy.`],
    };
  },

  clickjacking(f){
    const url=simHost()+(f.sample?simPath(f):"/"), prize="wygraj-telefon.example";
    const voucher=who=>`<b>Bon podarunkowy 200 zł</b><small>Dla: ${who}</small>`;
    const hidden=`<div class="trap-over"><small>Twoja strona</small>${voucher("oszust")}${button("Przekaż bon","hot")}</div>`;
    const slider='<label class="trap-range"><span>Pokaż to, co jest ukryte</span><input type="range" min="0" max="100" value="100" oninput="document.getElementById(\'sim-trap\').style.setProperty(\'--reveal\',this.value/100)"></label>';
    const trap=({layer=false,clicked=false,marked=false}={})=>anna(screen(prize,`<div class="trap" id="sim-trap" style="--reveal:${layer?1:0}">
      <div class="trap-under"><small>Gratulacje, wygrywasz!</small><b>Nowy telefon</b>${clicked?click("Odbierz nagrodę",marked?"prize marked":"prize"):button("Odbierz nagrodę","prize")}${marked?"<small>Na wierzchu leży niewidoczny „Przekaż bon”</small>":""}</div>${layer?hidden:""}</div>${layer?slider:""}`,{foreign:true}));
    return {
      title:"Jak ktoś klika przycisk, którego nie widzi",
      preview:["anna","evil","r","bon za 200 zł"],
      lead:"Oszust przykrywa swoją stronę niewidocznym przyciskiem z Twojego sklepu.",
      effect:"Klient myśli, że odbiera nagrodę, a oddaje oszustowi swój bon.",
      normal:[
        {t:"Anna przekazuje koleżance bon podarunkowy. Na Twojej stronie widzi, co klika.",go:["r","bon dla koleżanki","ok"],l:anna(screen(url,`${voucher("Ola")}${click("Przekaż bon")}`,{tone:"safe"})),r:site(says("Anna kliknęła „Przekaż bon”. Przekazuję.","ok"))},
      ],
      attack:[
        {t:"Anna trafia na stronę oszusta z nagrodą. W tym czasie jest zalogowana w Twoim sklepie.",l:trap(),r:site(says("Pamiętam, że Anna jest zalogowana."))},
        {t:"Na nagrodzie leży niewidoczny przycisk „Przekaż bon” z Twojego sklepu, jak przezroczysta szyba. Przesuwaj suwak, żeby go pokazać i ukryć.",l:trap({layer:true})},
        {t:"Anna klika nagrodę, ale kliknięcie dostaje niewidoczny przycisk, bo leży na wierzchu.",go:["r","bon dla oszusta","bad"],l:trap({clicked:true,marked:true}),r:site(says("Anna kliknęła „Przekaż bon”. Przekazuję.","bad"))},
      ],
      safe:[
        {t:"Twoja strona nie pozwala wyświetlać się na cudzych stronach, więc na nagrodzie nic nie leży. Bon zostaje u Anny.",go:["r","kliknięcie","safe","stop"],l:trap({clicked:true}),r:site(says("Nie pokazuję się na cudzych stronach.","ok"))},
      ],
      end:["Anna traci bon, a Ty masz reklamację.","Kliknięcie nie trafia do Twojego sklepu."],
      ask:["Czy oszust musiał włamać się na Twoją stronę?","Nie. Wyświetlił ją u siebie, tak jak można wyświetlić u siebie mapę albo film."],
      tech:[`Potrzebny jest nagłówek ${code("Content-Security-Policy: frame-ancestors 'self'")} albo starszy ${code("X-Frame-Options: SAMEORIGIN")}.`],
    };
  },

  files(f){
    const path=simPath(f), listing=/parent directory|index of/i.test(f.evidence||""), file=path==="/"?"/kopia/zamowienia.csv":path, proof=evidenceOf(f,190), host=simHost(), secret=SECRET.test(proof);
    const orders=table(["Klient","Adres","Kwota"],[["Anna K.","ul. Lipowa 4","249 zł"],["Marek N.","ul. Polna 11","329 zł"],["Ola W.","ul. Długa 2","159 zł"]]);
    const content=listing?`<h4>Pliki w tym folderze</h4>${list([["file","cennik.pdf"],["file","lista-klientow.xlsx","hot"],["file","kopia-hasel.txt","hot"]])}<small>Nazwy plików są przykładowe.</small>`
      :proof?`<pre class="s-pre">${esc(proof.replace(SECRET_VALUE,"$1********"))}</pre><p class="s-means">Po polsku: ${secret?"to ustawienia strony, jest w nich hasło.":"to treść pliku z serwera."}</p><small>Ten fragment odczytał skaner.${secret?" Hasło zasłonięto.":""}</small>`:`${orders}<small>Dane są przykładowe.</small>`;
    const ask=body=>evil(screen(host+file,body)), what=listing?"lista plików":"plik";
    return {
      title:"Jak ktoś dostaje się do plików, które miały być ukryte",
      lead:f.sample?"Na stronie leży plik, który miał być tylko dla właściciela, na przykład kopia listy zamówień.":listing?`Pod adresem ${file} Twoja strona pokazuje listę plików, które leżą na serwerze.`:`Pod adresem ${file} leży plik, który miał być tylko dla właściciela strony.`,
      effect:f.sample?"Każdy, kto wpisze adres tego pliku, pobiera dane klientów.":listing?"Każdy, kto wpisze ten adres, widzi nazwy plików i może je otwierać.":secret?"Każdy, kto wpisze adres tego pliku, pozna hasło z ustawień strony.":"Każdy, kto wpisze adres tego pliku, może go przeczytać.",
      normal:[
        {t:"Anna otwiera stronę główną. Strona wysyła to, co jest dla wszystkich.",go:["l","strona główna","ok"],l:anna(screen(host+"/",`<h4>Witamy w sklepie</h4>${list([["file","Nowości"],["file","Promocje"]])}`,{tone:"safe"})),r:site(says("To jest dla wszystkich. Wysyłam.","ok"))},
      ],
      attack:[
        {t:"Oszust nie klika w menu. Wpisuje u góry przeglądarki adres pliku, bo wiele stron używa tych samych nazw.",go:["r","pokaż ten plik"],l:ask(field("Wpisany adres",code(file))),r:site(says("Ktoś prosi o plik."))},
        {t:`Strona nie pyta o hasło i ${listing?"pokazuje listę plików":"wysyła plik"}.`,go:["l",what,"bad"],l:evil(screen(host+file,content,{tone:"bad"})),r:site(says("Nikt tego nie zabronił. Wysyłam.","bad"))},
      ],
      safe:[
        {t:"Oszust wpisuje ten sam adres, ale dostęp jest zamknięty.",go:["l","odmowa","safe"],l:evil(screen(host+file,note("plain","Brak dostępu"))),r:site(says("To nie jest dla wszystkich. Odmawiam.","ok"))},
      ],
      end:[listing?"Oszust widzi, jakie pliki leżą na stronie.":f.sample?"Oszust ma nazwiska i adresy klientów.":secret?"Oszust zna hasło z ustawień Twojej strony.":"Oszust czyta zawartość pliku.","Oszust widzi komunikat „Brak dostępu”."],
      ask:["Czy wystarczy nikomu nie podawać adresu pliku?","Nie. Istnieją programy, które po kolei sprawdzają tysiące typowych nazw, na przykład „kopia” albo „backup”."],
      tech:[`Adres ${code(file)} nie powinien być publiczny. Usuń plik z katalogu strony albo zablokuj go w ustawieniach serwera (odpowiedź 403 lub 404)${listing?" i wyłącz listowanie katalogów":""}.`],
    };
  },

  xss(f){
    const url=simHost()+simPath(f), text="Buty są bardzo wygodne", command="<script>wyslijPrzepustke()<\/script>";
    const opinions=(...more)=>`<h4>Opinie o butach</h4>${post("Ola","Szybka dostawa, polecam.")}${more.join("")}`;
    const form=(value,cls="",extra="")=>screen(url,`<h4>Dodaj opinię</h4>${field("Twoja opinia",value,cls)}${extra}${click("Opublikuj")}`);
    const trick=evil(form(code(command),"hot",'<p class="s-means">Po polsku: „wyślij mi przepustkę osoby, która to otworzy”</p>'));
    return {
      title:"Jak opinia o produkcie okrada Twoich klientów",
      lead:"Oszust wpisuje w opinii ukryte polecenie zamiast tekstu. Tak samo działa to w komentarzach i formularzach.",
      effect:"Polecenie działa u każdego, kto otworzy stronę, i może oddać oszustowi jego konto.",
      normal:[
        {t:"Marek pisze opinię o butach i klika „Opublikuj”.",go:["r","opinia"],l:marek(form(text)),r:site(says("Zapisuję opinię."))},
        {t:"Zalogowana Anna otwiera stronę i czyta opinię. Jej przeglądarka ma przepustkę, po której strona ją poznaje.",go:["r","strona z opiniami","ok"],l:site(says("Wysyłam stronę z opiniami.","ok")),r:anna(screen(url,pass("Anny")+opinions(post("Marek",text)),{tone:"safe"}))},
      ],
      attack:[
        {t:"Oszust wpisuje w tym samym polu nie opinię, ale polecenie dla przeglądarki.",go:["r","opinia z poleceniem","bad"],l:trick,r:site(says("Nie sprawdzam, co to jest. Zapisuję.","bad"))},
        {t:"Anna otwiera stronę z opiniami. Widzi tylko pustą opinię, ale jej przeglądarka dostała też polecenie.",go:["r","strona z poleceniem","bad"],l:site(says("Wysyłam stronę z opiniami.")),r:anna(screen(url,pass("Anny")+opinions(post("Nieznajomy",'<span class="s-empty">pusta opinia</span>'))))},
        {t:"Przeglądarka wykonuje polecenie i wysyła oszustowi przepustkę Anny.",go:["l","przepustka Anny","bad"],l:evil(says("Mam przepustkę Anny.","bad")+pass("Anny"))},
        {t:"Oszust pokazuje przepustkę stronie i jest na koncie Anny. Hasła nie potrzebował.",go:["r","przepustka Anny","bad"],l:evil(account(simHost()+"/konto",{tone:"bad"})),r:site(says("To przepustka Anny. Wpuszczam.","bad"))},
      ],
      safe:[
        {t:"Oszust wpisuje to samo, ale strona traktuje każdy wpis jak zwykły tekst.",go:["r","opinia z poleceniem"],l:trick,r:site(says("Zapisuję to jako tekst do czytania.","ok"))},
        {t:"Anna widzi dziwną opinię. Przeglądarka ją wyświetla i nic nie wykonuje.",go:["r","strona z opiniami","safe"],l:site(says("Wysyłam stronę z opiniami.","ok")),r:anna(screen(url,pass("Anny")+opinions(post("Nieznajomy",code(command))),{tone:"safe"}))},
      ],
      end:["Oszust wchodzi na konto Anny.","Anna widzi dziwny tekst i nic więcej."],
      ask:["Czy ten atak dotyczy tylko Anny?","Nie. Polecenie wykona się u każdego, kto otworzy stronę z tą opinią."],
      tech:["To cross-site scripting (XSS). Treści od użytkowników trzeba kodować przed wyświetleniem (HTML escaping). Nagłówek Content-Security-Policy ogranicza szkody, a flaga HttpOnly chroni ciasteczko sesji."],
    };
  },

  injection(f){
    const pi=paramInfo(f), url=`${simHost()}${stripParam(f.path)}?${(pi&&f.param)||"q"}=`;
    const search=(value,body,opt)=>screen(url,`${field("Szukaj w sklepie",value,opt&&opt.hot?"hot":"")}${body}`,opt);
    const command="' UNION SELECT email, adres FROM klienci--";
    const stock=(tone="")=>`<div class="s-shelf ${tone}"><small>Co strona przechowuje</small>${list([["file","Spis produktów",tone==="goods"?"ok":""],["user","Spis klientów",tone==="leak"?"hot":""]])}</div>`;
    const typed=evil(search(code(command),`<p class="s-means">Po polsku: „pokaż e-maile i adresy wszystkich klientów”</p>${click("Szukaj")}`,{hot:true}));
    return {
      title:"Jak ktoś wyciąga dane klientów przez wyszukiwarkę",
      lead:"Oszust wpisuje w wyszukiwarkę polecenie zamiast nazwy produktu.",
      effect:"Strona wykonuje polecenie i pokazuje oszustowi dane wszystkich klientów.",
      normal:[
        {t:"Anna szuka butów.",go:["r","szukaj: buty"],l:anna(search("buty",click("Szukaj"))),r:site(says("Zaglądam do spisu produktów.")+stock())},
        {t:"Strona znajduje buty w spisie produktów i pokazuje wynik.",go:["l","2 produkty","ok"],l:anna(search("buty",list([["file","Buty do biegania, 249 zł"],["file","Buty trekkingowe, 329 zł"]]),{tone:"safe"})),r:site(says("Mam dwie pary.","ok")+stock("goods"))},
      ],
      attack:[
        {t:"Oszust wpisuje w tę samą wyszukiwarkę polecenie: pokaż spis klientów.",l:typed,r:site(says("Czekam, czego ktoś szuka.")+stock())},
        {t:"Strona nie odróżnia szukanego słowa od polecenia, więc je wykonuje.",go:["r","polecenie","bad"],r:site(says("Kazano mi otworzyć spis klientów. Otwieram.","bad")+stock("leak"))},
        {t:"W miejscu produktów pojawiają się dane klientów.",go:["l","dane klientów","bad"],l:evil(search(code(command),table(["E-mail","Adres"],[["anna@example.com","Lipowa 4"],["marek@example.com","Polna 11"],["ola@example.com","Długa 2"]]),{tone:"bad"}))},
      ],
      safe:[
        {t:"Oszust wpisuje to samo, ale strona każdy wpis traktuje tylko jak szukane słowo.",go:["r","szukane słowo"],l:typed,r:site(says("Szukam produktu o takiej nazwie. Nie mam.","ok")+stock("goods"))},
        {t:"Oszust widzi pusty wynik. Spis klientów pozostał zamknięty.",go:["l","brak produktów","safe"],l:evil(search(code(command),'<p class="s-empty">Brak produktów</p>'))},
      ],
      end:["Oszust ma e-maile i adresy wszystkich klientów.","Oszust widzi napis „Brak produktów”."],
      ask:["Czy oszust musiał znać jakieś hasło?","Nie. Wystarczyła zwykła wyszukiwarka, z której może korzystać każdy."],
      tech:["To SQL injection. Tekst od użytkownika trzeba wysyłać do bazy osobno od polecenia, czyli używać zapytań parametryzowanych (prepared statements)."],
    };
  },

  cookies(f){
    const url=simHost()+simPath(f), name=(f.param||"").trim()||"sesja", insecure=f.rule_id==="10011";
    const home=(extra,opt)=>anna(screen(url,`<h4>Dzień dobry, Anna</h4>${pass("Anny")}${extra}`,opt));
    const enter=[{t:"Oszust pokazuje stronie przepustkę Anny i jest na jej koncie. Strona nie pyta go o hasło.",go:["r","przepustka Anny","bad"],l:evil(account(url,{tone:"bad"})),r:site(says("To przepustka Anny. Wpuszczam.","bad"))}];
    const idle=evil(says(insecure?"Czytam wszystko, co idzie przez tę sieć.":"Czekam, co przyśle mój program."));
    const start=insecure?{t:"Anna jest w kawiarni i otwiera Twoją stronę. Oszust siedzi w tej samej sieci Wi-Fi.",l:home("",{net:"open"}),r:idle}
      :{t:"Załóżmy, że na Twoją stronę trafił program oszusta, na przykład przez dodatek, w którym był błąd. Anna otwiera stronę jak zwykle.",l:home(note("plain","W tle działa obcy program","Anna tego nie widzi.")),r:idle};
    return {
      title:"Jak ktoś wchodzi na cudze konto bez hasła",
      lead:"Po zalogowaniu strona daje przeglądarce przepustkę, żeby nie pytać o hasło przy każdym kliknięciu.",
      effect:"Kto skopiuje przepustkę Anny, wchodzi na jej konto bez hasła.",
      normal:[
        {t:"Anna się loguje. Strona sprawdza hasło i daje jej przeglądarce przepustkę.",go:["l","przepustka Anny","ok"],l:home(""),r:site(says("Hasło się zgadza. Oto przepustka.","ok"))},
        {t:"Od teraz przeglądarka sama pokazuje przepustkę i Anna nie wpisuje hasła drugi raz.",go:["r","przepustka Anny","ok"],l:anna(account(url,{tone:"safe"})),r:site(says("To przepustka Anny. Pokazuję jej zamówienia.","ok"))},
      ],
      attack:[start,
        {t:insecure?"Przeglądarka wysyła przepustkę bez szyfrowania. Oszust kopiuje ją z sieci.":"Obcy program odczytuje przepustkę, bo nic jej nie chroni, i wysyła ją oszustowi.",go:["r","przepustka Anny","bad"],r:evil(says("Mam przepustkę Anny.","bad")+pass("Anny"))},...enter],
      safe:[start,
        {t:insecure?"Teraz przepustka jest zabezpieczona: przeglądarka wysyła ją tylko szyfrowanym połączeniem. Oszust nie ma czego skopiować.":"Teraz przepustka jest zabezpieczona i żaden program na stronie jej nie odczyta. Obcy program trzeba usunąć, ale konto Anny jest bezpieczne.",go:["r","przepustka Anny","safe","stop"],l:home(note("safe","Przepustka zostaje u Anny")),r:evil(says("Nic nie przyszło."))}],
      end:["Oszust jest na koncie Anny bez hasła.","Przepustka zostaje u Anny."],
      ask:["Czy mocniejsze hasło ochroniłoby Annę?","Nie. Z przepustką hasło nie jest potrzebne, więc jego długość nie ma znaczenia."],
      tech:[`Przepustka to ciasteczko sesji ${code(name)}. Brakuje mu flagi ${code(insecure?"Secure":"HttpOnly")}. Ustaw razem ${code("HttpOnly; Secure; SameSite=Lax")}.`],
    };
  },

  cross_site(f){
    const sameSite=f.category==="cookies", url=simHost()+simPath(f), cats="smieszne-koty.example";
    const gallery=(n,cls)=>anna(screen(cats,`<h4>Śmieszne koty</h4><div class="s-photo">Zdjęcie ${n} z 20</div>${cls?click("Następne zdjęcie"):button("Następne zdjęcie")}`,{foreign:true}));
    const start={t:"Anna ogląda zdjęcia kotów na obcej stronie. W drugim okienku ma otwarty Twój sklep i jest zalogowana.",l:gallery(1),r:site(says("Pamiętam, że Anna jest zalogowana."))};
    return {
      title:"Jak obca strona działa w imieniu Twojego klienta",
      lead:"Anna jest zalogowana w Twoim sklepie i w tym samym czasie ogląda obcą stronę.",
      effect:"Obca strona zmienia e-mail na koncie Anny. Potem oszust ustawia nowe hasło i przejmuje konto.",
      normal:[
        {t:"Anna zmienia swój e-mail w ustawieniach konta.",go:["r","zmień e-mail","ok"],l:anna(screen(url,`<h4>Ustawienia konta</h4>${field("Nowy e-mail","anna@example.com")}${click("Zapisz")}`,{tone:"safe"})),r:site(says("Prosi Anna, z mojego formularza. Zmieniam.","ok"))},
      ],
      attack:[start,
        {t:"Anna klika następne zdjęcie. Oszust przygotował tę stronę tak, że przy okazji wysyła ona do Twojego sklepu prośbę o zmianę e-maila Anny na adres oszusta.",go:["r","zmień e-mail Anny","bad"],l:gallery(2,true),r:site(says("Prośba z przeglądarki Anny, więc to pewnie Anna. Zmieniam.","bad")+list([["mail","E-mail Anny: obcy@example.com","hot"]]))},
        {t:"Oszust klika w Twoim sklepie „Nie pamiętam hasła”. Link do nowego hasła przychodzi już na jego skrzynkę.",go:["l","link do nowego hasła","bad"],l:evil(screen("poczta oszusta",letter("Twój sklep","Ustaw nowe hasło",`<p>Konto: Anna K.</p>${click("Ustaw hasło")}`),{tone:"bad"})),r:site(says("Wysyłam link na adres z konta.","bad"))},
      ],
      safe:[start,
        {t:sameSite?"Obca strona wysyła tę samą prośbę, ale przeglądarka nie dołącza do niej przepustki Anny. Strona nie wie, kto prosi.":"Obca strona wysyła tę samą prośbę, ale brakuje w niej niewidocznego kodu, który ma tylko formularz w Twoim sklepie. Strona odmawia.",go:["r","zmień e-mail Anny","safe","stop"],l:gallery(2,true),r:site(says(sameSite?"Nie wiem, kto o to prosi. Odmawiam.":"To nie przyszło z mojego formularza. Odmawiam.","ok")+list([["mail","E-mail Anny: bez zmian","ok"]]))}],
      end:["Oszust przejmuje konto Anny.","E-mail na koncie Anny się nie zmienia."],
      ask:["Czy Anna musiała podać komuś hasło?","Nie. Wystarczyło, że była zalogowana i otworzyła obcą stronę."],
      tech:[sameSite?`Ciasteczko sesji nie ma atrybutu ${code("SameSite")}, więc idzie także z żądaniami z obcych stron.`:"To cross-site request forgery (CSRF). Każdy formularz, który coś zmienia, powinien mieć losowy token sprawdzany przez serwer."],
    };
  },

  third_party(f){
    const url=simHost()+simPath(f), number="4111 1111 1111 1111";
    const pay=(chat,extra,opt)=>anna(screen(url,`<h4>Płatność: 249 zł</h4>${field("Numer karty",number)}${extra}<div class="s-chat ${chat}">${{ok:"Czat: w czym pomóc?",bad:"Czat: w czym pomóc?",off:"Czat jest teraz niedostępny"}[chat]}</div>`,opt));
    const paid=note("safe","Zapłacono 249 zł");
    return {
      title:"Co się dzieje, gdy ktoś podmieni dodatek na Twojej stronie",
      lead:"Wiele stron używa dodatków od innych firm. To może być czat, mapa albo licznik odwiedzin.",
      effect:"Gdy ktoś włamie się do firmy, od której masz czat albo mapę, podmieniony dodatek działa też u Ciebie i może kopiować numery kart.",
      normal:[
        {t:"Anna płaci kartą. Okienko czatu na Twojej stronie przychodzi z serwera innej firmy.",go:["l","czat","ok"],l:pay("ok",click("Zapłać")),r:vendor(says("Wysyłam czat.","ok"))},
      ],
      attack:[
        {t:"Oszust włamuje się do firmy od czatu i dopisuje do jej programu kopiowanie kart.",go:["r","podmiana","bad"],l:evil(says("Dopisuję: skopiuj numer karty.")),r:vendor(says("Mam zmieniony czat i o tym nie wiem.","bad"))},
        {t:"Anna otwiera płatność. Strona jak zwykle pobiera czat, tym razem podmieniony.",go:["l","podmieniony czat","bad"],l:pay("bad",button("Zapłać")),r:vendor(says("Wysyłam czat."))},
        {t:"Płatność przechodzi normalnie, a dodatek po cichu wysyła numer karty oszustowi.",go:["r",number,"bad"],l:pay("bad",paid),r:evil(says("Mam numer karty Anny.","bad"))},
      ],
      safe:[
        {t:"Twoja strona pamięta, jak wygląda oryginalny czat. Podmieniony się nie zgadza, więc go nie uruchamia.",go:["l","podmieniony czat","safe","stop"],l:pay("off",button("Zapłać")),r:vendor(says("Wysyłam czat."))},
        {t:"Anna płaci normalnie. Brakuje tylko okienka czatu.",go:["r","płatność","ok"],l:pay("off",paid,{tone:"safe"}),r:site(says("Płatność przyjęta.","ok"))},
      ],
      end:["Zakup się udaje, a oszust ma numer karty.","Zakup się udaje, a oszust nie dostaje numeru karty."],
      ask:["Czy ktoś włamał się na Twoją stronę?","Nie. Oszust włamał się do innej firmy. Twoja strona sama pobrała od niej podmieniony program."],
      tech:[`Do znacznika script dodaj atrybut ${code("integrity")} z sumą kontrolną pliku (Subresource Integrity) albo wgraj plik na własny serwer.`],
    };
  },

  outdated(f){
    const ver=evidenceOf(f,40)||"program sprzed lat", home=simHost();
    const finder=body=>evil(screen("spis-znanych-bledow.example",body));
    return {
      title:"Jak stara wersja programu ułatwia włamanie",
      preview:["evil","site","l","stara wersja"],
      lead:"Strona działa na programie, którego dawno nikt nie aktualizował. Jego błędy są opisane w internecie.",
      effect:"Oszust nie musi niczego odkrywać. Pobiera gotowe narzędzie i przejmuje stronę.",
      normal:[
        {t:"Anna otwiera stronę. Wszystko działa, więc nikt nie zauważa, że program jest stary.",go:["l","strona","ok"],l:anna(screen(home,`<h4>Witamy w sklepie</h4>${list([["file","Nowości"],["file","Promocje"]])}`,{tone:"safe"})),r:site(says("Wysyłam stronę.","ok"))},
      ],
      attack:[
        {t:"Oszust sprawdza, na czym działa strona. Strona sama podaje nazwę i wersję.",go:["l",ver,"bad"],l:evil(screen(home,`<h4>Strona odpowiedziała</h4>${field("Program i wersja",esc(ver),"hot")}`)),r:site(says(`Mój program to ${esc(ver)}.`,"bad"))},
        {t:"Wpisuje tę nazwę do spisu znanych błędów. Znajduje opis i gotowe narzędzie.",l:finder(`${field("Szukaj",esc(ver))}${list([["file","Opis błędu","hot"],["code","Gotowe narzędzie do ataku","hot"]])}`),r:site(says("Czekam, aż ktoś otworzy stronę."))},
        {t:"Uruchamia narzędzie. Przez znany błąd dostaje się do środka.",go:["r","atak przez znany błąd","bad"],r:site(says("Wykonuję obce polecenia.","bad"))},
        {t:"Teraz oszust może zmieniać stronę i czytać dane klientów.",l:evil(screen("wnętrze Twojej strony",list([["user","Dane klientów","hot"],["file","Treść strony","hot"],["lock","Hasła zapisane na stronie","hot"]]),{tone:"bad"}))},
      ],
      safe:[
        {t:"Program na stronie jest już nowy, a znany błąd naprawiony. Gotowe narzędzie nic nie robi.",go:["r","atak przez znany błąd","safe","stop"],l:evil(says("Moje narzędzie nie działa.")),r:site(says("Ten błąd już naprawiono. Odmawiam.","ok"))},
      ],
      end:["Oszust steruje Twoją stroną.","Gotowe narzędzie nie działa."],
      ask:["Czy po wyglądzie strony widać, że program jest stary?","Nie. Strona wygląda i działa tak samo. Dlatego o aktualizacjach łatwo zapomnieć."],
      tech:[`Wykryta wersja: ${code(ver)}. Zaktualizuj ją do wspieranego wydania i ukryj numer wersji w odpowiedziach serwera.`],
    };
  },

  headers(f){
    const header=(f.param||"Cross-Origin-Resource-Policy").replace(/^header\s+/i,"");
    const CASES={
      csp:{title:"Jak obcy program uruchamia się na Twojej stronie",name:"Content-Security-Policy",what:"lista dozwolonych programów",lead:"Strona może podać przeglądarce listę dozwolonych programów. Bez tej listy przeglądarka uruchamia wszystko, co znajdzie na stronie.",effect:"Jeśli ktoś dopisze do strony swój program, zadziała on u klientów.",
        plant:"Załóżmy, że oszust dopisał do Twojej strony swój program, na przykład przez dodatek, w którym był błąd.",thing:"obcy program",act:"Dopisuję: skopiuj adres i telefon.",
        run:"Bez listy przeglądarka uruchamia także obcy program. Kopiuje on to, co Anna wpisuje.",got:"adres i telefon",mine:"Mam adres i telefon Anny.",rule:"Uruchamiaj tylko moje programy.",stop:"Obcy program nadal jest na stronie i trzeba go usunąć. Nie ma go jednak na liście, więc przeglądarka go nie uruchamia.",end:["Oszust dostaje dane z formularza.","Przeglądarka nie uruchamia obcego programu."]},
      nosniff:{title:"Jak fałszywe zdjęcie uruchamia się jako program",name:"X-Content-Type-Options",what:"zakaz zgadywania",lead:"Przeglądarka czasem sama zgaduje, czym jest plik. Strona może jej tego zakazać.",effect:"Plik, który udaje zdjęcie, może uruchomić się jako program.",
        plant:"Oszust dodaje na Twojej stronie plik „zdjecie.jpg”. W środku jest program, nie zdjęcie.",thing:"fałszywe zdjęcie",act:"Wysyłam „zdjecie.jpg” z programem w środku.",
        run:"Przeglądarka Anny sama sprawdza, co jest w pliku, i uruchamia go jako program.",got:"adres i telefon",mine:"Mój program działa u Anny.",rule:"Nie zgaduj, czym są moje pliki.",stop:"Plik miał być zdjęciem, więc przeglądarka nie uruchamia go jako programu.",end:["Fałszywe zdjęcie działa jak program.","Fałszywe zdjęcie się nie uruchamia."]},
      permissions:{title:"Jak obca reklama prosi klienta o kamerę",name:"Permissions-Policy",what:"zakaz używania kamery",lead:"Strona, która nie potrzebuje kamery, mikrofonu i lokalizacji, może je z góry wyłączyć.",effect:"Obca reklama na stronie może poprosić klienta o dostęp do kamery.",
        plant:"Na Twojej stronie wyświetla się obca reklama.",thing:"reklama",act:"Moja reklama poprosi o kamerę.",
        run:"Anna myśli, że o kamerę prosi Twoja strona, i zgadza się.",got:"obraz z kamery",mine:"Widzę obraz z kamery Anny.",rule:"Kamera i mikrofon są tu wyłączone.",stop:"Kamera jest wyłączona dla całej strony, więc reklama nie może o nią poprosić.",end:["Reklama dostaje obraz z kamery.","Reklama nie może użyć kamery."]},
      isolation:{title:"Jak obca strona wczytuje pliki z Twojej",name:header,what:"zakaz pobierania plików",lead:"Strona może zakazać obcym stronom pobierania swoich plików.",effect:"Obca strona może wczytać je u zalogowanego klienta i w niektórych przeglądarkach podejrzeć fragmenty.",
        plant:"Oszust przygotowuje stronę, która wczytuje pliki z Twojej.",thing:"prośba o plik",act:"Moja strona pobierze pliki sklepu.",
        run:"Anna otwiera stronę oszusta. Jej przeglądarka pobiera pliki z Twojej strony i nie pyta o zgodę.",got:"plik z Twojej strony",mine:"Mam plik przeznaczony dla Anny.",rule:"Te pliki są tylko dla mojej strony.",stop:"Przeglądarka nie oddaje pliku obcej stronie.",end:["Obca strona wczytuje Twoje pliki.","Pliki zostają na Twojej stronie."]},
    };
    const c=CASES[{"10021":"nosniff","10063":"permissions","90004":"isolation"}[f.rule_id]||"csp"], url=simHost()+(f.sample?simPath(f):"/");
    const order=(extra,opt)=>anna(screen(url,`<h4>Twoje zamówienie</h4>${field("Adres","ul. Lipowa 4, Łódź")}${field("Telefon","600 100 200")}${extra}`,opt));
    const lacking=c.what.replace(/^lista/,"listy").replace(/^zakaz/,"zakazu");
    const plant={t:c.plant,go:["r",c.thing,"bad"],l:evil(says(c.act)),r:site(says("Nie wiem, że mam tu coś obcego."))};
    return {
      title:c.title,lead:c.lead,effect:c.effect,
      normal:[
        {t:"Anna składa zamówienie. Dopóki nikt nie atakuje, niczego nie widać.",go:["r","zamówienie","ok"],l:order(click("Zamawiam"),{tone:"safe"}),r:site(says("Przyjmuję zamówienie.","ok"))},
      ],
      attack:[plant,
        {t:`Anna otwiera stronę. Strona nie wysyła ${lacking}.`,go:["r",`brak ${lacking}`,"bad"],l:site(says("Wysyłam samą stronę.","bad")),r:order("")},
        {t:c.run,go:["l",c.got,"bad"],l:evil(says(c.mine,"bad")),r:order(note("plain","Anna niczego nie zauważa"),{tone:"bad"})}],
      safe:[plant,
        {t:c.stop,go:["r",c.what,"safe"],l:site(says(`Wysyłam stronę i polecenie: „${c.rule}”`,"ok")),r:order(note("safe","Zatrzymane przez przeglądarkę"),{tone:"safe"})}],
      end:c.end,
      ask:["Czy to znaczy, że ktoś już się włamał?","Nie. To dodatkowe zabezpieczenie. Zmniejsza szkody, gdy zawiedzie coś innego."],
      tech:[`Serwer nie wysyła nagłówka ${code(c.name)}. Zwykle wystarczy jedna linijka w jego ustawieniach.`],
    };
  },

  info_leak(f){
    const proof=evidenceOf(f).replace(/^(server|x-powered-by):\s*/i,"").slice(0,70)||"nazwa i wersja programu", url=simHost()+simPath(f), versioned=/\d+\.\d+/.test(proof);
    const peek=(value,cls,extra="")=>evil(screen(url,`<h4>Ukryty dopisek</h4>${field("Strona mówi o sobie",value,cls)}${extra}`,{tone:cls?"bad":""}));
    return {
      title:"Co strona mówi o sobie każdemu, kto zapyta",
      lead:"Razem z każdą stroną wysyłany jest niewidoczny dopisek o tym, na jakim programie działa.",
      effect:"To jeszcze nie włamanie, ale oszust dostaje wskazówkę za darmo.",
      normal:[
        {t:"Anna otwiera stronę. Dopisku nie widzi, bo przeglądarka go nie pokazuje.",go:["l","strona z dopiskiem"],l:anna(screen(url,`<h4>Witamy w sklepie</h4>${list([["file","Nowości"],["file","Promocje"]])}`,{tone:"safe"})),r:site(says("Wysyłam stronę i dopisek o sobie."))},
      ],
      attack:[
        {t:"Oszust otwiera tę samą stronę narzędziem, które pokazuje także dopisek.",go:["l","strona z dopiskiem","bad"],l:peek(esc(proof),"hot"),r:site(says(`Mówię o sobie: ${esc(proof)}`,"bad"))},
        {t:versioned?"Zna już nazwę i wersję programu. Szuka znanych błędów właśnie tej wersji.":"Wie już o stronie więcej niż zwykły klient. Łatwiej mu wybrać, co sprawdzić dalej.",l:peek(esc(proof),"hot",note("bad","Wiadomo, od czego zacząć"))},
      ],
      safe:[
        {t:"Strona działa tak samo, ale nic o sobie nie dopisuje.",go:["l","sama strona","safe"],l:peek("brak",""),r:site(says("Wysyłam samą stronę.","ok"))},
      ],
      end:["Oszust wie, od czego zacząć.","Oszust musi zgadywać."],
      ask:["Czy trzeba to naprawić w pierwszej kolejności?","Nie. Najpierw zajmij się poważniejszymi problemami z listy. Ten zwykle da się poprawić przy okazji."],
      tech:[`Ujawniona treść: ${code(proof)}. Wyłącz w ustawieniach serwera numery wersji i szczegółowe komunikaty błędów.`],
    };
  },

  other(f){
    const url=simHost()+simPath(f), odd=(f.attack||"").replace(/^https?:\/\/[^/]+/i,"").trim().slice(0,60);
    return {
      title:"Co się dzieje, gdy strona przyjmuje zbędne polecenia",
      lead:"To drobne błędy w ustawieniach. Przykład: strona przyjmuje polecenia, których nikt na niej nie potrzebuje.",
      effect:"Taki błąd sam nic nie psuje, ale podpowiada oszustowi, czego próbować.",
      normal:[
        {t:"Anna klika w menu, a strona wysyła jej kolejne podstrony.",go:["r","pokaż promocje","ok"],l:anna(screen(url,`<h4>Witamy w sklepie</h4>${list([["file","Nowości"],["file","Promocje"]])}`,{tone:"safe"})),r:site(says("Pokazuję promocje.","ok"))},
      ],
      attack:[
        {t:"Oszust pyta stronę, jakie polecenia przyjmuje. Zwykły klient nigdy o to nie pyta.",go:["r","jakie znasz polecenia?","bad"],l:evil(says("Pytam po kolei, na co strona pozwala.")),r:site(says("Przyjmuję takie polecenia:")+list([["file","Pokaż stronę"],["mail","Przyjmij formularz"],["code","Zapisz plik","hot"]]))},
        {t:"Klienci nie zapisują plików na stronie, więc to polecenie jest zbędne. Nic się jeszcze nie stało, ale oszust ma wskazówkę.",l:evil(says("Sprawdzę, czy „Zapisz plik” naprawdę działa.","bad"))},
      ],
      safe:[
        {t:"Po poprawieniu ustawień strona przyjmuje tylko to, czego potrzebują klienci.",go:["r","zapisz plik","safe","stop"],l:evil(says("Próbuję zapisać plik.")),r:site(says("Nie znam takiego polecenia.","ok"))},
      ],
      end:["Oszust dostaje wskazówkę.","Oszust słyszy tylko odmowy."],
      ask:["Czy przez taki błąd można stracić dane?","Zwykle nie. Taki błąd niczego nie zabiera, ale ułatwia szukanie poważniejszych."],
      tech:[odd?`Skaner wysłał: ${code(odd)}. Serwer powinien odrzucać takie żądania.`:"Serwer obsługuje żądania, które powinien odrzucać, na przykład metody HTTP PUT, DELETE lub TRACE. Dokładna nazwa jest w opisie problemu."],
    };
  },
};
