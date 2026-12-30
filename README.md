# Bezpieczna Strona

Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej.

Projekt inżynierski, UKEN Kraków, Cyberbezpieczeństwo.
Autorzy: Rudolf Baranko, Dawid Hamryszczak, Konrad Klima.

Program skanuje stronę internetową, odrzuca fałszywe alarmy i opisuje pozostałe problemy tak, żeby zrozumiała je osoba bez wiedzy technicznej. Ostrzeżenia pochodzą z dwóch źródeł: skanera OWASP ZAP uruchomionego w Dockerze i własnego audytu (31 sprawdzeń, `INZ-001` do `INZ-031`). Ostrzeżenia z ataków powtarza agent sprawdzający. Pozostałe ocenia model uczenia maszynowego, a gdy nie zna danego typu alertu, zwykłe reguły.

## Uruchomienie

Potrzebny jest Python 3.11 lub nowszy. Docker Desktop jest potrzebny tylko do nowych skanów. Zapisane skany, import PDF i testy działają bez niego.

- Windows: dwuklik na [`uruchom.bat`](uruchom.bat)
- macOS: dwuklik na [`uruchom.command`](uruchom.command)
- terminal: `python run.py`

Przy pierwszym uruchomieniu program sam instaluje brakujące biblioteki (`dnspython` do sprawdzania domeny i poczty, `scikit-learn` do modelu ML) w folderze `.venv` projektu. Bez internetu panel też się włączy, tylko bez tych dwóch funkcji.

Skrypty uruchamiają Dockera, pobierają obraz skanera i otwierają panel w przeglądarce, domyślnie pod adresem `http://127.0.0.1:8000`.

Instalacja do pracy nad kodem:

```sh
uv sync --extra dev --extra ml
uv run bezpieczna-strona-web --port 9000 --db scans.db
```

Bez `uv`:

```sh
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev,ml]"
```

## Panel

Po lewej jest menu (można je zwinąć), u góry ścieżka do otwartego widoku, a na dole pasek stanu, który w trakcie skanu pokazuje postęp. Większość widoków dzieli się na treść i panel szczegółów po prawej. Na wąskim ekranie panel przechodzi pod treść. Motyw jest jasny, ciemny albo taki jak w systemie. Wygląd to własny CSS w `static/css/`, bez zewnętrznych bibliotek, a kolory są zebrane na początku `base.css`.

| Zakładka | Co zawiera |
| --- | --- |
| Pulpit | poziom ochrony od słabej do bardzo dobrej z liczbami problemów, które otwierają swoje listy, plan naprawy, mapa podstron, co już działa i inne firmy obecne na stronie, a w panelu bocznym dane skanu, liczba ostrzeżeń, porównanie skanów, automatyczny skan i stan domeny |
| Do naprawy | lista problemów w zwijanych grupach: od pilnych do mniej ważnych, a na życzenie według planu naprawy albo podstron. Kółko przy problemie pokazuje jego wagę, a kliknięte przenosi go do naprawionych. Wybrany problem otwiera się obok listy, a strzałki góra i dół przechodzą między problemami. Przycisk „Udostępnij” ma raport PDF, listę do skopiowania i gotowe wpisy |
| Szczegóły problemu | historia ataku krok po kroku i próby agenta, a obok trzy zakładki: jak naprawić (kroki, gotowy wpis dla nginx, Apache albo DNS, ponowne sprawdzenie), skutki z pewnością wykrycia i szczegóły techniczne |
| Domena | podobne adresy zarejestrowane przez innych, lista ostrzeżeń CERT Polska, data ważności domeny |
| Jak działają ataki | 14 ataków opowiedzianych krok po kroku, najpierw te znalezione na stronie |
| Nowy skan | adres, wybór działów strony, tabela z porównaniem trzech rodzajów skanu i zgoda właściciela, a obok przebieg skanu i ostatnio skanowane strony. W trakcie skanu etapy, postęp i dziennik |
| Historia | wszystkie strony z poziomem ochrony i automatycznym skanem, lista skanów z filtrem strony i rodzaju, datą i czasem trwania, raporty HTML i PDF, import z PDF, ponowienie skanu |
| Ustawienia | motyw, wartości domyślne skanu, powiadomienia, stan skanera, kopia i usuwanie danych, każdy dział osobno |

**Plan naprawy.** Problemy, które usuwa ta sama zmiana, tworzą jeden krok. Krok mówi, jaka będzie potem ochrona strony, a na liście „Do naprawy” ma gotowe wpisy do wklejenia. Kolejność wyznacza najpoważniejszy problem w kroku, a potem ich liczba.

**Domena.** Program układa około 100-150 adresów łatwych do pomylenia z adresem strony (literówki, podobne znaki, inne końcówki, dopisane słowa) i sprawdza w DNS, które ktoś zarejestrował. Sprawdza też, czy domena jest na liście ostrzeżeń CERT Polska i do kiedy jest opłacona. Rejestry `.eu` i `.de` nie podają tej daty. Sprawdzenie uruchamia przycisk na pulpicie, a potem powtarza je każdy automatyczny skan. Nazwa domeny trafia przy tym do serwerów DNS i do rejestru (`whois.dns.pl` albo serwer RDAP wskazany przez IANA), a lista jest pobierana z `hole.cert.pl` w całości. Program nie otwiera podobnych stron. Lokalne adresy i subdomeny firm hostingowych nie mają tego panelu.

**Jak działają ataki.** Każdy atak to krótka historia: zwykły dzień, atak i ten sam atak z ochroną. Występują w niej stałe postacie (klientka Anna, oszust, strona sklepu), a tempo wybiera czytelnik przyciskiem „Dalej”. Na końcu jest porównanie obu zakończeń, a szczegóły techniczne są zwinięte. Historia używa adresu i fragmentu odpowiedzi z wykrytego problemu, ale działa tylko w przeglądarce i niczego nie wysyła do skanowanej strony. Przy SQL Injection można też samemu wpisać tekst w wyszukiwarkę przykładowego sklepu i zobaczyć, co dostaje baza danych.

Adres można wpisać w dowolnej postaci: `mojafirma.pl`, `https://sklep.pl`, `localhost:3000`. Dla skanera w kontenerze `localhost` jest zamieniany na `host.docker.internal`.

**Ponowne sprawdzenie.** Po wdrożeniu poprawki przycisk „Sprawdź, czy naprawione” uruchamia tylko jedną regułę na stronach, na których problem był widoczny. Wynik zapisuje się przy problemie, więc nie trzeba powtarzać całego skanu.

**Automatyczny skan.** Dla każdej skanowanej strony można włączyć szybki przegląd codziennie, co tydzień albo co miesiąc. Działa, gdy panel jest uruchomiony, a zaległy skan zaczyna się po włączeniu panelu. Powiadomienie pojawia się tylko wtedy, gdy przybył pilny albo ważny problem, a przy sprawdzonej domenie także wtedy, gdy ktoś zarejestrował podobny adres, domena trafiła na listę ostrzeżeń albo niedługo wygasa. Szybki przegląd nie wysyła ataków, więc problemy znalezione wcześniej atakami nadal obniżają poziom ochrony, dopóki nie sprawdzi ich dokładniejszy skan albo ponowne sprawdzenie.

**Inne firmy na stronie.** Program czyta stronę główną i do ośmiu podstron z menu i wypisuje firmy, których skrypty, czcionki, mapy albo filmy są na nich wczytywane. Rozpoznaje też popularne statystyki, reklamy i czaty, które doładowuje krótki skrypt wpisany w stronę, na przykład Facebook Pixel. Nie uruchamia skryptów, więc nie zobaczy firm, które dopiero te skrypty dołączają.

**Gotowe wpisy.** Dla nagłówków, ciasteczek, wersji w nagłówkach, listowania katalogów i plików, które nie powinny być publiczne, panel podaje gotowe wpisy dla nginx i Apache, a dla poczty rekordy DNS. Wpisy dla wszystkich problemów naraz są w zakładce „Do naprawy”.

**Poczta firmowa.** Program czyta z DNS rekordy SPF i DMARC domeny i sprawdza, czy ktoś obcy może wysyłać e-maile w imieniu firmy. Dla strony `sklep.firma.pl` ocenia domenę, która odbiera pocztę. Pomija adresy lokalne i subdomeny firm hostingowych. Podpisu DKIM nie da się sprawdzić z zewnątrz, bo nazwę jego rekordu zna tylko nadawca.

## Rodzaje skanu

| Tryb | Nazwa w panelu | Co robi |
| --- | --- | --- |
| `baseline` | Szybki przegląd | Otwiera podstrony i sprawdza odpowiedzi serwera. Nie wysyła ataków. Trwa około minuty. |
| `focused` | Dokładny przegląd | Dodatkowo wysyła testowe ataki z 39 wybranych reguł ZAP-a do znalezionych formularzy i adresów. |
| `full` | Pełny przegląd | Używa wszystkich aktywnych reguł ZAP-a. Tylko dla własnych stron i środowisk testowych. |

Na Juice Shopie szybki przegląd trwa około 50 sekund, a dokładny około 20 minut. Próby ataków mają domyślny limit 60 minut w dokładnym i 120 minut w pełnym przeglądzie. Można go zmienić przed skanem, najwyżej na 4 godziny. Skan kończy się wcześniej, gdy sprawdzi wszystko, a gdy zabraknie mu czasu, wynik mówi o tym wprost. W trakcie skanu komputer się nie usypia.

Pierwszy skan jest dłuższy, bo pobiera najnowszego ZAP-a i jego reguły. Potem program robi to sam co dwa tygodnie.

Każdy skan wymaga zgody właściciela strony.

## Agent sprawdzający

Skaner zgłasza atak, gdy odpowiedź strony wygląda podejrzanie, i często się myli. Agent (`verifying_agent.py`) powtarza każdy taki atak i sprawdza, czy to on wywołał odpowiedź:

1. wysyła ten sam atak jeszcze raz,
2. wysyła w to samo miejsce nieszkodliwy tekst,
3. zależnie od wyniku dobiera następną próbę, np. podwojony apostrof, fałszywy warunek SQL, stronę bez ataku albo zmyśloną nazwę pliku.

Jeśli ślad ataku pojawia się tylko po ataku, problem jest potwierdzony. Jeśli strona odpowiada tak samo na nieszkodliwy tekst, to fałszywy alarm. Gdy próby nie dają odpowiedzi, ostrzeżenie trafia do modelu. Wszystkie próby widać przy problemie i na liście odrzuconych ostrzeżeń.

Zapora strony potrafi po kilku atakach zablokować skaner i na każdy adres odpowiadać odmową, a ZAP bierze taką odpowiedź za znaleziony plik. Dlatego agent pyta najpierw o stronę główną i czeka (do 11 minut), aż znów się otworzy. Plik, do którego serwer nie wpuszcza nikogo, nie trafia na listę problemów. Jeśli zapora blokowała skaner przez co najmniej 5% czasu, panel mówi, że wynik może być niepełny.

Agent nie używa modelu językowego. Wysyła tylko żądania GET do adresów, które skaner już zaatakował, więc nie sprawdza formularzy POST ani skryptów zapisanych na stronie. W szybkim przeglądzie nie ma czego powtarzać, bo ten tryb nie wysyła ataków.

## Adres strony i liczba podstron

Adres `firma.pl` zwykle przenosi na `https://www.firma.pl`, a dla ZAP-a to już inna strona. Dlatego program najpierw otwiera wpisany adres i skanuje ten, na którym strona naprawdę działa. Historia zostaje pod adresem wpisanym. Gdy adres przenosi do innej domeny, np. `firma.com`, skan się nie zaczyna i panel podaje właściwy adres.

Pulpit pokazuje, ile linków znalazł skaner, razem z plikami i adresami innych stron. Przy dużej stronie szukanie kończy się na limicie czasu i panel to mówi, a limit zmienia się w Ustawieniach. Podstron na mapie jest mniej, bo są tam tylko te z ostrzeżeniami, a dla problemu całej strony ZAP podaje najwyżej 5 przykładów.

## Model ML

Reguły z `risk_rules.py` patrzą tylko na wagę i pewność podane przez skaner. Model (drzewo decyzyjne o głębokości 4) bierze też pod uwagę adres, typ zasobu, wysłany atak i dowód z odpowiedzi serwera.

| Ocena | Ostrzeżenia | Model | Same reguły |
| --- | --- | --- | --- |
| Walidacja krzyżowa: DVWA, Juice Shop, WebGoat | 191 | 83% (macro F1 0,57) | 70% (macro F1 0,48) |
| Test na bWAPP, którego model nie widział | 137 | 91% (macro F1 0,73) | 85% (macro F1 0,56) |

W teście na bWAPP model rozpoznał 91 z 92 prawdziwych problemów. Las losowy i regresja logistyczna miały w walidacji po 81%.

Panel używa modelu wytrenowanego na wszystkich 328 oznaczonych ostrzeżeniach (38 reguł skanera). Model nie może uznać za szum ostrzeżenia o wysokiej wadze ani średniego lub wyższego, które pochodzi z testowego ataku.

```sh
bezpieczna-strona-ml sheet              # arkusz nieoznaczonych ostrzeżeń: data/labels/todo.csv
bezpieczna-strona-ml stats              # liczba próbek i etykiet
bezpieczna-strona-ml agreement          # zgodność etykiet między osobami
bezpieczna-strona-ml compare            # porównanie modeli
bezpieczna-strona-ml evaluate           # walidacja krzyżowa i test na bWAPP
bezpieczna-strona-ml train --all-apps   # zapis models/classifier.joblib
bezpieczna-strona-ml diff --report reports/zap-full-bwapp.json
```

## Aplikacje testowe i linia poleceń

`docker compose up -d` uruchamia cztery celowo dziurawe aplikacje:

| Aplikacja | Adres |
| --- | --- |
| Juice Shop | `http://localhost:3000` |
| DVWA | `http://localhost:4280` (przy pierwszym uruchomieniu wejdź na `/setup.php` i wybierz Create / Reset Database) |
| WebGoat | `http://localhost:8080/WebGoat` |
| bWAPP | `http://localhost:8081` (tylko do końcowej oceny modelu) |

```sh
bezpieczna-strona --scan http://localhost:3000 --mode focused --ajax
bezpieczna-strona --report reports/zap-full-juiceshop.json --target http://host.docker.internal:3000 --classifier ml
bezpieczna-strona --history
bezpieczna-strona --load 1 --html raport.html
```

## Testy

```sh
uv run pytest
uvx ruff check .
```

Testy nie potrzebują Dockera ani wytrenowanego modelu.

## Kod

Wszystko jest w `src/bezpieczna_strona/`:

| Plik | Zadanie |
| --- | --- |
| **Skan** | |
| `scan_job.py` | przebieg skanu i ponownego sprawdzenia w tle, postęp i dziennik |
| `site_watch.py` | automatyczne skany wybranych stron |
| `scanner.py`, `zap_plan.py`, `stay_awake.py` | uruchamianie ZAP-a w kontenerze, plan skanu, blokada usypiania komputera |
| `site_guard.py` | wstrzymuje skan, gdy strona przestaje odpowiadać |
| `docker_env.py`, `docker_status.py` | szukanie i uruchamianie Dockera, obraz z najnowszym skanerem |
| `libraries.py` | instaluje brakujące biblioteki przy starcie |
| `passive_audit.py`, `audit_checks.py`, `audit_rules.py` | własny audyt HTTP: przebieg, sprawdzenia i teksty |
| `mail_checks.py` | rekordy SPF i DMARC w DNS |
| `domain_check.py`, `dns_names.py` | podobne adresy, lista ostrzeżeń i ważność domeny, wspólne pytania do DNS |
| `site_profile.py` | co już działa i jakie inne firmy są na stronie |
| `site_map.py`, `http_client.py` | działy strony z menu i `sitemap.xml`, wspólny klient HTTP |
| **Ocena i dane** | |
| `zap_parser.py`, `domain.py`, `storage.py` | raporty ZAP-a, modele danych i historia skanów w SQLite |
| `catalog.py`, `pl_texts.py`, `server_config.py` | kategorie problemów, polskie opisy, wpisy dla serwerów i DNS |
| `fix_plan.py` | problemy pogrupowane według zmiany, która je usuwa |
| `verifying_agent.py` | powtarza ataki skanera i odrzuca fałszywe alarmy |
| `cross_check.py` | porównuje ostrzeżenia ZAP-a z audytem: usuwa powtórzenia i to, co audyt już wyjaśnił |
| `risk_rules.py`, `ml_service.py`, `ml/` | ocena ostrzeżeń: reguły i model |
| `known_vulnerabilities.py` | porównanie wyniku ze znanymi podatnościami Juice Shop |
| **Panel i raporty** | |
| `web.py`, `scan_view.py`, `problem_map.py`, `addresses.py`, `notifications.py` | serwer, dane dla przeglądarki, sprawdzanie adresów, powiadomienia |
| `static/`, `web_page.py`, `web_icons.py` | HTML, CSS i JS panelu, składane w jeden dokument |
| `report_html.py`, `report_pdf.py`, `pdf_document.py`, `pdf_font.py`, `scan_pdf_data.py` | raporty HTML i PDF oraz import z PDF |
| `cli.py`, `ml/cli.py` | polecenia `bezpieczna-strona` i `bezpieczna-strona-ml` |
