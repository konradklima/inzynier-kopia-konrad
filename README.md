# Bezpieczna Strona

**Projekt i implementacja systemu analizy bezpieczeństwa aplikacji internetowych z wykorzystaniem architektury wieloagentowej**

Projekt inżynierski, UKEN Kraków, Cyberbezpieczeństwo.  
Autorzy: Rudolf Baranko, Dawid Hamryszczak, Konrad Klima.

Aplikacja uruchamia silnik skanujący (OWASP ZAP w kontenerze Docker) równolegle z wbudowanym audytorem pasywnym HTTP (`INZ-001`–`INZ-025`), automatycznie odfiltrowuje szum i fałszywe alarmy wytrenowanym modelem uczenia maszynowego (z wyjaśnieniami XAI po polsku), szereguje rzeczywiste zagrożenia według priorytetu i prezentuje je prostym językiem w nowoczesnym panelu WWW oraz z linii poleceń.

---

## Najważniejsze możliwości

- **Centrum sterowania w przeglądarce (`http://127.0.0.1:8000`)** w stylistyce *Liquid Glass* (tryb jasny, ciemny i systemowy) oraz Dynamic Island pokazującą postęp skanu na żywo na wszystkich zakładkach:
  - **Pulpit** — indeks bezpieczeństwa (`0–100 pkt`, ocena `A+`–`D`), 4 filary ochrony strony, wykres trendu historii dla tej samej domeny, porównanie z poprzednim skanem oraz statystyka redukcji szumu przez model ML.
  - **Zacznij naprawę** — interaktywna lista zadań pogrupowana wg priorytetu (`Pilne`, `Ważne`, `Warto poprawić`) lub podstron, wyszukiwarka, oznaczanie pozycji jako naprawione oraz gotowa wiadomość dla programisty/administratora.
  - **Szczegóły zagrożenia** — interaktywna wizualizacja podatności (m.in. laboratorium SQL Injection), instrukcja naprawy krok po kroku oraz zintegrowana w prawym panelu **Pewność wykrycia** łącząca wynik procentowy modelu ML ze zgodnością z regułami.
  - **Nowy skan** — wybór trybu (`Szybki przegląd`, `Dokładny przegląd`, `Pełny przegląd`), opcja **AJAX** dla aplikacji SPA (React/Angular), odkrywanie i zawężanie skanu do wybranych działów strony (`site_map.py`) z regulowaną głębokością oraz automatyczne przywracanie ustawień po kliknięciu **Skanuj ponownie** / **Ponów**.
  - **Historia i raporty** — baza SQLite (`scans.db`, tryb WAL + indeksy), porównanie zmian między skanami, eksport do **HTML**, **PDF** i **JSON**, import raportów PDF z wykrywaniem duplikatów oraz przycisk **Ponów** dla każdego skanu.
  - **Ustawienia** — domyślne parametry skanowania, limity czasu, powiadomienia dźwiękowe i systemowe, stan Dockera (z automatycznym budzeniem Docker Desktop), kopia bazy oraz metryki i ponowne trenowanie modelu ML (przełącznik motywu jasny/ciemny znajduje się w prawym górnym rogu paska).
  - **Wersja mobilna (`<= 900 px`)** — rozsuwany szklany panel nawigacji (*drawer*) z pełną listą zakładek i licznikiem zadań.
- **Równoległy audytor pasywny (`passive_audit.py`)** — **25 sprawdzeń (`INZ-001`–`INZ-025`)**: metryki `/metrics`, publiczne katalogi z kopiami zapasowymi/kluczami/logami (`/ftp`, `/encryptionkeys`, `/passwords/`, `/documents/`, `/support/logs`), zrzuty SQL i archiwa `.zip`/`.tar.gz`, mapy kodu `.map`, wycieki kluczy API/sekretów, brakujące nagłówki ochronne, ujawnione wersje w nagłówkach, mieszana zawartość HTTPS, Swagger/OpenAPI, pliki `.env`/`.git`/`.htpasswd`/`docker-compose.yml`/`web.config`, rozszerzone endpointy Spring Actuator (`/actuator`, `/env`, `/health`, `/configprops`, `/beans`, `/mappings`, `/metrics`), introspect GraphQL, ścieżki z `robots.txt`, CORS, `TRACE`/`TRACK`, WordPress API/XML-RPC, nieszyfrowany HTTP/HSTS, flagi ciasteczek sesyjnych (również z przekierowań `301/302`), phpMyAdmin/Adminer, publiczne instalatory (`/setup.php`, `/install.php`), wycieki komunikatów błędów debugowania oraz niewspierane (EOL) wersje PHP/Apache.
- **Płynność i wydajność** — brak ciężkiego pełnoekranowego `backdrop-filter`, płynny wskaźnik oceny w SVG, przyrostowe filtrowanie wyszukiwarki bez przebudowywania DOM, `content-visibility: auto` dla list, kompresja HTTP `gzip`, cache raportów w pamięci oraz bezblokujący cache statusu Dockera (*stale-while-revalidate*).

---

## Wymagania i instalacja

Wymagany jest **Python 3.11+** oraz **Docker Desktop** (do wykonywania skanów na żywo; przeglądanie zapisanych raportów, historia, import PDF i testy działają także bez Dockera).

### Instalacja za pomocą `uv` (zalecane)

```sh
uv sync --extra dev --extra ml
```

### Instalacja klasycznym `pip`

```sh
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev,ml]"
```

---

## Szybkie uruchomienie

### Panel WWW (najprościej)

- **Windows**: kliknij dwukrotnie [`uruchom.bat`](uruchom.bat) (automatycznie sprawdza/uruchamia Docker Desktop, pobiera obraz skanera i opcjonalnie proponuje uruchomienie aplikacji testowych).
- **macOS**: kliknij dwukrotnie [`uruchom.command`](uruchom.command).
- **Z terminala** (bez aktywacji `.venv`):

```sh
python run.py
```

Po zainstalowaniu pakietu działa też polecenie:

```sh
bezpieczna-strona-web            # otwiera panel pod http://127.0.0.1:8000
bezpieczna-strona-web --port 9000 --db scans.db
```

W polu adresu w panelu można wpisać dowolny adres (`mojafirma.pl`, `https://sklep.pl`, `localhost:3000`). Lokalne adresy (`localhost`, `127.0.0.1`) są automatycznie mapowane na `host.docker.internal` dla kontenera skanera, a każdy skan wymaga zaznaczenia zgody właściciela strony.

---

## Tryby skanowania

- `baseline` (**Szybki przegląd**) — skan pasywny, nie wysyła ataków (~2 min), bezpieczny dla każdej strony.
- `focused` (**Dokładny przegląd**) — głęboki pająk formularzy + pająk AJAX (włączany domyślnie) + auto-import OpenAPI/GraphQL + **39 zweryfikowanych aktywnych reguł (`ascanrules` + `ascanrulesBeta`)** oraz pełny zestaw reguł pasywnych (`pscanrules` + `pscanrulesBeta`) z zbalansowanym limitem czasu na regułę i wykluczeniem szumu (`/socket.io/`, `.css`, tłumaczenia `i18n`).
- `full` (**Pełny przegląd**) — pełny skan aktywny ze wszystkimi regułami release + beta silnika ZAP (zalecany wyłącznie dla własnych środowisk lub po uzyskaniu zgody właściciela).

---

## Model uczenia maszynowego (ML) i wyjaśnialność (XAI)

Klasyczne reguły w `risk_rules.py` oceniają alert wyłącznie na podstawie `severity` oraz `confidence` ze skanera. Wytrenowany klasyfikator ML (`models/classifier.joblib` — przycinane drzewo decyzyjne `DecisionTreeClassifier`, głębokość 4, `ccp_alpha=0.01` w `scikit-learn`) analizuje kontekst każdej instancji: ścieżkę URL, typ zasobu (`is_file`, `is_static_asset`, `is_transport_path`, `is_header_on_non_page`, `is_api_path`, `is_spa_route`), obecność aktywnego ataku i strukturę dowodu odpowiedzi.

- **Ochrona wykrywania (Safety Guard)**: żadne zagrożenie o wysokim poziomie ryzyka (`Severity.HIGH`, poza `FALSE_POSITIVE`) ani potwierdzone znalezisko z aktywnego ataku (`Severity >= MEDIUM`) nie zostaje wyciszone jako szum.
- **Nieznane reguły**: typy alertów niewystępujące w zbiorze treningowym są bezpiecznie przekazywane do reguł eksperckich.
- **Metodyka oceny i model produkcyjny**:
  - Walidacja krzyżowa *Leave-One-App-Out* na aplikacjach rozwojowych (`dvwa`, `juiceshop`, `webgoat`, 191 próbek): **83% trafności** (Macro F1: `0,57`, `real` F1: `0,86`, `noise` F1: `0,85`) wobec **70%** (`0,48`) dla samych reguł (przewyższa także Random Forest `81%` i regresję logistyczną `81%`).
  - Zbiór testowy całkowicie wyłączony z wyboru modelu (`bwapp`, 137 próbek): **91% trafności** (Macro F1: `0,73`, `91/92` wykrytych realnych zagrożeń — czułość `99%`) wobec **85%** (`0,56`) dla reguł.
  - Model produkcyjny używany przez panel WWW (`models/classifier.joblib`, `--all-apps`) jest trenowany na wszystkich **328 oznaczonych instancjach (38 reguł)** z `bwapp`, `dvwa`, `juiceshop` i `webgoat`.

### Narzędzia wiersza poleceń dla ML (`bezpieczna-strona-ml`)

```sh
bezpieczna-strona-ml sheet --calibration 40 --out calibration.csv
bezpieczna-strona-ml sheet              # eksport nieoznaczonych próbek do data/labels/todo.csv
bezpieczna-strona-ml stats              # statystyki próbek i etykiet zespołu
bezpieczna-strona-ml agreement          # zgodność etykiet między recenzentami
bezpieczna-strona-ml compare            # porównanie kandydatów (drzewa, regresja logistyczna, las losowy)
bezpieczna-strona-ml evaluate           # walidacja leave-one-app-out + test końcowy na bWAPP
bezpieczna-strona-ml train              # zapis models/classifier.joblib i wydruk drzewa
bezpieczna-strona-ml diff --report reports/zap-full-bwapp.json
```

---

## Środowiska testowe i linia poleceń (`cli.py`)

Plik `docker-compose.yml` podnosi cztery podatne aplikacje testowe używane do testów i ewaluacji:

- **OWASP Juice Shop**: `http://localhost:3000` (`bezpieczna-strona-juice-shop`)
- **DVWA**: `http://localhost:4280` (`bezpieczna-strona-dvwa`, przy pierwszym starcie `/setup.php` → *Create / Reset Database*)
- **WebGoat**: `http://localhost:8080/WebGoat` (`bezpieczna-strona-webgoat`)
- **bWAPP**: `http://localhost:8081` (`bezpieczna-strona-bwapp`, tylko do końcowej oceny ML)

```sh
docker compose up -d
bezpieczna-strona --scan http://localhost:3000 --mode focused --ajax
bezpieczna-strona --report reports/zap-full-juiceshop.json --target http://host.docker.internal:3000 --classifier ml
bezpieczna-strona --history
bezpieczna-strona --load 1 --html raport.html
```

---

## Testy

```sh
.\.venv\Scripts\python.exe -m pytest -v
# lub po aktywacji środowiska:
pytest -v
```

Wszystkie testy jednostkowe i integracyjne (108 testów) działają lokalnie i nie wymagają uruchomionego Dockera.

---

## Struktura projektu

Kod źródłowy znajduje się w `src/bezpieczna_strona/`:

- `__init__.py` — metadane pakietu
- `cli.py` — interfejs wiersza poleceń (`bezpieczna-strona`)
- `domain.py` — modele danych (`Finding`, `Instance`, `Location`, `Severity`, `Confidence`, `Verdict`)
- `scanner.py` — integracja z OWASP ZAP w Dockerze, plany Automation Framework (`baseline`, `focused`, `full`) z paczkami `ascanrulesBeta`/`pscanrulesBeta` oraz odkrywanie OpenAPI/GraphQL
- `passive_audit.py` — równoległy audytor pasywny HTTP (`INZ-001`–`INZ-025`)
- `site_map.py` — mapowanie działów strony z menu HTML i `sitemap.xml`
- `zap_parser.py` — parser raportów JSON z ZAP-a
- `catalog.py` — mapowanie reguł i CWE na zrozumiałe kategorie zagrożeń
- `pl_texts.py` — polskie nazwy alertów, opisy kategorii, zalecenia i mapowania OWASP
- `risk_rules.py` — klasyfikator regułowy (`baseline`) i priorytetyzacja
- `known_vulnerabilities.py` — weryfikacja pokrycia znanych kategorii podatności OWASP Juice Shop
- `storage.py` — baza SQLite (`scans.db`, WAL, indeksy, deduplikacja importu)
- `report_html.py` — generator raportów HTML
- `report_pdf.py` — generator i parser raportów PDF (eksport/import z osadzonymi metadanymi)
- `web.py` — wielowątkowy serwer HTTP (`ThreadingHTTPServer`), API REST, kompresja `gzip`, kolejka skanów (`ScanJob`) i integracja ML/XAI
- `web_page.py` — interfejs WWW (*Liquid Glass*, panel desktop i rozsuwane menu mobilne)
- `web_icons.py` — zasoby ikon aplikacji (PNG/ICO/SVG)
- `ml/dataset.py` — wczytywanie próbek z raportów referencyjnych i etykiet CSV
- `ml/features.py` — ekstrakcja cech kontekstowych alertów
- `ml/model.py` — trening, ewaluacja, polskie wyjaśnienia XAI i *High-Severity Safety Guard*
- `ml/cli.py` — narzędzie `bezpieczna-strona-ml`
