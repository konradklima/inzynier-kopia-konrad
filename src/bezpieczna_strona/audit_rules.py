"""Texts and severity of everything our own audit can report. How it is detected: audit_checks.py.

`{path}` and `{label}` in the texts are filled in when the finding is created.
"""

from __future__ import annotations

from dataclasses import dataclass

from bezpieczna_strona.domain import Confidence, Severity

HIGH, MEDIUM, LOW = Severity.HIGH, Severity.MEDIUM, Severity.LOW


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    severity: Severity
    cwe: int
    name: str
    description: str
    solution: str
    confidence: Confidence = Confidence.HIGH


METRICS = Rule(
    "INZ-001", MEDIUM, 200,
    "Publicznie dostępne metryki serwera (Prometheus /metrics)",
    "Endpoint /metrics udostępnia bez uwierzytelniania szczegółowe dane telemetryczne serwera "
    "(zużycie pamięci, wersje runtime, statystyki żądań i błędów).",
    "Ogranicz dostęp do endpointu /metrics wyłącznie do sieci wewnętrznej lub zabezpiecz go "
    "uwierzytelnianiem po stronie serwera / reverse proxy.",
)
BACKUPS_IN_DIRECTORY = Rule(
    "INZ-002", HIGH, 538,
    "Publicznie dostępne kopie zapasowe lub poufne pliki w katalogu",
    "W publicznie dostępnym katalogu widoczne są pliki kopii zapasowych, klucze, logi lub pliki "
    "konfiguracyjne, które nie powinny być udostępniane w internecie.",
    "Wyłącz listowanie katalogów na serwerze WWW, przenieś kopie zapasowe i pliki robocze poza "
    "katalog publiczny oraz wprowadź kontrolę dostępu.",
)
DIRECTORY_LISTING = Rule(
    "INZ-003", MEDIUM, 548,
    "Włączone publiczne listowanie katalogu na serwerze",
    "Serwer wyświetla pełną listę plików w katalogu zamiast blokować do niego dostęp.",
    "Wyłącz opcję autoindex / directory listing w konfiguracji serwera WWW.",
)
API_DOCS = Rule(
    "INZ-004", LOW, 200,
    "Publicznie dostępna dokumentacja API (Swagger / OpenAPI)",
    "Dokumentacja techniczna API (Swagger/OpenAPI) jest dostępna publicznie bez logowania, co "
    "ułatwia osobom z zewnątrz poznanie wszystkich punktów końcowych.",
    "Wyłącz publiczny dostęp do dokumentacji Swagger/OpenAPI w środowisku produkcyjnym lub "
    "ogranicz ją do sieci wewnętrznej.",
)
INTERNAL_FILE = Rule(
    "INZ-005", MEDIUM, 200,
    "{label}",
    "Zasób {path} zwraca wewnętrzne informacje konfiguracyjne lub techniczne bez wymaganego "
    "uwierzytelniania.",
    "Zablokuj publiczny dostęp do ścieżki {path} w konfiguracji serwera WWW i wymagaj "
    "odpowiednich uprawnień administratora.",
)
GRAPHQL_INTROSPECTION = Rule(
    "INZ-006", MEDIUM, 200,
    "Włączona introspekcja API GraphQL bez uwierzytelniania",
    "Endpoint /graphql pozwala dowolnemu użytkownikowi pobrać pełny schemat typów, zapytań i "
    "mutacji API za pomocą zapytania introspekcyjnego.",
    "Wyłącz introspekcję GraphQL w środowisku produkcyjnym oraz wymagaj uwierzytelniania.",
)
ROBOTS_PATHS = Rule(
    "INZ-007", LOW, 538,
    "Ścieżki ukryte w robots.txt są dostępne publicznie",
    "Plik robots.txt wymienia ścieżki wyłączone z indeksowania, które nadal są publicznie "
    "dostępne bez logowania. robots.txt nie jest mechanizmem ochrony dostępu.",
    "Zabezpiecz wrażliwe katalogi uwierzytelnianiem po stronie serwera zamiast polegać "
    "wyłącznie na wpisach Disallow w pliku robots.txt.",
)
CORS_WITH_CREDENTIALS = Rule(
    "INZ-008", HIGH, 942,
    "Krytyczna konfiguracja CORS z poświadczeniami (Access-Control-Allow-Credentials)",
    "Serwer akceptuje żądania z dowolnej domeny (Origin) i jednocześnie zezwala na przesyłanie "
    "ciasteczek sesyjnych (Access-Control-Allow-Credentials: true).",
    "Ogranicz nagłówek Access-Control-Allow-Origin wyłącznie do jawnej listy zaufanych domen i "
    "nie odbijaj niezweryfikowanego nagłówka Origin.",
)
CROSSDOMAIN_WILDCARD = Rule(
    "INZ-008", MEDIUM, 942,
    'Zbyt szeroka polityka crossdomain.xml (domain="*")',
    "Plik crossdomain.xml zezwala na dostęp z dowolnej domeny zewnętrznej.",
    "Ogranicz wpisy w crossdomain.xml do zaufanych domen lub usuń zbędny plik.",
)
TRACE_METHOD = Rule(
    "INZ-009", MEDIUM, 693,
    "Włączona niebezpieczna metoda HTTP (TRACE/TRACK)",
    "Serwer zezwala na metodę HTTP TRACE/TRACK, która może ułatwiać wyciek nagłówków sesji.",
    "Wyłącz obsługę metod TRACE i TRACK w konfiguracji serwera WWW.",
)
WORDPRESS_USERS = Rule(
    "INZ-010", MEDIUM, 200,
    "Publiczne ujawnianie listy użytkowników WordPress (REST API)",
    "Endpoint /wp-json/wp/v2/users zwraca bez logowania loginy (slugi) kont użytkowników "
    "WordPress, co ułatwia ataki na panel logowania.",
    "Zablokuj dostęp niezalogowanych użytkowników do /wp-json/wp/v2/users za pomocą filtru "
    "rest_endpoints lub wtyczki bezpieczeństwa.",
)
WORDPRESS_XMLRPC = Rule(
    "INZ-011", MEDIUM, 16,
    "Aktywny interfejs WordPress XML-RPC (/xmlrpc.php)",
    "Interfejs /xmlrpc.php jest włączony i przyjmuje żądania POST, co poszerza powierzchnię "
    "ataku (m.in. masowe próby logowania i nadużycia pingback).",
    "Zablokuj dostęp do /xmlrpc.php w konfiguracji serwera (.htaccess / Nginx), jeśli nie jest używany.",
)
ERROR_LOG = Rule(
    "INZ-012", MEDIUM, 532,
    "Publicznie dostępny plik dziennika błędów (debug.log / error_log)",
    "Plik {path} jest dostępny publicznie i zawiera komunikaty błędów oraz ścieżki wewnętrzne serwera.",
    "Usuń lub zablokuj publiczny dostęp do {path} i wyłącz WP_DEBUG_LOG na produkcji.",
)
WORDPRESS_VERSION = Rule(
    "INZ-012", LOW, 200,
    "Plik readme.html ujawnia wersję systemu WordPress",
    "Publiczny plik /readme.html ujawnia zainstalowaną wersję CMS WordPress.",
    "Usuń plik /readme.html lub zablokuj dostęp do niego na serwerze WWW.",
)
NO_HTTPS = Rule(
    "INZ-013", MEDIUM, 319,
    "Strona dostępna po nieszyfrowanym HTTP (brak przekierowania na HTTPS)",
    "Połączenie HTTP ze stroną nie jest automatycznie przekierowywane na szyfrowane połączenie "
    "HTTPS, co naraża ruch użytkowników na podsłuch w otwartych sieciach.",
    "Skonfiguruj stałe przekierowanie 301 z HTTP na HTTPS oraz włącz nagłówek HSTS.",
)
NO_HSTS = Rule(
    "INZ-013", LOW, 319,
    "Brak nagłówka Strict-Transport-Security (HSTS) na połączeniu HTTPS",
    "Strona działa przez HTTPS, ale nie wysyła nagłówka HSTS wymuszającego szyfrowanie.",
    "Dodaj nagłówek Strict-Transport-Security: max-age=31536000; includeSubDomains.",
)
WEAK_SESSION_COOKIE = Rule(
    "INZ-014", MEDIUM, 1004,
    "Ciasteczko sesyjne bez wymaganych flag bezpieczeństwa",
    "Ciasteczko sesyjne lub uwierzytelniające zostało ustawione bez flag ochronnych (HttpOnly, "
    "SameSite lub Secure), co zwiększa ryzyko jego przejęcia.",
    "Ustaw flagi HttpOnly, SameSite=Lax (lub Strict) oraz Secure dla wszystkich ciasteczek sesyjnych.",
)
DATABASE_PANEL = Rule(
    "INZ-015", MEDIUM, 200,
    "Publicznie dostępny panel administracyjny bazy danych ({label})",
    "Panel zarządzania bazą danych ({label}) jest dostępny publicznie pod {path}, co naraża bazę "
    "na próby nieautoryzowanego logowania.",
    "Ogranicz dostęp do {path} wyłącznie do VPN / zaufanych adresów IP lub usuń panel z serwera produkcyjnego.",
)
BACKUP_ARCHIVE = Rule(
    "INZ-016", HIGH, 530,
    "Publicznie dostępna kopia zapasowa bazy lub archiwum (.sql / .zip / .tar.gz)",
    "Wykryto publicznie dostępną kopię zapasową bazy danych lub archiwum projektu. Atakujący "
    "może pobrać pełny kod źródłowy albo dane użytkowników.",
    "Natychmiast usuń archiwa i zrzuty SQL z katalogu publicznego serwera WWW i przenieś je poza webroot.",
)
SOURCE_MAP = Rule(
    "INZ-017", LOW, 540,
    "Publicznie dostępna mapa kodu źródłowego JavaScript (.map)",
    "Pliki Source Map (.map) ujawniają pełny, nieobfuskowany kod źródłowy aplikacji front-endowej "
    "wraz z komentarzami i strukturą katalogów.",
    "Wyłącz generowanie i publikację plików .map w wersji produkcyjnej (np. ustaw productionSourceMap: false).",
)
SECRET_IN_HTML = Rule(
    "INZ-018", HIGH, 798,
    "Wykryto potencjalny klucz API lub sekret w kodzie strony",
    "W publicznie dostępnej treści HTML strony znaleziono wzorzec przypominający klucz API, "
    "token dostępu lub klucz prywatny.",
    "Unieważnij i wygeneruj nowe klucze, usuń je z kodu klienta i przechowuj sekrety wyłącznie "
    "po stronie serwera (zmienne środowiskowe).",
    Confidence.MEDIUM,
)
MISSING_HEADERS = Rule(
    "INZ-019", LOW, 693,
    "Brak kluczowych nagłówków bezpieczeństwa przeglądarki",
    "Odpowiedź główna HTML nie zawiera części zalecanych nagłówków ochronnych przeglądarki (CSP, "
    "X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).",
    "Dodaj brakujące nagłówki bezpieczeństwa w konfiguracji serwera WWW lub reverse proxy.",
)
VERSION_IN_HEADERS = Rule(
    "INZ-020", LOW, 200,
    "Ujawniona wersja serwera lub technologii w nagłówkach HTTP",
    "Nagłówki HTTP ujawniają dokładną nazwę lub numer wersji serwera/frameworka, co ułatwia "
    "atakującemu dobór znanych exploitów.",
    "Ukryj numery wersji i nagłówki X-Powered-By / Server (np. server_tokens off w Nginx, "
    "ServerTokens Prod w Apache).",
)
MIXED_CONTENT = Rule(
    "INZ-021", MEDIUM, 311,
    "Aktywna mieszana zawartość (HTTP wewnątrz strony HTTPS)",
    "Strona szyfrowana (HTTPS) odwołuje się do skryptów, ramek lub formularzy po nieszyfrowanym protokole HTTP.",
    "Zmień wszystkie adresy zasobów i akcji formularzy na https:// lub dodaj CSP upgrade-insecure-requests.",
)
CONFIG_FILE = Rule(
    "INZ-022", HIGH, 538,
    "{label}",
    "Plik {path} jest publicznie dostępny bez uwierzytelniania i może ujawniać strukturę "
    "repozytorium, dane logowania lub konfigurację serwera.",
    "Zablokuj publiczny dostęp do {path} na serwerze WWW i zmień ewentualnie ujawnione hasła/klucze.",
)
INSTALLER = Rule(
    "INZ-023", HIGH, 489,
    "Publicznie dostępny skrypt instalacyjny lub konfiguracji bazy danych",
    "Skrypt instalacyjny lub resetowania bazy danych (/setup.php, /install.php) jest dostępny "
    "publicznie bez uwierzytelniania. Może umożliwić przejęcie lub wyczyszczenie bazy.",
    "Usuń pliki instalacyjne po wdrożeniu aplikacji lub zablokuj dostęp do nich na serwerze WWW.",
)
ERROR_MESSAGES = Rule(
    "INZ-024", MEDIUM, 209,
    "Ujawnione komunikaty błędów lub diagnostyki na publicznej stronie",
    "Aplikacja wypisuje w odpowiedzi HTML surowe ostrzeżenia PHP, ślady stosu lub błędy bazy "
    "danych (włączony tryb debugowania / display_errors).",
    "Wyłącz wyświetlanie błędów dla użytkowników końcowych (display_errors = Off w PHP / DEBUG = "
    "False) i kieruj je wyłącznie do prywatnych logów.",
)
END_OF_LIFE = Rule(
    "INZ-025", HIGH, 1104,
    "Niewspierana (EOL) wersja oprogramowania serwera lub PHP",
    "Nagłówki HTTP wskazują na przestarzałą, niewspieraną wersję PHP lub serwera WWW, dla której "
    "nie są już wydawane poprawki bezpieczeństwa.",
    "Zaktualizuj PHP i serwer WWW do aktualnej, wspieranej gałęzi LTS oraz ukryj nagłówki wersji.",
)
BAD_CERTIFICATE = Rule(
    "INZ-026", HIGH, 295,
    "Przeglądarka odrzuca certyfikat strony ({label})",
    "Certyfikat HTTPS jest nieprawidłowy, więc odwiedzający widzą ostrzeżenie zamiast strony, a "
    "połączenia nie da się odróżnić od podstawionego.",
    "Wystaw nowy certyfikat dla tej domeny (np. bezpłatny Let's Encrypt), zainstaluj go razem z "
    "certyfikatami pośrednimi i włącz automatyczne odnawianie.",
)
CERTIFICATE_EXPIRES = Rule(
    "INZ-026", MEDIUM, 298,
    "Certyfikat strony wkrótce wygaśnie",
    "Certyfikat HTTPS straci ważność w ciągu kilkunastu dni. Po tym terminie przeglądarki "
    "zablokują wejście na stronę ostrzeżeniem.",
    "Odnów certyfikat i sprawdź, czy automatyczne odnawianie działa (np. certbot renew --dry-run).",
)
NO_DMARC = Rule(
    "INZ-027", MEDIUM, 290,
    "Domena nie mówi, co robić z fałszywymi e-mailami (brak DMARC)",
    "Domena nie ma rekordu DMARC, więc skrzynki odbiorców nie wiedzą, co zrobić z wiadomością, "
    "która tylko udaje Twoją firmę.",
    "Dodaj w DNS rekord DMARC z polityką p=none i czytaj raporty. Gdy Twoje wiadomości przechodzą, "
    "zmień politykę na p=quarantine, a potem na p=reject.",
)
DMARC_ONLY_WATCHES = Rule(
    "INZ-028", LOW, 290,
    "DMARC tylko obserwuje i nie blokuje fałszywych e-maili (p=none)",
    "Domena zbiera raporty o fałszywych wiadomościach, ale nie prosi skrzynek odbiorców, żeby je odrzucały.",
    "Sprawdź w raportach, czy Twoje wiadomości przechodzą, i zmień politykę na p=quarantine, a potem na p=reject.",
)
NO_SPF = Rule(
    "INZ-029", MEDIUM, 290,
    "Domena nie podaje, które serwery wysyłają jej e-maile (brak SPF)",
    "Bez rekordu SPF skrzynki odbiorców nie odróżnią serwera Twojej firmy od obcego.",
    "Dodaj w DNS rekord SPF z listą serwerów, które wysyłają pocztę Twojej firmy.",
)
SPF_ALLOWS_EVERYONE = Rule(
    "INZ-030", HIGH, 290,
    "SPF pozwala każdemu wysyłać e-maile z Twojej domeny (+all)",
    "Rekord SPF kończy się na +all, czyli uznaje każdy serwer na świecie za serwer Twojej firmy. "
    "Fałszywe wiadomości przechodzą wtedy kontrolę jak prawdziwe.",
    "Zamień +all na ~all albo -all i sprawdź, czy lista serwerów w rekordzie jest pełna.",
)
SPF_BROKEN = Rule(
    "INZ-031", MEDIUM, 290,
    "Rekord SPF nie chroni domeny: {label}",
    "Domena ma rekord SPF, ale w tej postaci skrzynki odbiorców go pomijają albo niczego nie odrzucają.",
    "Zostaw jeden rekord SPF, usuń z niego nieużywane wpisy include i zakończ go na ~all albo -all.",
)
