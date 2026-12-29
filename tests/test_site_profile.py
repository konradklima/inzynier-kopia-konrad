from bezpieczna_strona.audit_checks import Site
from bezpieczna_strona.domain import Confidence, Finding, Location, Severity, Verdict
from bezpieczna_strona.http_client import Certificate, HttpResponse
from bezpieczna_strona.mail_checks import MailDomain
from bezpieczna_strona.site_profile import add_linked_pages, site_profile

URL = "https://www.kwiaty.example.pl"


def page(body="", path="/", status=200, headers=None, cookies=()):
    return HttpResponse(URL + path, URL + path, status, "text/html", body, headers or {}, cookies)


def site(home, **kwargs):
    other = {f"/{number}": page(status=404, path=f"/{number}") for number in range(5)}
    return Site(URL, fetch=lambda url, **kw: None, pages={"/": home, **other}, **kwargs)


def problem(rule_id):
    return Finding(rule_id, "x", Severity.LOW, Confidence.HIGH, Location(URL + "/"), verdict=Verdict.REAL)


def test_companies_are_named_and_own_addresses_are_skipped():
    home = page("""
        <script src="https://www.googletagmanager.com/gtag/js?id=1"></script>
        <script src="/app.js"></script><script src="https://static.kwiaty.example.pl/a.js"></script>
        <img src="//cdn.nieznana.example.com/logo.png"><a href="https://facebook.com/kwiaty">FB</a>
        <link rel="stylesheet" href="https://fonts.googleapis.com/css"><img src="http://[zepsuty">
    """)
    companies = site_profile(site(home), [])["companies"]
    assert [(c["name"], c["purpose"], c["runs_code"]) for c in companies] == [
        ("Google Tag Manager", "statystyki", True),
        ("cdn.nieznana.example.com", "", False),
        ("Google Fonts", "czcionki", False),
    ]


def test_company_from_two_pages_is_counted_once():
    chat = '<script src="https://embed.tawk.to/1/default"></script>'
    shop = site(page(chat))
    shop.pages["/kontakt"] = page(chat, path="/kontakt")
    assert site_profile(shop, [])["companies"] == [
        {"name": "tawk.to", "purpose": "czat", "host": "embed.tawk.to", "runs_code": True, "pages": 2}
    ]


def test_company_added_by_a_script_in_the_page_is_named():
    """Facebook Pixel was shown as a social network without a program and Google Analytics was missing."""
    home = page("""
        <script>!function(f,b,e,v){t=b.createElement(e);t.src=v}(window,document,'script',
          'https://connect.facebook.net/en_US/fbevents.js');</script>
        <noscript><img src="https://www.facebook.com/tr?id=1&ev=PageView&noscript=1"></noscript>
        <script>(function(i,s,o,g){a=s.createElement(o);a.src=g})(window,document,'script','//www.google-analytics.com/analytics.js')</script>
    """)
    companies = site_profile(site(home), [])["companies"]
    assert [(c["name"], c["purpose"], c["runs_code"]) for c in companies] == [
        ("Facebook Pixel", "reklamy", True),
        ("Google Analytics", "statystyki", True),
    ]


def test_link_written_in_a_script_is_not_a_company():
    home = page("""
        <script type="application/ld+json">{"sameAs": ["https://www.facebook.com/kwiaty"]}</script>
        <script>var box = document.createElement("div"); var link = "https://www.facebook.com/kwiaty";</script>
        <script>var info = "https://www.google-analytics.com/analytics.js";</script>
    """)
    assert site_profile(site(home), [])["companies"] == []


def test_similar_address_is_another_company():
    companies = site_profile(site(page('<img src="https://notstripe.com/a.png">')), [])["companies"]
    assert companies[0]["name"] == "notstripe.com"


def test_only_what_was_checked_is_praised():
    praised = " ".join(site_profile(site(page()), [])["good"])
    assert "szyfrowane" in praised and "kopii zapasowych" in praised
    assert "Certyfikat" not in praised and "Ciasteczka" not in praised and "e-maile" not in praised


def test_a_problem_removes_the_praise():
    secured = site(
        page(cookies=("sid=1; HttpOnly; Secure; SameSite=Lax",)),
        certificate=Certificate(days_left=60), mail=MailDomain("example.pl", spf=("v=spf1 -all",), dmarc=("v=DMARC1; p=reject",)),
    )
    good = site_profile(secured, [])["good"]
    assert "Certyfikat jest ważny, zostało dni: 60" in good
    left = site_profile(secured, [problem("INZ-013"), problem("INZ-014"), problem("INZ-016"), problem("INZ-029")])["good"]
    assert len(good) - len(left) == 4


def test_files_are_not_praised_when_the_site_did_not_answer():
    busy = site(page())
    busy.pages.update({f"/{number}": None for number in range(5)})
    assert "kopii" not in " ".join(site_profile(busy, [])["good"])


def test_pages_from_the_menu_are_visited_but_never_log_out():
    asked = []
    links = ("/kontakt", "/oferta.html", "/regulamin.pdf", "/logout", "/wyloguj", "https://inna.example/x", "/szukaj?q=1", "#top")
    shop = site(page("".join(f'<a href="{link}">x</a>' for link in links)))
    shop.fetch = lambda url, **kw: asked.append(url.removeprefix(URL))
    add_linked_pages(shop)
    assert sorted(asked) == ["/kontakt", "/oferta.html"]
