# PatchProof — Polskie podsumowanie zgłoszenia na Tydzień Programistów 2027 (*DeveloperWeek 2027 Hackathon*)

## 1. Zweryfikowane zasady i terminy konkursu (czas warszawski CET)
- **Strona hackathonu na Devpost:** https://developerweek-2027-hackathon.devpost.com/
- **Oficjalne zasady (Dokument Google):** https://docs.google.com/document/d/e/2PACX-1vTczA7eXTZP2fhHCfBAoOO-YGiq5zDNg9XO7OtEp-zm29tjG4beMWKoE9MBq6MkmJkydl3vSehtwofL/pub
- **Start hackathonu online:** poniedziałek, **25.01.2027 o 19:00 CET** (10:00 AM PST).
- **Ostateczny termin zgłoszeń:** czwartek, **11.02.2027 o 19:00 CET** (10:00 AM PST) — po tej godzinie projekty nie są przyjmowane.
- **Pokaz Top 5 i ogłoszenie zwycięzców:** noc z 11 na 12.02.2027, **00:00 – 00:45 CET** (15:00 – 15:45 PST).
- **Nagroda główna (*Overall Winner*):** pakiet o wartości **12 500 USD** (głośniki Amazon Echo, całoroczne wejściówki DevNetwork Premium All-Access na wszystkie konferencje 2027 oraz wyróżnienie w newsletterze do 60 000 odbiorców).
- **Status ścieżek sponsorskich (ważna informacja!):** Na stronie Devpost widnieje 9 ścieżek sponsorskich o łącznej puli **11 000 USD w gotówce** (Crusoe, Databricks, Spotify, Red Hat ×2, MESCIUS ×2, Descope, Nimble, SerpApi, GitKraken — po 1 000 USD każda), ale **wszystkie 9 mają na dziś status „W styczniu 2027” (*Coming in January 2027*)** — ich szczegółowe wymagania nie zostały jeszcze opublikowane. Na stronie `developerweek.com/hackathon/` widnieje dodatkowo wyzwanie **Kilo – Dla Programistów, Przez Programistów** (*Kilo – For Devs, By Devs*, pula 4 000 USD: 1. miejsce 1 500 USD gotówki + 1 500 kredytów Kilo).
- **Dlaczego zbudowaliśmy PatchProof pod ścieżkę główną (*Overall Track*):** Regulamin wprost pozwala zgłosić dowolną aplikację bez wybierania ścieżki sponsorskiej (Runda 1 ocenia wszystkie projekty pod kątem: **1. Postęp**, **2. Koncepcja — realny problem**, **3. Wykonalność — potencjał startupowy**), a po ogłoszeniu zadań sponsorskich w styczniu 2027 możesz w 1 kliknięciu dopisać projekt również do pasujących ścieżek (np. GitKraken, Red Hat, Databricks).
- **Uwaga organizacyjna:** Strona Devpost wymaga wstępnej rejestracji **zarówno na Devpost, jak i na Eventbrite**.

---

## 2. Pełne polskie tłumaczenie zgłoszenia (odpowiednik `devpost-ready-to-paste.txt`)

- **Nazwa projektu (*What's Your Project Called*):** `PatchProof`
- **Krótki opis (*Here's the Elevator Pitch*):** Deterministyczny silnik przedmerge’owej weryfikacji promienia rażenia zmian, dryfu kontraktów AST i bezpieczeństwa CWE, który zatrzymuje ryzykowne pull requesty generowane przez AI w poniżej 4 milisekund i wystawia odporny na manipulacje dowód audytowy SHA-256.
- **Użyte technologie (*It's Built With*):** Python, FastAPI, Pydantic, moduł AST, Uvicorn, pytest, Docker, HTML5, CSS3, JavaScript, SVG.

### Pełna historia projektu (*Here's the Whole Story* — tłumaczenie na polski)
**Inspiracja (Koncepcja — realny problem):**
Zespoły inżynierskie w latach 2026–2027 łączą od 5 do 10 razy więcej pull requestów wygenerowanych przez agentów kodujących AI, niż ludzie są w stanie dogłębnie przejrzeć. Tradycyjne CI/CD sprawdza wyłącznie, czy istniejące testy przechodzą — nie oblicza jednak międzyplikowego, przechodniego promienia rażenia w grafie wywołań AST, nie wykrywa cichego łamania sygnatur API u odbiorców, nie wyłapuje deterministycznie nowych luk bezpieczeństwa CWE (bez halucynacji modeli językowych) i nie generuje kryptograficznego dowodu spełnienia polityki przed scaleniem kodu.

**Co robi projekt (Postęp — kompletne wdrożenie):**
PatchProof to gotowy, skonteneryzowany silnik weryfikacji przed scaleniem kodu z analizatorem statycznym Python AST, API REST (FastAPI), interaktywnym panelem webowym w trybie ciemnym oraz narzędziem wiersza poleceń (CLI) do CI/CD:
1. **Międzyplikowy graf wywołań AST i promień rażenia:** Parsuje pliki bazowe i docelowe Pythona modułem `ast`, wydobywa funkcje, funkcje asynchroniczne, klasy, metody oraz miejsca wywołań, a następnie przeszukuje graf wsteczny algorytmem BFS, wizualizując zmienione symbole (skok 0), bezpośrednich wywołujących (skok 1), pośrednich wywołujących (skok 2+) i powiązane testy na interaktywnym grafie SVG.
2. **Wykrywanie łamiącego dryfu kontraktów API:** Porównuje sygnatury AST między wersją bazową i nową, wyłapując usunięte symbole publiczne, zamianę `async`/`sync`, usunięte parametry, nowe wymagane parametry oraz zmianę typu zwracanego — wraz z listą wszystkich dotkniętych funkcji w innych plikach.
3. **12 deterministycznych reguł bezpieczeństwa i niezawodności (zero halucynacji LLM):** Wykrywa wyłącznie *nowo wprowadzone* problemy: zaszyte klucze API/sekrety (CWE-798), `eval`/`exec` (CWE-95), `subprocess(..., shell=True)` (CWE-78), `os.system` (CWE-78), wstrzyknięcia SQL przez f-stringi/interpolację (CWE-89), niebezpieczną deserializację `pickle` (CWE-502), `yaml.load` bez `SafeLoader` (CWE-502), wyłączoną weryfikację TLS `verify=False` (CWE-295), słabe skróty `md5`/`sha1` (CWE-327), gołe bloki `except:` (CWE-755), mutowalne argumenty domyślne (CWE-665) oraz zapomniane wywołania `print()` w kodzie produkcyjnym (CWE-532).
4. **Mapowanie testów, werdykt bramki i dowód SHA-256:** Wskazuje niepokryte testami zmienione symbole, generuje minimalną komendę `pytest`, wylicza deterministyczny wynik ryzyka 0–100, wydaje werdykt `APPROVE` / `REVIEW_REQUIRED` / `BLOCK` oraz tworzy kanoniczny skrót SHA-256 (dowód audytowy) i gotowy komentarz pod Pull Request na GitHubie.

**Zmierzone wyniki (realne benchmarki):**
- **Testy automatyczne (`pytest -v`):** **14 / 14 zaliczonych** w **0,40 s**.
- **Benchmark 5 scenariuszy PR:** **100%** dokładności werdyktów (5/5), **Precyzja 1,00**, **Czułość 1,00**, **F1 = 1,00**, **100%** dokładności promienia rażenia.
- **Opóźnienie analizy:** mediana **p50 = 2,32 ms**, **p95 = 3,90 ms**.
- **Test obciążeniowy monorepo (40 plików, 39-skokowy łańcuch wywołań):** mediana **3,34 ms**, wykryte 39 dotkniętych symboli i 2 łamiące dryfy kontraktu (werdykt `BLOCK`).

**Wykonalność i model biznesowy startupu:**
- **Darmowe narzędzie open-source (MIT):** lokalne CLI i akcja GitHub Actions jako szybki punkt wejścia dla programistów.
- **Plan Zespołowy SaaS (29 USD / programista / miesiąc):** automatyczne komentarze w PR na GitHub/GitLab, szablony polityk bezpieczeństwa i analityka ryzyka.
- **Plan Enterprise (self-hosted / air-gapped):** obsługa wielu języków (TypeScript, Go, Java, Rust przez tree-sitter), SSO/RBAC i archiwum podpisanych dowodów SHA-256 pod audyty SOC2 / ISO 27001.

---

## 3. Instrukcja krok po kroku dla Krzysztofa (co kliknąć po polsku)

1. **Upewnij się, że masz rejestrację na Devpost i Eventbrite:**
   - Wejdź na https://developerweek-2027-hackathon.devpost.com/ i sprawdź, czy jesteś zarejestrowany (w regulaminie wymagana jest również bezpłatna rejestracja na Eventbrite pod linkiem ze strony hackathonu).
2. **Wrzuć gotowy film demo na YouTube:**
   - Plik: `/workspace/zarabianie-ai/konkursy/developerweek-2027/demo-video.mp4` (1920×1080, 1 min 53 s, angielski lektor + napisy).
   - Wejdź na YouTube Studio → kliknij **Utwórz** → **Prześlij filmy** → wybierz `demo-video.mp4` → ustaw widoczność na **Publiczny** lub **Niepubliczny** → skopiuj link do filmu.
3. **Złóż zgłoszenie w oknie 25.01.2027 (19:00 CET) – 11.02.2027 (19:00 CET):**
   - Na stronie https://developerweek-2027-hackathon.devpost.com/ kliknij przycisk **Dodaj zgłoszenie** (*Enter a Submission*) / **Rozpocznij projekt** (*Start Project*).
   - Wklej gotowe angielskie treści z pliku `devpost-ready-to-paste.txt`:
     - Nazwa projektu: `PatchProof`
     - Krótki opis (*Elevator Pitch*), Pełna historia (*Here's the Whole Story*) i technologie (*It's Built With*) — gotowe do skopiowania 1:1.
     - Link do kodu (*Try It Out*): `https://github.com/IronCodeTrade/devweek2027-patchproof`
     - Link do filmu demo (*Video Demo*): Twój link z YouTube.
     - Galeria obrazów (*Image Gallery*): wgraj wszystkie 3 zrzuty ekranu 1920×1080 z folderu `screenshots/`.
   - Na kolejnym ekranie sprawdź opublikowane w styczniu 2027 wyzwania sponsorskie (możesz zaznaczyć ścieżkę główną i opcjonalnie pasujące ścieżki sponsorskie, jeśli dołączymy integrację), zaakceptuj regulamin i kliknij **Prześlij do hackathonu** (*Submit to Hackathon*).
