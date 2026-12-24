# Interní ankety HMC GAMES

Jednoduchá anketní aplikace v jednom Go binárním souboru běžící v Docker kontejneru. Používá HMAC autentizaci a žádnou databázi — jen otázku, 2–10 odpovědí, uložení do JSONu a přehled hlasujících.

Autentizaci zajišťuje nadřazená gateway ve Fredově Tesseract LASAGNA přes Google OAuth 2.0 a seznam povolených uživatelů. Po přihlášení vytváří autentizační cookie podepsanou přes HMAC pomocí souboru `hmcg_secret` (stejný soubor musí být nasazený v obou projektech).

## Co to umí

- Vytváření anket (otázka + 2–10 odpovědí) a jejich mazání.
- Hlasování pod zvoleným `username` (uložené v `localStorage`, včetně zvýraznění vlastního hlasu).
- Podpora bezpečnostního PINu a jeho změny.
- Ochrana proti duplicitnímu hlasování stejného uživatele v jedné anketě (kontrola na backendu).
- Přehled hlasujících včetně zvolené odpovědi pod každou anketou (uživatelé mohou hlasovat i anonymně pod vymyšlenou přezdívkou).
- Atomický zápis do JSONu přes dočasný soubor (`polls.json.tmp` → `polls.json`).
- Development mód přes `ENV` nebo proměnnou v `docker-compose.yml`.

## Struktura

```text
.
├── .env
├── CHANGELOG.md
├── Dockerfile
├── Makefile
├── docker-compose.yml
├── go.mod
├── hmcg_secret
├── main.go
└── data/
    ├── access.log
    └── polls.json
