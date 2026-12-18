# Interní ankety HMC

Jednoduchá anketní aplikace v jednom Go binárním souboru běžící v Docker kontejneru. Žádná autentizace, žádná databáze — jen otázka, 2–10 odpovědí, uložení do JSONu a přehled hlasujících.

## Co umí

* Vytvoření ankety (otázka + 2–10 odpovědí) a mazání anket
* Hlasování pod `username` (uložené v `localStorage`, zvýraznění vlastního hlasu)
* Ochrana proti duplicitnímu hlasování stejného uživatele v jedné anketě (kontrola na backendu)
* Seznam hlasujících včetně zvolené odpovědi pod každou anketou
* Atomický zápis do JSONu přes dočasný soubor (`polls.json.tmp` → `polls.json`)

## Struktura

```text
.
├── Dockerfile
├── docker-compose.yml
├── go.mod
├── main.go
└── data/
    └── polls.json
