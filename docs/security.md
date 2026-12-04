# Säkerhet – Utpost

*Mall (M8). Byt ut exempelraderna mot era egna fynd. Minst tre rader ska ha ett riktigt fynd, en fix i en PR och ett test som var rött före fixen. "Gäller inte oss, för …" är också ett svar – men bara om det är sant. Listan följer OWASP Top 10 (2025).*

**Datum:** 2026-12-04
**Hotbilden i en mening:** ______ (vad är värt att skydda i Utpost, och vem är angriparen? Användarnas turer och bilder, redaktionens guider, och – när vi lanserar – kontona. Angriparen är oftast ett skript, inte en person.)

## Autentiseringen (M8)

- Lösenord: ______ (hur lagras de, med vilket schema? Var i koden?)
- Token: ______ (vad står i den, hur länge gäller den, var ligger den i klienten, vad händer vid omladdning?)
- Skyddade routes: ______ (vilka anrop kräver token, vilka kräver rollen editor, och var sitter kontrollen – i klientens router eller i API:et?)

## OWASP Top 10 – genomgång

| # | Risk | Gäller oss? | Vad vi hittade (fil, endpoint) | Vad vi gjorde (PR) | Kontroll (testet som var rött före fixen, eller curl) |
|---|---|---|---|---|---|
| A01 | Broken Access Control | ja | `PUT /api/guides/:id` (`api/src/routes/guides.ts`) hade varken token-, roll- eller valideringskontroll ("auth kommer sen") – vem som helst kunde skriva om en guide | `requireUser`, `requireRole('editor')`, `validate(guideUpdateSchema)` och `idParam` på routen ([PR #1](https://github.com/Mirko143-spec/utpost-security-labb-miran/pull/1)) | testerna i *A01 – redaktionens routes*: *PUT /api/guides/:id utan token ger 401*, *en medlem får inte ändra guider (403)*, *en redaktör kan ändra – och får en validerad guide tillbaka* (400 vid ogiltig difficulty). Röda mot mallen: [Integration-körningen](https://github.com/Mirko143-spec/utpost-security-labb-miran/actions/runs/47292782886/job/144904950714) (fick 200 i stället för 401/403/400) |
| A02 | Security Misconfiguration | ja | `app.use(cors())` = `Access-Control-Allow-Origin: *`; inga säkerhetsheaders från nginx; `server_tokens` på (`Server: nginx/1.27.x`); båda Dockerfilerna utan `USER` (Trivy DS-0002) | CORS borttagen ([PR #1](https://github.com/Mirko143-spec/utpost-security-labb-miran/pull/1)); `client/security-headers.conf` i varje location, `server_tokens off`, `no-store` på `/api` och `/graphql`, `USER node` i `api/Dockerfile`, motiverat undantag för nginx i `.trivyignore` ([PR #2](https://github.com/Mirko143-spec/utpost-security-labb-miran/pull/2)) | testet *API:et skickar ingen Access-Control-Allow-Origin* (rött mot mallen: fick `'*'`, [körningen](https://github.com/Mirko143-spec/utpost-security-labb-miran/actions/runs/47292782886/job/144904950714)); Trivy DS-0002 ([röd körning](https://github.com/Mirko143-spec/utpost-security-labb-miran/actions/runs/47293978445/job/144908886275)); ZAP baseline 10038, 10021, 10020, 10036 = FAIL i `.zap/rules.tsv` ([röd körning](https://github.com/Mirko143-spec/utpost-security-labb-miran/actions/runs/47294714702/job/144911320243), FAIL-NEW: 4 → 0); `curl -I http://localhost:3001/` visar CSP; `docker compose exec api id` → `uid=1000(node)` |
| A03 | Software Supply Chain Failures | ja | `npm audit --omit=dev`: 8 sårbarheter (1 moderate, 6 high, 1 critical). Värst: `proxy-addr` (critical, transitiv via express, IP spoofing via IPv4-mapped IPv6 trust subnet, fix via `npm audit fix`). `drizzle-orm` (high, direkt, SQL injection via felaktigt escapade identifierare) krävde ny major 0.36 → 0.45. Trivy på api-imagen: 7 HIGH i Alpine-paketen (openssl `libcrypto3`/`libssl3`, `busybox`) – inte i någon lockfil | `npm audit fix` ×2 + `drizzle-orm@^0.45.4` → 0 sårbarheter; `apk upgrade --no-cache` och npm/npx borttagna ur api-imagen → Trivy image 0 ([PR #2](https://github.com/Mirko143-spec/utpost-security-labb-miran/pull/2)) | jobbet *Säkerhet*: [första röda körningen](https://github.com/Mirko143-spec/utpost-security-labb-miran/actions/runs/47293429747/job/144907090117) på *Beroenden – npm audit*; skannern säger nej: [PR #3](https://github.com/Mirko143-spec/utpost-security-labb-miran/pull/3) (Express 4.17.1 med flit, rött på npm audit – 17 sårbarheter, 2 critical – stängd utan merge) |
| A04 | Cryptographic Failures | | | | |
| A05 | Injection | | | | |
| A06 | Insecure Design | | | | |
| A07 | Authentication Failures | | | | |
| A08 | Software or Data Integrity Failures | | | | |
| A09 | Security Logging & Alerting Failures | | | | |
| A10 | Mishandling of Exceptional Conditions | | | | |

## Validering av indata

______ (var sitter valideringen, vilka scheman finns, vad händer vid ogiltig indata – svarskoden och formen på svaret?)

## Headers vi sätter (nginx)

Alla sätts i `client/security-headers.conf`, som inkluderas i **varje** location i `client/nginx.conf.template` (nginx ärver inte `add_header` till en location som har egna `add_header` – `/assets/` och `/api/` har det). Alla med `always`, så de följer med även på felsvar.

- `Content-Security-Policy` – bara egna skript (`script-src 'self'`, inga inline-skript), `frame-ancestors 'none'`, `object-src 'none'`. `style-src` tillåter `'unsafe-inline'` (v-html-innehåll kan ha style-attribut) – därför WARN 10055 i ZAP, med flit.
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `server_tokens off` i server-blocket – `Server: nginx` utan version.
- `Cache-Control: no-store` på `/api/` och `/graphql`.

HSTS sätts inte än (lokalt körs http). Kontroll: `curl -I` mot `localhost:3001/`, en fil under `/assets/` och `/api/health`.

## Skanning i pipelinen

Jobbet *Säkerhet* i `.github/workflows/ci.yml` kör på varje PR och push till `main`, parallellt med de andra jobben. Stegen ligger billigast först; ett rött steg stoppar resten.

| Steg | Verktyg | Hittar | Rött när |
|---|---|---|---|
| Beroenden – npm audit | `npm audit --omit=dev --audit-level=high` (SCA) | kända sårbarheter i produktionsberoendena i `package-lock.json` | high eller critical |
| Repot – Trivy | Trivy `fs`, `vuln,secret,misconfig` | sårbarheter i lockfilen (annan databas än npm), hemligheter i alla filer, misstag i Dockerfiles | HIGH/CRITICAL med fix |
| Imagen – Trivy | Trivy `image` på `utpost-api` (efter `docker compose up --build --wait`) | Alpine-paket, Node och npm-paket i den färdiga imagen – det ingen lockfil vet om | HIGH/CRITICAL med fix |
| Appen – ZAP baseline | ZAP baseline (DAST) mot `http://localhost:3001` (nginx i client-containern) | saknade säkerhetsheaders, läckt serverversion – bara det servern svarar | en regel som är FAIL i `.zap/rules.tsv` |

**Undantag:** `.trivyignore` – `DS-0002` för `client/Dockerfile` (nginx startar som root för port 80 och byter själv till användaren `nginx`; omprövas inför produktion). `.zap/rules.tsv` – FAIL: 10038, 10021, 10020, 10036; WARN: 10063, 10098; resten IGNORE, varje rad med motivering.

**Första röda körningarna:** npm audit 8 sårbarheter; Trivy fs DS-0002 i `api/Dockerfile` och `client/Dockerfile`, inga hemligheter; Trivy image 7 HIGH i Alpine (openssl, busybox); ZAP FAIL-NEW: 4 (10020, 10021, 10036, 10038). Efter fixarna: 0 / 0 / 0 / FAIL-NEW: 0 (WARN 10055 kvar med flit).

**Tid:** ~2,5 min på `main` (bygget av imagerna och ZAP:s spindling dominerar).

## Kända brister (medvetet kvar)

- **nginx i client-imagen kör som root i master-processen** (DS-0002, undantag i `.trivyignore`). Alternativet är `nginxinc/nginx-unprivileged` på port 8080 – ett beslut inför produktion.
- **client-imagen skannas inte av Trivy** – bara `utpost-api`. ZAP varnade före `server_tokens off` för *nginx Version with Known Vulnerabilities* (20020) på `nginx:1.27-alpine`; att versionen inte längre syns lagar inte nginx. Nästa steg: Trivy `image` även på `utpost-client` och en nyare nginx-bas.
- **CSP tillåter `'unsafe-inline'` för stilar** (ZAP WARN 10055) – v-html-innehållet kan ha style-attribut.
- **Ingen HSTS** – lokalt körs http; sätts när allt är https.
