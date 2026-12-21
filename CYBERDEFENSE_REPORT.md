# Informe de ciberdefensa — Escudo Soberano v1.1.0

Fecha de verificación: 21 de diciembre de 2026  
Entorno: JDK 17, Android SDK 35, `./gradlew test` y `./gradlew assembleRelease`

## Resultado global

| Comando | Resultado |
|---|---|
| `./gradlew test` | **55/55 pruebas en verde** (0 fallos, 0 errores, 0 omitidas) |
| `./gradlew assembleRelease` | **APK release generado** con R8 (`minifyEnabled` + `shrinkResources`) |

AGP 9 de este proyecto expone `testDebugUnitTest` y `test`. No existe la tarea `testReleaseUnitTest`; `./gradlew test` ejecuta la suite unitaria completa.

## Suites ejecutadas

| Suite | Pruebas | Fallos | Qué verifica |
|---|---:|---:|---|
| `DnsFirewallCyberdefenseTest` | 7 | 0 | NXDOMAIN, SERVFAIL, paquetes malformados, Aislamiento Total, lista predeterminada, IDN español/CDN |
| `AntiScamCorpusTest` | 2 | 0 | 27 estafas VE/LatAm en Medio/Crítico y 14 casos legítimos en Bajo |
| `VaultCryptoBackupTest` | 4 | 0 | AES-256-GCM, manipulación, respaldo, contraseña incorrecta, exportación byte a byte |
| `HeuristicEngineTest` | 9 | 0 | Homógrafos, Punycode, acortadores, DGA, smishing, falsos positivos |
| `DnsPacketParserTest` | 3 | 0 | Parseo IPv4/UDP/53 y respuesta NXDOMAIN |
| `ContextAndAuditPdfTest` | 12 | 0 | Perfiles, fail-closed, PDF, onboarding |
| `BovedaHardeningTest` | 10 | 0 | Migración de claves, biometría, borrador, portapapeles |
| `VaultPayloadAndMigrationTest` | 4 | 0 | Integridad SHA-256 y migraciones Room |
| `HostsListParserTest` | 2 | 0 | Parseo hosts e IPv4 |
| `ExampleRobolectricTest` | 1 | 0 | Nombre de la app |
| `ExampleUnitTest` | 1 | 0 | Humo aritmético |
| **Total** | **55** | **0** | |

## Defensas verificadas

### Cortafuegos DNS y paquetes

- Un dominio bloqueado produce una respuesta DNS válida con `RCODE=NXDOMAIN` (3).
- Si el DNS de salida no responde, el parser construye `SERVFAIL` (`RCODE=2`) con el mismo Transaction ID. El servicio escribe ese paquete al TUN; ya no hay descarte silencioso.
- Paquetes truncados, con longitud IP imposible, basura o `length > buffer` se ignoran (`null`) sin excepción.
- Aislamiento Total bloquea cualquier dominio que no esté en la lista blanca.
- La lista predeterminada empaquetada (`assets/default_blocklist.txt`, 269 dominios tras retirar un tracker de Yahoo) se carga en Room y el perfil Cotidiano bloquea `stats.doubleclick.net` por jerarquía de subdominios.
- Tránsito Público permite IDN español (`xn--espaa-rta.gob.ve` → españa) y hosts CDN conocidos, y sigue bloqueando Punycode sospechoso (`xn--bnco-1qa.com`).

### Motor antiestafa v2

Casos adversariales (todos Medio o Crítico), incluyendo:

- BDV `.tk`, Banesco “actualización de datos”, Pago Móvil falso, Cashea en mora, Patria/bono `.ml`
- Dictado de código SMS y petición de código WhatsApp
- Subdominios falsos de Mercantil, Punycode/homógrafo, acortadores, `@` ofuscado

Casos legítimos en riesgo Bajo: sitios oficiales de Banesco, BDV, Mercantil, Provincial, BNC, Bancamiga, Patria, Zoom, MRW, Binance, `información.gob.ve`, Wikipedia, CloudFront y un SMS informativo de horario bancario.

### Bóveda

- Roundtrip AES-256-GCM y rechazo de ciphertext o IV alterados.
- Respaldo PBKDF2-HMAC-SHA256 (310 000 iteraciones) + AES-256-GCM con salt/IV aleatorios.
- Restauración correcta y rechazo de contraseña incorrecta o blob manipulado.
- Exportación de documento: los bytes descifrados coinciden exactamente con el original y con el SHA-256 almacenado.

## Limitaciones honestas del sistema operativo

- El filtro es DNS local. No descifra HTTPS ni lee el contenido de las páginas.
- DNS privado de Android, DoH del navegador e IPv6 pueden resolver nombres fuera del TUN. La app lo detecta y muestra una guía, pero no puede anular esas rutas del sistema.
- Android puede detener `VpnService` por optimización de batería. El autoinicio tras reinicio solo funciona si el usuario ya concedió el permiso VPN y dejó la protección activa.
- Always-on VPN depende de que el usuario lo active en Ajustes de Android.
- La clave de la bóveda vive en Android Keystore y puede invalidarse al cambiar huellas o el bloqueo de pantalla. El respaldo cifrado es la vía de recuperación; sin la contraseña no hay recuperación.
- Al abrir un documento, se descifra a caché temporal y se entrega por `FileProvider`. Al bloquear la bóveda o pasar a segundo plano, esos temporales se sobrescriben y se borran. Un visor externo debe terminar de leer el archivo antes de ese bloqueo.
- El analizador es heurístico y offline: reduce el riesgo, pero no sustituye verificar el sitio oficial del banco.

## Artefacto release

`app/build/outputs/apk/release/app-release-unsigned.apk` (R8 activo). La firma se hace fuera del repositorio o en GitHub Actions cuando existen `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS` y `KEY_PASSWORD`.
