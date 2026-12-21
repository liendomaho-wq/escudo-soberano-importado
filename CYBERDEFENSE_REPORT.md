# Informe de ciberdefensa — Escudo Soberano v1.2.0

Fecha de verificación: 21 de diciembre de 2026  
Entorno: JDK 17, Android SDK 35, `./gradlew test` y `./gradlew assembleRelease`

## Resultado global

| Comando | Resultado |
|---|---|
| `./gradlew test` | **60/60 pruebas en verde** |
| `./gradlew assembleRelease` | **APK release generado con R8** |

## Suites ejecutadas

| Suite | Pruebas | Fallos |
|---|---:|---:|
| `DefinitiveModulesTest` | 5 | 0 |
| `DnsFirewallCyberdefenseTest` | 7 | 0 |
| `AntiScamCorpusTest` | 2 | 0 |
| `VaultCryptoBackupTest` | 4 | 0 |
| `HeuristicEngineTest` | 9 | 0 |
| `DnsPacketParserTest` | 3 | 0 |
| `ContextAndAuditPdfTest` | 12 | 0 |
| `BovedaHardeningTest` | 10 | 0 |
| `VaultPayloadAndMigrationTest` | 4 | 0 |
| `HostsListParserTest` | 2 | 0 |
| `ExampleRobolectricTest` | 1 | 0 |
| `ExampleUnitTest` | 1 | 0 |
| **Total** | **60** | **0** |

## Defensas verificadas en v1.2.0

- Auditor de apps: troyano bancario, ladrón de OTP y stalkerware puntúan alto; calculadora y notas quedan en 0.
- Índice de seguridad: dispositivo débil (Wi-Fi abierta + ADB + sin bloqueo) queda en crítico; dispositivo endurecido obtiene 100.
- Lista categorizada: **4.501 dominios** (publicidad 1.456, rastreadores 748, malware 743, phishing 1.554), búsqueda indexada y apagado por categoría.
- Modo pánico: cambia a Aislamiento Total y bloquea la bóveda.
- SHA-256: un byte alterado hace fallar la comparación.

También se mantienen las defensas v1.1.0: SERVFAIL, lista inicial, bóveda, respaldo y corpus antiestafa.

## Limitaciones honestas

- El filtro es DNS local y no descifra HTTPS.
- DNS privado, DoH e IPv6 pueden evadir parte del filtro.
- El auditor de apps ve permisos y servicios activos; no analiza el código interno de cada APK.
- El índice de Wi-Fi es una estimación local y puede variar según la versión de Android.
- Android puede detener la VPN por batería.
- La clave de la bóveda puede invalidarse al cambiar huellas o PIN.

## Artefacto

`app/build/outputs/apk/release/app-release-unsigned.apk`
