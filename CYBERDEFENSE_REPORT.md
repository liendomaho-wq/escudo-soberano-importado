# Informe de ciberdefensa — Escudo Soberano v1.3.0

Fecha de verificación: 21 de diciembre de 2026  
Entorno: JDK 17, Android SDK 35, `./gradlew test` y `./gradlew assembleRelease`

## Resultado global

| Comando | Resultado |
|---|---|
| `./gradlew test` | **66/66 pruebas en verde** |
| `./gradlew assembleRelease` | **APK release generado con R8** |

## Suites ejecutadas

| Suite | Pruebas | Fallos |
|---|---:|---:|
| `Realtime247ModulesTest` | 6 | 0 |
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
| **Total** | **66** | **0** |

## Defensas verificadas en v1.3.0

- App fantasma sin icono + overlay + Internet: marcada Alto/Crítico.
- Firma SHA-256 local: un hash conocido dispara `KNOWN_SIGNATURE`.
- `PACKAGE_ADDED`: APK sideload con accesibilidad/SMS alerta; WhatsApp de Play Store no alerta.
- Notificaciones: CICPC + código de WhatsApp y sorteo falso de Farmatodo alertan; un chat familiar no. El veredicto no retiene el texto original.
- QR: `multa-transito-falsa.tk` en lista negra queda en Peligro; `https://www.banesco.com/` queda Seguro.
- Cortafuegos por app: la regla de bloqueo se persiste y se recarga.

También se mantienen las defensas v1.2.0: lista de **4.501 dominios**, índice 0–100, modo pánico, SHA-256, SERVFAIL, bóveda y corpus antiestafa.

## Notas honestas de batería y sistema

- La vigilancia de APKs y el escudo de notificaciones son por eventos: no hay bucles de sondeo.
- El escáner QR usa la cámara solo mientras esa tarjeta está abierta.
- El cortafuegos por app usa un solo `VpnService`. Con apps bloqueadas, esas apps entran al túnel y su tráfico se descarta; las demás salen del VPN y siguen con Internet. En ese modo el filtro DNS no cubre a las apps permitidas, porque Android no deja mezclar dos VPN.
- DNS privado, DoH e IPv6 pueden evadir parte del filtro DNS.
- Android puede detener la VPN o el listener de notificaciones por batería o por ajustes restringidos en APKs instalados a mano.
- La tabla de firmas incluida trae la muestra de prueba EICAR y admite importar listas nuevas; no pretende ser un antivirus comercial completo.

## Artefacto

`app/build/outputs/apk/release/app-release-unsigned.apk`
