# Escudo Soberano v1.1.0

Aplicación Android de ciberdefensa **100 % offline** para personas hispanohablantes, con énfasis en Venezuela y LatAm. Protege contra estafas por SMS/WhatsApp, rastreadores y dominios de phishing, y guarda secretos en una bóveda cifrada local.

No hay telemetría, analítica de terceros ni APIs en la nube.

## Qué incluye

- **Protección DNS local** mediante `VpnService`. El perfil Cotidiano carga una lista negra predeterminada (anuncios, rastreadores, malware y phishing) en el primer arranque. Puedes importar o exportar listas propias.
- **Respuesta DNS limpia**: si el DNS de salida no responde, la app devuelve `SERVFAIL` al teléfono para que el sitio no quede colgado.
- **Recuperación del servicio**: rearranque `START_STICKY`, VPN siempre activa de Android y autoinicio tras reinicio si la protección estaba encendida.
- **Aviso de evasión DNS**: detecta DNS privado de Android y riesgo IPv6/DoH, con pasos claros para corregirlo.
- **Revisor de mensajes y enlaces**: motor antiestafa v2 con marcas locales (BDV, Banesco, Mercantil, Provincial, BNC, Bancamiga, Pago Móvil, Cashea, Sistema Patria, Zoom, MRW, Domesa, Tealca, Binance/USDT).
- **Bóveda cifrada**: AES-256-GCM en Android Keystore, apertura/exportación de documentos, búsqueda, generador de contraseñas y respaldo cifrado con PBKDF2-HMAC-SHA256 + AES-256-GCM.

## Requisitos

- Android 8.0 (API 26) o superior
- Android Studio o JDK 17 + Android SDK 35
- Un PIN, patrón o huella para usar la bóveda

## Compilar

```bash
./gradlew test
./gradlew assembleRelease
```

El APK de release sale sin firmar (`app/build/outputs/apk/release/app-release-unsigned.apk`) salvo que configures la firma.

## Firma y publicación

1. Genera un almacén de claves propio (no lo subas al repositorio):

```bash
keytool -genkeypair -v -keystore escudo-soberano-release.jks -alias escudo -keyalg RSA -keysize 4096 -validity 10000
```

2. Firma el APK:

```bash
apksigner sign --ks escudo-soberano-release.jks --ks-key-alias escudo \
  --out escudo-soberano-v1.1.0.apk \
  app/build/outputs/apk/release/app-release-unsigned.apk
apksigner verify --verbose escudo-soberano-v1.1.0.apk
```

3. En GitHub Actions, configura estos secretos del repositorio:

- `KEYSTORE_BASE64`: el `.jks` codificado en Base64
- `KEYSTORE_PASSWORD`
- `KEY_ALIAS`
- `KEY_PASSWORD`

El workflow `.github/workflows/android-release.yml` ejecuta pruebas, genera el APK, lo firma si los secretos existen y publica artefactos. Un tag `v*` crea un GitHub Release.

## Documentación

- [Guía rápida](GUIA_RAPIDA.md)
- [Política de privacidad](PRIVACY_POLICY.md)
- [Informe de ciberdefensa](CYBERDEFENSE_REPORT.md)

## Limitaciones honestas

- El filtro DNS no puede inspeccionar el contenido HTTPS de las páginas.
- DNS privado, DoH del navegador o IPv6 pueden evadir parte del filtro; la app lo advierte.
- Android puede detener la VPN si la optimización de batería es agresiva (Xiaomi, Samsung, Tecno, Motorola).
- La bóveda depende del bloqueo de pantalla del teléfono. Si cambias huellas o PIN, Android puede invalidar la clave: usa el respaldo cifrado.
