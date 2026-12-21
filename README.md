# Escudo Soberano v1.3.0 — Edición Definitiva 24/7

Aplicación Android de ciberdefensa **100 % offline** en español. Combina filtro DNS, revisión de estafas, vigilancia de APKs, escáner antimalware, escudo de notificaciones, QR seguro, cortafuegos por app, bóveda cifrada y modo pánico, sin cuentas, nube ni rastreo.

## Qué incluye

- Guía de inicio animada en el primer arranque, repetible desde Perfil con **Ver guía de inicio**.
- Cortafuegos DNS local con **4.501 dominios** en 4 categorías conmutables: publicidad, rastreadores, malware y phishing.
- Revisor de SMS/WhatsApp y enlaces, con marcas y frases de Venezuela/LatAm.
- Escáner antimalware: apps fantasma, firmas SHA-256 locales e importables, Desinstalar y Ver permisos.
- Vigilancia 24/7 de APKs nuevos con `PACKAGE_ADDED`, sin sondeo en segundo plano.
- Escudo antiestafas opt-in en notificaciones de WhatsApp, Telegram y SMS.
- Escáner QR 100 % offline con CameraX + ZXing, sin abrir la URL sola.
- Cortafuegos por app: un toque corta Internet a una app sospechosa.
- Auditor offline de apps: troyanos bancarios, robo de OTP, persistencia y stalkerware.
- Índice de seguridad 0–100, bóveda AES-256-GCM, modo pánico y verificador SHA-256.

## Compilar

```bash
./gradlew test
./gradlew assembleRelease
```

## Firma

Configura en GitHub Actions:

- `KEYSTORE_BASE64`
- `KEYSTORE_PASSWORD`
- `KEY_ALIAS`
- `KEY_PASSWORD`

Si faltan, el workflow publica el APK sin firmar.

## Documentación

- [Guía rápida](GUIA_RAPIDA.md)
- [Política de privacidad](PRIVACY_POLICY.md)
- [Informe de ciberdefensa](CYBERDEFENSE_REPORT.md)
