# Escudo Soberano v1.2.0 — Edición Definitiva

Aplicación Android de ciberdefensa **100 % offline** en español. Combina filtro DNS, revisión de estafas, auditor de apps, índice de seguridad, bóveda cifrada, modo pánico y verificador SHA-256, sin cuentas, nube ni rastreo.

## Qué incluye

- Guía de inicio animada en el primer arranque, repetible desde Perfil con **Ver guía de inicio**.
- Cortafuegos DNS local con **4.501 dominios** en 4 categorías conmutables: publicidad, rastreadores, malware y phishing.
- Revisor de SMS/WhatsApp y enlaces, con marcas y frases de Venezuela/LatAm.
- Auditor offline de apps: troyanos bancarios, robo de OTP, persistencia y stalkerware.
- Índice de seguridad 0–100: Wi-Fi abierta, proxy, DNS privado, ADB, bloqueo de pantalla, firewall y lista de amenazas.
- Bóveda AES-256-GCM, respaldo cifrado, modo pánico y mosaico de Ajustes rápidos.
- Verificador SHA-256 de archivos y APKs.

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
