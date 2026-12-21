# Política de privacidad — Escudo Soberano v1.1.0

Escudo Soberano funciona **en tu teléfono**. No crea cuentas, no pide correo y no envía tus datos a servidores de la aplicación.

## Qué se queda en el dispositivo

- Lista de sitios bloqueados y sitios de confianza
- Registro local de consultas DNS (dominio, hora, acción)
- Historial local del revisor de mensajes
- Contenido de la bóveda, cifrado con AES-256-GCM

## Qué no hacemos

- No hay telemetría oculta
- No hay analítica de terceros
- No usamos APIs de inteligencia artificial en la nube
- No vendemos ni compartimos datos personales

## Red

La app declara el permiso de Internet **solo** para reenviar las consultas DNS permitidas al servidor DNS que tú eliges (por ejemplo Quad9, Cloudflare o AdGuard). Esas consultas salen de tu teléfono hacia ese resolutor, igual que ocurriría sin el filtro. Escudo Soberano no opera un servidor propio.

## Bóveda y respaldos

Los secretos se cifran con la clave del teléfono, protegida por huella o PIN. Si exportas un respaldo, el archivo se cifra con la contraseña que tú eliges. Guárdalo fuera del teléfono. Si olvidas esa contraseña, el respaldo no se puede recuperar.

## Permisos

- VPN: para filtrar DNS en el dispositivo
- Internet: para reenviar consultas permitidas
- Notificaciones: para mostrar que la protección está activa
- Arranque: para reactivar la protección si la dejaste encendida
- Biometría: para abrir la bóveda

## Contacto

Esta política describe el comportamiento de la versión 1.1.0. Si una versión futura cambiara el tratamiento de datos, se actualizará este documento.
