<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/xngel-lockup-dark.svg">
    <img alt="Xngel" src="assets/logo/xngel-lockup.svg" width="360">
  </picture>
</p>

Xngel («ex-en-yel») revisa una PC con Windows en busca de restos de malware y deja un informe en HTML y JSON. Pasa reglas YARA por las carpetas donde suele esconderse el malware (Descargas, Escritorio, AppData, ProgramData, Temp) o por todos los discos, y dice qué encontró, por qué importa y qué hacer.

Es un solo `.exe` que se lleva en un USB: no se instala.

## Qué no es

- **No es un antivirus:** va al lado de ESET o Defender, no en su lugar. No vigila en tiempo real.
- **No toca nada:** no borra ni mueve archivos. Lo que encuentra queda en el informe para que lo decidas tú.
- **No sube nada:** la única conexión es a GitHub, para bajar las reglas.

## Uso

Con doble clic en `xngel.exe` hace la revisión rápida, abre el informe y espera Enter antes de cerrar la ventana. Desde una consola de administrador (el `.exe` lo pide al abrirse) se usan los comandos:

| Comando | Qué hace |
|---|---|
| `xngel scan` | Revisión rápida: las carpetas de riesgo de cada usuario, ProgramData y Temp |
| `xngel scan --full` | Revisa todos los discos fijos |
| `xngel scan --path <carpeta>` | Revisa solo esa carpeta (se puede repetir) |
| `xngel scan --out <carpeta>` | Copia el informe también ahí (por ejemplo, al USB) |
| `xngel scan --no-open` | No abre el informe al terminar |
| `xngel rules` | Baja ahora las reglas al día |

Al terminar, el informe queda en `%ProgramData%\Xngel\reports` y se abre en el navegador.

Códigos de salida:

- **0:** no hay hallazgos de severidad media o alta.
- **1:** hay al menos un hallazgo medio o alto.
- **2:** algo no se pudo revisar (por ejemplo, no había reglas) o hubo un error.

## Datos y configuración

Todo vive en `%ProgramData%\Xngel` (reglas, informes y `config.toml`), con permisos solo para SYSTEM y Administradores. `config.toml` es opcional:

| Clave | Por defecto | Qué cambia |
|---|---|---|
| `max_file_mb` | 100 | Los archivos más grandes se saltan |
| `file_timeout_secs` | 10 | Tiempo máximo por archivo |
| `rules_max_age_days` | 7 | Cada cuánto se bajan reglas nuevas |
| `threads` | núcleos menos 1 | Hilos para revisar |
| `high_score` | 80 | Puntaje de la regla desde el que el hallazgo es alto |
| `medium_score` | 60 | Puntaje desde el que el hallazgo es medio |

## Antes de usarlo en una PC

**Instalar el certificado:** el `.exe` va firmado con un certificado propio. En cada PC, una vez, desde una consola de administrador en la carpeta del ZIP:

```
certutil -addstore -f Root xngel-signing.cer
certutil -addstore -f TrustedPublisher xngel-signing.cer
```

**Smart App Control:** si está encendido, bloquea programas que no conoce. Apágalo durante el mantenimiento y vuelve a encenderlo al terminar, en Seguridad de Windows > Control de aplicaciones y navegador. El informe avisa si está encendido.

**Si ESET lo marca:** Xngel lee muchos archivos seguidos y eso puede parecer sospechoso. Agrega `xngel.exe` a las exclusiones de procesos de la protección en tiempo real de ESET y vuelve a correrlo.

## Reglas de terceros

Las reglas son las del paquete core de [YARA Forge](https://github.com/YARAHQ/yara-forge). No vienen dentro del programa: cada PC las baja de GitHub, verifica su SHA-256 y las guarda compiladas. Cada hallazgo del informe dice qué regla lo marcó, quién la escribió y con qué licencia.

## Compilar

Hace falta Rust 1.98 o más nuevo (MSVC).

- `cargo test`: todas las pruebas, sin elevar.
- `cargo build --release`: deja el `.exe` en `target\release`.
- `scripts\smoke.ps1`: prueba real como administrador; revisa el informe, los permisos y el tiempo.
- `scripts\new-cert.ps1` y `scripts\release.ps1`: crean el certificado (una sola vez) y arman el ZIP firmado.

## Licencia

GPL-3.0. Las licencias de las bibliotecas que usa van en `THIRD-PARTY-LICENSES.html`, dentro del ZIP.