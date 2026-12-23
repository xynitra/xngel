# Xngel

Revisor de PCs con Windows en Rust, de Diego y Jahir (organización xynitra). Revisa los archivos con las reglas core de YARA Forge y deja un informe en HTML y JSON. Va al lado de ESET o Defender, no en su lugar.

## Dónde está cada cosa

- Diseño: `docs/superpowers/specs/2026-12-12-xngel-design.md` (la referencia de qué tiene que hacer).
- Planes: `docs/superpowers/plans/`, uno por etapa; cada tarea dice archivos, interfaces y pruebas.
- `src/main.rs` solo llama a `xngel::run()`; toda la lógica y las pruebas viven en la biblioteca (`src/lib.rs` y sus módulos).
- Textos para el usuario: `locales/es.json`, con `t!` de rust-i18n.
- Listas de referencia: `data/*.json`.
- Logo e ícono: `assets/` (guía en `assets/logo/GUIA.md`); el ícono entra al .exe desde `build.rs`.
- Scripts: `scripts/smoke.ps1` (prueba real como administrador), `scripts/new-cert.ps1` y `scripts/release.ps1` (firma y ZIP).

## Reglas

- Solo Windows 10/11 x64. Corre como administrador (manifiesto en `build.rs`, solo para el binario).
- Código, identificadores y diagnósticos en inglés; sin comentarios ni emoji. Solo se registran errores reales, en stderr.
- Ningún texto para el usuario en Rust. Claves camelCase agrupadas por tema; la lógica devuelve claves, no textos; nada de plurales con `if`.
- La configuración (archivo y variables de entorno) se lee solo en `src/config.rs`.
- No borra ni mueve archivos y no sube nada. La única red es GitHub, para bajar las reglas.
- Pruebas sin malware real ni EICAR: YARA se prueba con `tests/fixtures/marker.yar`.
- Cada tarea en su rama (`task-N-<tema>`) y su PR a `master`; el otro la revisa antes de unir.
- Commits convencionales en minúscula, sin `Co-Authored-By`. Sin workflows de GitHub Actions.
- README y este archivo sin raya larga y sin salto de línea al final.

## Comandos

- `cargo test`: todas las pruebas, sin elevar.
- `cargo build --release`: el .exe pide administrador al abrirse.
- `cargo about generate about.hbs -o dist/THIRD-PARTY-LICENSES.html`: licencias de las bibliotecas; una licencia que no está en `about.toml` hace fallar el comando.