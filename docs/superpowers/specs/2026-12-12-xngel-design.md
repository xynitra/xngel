# Xngel · diseño

Fecha: 12-dic-2026 · Estado: borrador para aprobar · Nombre: Xngel («ex-en-yel», abreviado XNL).
Diagrama técnico: `2026-12-12-xngel-arquitectura.html` (mismo lugar que este archivo).

## 1. Para qué

Diego mantiene las PCs de su familia y de conocidos (la última, la laptop de la hija de la vecina el 11-dic). Quiere una herramienta propia, en Rust, que en cada mantenimiento revise la PC y deje un informe claro de lo que encontró, y que además pueda dejar la PC mejor protegida: navegador blindado y, más adelante, descargas peligrosas a cuarentena.

Va al lado de ESET o Defender, no en su lugar. Todo gratis: sin certificados pagados ni driver de kernel. Mismo modo de trabajo que Ruxer TV: spec, planes por etapas, tareas una por una con el OK de Diego.

## 2. Metas, lo que no es y lo que sería un fracaso

**Metas**
- Revisión a pedido que termina sola y deja un informe en HTML (para leer) y JSON (para comparar con la siguiente vez).
- Encontrar lo que un mantenimiento a mano no ve: archivos que coinciden con reglas YARA, programas que arrancan solos sin firma desde carpetas del usuario, persistencia en WMI, eventos raros en los registros de Windows, extensiones y configuración del navegador.
- Blindar el navegador con un comando y poder deshacerlo con otro.
- Más adelante: memoria de procesos, interfaz con Slint, instalador con actualización sola y un servicio que vigila Descargas.

**Lo que no es**
- No es un antivirus que reemplace a ESET o Defender. No frena un .exe antes de que arranque (eso pide driver con certificado EV) y no aparece en Seguridad de Windows (eso es solo para empresas del programa MVI).
- No es multiplataforma: solo Windows 10 y 11 de 64 bits.
- No borra nada por su cuenta en los planes 1 a 4. El informe dice qué hacer; Diego decide.
- No manda telemetría. Lo único que sale de la PC son consultas de hash a VirusTotal, y solo si hay clave configurada.

**Sería un fracaso si**
- Llena el informe de falsos positivos y Diego deja de leerlo.
- Rompe algo en la PC de un familiar (DNS sin internet, navegador que no abre) y no hay forma simple de volver atrás.
- ESET o Defender lo borran o lo bloquean cada vez que corre.
- Sube archivos personales de la familia a un servicio externo.
- Se arrastra en una PC vieja hasta volverla inusable mientras revisa.

## 3. Restricciones

- Windows 10/11 x64. Corre como administrador (manifiesto `requireAdministrator`); sin permisos, se niega con un mensaje claro.
- Todo en modo usuario. Sin driver.
- Gratis: sin EV, sin servicios de pago. La API pública de VirusTotal permite 4 consultas por minuto, 500 al día y 15.500 al mes, solo para uso no comercial.
- Convenciones del MCP devkit: código y diagnósticos en inglés, sin comentarios, textos para el usuario fuera del código (archivo de idioma), configuración leída en un solo módulo, datos de referencia como datos y no como literales, una prueba con cada capacidad, y un smoke real antes de dar algo por terminado.
- Rust 1.98.1 y últimas versiones estables de cada crate.
- Sin workflows de GitHub Actions hasta que se pida la firma de SignPath (ver 8). Se compila y se publica a mano.
- Las ventanas de prueba (plan 4) van al segundo monitor (Samsung).

## 4. Decisiones tomadas

| Decisión | Quién | Detalle |
|---|---|---|
| Solo Windows | Diego y Jahir | 12-dic |
| Sin gastar, sin driver | Diego | 12-dic. Bloquear un .exe antes de arrancar queda fuera |
| Protección en modo usuario | Diego | Blindaje del navegador, cuarentena de descargas, cerrar procesos, AMSI |
| VirusTotal por hash | Jahir | Nunca subir archivos |
| Interfaz con Slint | Jahir, aceptado por Diego | Consume mucho menos en Windows que Blitz |
| Planes 1 y 2 primero | Diego | Lo útil para mantenimientos |
| Código abierto, GPL-3.0 | Mía | Ver 8. Permite usar Slint bajo GPL-3 y pedir SignPath |
| Un solo repo público con código y releases | Mía | Con el código abierto, un repo de releases aparte sobra |
| Planes 1 y 2 sin ventana, .exe portátil | Mía | Consola + informe que se abre en el navegador; se lleva en USB |
| Instalador y actualización sola en el plan 4 | Mía | Llegan con la interfaz; el servicio del plan 5 los necesita |
| Blindaje dentro del plan 2 | Mía | Usa lo mismo que la revisión del navegador |
| Nada se borra solo hasta el plan 5 | Mía | Evita perder archivos por un falso positivo |
| Un crate hasta el plan 5 | Mía | Se separa en workspace cuando aparece el servicio |
| Firma con certificado propio | Mía | SignPath después, si lo aceptan |
| Smart App Control | Diego | Se apaga durante el mantenimiento y se vuelve a encender; SignPath se pide apenas salga el plan 1 |
| Jahir escribe código | Diego | Cada plan reparte tareas entre Diego y Jahir; lo de cada uno se revisa antes de unir |
| Nombre | Jahir | Xngel («ex-en-yel», abreviado XNL), el ángel guardián con la X de Xynitra |

## 5. Arquitectura

### 5.1 Programas por etapa

- **Planes 1 a 3:** un solo `xngel.exe` de consola, portátil, firmado. Comandos (los nombres finales los decide el constructor; aquí van en español):
  - `revisar [--rapida | --completa] [--carpeta <ruta>]... [--dias-eventos N] [--sin-virustotal] [--salida <carpeta>]`
  - `blindar [--bloquear-extension <id>]...` y `restaurar`
  - `reglas` (actualiza reglas ahora)
  - `virustotal clave` (guarda la clave)
- **Plan 4:** el mismo programa abre la ventana de Slint si se ejecuta sin comandos. Instalador Inno Setup para toda la PC y actualización sola.
- **Plan 5:** workspace con cuatro piezas: `core` (biblioteca), `app` (consola + ventana + aviso en la bandeja), `guard` (servicio de Windows como LocalSystem) y `amsi` (DLL del proveedor AMSI).

### 5.2 Módulos del crate (planes 1 y 2)

| Módulo | Qué hace |
|---|---|
| `config` | Único lugar que conoce rutas y ajustes. Todo lo demás le pregunta |
| `rules::yara` | Baja el paquete core de YARA Forge (última release en GitHub), verifica su SHA-256 con el `digest` del asset, compila con `yara_x::Compiler` y guarda las reglas compiladas con `Rules::serialize` |
| `rules::sigma` | Baja `sigma_core.zip` de la última release de SigmaHQ y se queda con las reglas de Windows |
| `scan::files` | Arma la lista de archivos, la recorre en paralelo (un `yara_x::Scanner` por hilo sobre las mismas `Rules`) con límite de tamaño y tiempo por archivo |
| `trust` | Firma de un archivo con WinVerifyTrust: firma propia y, si no tiene, firma por catálogo (muchos binarios de Windows solo están firmados por catálogo) |
| `startup` | Arranque: claves Run y parecidas, carpetas de inicio, tareas programadas, servicios, suscripciones WMI |
| `events` | Lee los registros de eventos con EvtQuery/EvtRender y los pasa por las reglas Sigma |
| `browser` | Estado del navegador (DNS, políticas, extensiones) y los comandos blindar/restaurar |
| `virustotal` | Cliente de la API v3 por hash, con cola de 4 por minuto y caché |
| `findings` | Modelo único de hallazgo y su severidad |
| `report` | Informe HTML (plantillas askama) y JSON (serde) |
| `system` | Datos de la PC: nombre, Windows, antivirus instalados (WMI `root\SecurityCenter2`), estado de Defender y de Smart App Control |
| `i18n` | Textos para el usuario, en español primero |

Más adelante: `memory` (plan 3), `ui` y `update` (plan 4), `quarantine`, `watch` y `notify` (plan 5).

### 5.3 Flujo de `revisar`

1. Verifica que corre como administrador; si no, sale con motivo.
2. Lee la configuración.
3. Reglas listas: usa las compiladas en caché; si no hay o pasaron 7 días, intenta bajar la última release; sin internet sigue con la caché y lo dice en el informe; sin caché ni internet, la parte de YARA se marca como no hecha (nunca en silencio).
4. Corre los detectores: archivos, arranque, eventos, navegador. Prioridad baja del proceso para no trabar la PC.
5. Junta los ejecutables sospechosos (sin firma en carpetas del usuario, coincidencias de YARA) y pregunta su hash a VirusTotal si hay clave, dentro del límite.
6. Arma los hallazgos, escribe el informe HTML y el JSON, y abre el HTML.
7. Código de salida: 0 sin hallazgos de severidad media o alta, 1 con hallazgos, 2 si algo no se pudo revisar.

### 5.4 Qué revisa cada parte

**Archivos (plan 1)**
- Rápida (por defecto): por cada perfil en `C:\Users`: Descargas, Escritorio, `AppData\Local\Temp`, `AppData\Roaming` y `AppData\Local` (sin cachés de navegador grandes); además `C:\ProgramData`, `C:\Windows\Temp`, `C:\Users\Public` y las carpetas de inicio. Meta: menos de 10 minutos en una laptop con SSD.
- Completa: todos los discos fijos.
- Archivos más grandes que el límite (sugerido 100 MB) se saltan y se cuentan en el informe.
- No se descomprimen ZIP ni instaladores en el plan 1.

**Arranque y firmas (plan 2)**
- Registro (HKLM y cada HKU cargado): Run, RunOnce, Policies\Explorer\Run, Winlogon (Shell, Userinit), IFEO Debugger, AppInit_DLLs.
- Carpetas de inicio (todos los usuarios y cada perfil).
- Tareas programadas: XML de `C:\Windows\System32\Tasks`, acciones Exec.
- Servicios y drivers: ImagePath y tipo de inicio.
- WMI: enlaces de `root\subscription` con CommandLineEventConsumer o ActiveScriptEventConsumer.
- Para cada entrada: ruta real (expandir variables, separar argumentos, mirar dentro de rundll32, regsvr32, powershell, wscript, mshta), si existe, SHA-256, firma, y tipo de carpeta (sistema, Program Files o carpeta que el usuario puede escribir).

**Eventos (plan 2)**
- Canales: Security, System, Application, PowerShell Operational y Windows PowerShell, Defender Operational, TaskScheduler Operational y Sysmon si existe. Últimos 7 días por defecto.
- Cada evento se convierte en un mapa de campos con los nombres que usan las reglas Sigma. La tabla que dice qué `logsource` de Sigma va con qué canal es un archivo de datos, no código.
- Motor: el plan 2 empieza probando `sigma-rust` 0.7.0 (MIT/Apache) con eventos reales. Si no alcanza, se toma como referencia el motor y el mapeo de Rustinel (Apache-2.0, se puede reusar código citándolo).

**Navegador (plan 2)**
- Estado: DNS de cada adaptador activo, políticas de Chrome y Edge, extensiones de cada perfil (nombre, ID, versión, si vino de la tienda, permisos amplios). Firefox se marca como «no cubierto».
- `blindar` (decisión mía tras la revisión: que nunca deje una PC sin internet cuando Diego no está):
  - Chrome y Edge: DNS cifrado con Quad9 en modo `automatic` (`DnsOverHttpsMode=automatic`, plantilla `https://dns.quad9.net/dns-query`). Si Quad9 falla o la red lo bloquea (portal cautivo, red de colegio), el navegador vuelve solo al DNS normal. Chrome con `SafeBrowsingProtectionLevel=2`, Edge con SmartScreen y bloqueo de aplicaciones no deseadas.
  - El DNS del sistema no se toca por defecto. Con `--dns-sistema` (pensado para PCs de escritorio con red fija) se ponen 9.9.9.9 y 149.112.112.112; IPv6 2620:fe::fe y 2620:fe::9.
  - Con `--registros` se prepara Windows para que la próxima revisión tenga qué leer: auditoría de procesos nuevos con línea de comando (4688), registro de bloques de script de PowerShell (4104), historial del Programador de tareas y registros más grandes. Sin esto, muchas reglas Sigma no tienen datos; el informe dice cuáles quedaron sin datos.
  - `ExtensionInstallBlocklist` solo con los ID que Diego pase.
  - Antes de cambiar, guarda los valores previos; `restaurar` los repone (también lo de `--dns-sistema` y `--registros`).
- Chrome muestra «administrado por tu organización» cuando hay políticas; el informe lo explica.
- Sin verificar: si todas estas políticas se aplican en una PC sin dominio. Es lo primero que se prueba en esa parte del plan 2, en la PC de Diego, con `chrome://policy`.

**VirusTotal (plan 2)**
- La clave viaja con Diego y nunca se guarda en la PC revisada (decisión mía): se lee de un archivo `virustotal.key` junto al .exe (el USB), de una variable de entorno o de una opción. Desde el plan 4, en la PC de Diego, se guarda en su Administrador de credenciales.
- La API gratis es solo para uso no comercial: en trabajos cobrados se corre con `--sin-virustotal`.
- Solo se consultan hashes (SHA-256) de ejecutables sospechosos. Nunca se sube un archivo.
- Tope por revisión (sugerido 60 consultas, unos 15 minutos) y caché por hash de 7 días.
- Sin clave, se salta y el informe lo dice.

**Memoria (plan 3)**
- Procesos con `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`, regiones confirmadas privadas o de imagen con permiso de ejecución, leídas por trozos y pasadas a `yara_x::blocks::Scanner`.
- El escaneo por bloques no admite módulos (`pe`, `hash` y otros), así que la memoria usa un juego aparte con las reglas que no importan módulos.
- Procesos protegidos que no se pueden leer se listan como «no revisado».

### 5.5 Hallazgo

Un solo tipo para todo: tipo (archivo, arranque, evento, navegador, memoria), severidad (alta, media, baja, info), qué se encontró, dónde, por qué y qué hacer.

Si viene de una regla: nombre, autor, licencia y fuente de la regla. Es obligatorio: DRL 1.1 y CC BY piden nombrar al autor donde se muestre una coincidencia.

Severidad sugerida (el constructor la ajusta con datos reales):
- YARA: por el `score` que pone YARA Forge.
- Sigma: por su `level`.
- Sin firma en carpeta del usuario: media.
- VirusTotal con 5 o más motores: alta; con 1 a 4: media.

### 5.6 Informe

- HTML autocontenido (estilos dentro, sin scripts externos) en español.
- Arriba: PC, Windows, antivirus instalados, estado de Defender y de Smart App Control, DNS en uso, versión de las reglas, duración y conteos.
- Después, los hallazgos agrupados por severidad, y al final lo que no se pudo revisar.
- El JSON lleva lo mismo y un número de versión del formato.
- Se guarda en `%ProgramData%\Xngel\reports\` y, con `--salida`, también donde diga Diego (por ejemplo, el USB).
- Funciona también por SSH (decisión mía): sin sesión de escritorio no intenta abrir el HTML y deja la ruta del informe en la consola.
- Cada hallazgo lleva un ID estable (huella de tipo, ruta y regla) desde el plan 1. Desde el plan 2, si hay un JSON anterior de esa PC, el informe marca lo nuevo desde la última revisión.

### 5.7 Datos en disco

`%ProgramData%\Xngel\` con permisos solo para Administradores y SYSTEM:
- `rules\` (paquetes bajados y reglas compiladas)
- `reports\`
- `virustotal-cache.json`
- `blindaje-backup.json`
- `config.toml`
- `quarantine\` (desde el plan 5)

Sin base de datos en los planes 1 a 3.

## 6. Planes

| Plan | Qué entrega | Listo cuando |
|---|---|---|
| 1. Archivos con YARA-X e informe | Repo, `xngel.exe` firmado y portátil, reglas YARA Forge core, revisión rápida y completa, informe HTML y JSON | Corre en la PC de Diego y en una PC de la familia, con informe legible y tiempos medidos |
| 2. Arranque, firmas, eventos, VirusTotal y blindaje | Detectores de arranque, firmas, eventos con Sigma, VirusTotal, estado del navegador, blindar y restaurar | Probado en 2 PCs reales, con blindar y restaurar ida y vuelta sin perder internet |
| 3. Memoria de procesos | Escaneo de memoria por bloques | Corre en la PC de Diego sin colgarse y lista lo no revisado |
| 4. Interfaz, instalador y actualización | Ventana Slint (maquetas primero, para aprobar), Inno Setup para toda la PC, actualización desde las releases del repo con SHA-256, reglas al día al abrir | Actualización real de una versión a otra probada en la PC de Diego |
| 5. Protección | Servicio, vigilante de Descargas, procesos nuevos, cuarentena con restaurar, aviso en la bandeja, AMSI experimental | Una descarga de prueba (archivo inofensivo con marca de prueba) va a cuarentena y avisa |

Cada plan se escribe con superpowers:writing-plans cuando el anterior está cerrado. Cada tarea termina con pruebas, commit y el OK de Diego.

## 7. Pruebas y verificación

- Pruebas unitarias sin tocar Windows para lo que es lógica: leer XML de tareas, separar líneas de comando, mapear eventos a campos Sigma, severidad, armar el informe.
- Smoke real en la PC de Diego al cerrar cada tarea que toca Windows.
- YARA se prueba con archivos inofensivos y una regla propia de prueba. No se baja malware real ni se usa EICAR (ESET lo pondría en cuarentena).
- El blindaje se prueba en la PC de Diego y se restaura en la misma sesión.
- Al cerrar cada plan: los `find_*` del devkit sobre lo tocado y una revisión de código.

## 8. Publicación, licencia y firma

- **Repo:** público en GitHub (`xynitra/xngel`, la organización de Diego y Jahir), con el código y las releases en el mismo repo. Commits según la convención del devkit. Push solo con permiso de Diego.
- **Licencia: GPL-3.0-only.**
  - Slint se usa bajo GPL-3, sin la licencia gratis propietaria. Así todo el proyecto es open source y se puede pedir SignPath.
  - Las demás piezas (MIT, Apache, BSD, CC0) son compatibles.
  - Además permite reusar código de Loki-RS y Chainsaw (GPL-3) citándolo. Hayabusa (RPL 1.5) sigue siendo solo referencia.
- **Firma, ahora:**
  - Un certificado de firma propio, creado una vez en la PC de Diego. El `.pfx` va con contraseña, fuera del repo y fuera de OneDrive.
  - Los .exe se firman con sello de tiempo gratis, para que la firma siga válida cuando venza el certificado.
  - En cada PC que Diego mantiene se instala la parte pública del certificado. En los planes 1 a 3, con un paso que se documenta en el README; desde el plan 4, lo hace el instalador.
  - Un .exe que corre desde el USB no lleva la marca de descarga, así que SmartScreen no aparece.
  - **Smart App Control sí lo bloquea.** Verificado el 12-dic: solo deja correr programas que Microsoft reconoce o firmados por una autoridad de su programa de raíces; un certificado propio no cuenta. En PCs con Smart App Control encendido hay que apagarlo durante el mantenimiento y volver a encenderlo (desde la actualización de abril de 2026 ya se puede sin reinstalar), o tener la firma de SignPath. El informe muestra su estado.
- **Firma, después:**
  - Pedir SignPath Foundation apenas salga la release del plan 1: en los planes 1 a 3 no hay Slint, así que la duda de abajo todavía no aplica.
  - Duda: SignPath exige licencia OSI «sin doble licencia comercial» en todos los componentes, y Slint se ofrece como GPL-3 o comercial. Antes de pedirlo, se les pregunta por correo.
  - Si no lo aceptan, se sigue con el certificado propio.
  - Para SignPath hará falta un workflow de GitHub Actions que corra solo al subir la etiqueta de una versión.
- **Releases:**
  - Planes 1 a 3: un ZIP con el .exe firmado.
  - Desde el plan 4: el instalador. La app busca versiones nuevas al abrir, baja el instalador, verifica el SHA-256 del asset y lo corre en silencio, como Ruxer.
  - Las reglas no van dentro del instalador: cada PC las baja.

## 9. Licencias

| Pieza | Licencia | Qué pide |
|---|---|---|
| yara-x 1.25.0 | BSD-3 | Aviso en `licenses/` |
| windows 0.101, wmi 0.18.4, evtx 0.17, sigma-rust 0.7.0, askama 0.16, clap 4.6, serde, reqwest 0.13, ferrisetw 1.2 | MIT/Apache | Aviso en `licenses/` |
| notify 9 | CC0 | Nada |
| Slint 1.19 | GPL-3 (opción elegida) | El proyecto en GPL-3 |
| Inno Setup | Licencia propia, gratis también comercial | Aviso |
| Reglas YARA Forge core (20261206, 5.074 reglas) | Cada una la suya: CC BY-SA 4.0 (1.621), DRL 1.1 (381), Volexity (135), BSD-2 (57), otras (33) | Autor y licencia en cada hallazgo; no se redistribuyen |
| Reglas SigmaHQ | DRL 1.1 | Autor en cada hallazgo |
| Quad9 | Servicio gratis | Nada |
| VirusTotal API pública | Términos de VirusTotal | Solo uso no comercial |

Leída el 22-dic: la licencia de Volexity es BSD-2-Clause. Como las reglas no se redistribuyen (cada PC las baja), alcanza con nombrar autor y licencia en el informe.

## 10. Riesgos

- **ESET o Defender marcan la herramienta:** lee muchos archivos y, desde el plan 3, memoria. Se firma, se prueba con ESET en el plan 1 y se documenta cómo agregar una exclusión.
- **Falsos positivos de YARA Forge core:** el informe muestra el score y la regla. Nada se borra solo.
- **Políticas de Chrome y Edge que no se aplican en PCs sin dominio:** se prueba primero.
- **sigma-rust poco usado (47 mil descargas, última versión nov-2025):** se prueba al inicio del plan 2; Rustinel es el respaldo.
- **SignPath podría no aceptar Slint:** el certificado propio sigue sirviendo.
- **El proveedor AMSI podría no cargar con un certificado propio:** es la última tarea del plan 5 y experimental; si no carga, se quita.
- **PCs viejas:** prioridad baja, hilos = núcleos menos uno, y la revisión rápida por defecto.
- **ferrisetw sin versión nueva desde jun-2024:** en el plan 5, el respaldo es el evento WMI `Win32_ProcessStartTrace`.

## 11. Lo que queda al constructor

- Nombres finales de comandos y opciones.
- Crates auxiliares: barra de progreso, hilos, ZIP y TOML.
- Límites exactos: tamaño de archivo, tiempos, tope de VirusTotal y días de eventos.
- La lista exacta de cachés que se saltan.
- Cómo se ve el informe HTML, dentro de lo de 5.6.
- La tabla de mapeo de Sigma.
- El mecanismo de i18n, siempre que los textos vivan fuera del código.
- El orden de las tareas dentro de cada plan.
