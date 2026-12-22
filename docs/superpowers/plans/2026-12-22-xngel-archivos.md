# Xngel, plan 1: archivos con YARA-X e informe

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Objetivo:** `xngel scan` revisa los archivos de la PC con las reglas core de YARA Forge y deja un informe HTML y JSON; `xngel rules` baja las reglas al día; el .exe sale firmado con el certificado propio dentro de un ZIP de release.

**Arquitectura:** un solo crate `xngel` con biblioteca (`src/lib.rs`, toda la lógica y todas las pruebas) y un binario delgado (`src/main.rs`, el único que lleva el manifiesto de administrador). Un hilo recorre las carpetas y pasa rutas por un canal acotado a N hilos de trabajo; cada hilo crea su propio `yara_x::Scanner` sobre las mismas `Rules`. Las reglas se bajan de la última release de YARA Forge, se verifican con el `digest` del asset, se compilan y se guardan serializadas en `%ProgramData%\Xngel\rules\`.

**Stack:** Rust 1.98.1 (MSVC), yara-x 1.25.0, clap 4.6.10 (`derive`), serde 1.0.230 (`derive`), serde_json 1.0.157, toml 1.2.3, askama 0.16.1, rust-i18n 4.2.4, sha2 0.11.3, hex 0.4.3, walkdir 3.1.1, crossbeam-channel 0.5.17, reqwest 0.13.5 (`default-features = false`, `features = ["blocking", "native-tls", "json"]`: native-tls usa el almacén de certificados de Windows, así funciona con el análisis SSL de ESET), zip 9.10.1 (`default-features = false`, `features = ["deflate"]`), jiff 1.1.1 (`serde`), anyhow 1.0.105, indicatif 0.18.6, windows 0.101.0, windows-registry 0.101.0, wmi 0.18.4; embed-manifest 1.5.1 en build; tempfile 3.27.0 solo en pruebas; cargo-about para los avisos de licencias.

**Spec:** `docs/superpowers/specs/2026-12-12-xngel-design.md` (este plan cubre 5.1 y 5.3, de 5.2 los módulos config, rules::yara, scan::files, findings, report, system e i18n, de 5.4 la parte de Archivos, 5.5 a 5.7, 7 y 8).

**Medido el 22-dic:** release `20261220` de YARA Forge. El asset `yara-forge-rules-core.zip` pesa 1,7 MB, trae `digest` (`sha256:...`, coincide con lo bajado) y adentro `packages/core/yara-rules-core.yar`: 5.088 reglas que yara-x compila sin errores en 3,4 s y que serializadas pesan 8,5 MB. Importan `pe`, `hash` y `dotnet`. Todas traen `author`, `score`, `description`, `source_url` y `license_url` (muchas con `"N/A"`); la licencia real está en `license` (618) o `malpedia_license` (1.621). Las 699 menciones de Volexity son BSD-2-Clause: no hay que excluir nada.

## Reparto

| Tarea | Quién | Empieza |
|---|---|---|
| 1. Base del crate | Diego | ya |
| 2. Configuración | Diego | tras 1 |
| 3. Hallazgos | Diego | tras 2 |
| 4. Reglas de YARA Forge | Diego | tras 3 |
| 5. Recorrido y escaneo | Diego | tras 4 |
| 6. Datos de la PC | Jahir | tras 1, en paralelo con 2 a 5 |
| 7. Informe: modelo, JSON y guardado | Diego | tras 5 y 6 |
| 8. Informe HTML | Jahir | tras 7 |
| 9. Comando scan de punta a punta | Diego | tras 8 |
| 10. Firma, licencias y release | Diego | tras 9 |

«Diego» es Diego con Claude. Cada tarea va en su rama (`task-N-<tema>`) y su PR a `master`; el otro la revisa antes de unir. Push y PR solo con el OK de Diego. Lo que le toca a Jahir se lo pasa Diego.

## Restricciones globales

- Solo Windows 10/11 x64. Crate `xngel`, ejecutable `xngel.exe`.
- Código, identificadores y diagnósticos en inglés; sin comentarios ni emoji. Solo se registran errores reales, en stderr.
- Ningún texto para el usuario en Rust: todo sale de `locales/es.json` con `t!` de rust-i18n. Claves camelCase agrupadas por tema (`cli`, `rules`, `scan`, `findings`, `report`), interpolación con `%{nombre}`. Sin plurales con `if`: se escriben como rótulo («Archivos revisados: %{count}»). La lógica devuelve claves, no textos.
- La configuración se lee solo en `src/config.rs` (incluidas las variables de entorno). Las listas de referencia viven en `data/*.json`, incluidas con `include_str!`.
- Carpeta de datos `%ProgramData%\Xngel\` (`rules\`, `reports\`, `config.toml`), con permisos solo para SYSTEM y Administradores.
- No borra ni mueve archivos. No sube nada. La única red es api.github.com y github.com para las reglas.
- Sin malware real ni EICAR en pruebas: YARA se prueba con `tests/fixtures/marker.yar` (texto marcador `XNGEL-TEST-MARKER-7f3c`).
- Manifiesto `requireAdministrator` solo en el binario (`[[bin]] test = false`): las pruebas corren sin elevar. Las pruebas de humo que piden administrador se lanzan con `powershell -c "(Start-Process <exe> -ArgumentList '<args>' -Verb RunAs -Wait -PassThru).ExitCode"` y Diego acepta el aviso de UAC.
- README y CLAUDE.md sin raya larga y sin salto de línea al final.
- Commits convencionales en minúscula, sin `Co-Authored-By` ni mención a Claude. Sin workflows de GitHub Actions.

## Foco de revisión

1. Archivos de OneDrive que solo están en la nube: leerlos los bajaría todos. Se saltan y se cuentan como «solo en la nube». Prueba: `cloud_placeholder_attributes_are_skipped` (Tarea 5).
2. Falsos positivos de las propias reglas: la carpeta de reglas de Xngel y las firmas de Defender y ESET contienen los mismos textos que buscan las reglas. Se saltan. Prueba: `skips_data_dir_and_av_folders` (Tarea 5).
3. Uniones de carpetas que apuntan a sí mismas (`Application Data` dentro de `AppData\Local`): el recorrido no entra en bucle. Prueba: `walk_does_not_follow_junctions` (Tarea 5).
4. Un archivo con HTML en el nombre (`<script>…</script>.exe`): el informe lo muestra escapado y no ejecuta nada. Prueba: `html_escapes_file_names` (Tarea 8).
5. Reglas bajadas a medias, con digest que no coincide o caché dañada: se sigue con la última caché buena o la parte de YARA queda como no hecha; nunca se usan reglas sin verificar y nunca se cae. Pruebas: `digest_mismatch_keeps_previous_rules` y `corrupt_cache_is_treated_as_missing` (Tarea 4).

## Fuera de este plan

Arranque, firmas, eventos, VirusTotal, navegador, blindar y restaurar, el DNS en la cabecera del informe y marcar lo nuevo desde la última revisión (plan 2); memoria (plan 3); ventana, instalador y actualización (plan 4); servicio, cuarentena y AMSI (plan 5). No se descomprimen ZIP ni instaladores.

---

### Task 1: Base del crate (Diego)

**Files:**
- Create: `Cargo.toml` (lib + `[[bin]] name = "xngel" path = "src/main.rs" test = false`, versión `0.1.0`, `license = "GPL-3.0-only"`), `build.rs`, `.gitignore` (`/target`, `/dist`, `*.pfx`), `LICENSE` (texto de https://www.gnu.org/licenses/gpl-3.0.txt), `CLAUDE.md`, `src/main.rs`, `src/lib.rs`, `src/cli.rs`, `locales/es.json`

**Interfaces:**
- Produces:
```rust
// src/lib.rs
rust_i18n::i18n!("locales", fallback = "es");
pub fn run() -> u8;                      // set_locale("es"), parsea, despacha; devuelve el código de salida
// src/cli.rs
#[derive(Parser)] pub struct Cli { #[command(subcommand)] pub command: Command }
#[derive(Subcommand)] pub enum Command { Scan(ScanArgs), Rules }
#[derive(Args)] pub struct ScanArgs {
    #[arg(long, conflicts_with = "paths")] pub full: bool,
    #[arg(long = "path")] pub paths: Vec<PathBuf>,
    #[arg(long)] pub out: Option<PathBuf>,
    #[arg(long)] pub no_open: bool,
}
// src/main.rs
fn main() -> ExitCode { ExitCode::from(xngel::run()) }
```
- Los textos de ayuda van como `#[command(about = t!("cli.about").to_string())]` y `#[arg(help = t!("cli.full").to_string())]`.
- `build.rs`: `embed_manifest(new_manifest("Xynitra.Xngel").requested_execution_level(ExecutionLevel::RequireAdministrator))` cuando el destino es Windows.
- `CLAUDE.md`: qué es Xngel, dónde están la spec y los planes, la estructura de módulos y las restricciones globales de arriba.

- [ ] **Step 1: Write the failing tests** en `src/cli.rs`

```rust
#[test] fn scan_defaults_to_quick() {
    let Command::Scan(a) = Cli::try_parse_from(["xngel", "scan"]).unwrap().command else { panic!() };
    assert!(!a.full && a.paths.is_empty() && a.out.is_none() && !a.no_open);
}
#[test] fn path_repeats() {
    let Command::Scan(a) = Cli::try_parse_from(["xngel", "scan", "--path", "D:\\a", "--path", "E:\\"]).unwrap().command else { panic!() };
    assert_eq!(a.paths.len(), 2);
}
#[test] fn full_conflicts_with_path() {
    assert!(Cli::try_parse_from(["xngel", "scan", "--full", "--path", "D:\\a"]).is_err());
}
#[test] fn help_comes_from_locale() {
    rust_i18n::set_locale("es");
    assert!(Cli::command().render_help().to_string().contains(&*t!("cli.about")));
}
```

- [ ] **Step 2:** `cargo test cli` → FAIL (no compila).
- [ ] **Step 3:** Implementar lo de Interfaces y las claves `cli.about`, `cli.scan`, `cli.full`, `cli.path`, `cli.out`, `cli.noOpen`, `cli.rules` en `locales/es.json`. `run()` despacha a funciones vacías que devuelven 0 (las llenan las Tareas 4 y 9).
- [ ] **Step 4:** `cargo test` → PASS. `cargo build` y `./target/debug/xngel.exe --help` desde Git Bash sin elevar → falla con «requires elevation» (os error 740): el manifiesto quedó puesto.
- [ ] **Step 5: Commit** `chore: crate base with cli and locale`

### Task 2: Configuración y carpeta de datos (Diego)

**Files:** Create `src/config.rs`; Modify `src/lib.rs`

**Interfaces:**
- Produces:
```rust
pub struct Config {
    pub data_dir: PathBuf, pub max_file_bytes: u64, pub file_timeout: Duration,
    pub rules_max_age: Duration, pub threads: usize, pub high_score: i64, pub medium_score: i64,
}
impl Config {
    pub fn load() -> anyhow::Result<Config>;                     // data_dir = %ProgramData%\Xngel
    pub fn from_dir(data_dir: PathBuf) -> anyhow::Result<Config>; // lee data_dir\config.toml si existe
    pub fn rules_dir(&self) -> PathBuf;                           // data_dir\rules
    pub fn reports_dir(&self) -> PathBuf;                         // data_dir\reports
    pub fn create_dirs(&self) -> anyhow::Result<()>;
}
pub fn expand_path(template: &str) -> PathBuf;                    // expande %VARIABLES% de Windows
pub fn restrict_to_admins(dir: &Path) -> anyhow::Result<()>;      // DACL protegida "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
```
- `config.toml` en snake_case con `deny_unknown_fields`: `max_file_mb` (100), `file_timeout_secs` (10), `rules_max_age_days` (7), `threads` (núcleos menos uno, mínimo 1), `high_score` (80), `medium_score` (60). `threads = 0` es error.
- `restrict_to_admins` con `ConvertStringSecurityDescriptorToSecurityDescriptorW` y `SetFileSecurityW` (`DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION`). No tiene prueba unitaria: sin ser administrador, la prueba no podría borrar su carpeta. Su humo está en la Tarea 9.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn defaults_without_config_file() {
    let c = Config::from_dir(tempdir().path().into()).unwrap();
    assert_eq!(c.max_file_bytes, 100 * 1024 * 1024);
    assert_eq!(c.file_timeout, Duration::from_secs(10));
    assert_eq!(c.rules_max_age, Duration::from_secs(7 * 86_400));
    assert_eq!((c.high_score, c.medium_score), (80, 60));
    assert!(c.threads >= 1);
}
#[test] fn config_file_overrides()  { /* "max_file_mb = 20\nthreads = 2" */ assert_eq!((c.max_file_bytes, c.threads), (20 * 1024 * 1024, 2)); }
#[test] fn unknown_key_is_an_error() { /* "max_file_megabytes = 5" */ assert!(Config::from_dir(d).is_err()); }
#[test] fn zero_threads_is_an_error() { /* "threads = 0" */ assert!(Config::from_dir(d).is_err()); }
#[test] fn dirs_hang_off_data_dir()  { assert_eq!(c.rules_dir(), d.join("rules")); assert_eq!(c.reports_dir(), d.join("reports")); }
#[test] fn expand_path_reads_windows_variables() { assert_eq!(expand_path("%SystemRoot%\\Temp"), PathBuf::from(std::env::var("SystemRoot").unwrap()).join("Temp")); }
```

- [ ] **Step 2:** `cargo test config` → FAIL.
- [ ] **Step 3:** Implementar lo de Interfaces.
- [ ] **Step 4:** `cargo test config` → PASS.
- [ ] **Step 5: Commit** `feat: config and data dir`

### Task 3: Hallazgos (Diego)

**Files:** Create `src/findings.rs`; Modify `src/lib.rs`, `locales/es.json`

**Interfaces:**
- Consumes: `Config` (Tarea 2).
- Produces (todo con `Serialize, Deserialize, Clone, Debug, PartialEq` y `#[serde(rename_all = "camelCase")]`):
```rust
#[derive(Copy, Eq, PartialOrd, Ord)] pub enum Severity { Info, Low, Medium, High }
#[derive(Copy, Eq)] pub enum FindingKind { File }
pub struct RuleRef {
    pub name: String, pub description: Option<String>, pub author: String,
    pub license: Option<String>, pub source: Option<String>, pub score: Option<i64>,
}
pub struct Finding {
    pub id: String, pub kind: FindingKind, pub severity: Severity, pub location: String,
    pub sha256: Option<String>, pub reason_key: String, pub action_key: String, pub rule: Option<RuleRef>,
}
pub fn finding_id(kind: FindingKind, location: &str, rule: Option<&str>) -> String;
pub fn severity_from_score(score: Option<i64>, high: i64, medium: i64) -> Severity;
impl Finding { pub fn from_yara(path: &Path, sha256: &str, rule: RuleRef, cfg: &Config) -> Finding; }
```
- `finding_id`: los primeros 16 caracteres hex de SHA-256 de `"{kind:?}|{location en minúsculas}|{regla o vacío}"`.
- `severity_from_score`: `>= high` alta, `>= medium` media, con score menor baja, sin score media.
- `from_yara` usa `reason_key = "findings.yaraReason"` y `action_key = "findings.yaraAction"` (las dos claves en `es.json`).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn severity_orders_high_first() { assert!(Severity::High > Severity::Medium && Severity::Medium > Severity::Low && Severity::Low > Severity::Info); }
#[test] fn severity_from_forge_score() {
    assert_eq!(severity_from_score(Some(80), 80, 60), Severity::High);
    assert_eq!(severity_from_score(Some(79), 80, 60), Severity::Medium);
    assert_eq!(severity_from_score(Some(60), 80, 60), Severity::Medium);
    assert_eq!(severity_from_score(Some(59), 80, 60), Severity::Low);
    assert_eq!(severity_from_score(None, 80, 60), Severity::Medium);
}
#[test] fn id_ignores_path_case() { assert_eq!(finding_id(FindingKind::File, "C:\\Users\\Ana\\x.exe", Some("R")), finding_id(FindingKind::File, "c:\\users\\ana\\X.EXE", Some("R"))); }
#[test] fn id_changes_with_rule() { assert_ne!(finding_id(FindingKind::File, "C:\\x", Some("A")), finding_id(FindingKind::File, "C:\\x", Some("B"))); }
#[test] fn id_is_16_hex_chars() { let id = finding_id(FindingKind::File, "C:\\x", None); assert!(id.len() == 16 && id.chars().all(|c| c.is_ascii_hexdigit())); }
```

- [ ] **Step 2:** `cargo test findings` → FAIL.
- [ ] **Step 3:** Implementar lo de Interfaces.
- [ ] **Step 4:** `cargo test findings` → PASS.
- [ ] **Step 5: Commit** `feat: finding model`

### Task 4: Reglas de YARA Forge (Diego)

**Files:** Create `src/rules/mod.rs`, `src/rules/yara.rs`, `src/commands.rs`, `tests/fixtures/marker.yar`; Modify `src/lib.rs`, `locales/es.json`

**Interfaces:**
- Consumes: `Config` (Tarea 2), `RuleRef` (Tarea 3).
- Produces:
```rust
pub const RELEASES_URL: &str = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest";
pub const ASSET_NAME: &str = "yara-forge-rules-core.zip";
pub const RULES_ENTRY: &str = "packages/core/yara-rules-core.yar";
#[serde(tag = "state", rename_all = "camelCase")]
pub enum RulesStatus { Current { release: String }, Stale { release: String, reason: String }, Unavailable { reason: String } }
pub struct LoadedRules { pub rules: Option<yara_x::Rules>, pub status: RulesStatus }
pub struct CacheState { pub release: String, pub sha256: String, pub fetched_at: jiff::Timestamp }
pub fn ensure(cfg: &Config, force: bool) -> LoadedRules;      // nunca falla: el problema queda en status
pub fn needs_download(cached: Option<&CacheState>, now: jiff::Timestamp, max_age: Duration, force: bool) -> bool;
pub fn install(zip: &[u8], digest: &str, release: &str, dir: &Path) -> anyhow::Result<yara_x::Rules>;
pub fn load_cached(dir: &Path) -> anyhow::Result<(yara_x::Rules, CacheState)>;
pub fn compile(source: &str) -> anyhow::Result<yara_x::Rules>;
pub fn rule_ref(rule: &yara_x::Rule) -> RuleRef;
// src/commands.rs
pub fn rules(cfg: &Config) -> u8;                             // ensure(cfg, true) e imprime el estado
```
- Descarga: cliente reqwest bloqueante con User-Agent `xngel/<versión>` y tiempo máximo de 120 s. JSON de `RELEASES_URL` → asset `ASSET_NAME` → `browser_download_url` y `digest`. Sin `digest`, o con un asset de más de 50 MB, se rechaza.
- `install`: compara SHA-256 del ZIP con `digest` (formato `sha256:<hex>`), extrae `RULES_ENTRY`, compila, escribe `core.bin.tmp` y `state.json.tmp` y recién ahí los renombra a `core.bin` y `state.json`.
- `ensure`: si `needs_download` es falso → `Current` con la caché; si baja e instala → `Current`; si falla y hay caché → `Stale` con el error; si falla sin caché → `Unavailable`.
- `rule_ref`: `author` (o `"unknown"`), `description`, `score`, `source_url`; licencia = la primera de `license`, `malpedia_license`, `license_url` que no sea `"N/A"` ni vacía.
- `marker.yar`: regla `Xngel_Test_Marker` con `author = "Xngel tests"`, `license = "CC0-1.0"`, `score = 85`, `description = "Test marker"`, `source_url = "https://github.com/xynitra/xngel"` y la condición `$m` sobre `"XNGEL-TEST-MARKER-7f3c"`. Las pruebas arman el ZIP en memoria con `zip::ZipWriter`, con ese texto en `RULES_ENTRY`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn install_compiles_and_caches() { install(&zip, &digest_of(&zip), "r1", d).unwrap(); assert_eq!(load_cached(d).unwrap().1.release, "r1"); }
#[test] fn digest_mismatch_keeps_previous_rules() {
    install(&zip, &digest_of(&zip), "r1", d).unwrap();
    assert!(install(&zip2, "sha256:00", "r2", d).is_err());
    assert_eq!(load_cached(d).unwrap().1.release, "r1");
}
#[test] fn corrupt_cache_is_treated_as_missing() { install(..).unwrap(); fs::write(d.join("core.bin"), b"garbage").unwrap(); assert!(load_cached(d).is_err()); }
#[test] fn zip_without_entry_is_refused() { assert!(install(&empty_zip, &digest_of(&empty_zip), "r", d).is_err()); }
#[test] fn needs_download_rules() {
    assert!(needs_download(None, now, week, false));
    assert!(!needs_download(Some(&fetched(now - 1day)), now, week, false));
    assert!(needs_download(Some(&fetched(now - 8days)), now, week, false));
    assert!(needs_download(Some(&fetched(now)), now, week, true));
}
#[test] fn rule_ref_reads_forge_metadata() { /* escanear el marcador con marker.yar */ assert_eq!((r.name.as_str(), r.author.as_str(), r.license.as_deref(), r.score), ("Xngel_Test_Marker", "Xngel tests", Some("CC0-1.0"), Some(85))); }
#[test] fn rule_ref_falls_back_to_malpedia_license() { /* meta malpedia_license = "CC BY-SA 4.0" y license_url = "N/A" */ assert_eq!(r.license.as_deref(), Some("CC BY-SA 4.0")); }
#[test] fn license_url_na_is_none() { /* solo license_url = "N/A" */ assert_eq!(r.license, None); }
```

- [ ] **Step 2:** `cargo test rules` → FAIL.
- [ ] **Step 3:** Implementar lo de Interfaces y conectar `Command::Rules` en `run()` (`Config::load`, `create_dirs`, `restrict_to_admins(data_dir)`, `commands::rules`). Claves `rules.current`, `rules.stale`, `rules.unavailable` con `%{release}` y `%{reason}`. `rules()` devuelve 0 con `Current` y 2 con lo demás.
- [ ] **Step 4:** `cargo test rules` → PASS.
- [ ] **Step 5: Smoke real:** `cargo build` y `xngel.exe rules` elevado (ver Restricciones) → código 0; existen `%ProgramData%\Xngel\rules\core.bin` (unos 8,5 MB) y `state.json` con la release del día. Correrlo otra vez sin internet (adaptador apagado) → código 2 y la caché sigue.
- [ ] **Step 6: Commit** `feat: yara forge rules download and cache`

### Task 5: Recorrido y escaneo de archivos (Diego)

**Files:** Create `src/scan/mod.rs`, `src/scan/targets.rs`, `src/scan/files.rs`, `data/scan-targets.json`; Modify `src/lib.rs`

**Interfaces:**
- Consumes: `Config`, `expand_path` (Tarea 2); `RuleRef` (Tarea 3); `compile`, `rule_ref` (Tarea 4).
- Produces:
```rust
// src/scan/targets.rs
#[derive(Deserialize)] #[serde(rename_all = "camelCase")]
pub struct TargetSpec { pub per_profile: Vec<String>, pub global: Vec<String>, pub skip_profiles: Vec<String>, pub skip_dir_names: Vec<String>, pub skip_paths: Vec<String> }
pub struct ScanTargets { pub roots: Vec<PathBuf>, pub skip_dir_names: Vec<String>, pub skip_paths: Vec<PathBuf> }
pub fn target_spec() -> TargetSpec;
pub fn quick(spec: &TargetSpec, users_root: &Path, expand: &dyn Fn(&str) -> PathBuf, data_dir: &Path) -> ScanTargets;
pub fn full(spec: &TargetSpec, drives: Vec<PathBuf>, expand: &dyn Fn(&str) -> PathBuf, data_dir: &Path) -> ScanTargets;
pub fn custom(spec: &TargetSpec, paths: Vec<PathBuf>, expand: &dyn Fn(&str) -> PathBuf, data_dir: &Path) -> ScanTargets;
pub fn prune_nested(roots: Vec<PathBuf>) -> Vec<PathBuf>;
pub fn fixed_drives() -> Vec<PathBuf>;
impl ScanTargets { pub fn is_skipped(&self, dir: &Path) -> bool; }
// src/scan/files.rs
pub struct FileMatch { pub path: PathBuf, pub sha256: String, pub rules: Vec<RuleRef> }
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)] #[serde(rename_all = "camelCase")]
pub struct ScanStats { pub scanned: u64, pub skipped_large: u64, pub cloud_only: u64, pub unreadable: u64, pub timed_out: u64, pub duration_ms: u64 }
pub struct FileScan { pub matches: Vec<FileMatch>, pub stats: ScanStats }
pub fn scan(rules: &yara_x::Rules, targets: &ScanTargets, cfg: &Config, progress: &(dyn Fn(u64) + Sync)) -> FileScan;
pub fn is_cloud_placeholder(attributes: u32) -> bool;   // OFFLINE 0x1000, RECALL_ON_OPEN 0x40000, RECALL_ON_DATA_ACCESS 0x400000
```
- `data/scan-targets.json`: `perProfile` = `Downloads`, `Desktop`, `OneDrive*/Desktop`, `OneDrive*/Escritorio`, `AppData/Roaming`, `AppData/Local` (un segmento terminado en `*` es prefijo); `global` = `%ProgramData%`, `%SystemRoot%/Temp`, `%PUBLIC%`; `skipProfiles` = `Default`, `Default User`, `All Users`, `Public`; `skipDirNames` = `Cache`, `Code Cache`, `GPUCache`, `cache2`, `CacheStorage`, `ShaderCache`, `DawnCache`, `GrShaderCache`, `DawnGraphiteCache`, `DawnWebGPUCache`; `skipPaths` = `%ProgramData%/Microsoft/Windows Defender`, `%ProgramData%/ESET`. `data_dir` se suma a `skip_paths` desde la configuración, no desde el JSON. Las carpetas de inicio quedan dentro de `AppData/Roaming` y de `%ProgramData%`.
- Perfiles: subcarpetas de `users_root` (en producción `expand_path("%SystemDrive%\Users")`) que no son unión ni están en `skipProfiles`. Solo quedan raíces que existen, sin repetir y sin anidadas. Comparaciones sin distinguir mayúsculas.
- `fixed_drives`: `GetLogicalDriveStringsW` y `GetDriveTypeW == DRIVE_FIXED`.
- `scan`: dentro de `std::thread::scope`, el hilo que llama recorre con `WalkDir::new(root).follow_links(false)` y `filter_entry` (carpetas saltadas fuera) y manda `PathBuf` por `crossbeam_channel::bounded(1024)` a `cfg.threads` hilos. Antes de mandar descarta por tamaño (`skipped_large`) y por `is_cloud_placeholder(metadata.file_attributes())` (`cloud_only`). Cada hilo crea su `Scanner` con `set_timeout(cfg.file_timeout)`, lee el archivo con `fs::read` y llama `scan(&data)` (sin mapear el archivo: si otro programa lo cambia a mitad, mapearlo podría tumbar el proceso). El SHA-256 se calcula solo si hubo coincidencias, sobre los mismos bytes. Error de lectura o de recorrido → `unreadable`; tiempo agotado → `timed_out`. Contadores con `AtomicU64`; `progress` recibe el total revisado.

- [ ] **Step 1: Write the failing tests** (carpetas temporales; reglas = `compile(include_str!("../../tests/fixtures/marker.yar"))`)

```rust
#[test] fn finds_marker_file() { /* a.txt con el marcador, b.txt "hello" */
    assert_eq!(s.matches.len(), 1); assert!(s.matches[0].path.ends_with("a.txt"));
    assert_eq!(s.matches[0].sha256, hex::encode(Sha256::digest(b"XNGEL-TEST-MARKER-7f3c")));
    assert_eq!(s.matches[0].rules[0].name, "Xngel_Test_Marker"); assert_eq!(s.stats.scanned, 2);
}
#[test] fn skips_files_over_limit() { /* max_file_bytes = 10, archivo de 22 bytes con el marcador */ assert!(s.matches.is_empty()); assert_eq!(s.stats.skipped_large, 1); }
#[test] fn skips_data_dir_and_av_folders() { /* marcador en <tmp>/ProgramData/Xngel/rules y en <tmp>/ProgramData/Microsoft/Windows Defender; expand: %ProgramData% → <tmp>/ProgramData */ assert!(s.matches.is_empty()); }
#[test] fn skips_cache_dir_names() { /* marcador en <tmp>/x/Code Cache/f */ assert!(s.matches.is_empty()); }
#[test] fn walk_does_not_follow_junctions() { /* <tmp>/a/m.txt; cmd /c mklink /J <tmp>\a\loop <tmp>\a */ assert_eq!((s.stats.scanned, s.matches.len()), (1, 1)); }
#[test] fn cloud_placeholder_attributes_are_skipped() {
    assert!(is_cloud_placeholder(0x400000) && is_cloud_placeholder(0x40000) && is_cloud_placeholder(0x1000));
    assert!(!is_cloud_placeholder(0x20));
}
#[test] fn locked_file_is_counted_unreadable() { /* abierto con share_mode(0) durante el escaneo */ assert_eq!(s.stats.unreadable, 1); }
#[test] fn quick_targets_cover_profiles() { /* Users/Ana/{Downloads,AppData/Local}, Users/Ana/OneDrive - Personal/Escritorio, Users/Default/Downloads */
    assert!(t.roots.contains(&ana.join("Downloads")) && t.roots.contains(&ana.join("OneDrive - Personal/Escritorio")));
    assert!(!t.roots.iter().any(|r| r.starts_with(users.join("Default"))));
}
#[test] fn prune_nested_drops_children() { assert_eq!(prune_nested(vec!["C:\\a".into(), "c:\\A\\b".into(), "C:\\c".into()]), vec![PathBuf::from("C:\\a"), "C:\\c".into()]); }
```

- [ ] **Step 2:** `cargo test scan` → FAIL.
- [ ] **Step 3:** Implementar lo de Interfaces.
- [ ] **Step 4:** `cargo test scan` → PASS.
- [ ] **Step 5: Commit** `feat: file walk and yara scan`

### Task 6: Datos de la PC (Jahir)

**Files:** Create `src/system.rs`; Modify `src/lib.rs`

**Interfaces:**
- Produces (con `Serialize, Deserialize, Clone, Debug, PartialEq` y `#[serde(rename_all = "camelCase")]`):
```rust
pub struct MachineInfo { pub hostname: String, pub windows: WindowsVersion, pub antivirus: Option<Vec<Antivirus>>, pub smart_app_control: SmartAppControl }
pub struct WindowsVersion { pub product: String, pub display_version: String, pub build: String }
pub struct Antivirus { pub name: String, pub enabled: bool, pub up_to_date: bool }
#[derive(Copy, Eq)] pub enum SmartAppControl { Off, On, Evaluation, Unknown }
pub fn collect() -> MachineInfo;                               // no falla: lo que no se lee queda vacío, None o Unknown
pub fn decode_product_state(state: u32) -> (bool, bool);       // (enabled, up_to_date)
pub fn smart_app_control_from(value: Option<u32>) -> SmartAppControl;
pub fn product_name(registry_name: &str, build: u32) -> String;
```
- Nombre: `GetComputerNameExW(ComputerNameDnsHostname)`.
- Windows: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (`ProductName`, `DisplayVersion`, `CurrentBuild`, `UBR`; build = `"{CurrentBuild}.{UBR}"`). En Windows 11 `ProductName` sigue diciendo «Windows 10»: `product_name` lo corrige cuando el build es 22000 o más.
- Antivirus: wmi en `ROOT\SecurityCenter2`, `SELECT displayName, productState FROM AntiVirusProduct`. Si el espacio no existe (Windows Server), `None`. Defender aparece en esa lista; con ESET queda desactivado.
- `decode_product_state`: activo si `(state >> 12) & 1 == 1`; al día si `state & 0xFF == 0`.
- Smart App Control: `HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy`, valor `VerifiedAndReputablePolicyState` (0 apagado, 1 encendido, 2 evaluación).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn product_state_decodes() {
    assert_eq!(decode_product_state(397568), (true, true));
    assert_eq!(decode_product_state(393472), (false, true));
    assert_eq!(decode_product_state(397584), (true, false));
}
#[test] fn smart_app_control_values() {
    assert_eq!(smart_app_control_from(Some(0)), SmartAppControl::Off);
    assert_eq!(smart_app_control_from(Some(1)), SmartAppControl::On);
    assert_eq!(smart_app_control_from(Some(2)), SmartAppControl::Evaluation);
    assert_eq!(smart_app_control_from(Some(7)), SmartAppControl::Unknown);
    assert_eq!(smart_app_control_from(None), SmartAppControl::Unknown);
}
#[test] fn product_name_fixes_windows_11() {
    assert_eq!(product_name("Windows 10 Pro", 26100), "Windows 11 Pro");
    assert_eq!(product_name("Windows 10 Home", 19045), "Windows 10 Home");
}
#[test] #[ignore] fn collect_smoke() { println!("{:#?}", collect()); }
```

- [ ] **Step 2:** `cargo test system` → FAIL.
- [ ] **Step 3:** Implementar lo de Interfaces.
- [ ] **Step 4:** `cargo test system` → PASS.
- [ ] **Step 5: Smoke real:** `cargo test system::tests::collect_smoke -- --ignored --nocapture` → el nombre coincide con `hostname`, los antivirus coinciden con los de Seguridad de Windows, el build con `winver` y Smart App Control con lo que muestra Seguridad de Windows.
- [ ] **Step 6: Commit** `feat: machine info`

### Task 7: Informe: modelo, JSON y guardado (Diego)

**Files:** Create `src/report/mod.rs`; Modify `src/lib.rs`, `locales/es.json`

**Interfaces:**
- Consumes: `MachineInfo` (Tarea 6), `RulesStatus` (Tarea 4), `ScanStats` (Tarea 5), `Finding`, `Severity` (Tarea 3).
- Produces (con `Serialize, Deserialize, Clone, Debug, PartialEq` y `#[serde(rename_all = "camelCase")]`):
```rust
pub const FORMAT_VERSION: u32 = 1;
pub struct Report {
    pub format_version: u32, pub app_version: String, pub machine: MachineInfo,
    pub started_at: jiff::Timestamp, pub duration_ms: u64, pub mode: ScanMode, pub roots: Vec<String>,
    pub rules: RulesStatus, pub stats: ScanStats, pub findings: Vec<Finding>, pub not_checked: Vec<NotChecked>,
}
#[derive(Copy, Eq)] pub enum ScanMode { Quick, Full, Custom }
pub struct NotChecked { pub area_key: String, pub detail: String }
impl Report {
    pub fn sorted(self) -> Report;      // severidad de mayor a menor, después ubicación
    pub fn exit_code(&self) -> u8;      // 2 si not_checked no está vacío; si no, 1 con algún hallazgo medio o alto; si no, 0
}
pub struct SavedReport { pub html: PathBuf, pub json: PathBuf }
pub fn file_stem(hostname: &str, started: &jiff::Zoned) -> String;   // "{host}-{AAAAMMDD}-{HHMMSS}", año de 4 dígitos
pub fn save(report: &Report, html: &str, dir: &Path, extra: Option<&Path>) -> anyhow::Result<SavedReport>;
```
- JSON con `serde_json::to_string_pretty`. `save` escribe `<stem>.html` y `<stem>.json` en `dir` y, con `extra`, los copia ahí (creando la carpeta).
- Clave `report.notChecked.yara` para cuando no hubo reglas (la usa la Tarea 9).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn json_round_trips_with_format_version() {
    let json = serde_json::to_string_pretty(&sample()).unwrap();
    assert!(json.contains("\"formatVersion\": 1"));
    assert_eq!(serde_json::from_str::<Report>(&json).unwrap(), sample());
}
#[test] fn findings_sorted_by_severity() { assert_eq!(r.sorted().findings.iter().map(|f| f.severity).collect::<Vec<_>>(), [Severity::High, Severity::Medium, Severity::Low]); }
#[test] fn exit_code_rules() {
    assert_eq!(with(&[]).exit_code(), 0);
    assert_eq!(with(&[Severity::Low]).exit_code(), 0);
    assert_eq!(with(&[Severity::Medium]).exit_code(), 1);
    assert_eq!(with_not_checked(&[Severity::High]).exit_code(), 2);
}
#[test] fn file_stem_keeps_four_digit_year() {
    let z: jiff::Zoned = "2100-01-02T03:04:05[America/Guayaquil]".parse().unwrap();
    assert_eq!(file_stem("PC-ANA", &z), "PC-ANA-21000102-030405");
}
#[test] fn save_writes_both_and_copies_to_extra() { /* dir y extra temporales */ assert!(s.html.exists() && s.json.exists() && extra.join(s.json.file_name().unwrap()).exists()); }
```

- [ ] **Step 2:** `cargo test report` → FAIL.
- [ ] **Step 3:** Implementar lo de Interfaces.
- [ ] **Step 4:** `cargo test report` → PASS.
- [ ] **Step 5: Commit** `feat: report model and json`

### Task 8: Informe HTML (Jahir)

**Files:** Create `src/report/html.rs`, `templates/report.html`; Modify `src/report/mod.rs`, `locales/es.json`

**Interfaces:**
- Consumes: `Report` y todo lo que lleva adentro (Tareas 3 a 7).
- Produces: `pub fn render_html(report: &Report) -> anyhow::Result<String>;`
- Plantilla askama `#[template(path = "report.html")] struct ReportPage<'a> { report: &'a Report }` con el método `fn t(&self, key: &str) -> String` (en la plantilla, `{{ t("report.title") }}`). askama escapa todo por defecto en `.html`: no usar `|safe` con nada que venga de la PC.
- Lo que tiene que mostrar (el diseño lo decide Jahir):
  - Cabecera: PC, Windows y build, antivirus (activo, al día), Smart App Control (si está encendido, que diga que hay que apagarlo durante el mantenimiento), estado y release de las reglas, modo, carpetas revisadas, duración y conteos.
  - Hallazgos agrupados de alta a info. En cada uno: regla, descripción, autor, licencia (sin licencia: «Licencia no indicada» y el enlace a la fuente), enlace a la fuente, ruta, SHA-256, por qué y qué hacer. Autor y licencia son obligatorios: DRL 1.1 y CC BY lo piden.
  - «No se pudo revisar» y los contadores (saltados por tamaño, solo en la nube, ilegibles, tiempo agotado).
  - Autocontenido: estilos dentro, sin scripts, sin fuentes ni imágenes externas. Colores y medidas como variables CSS en un solo bloque `:root`, con contraste AA medido con uikit (`contrast`).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn html_shows_rule_author_and_license() { assert!(h.contains("Xngel tests") && h.contains("CC0-1.0")); }
#[test] fn html_escapes_file_names() {
    /* location = "C:\\Users\\Ana\\Downloads\\<script>alert(1)</script>.exe" */
    assert!(!h.contains("<script>alert(1)") && h.contains("&lt;script&gt;"));
}
#[test] fn html_groups_by_severity() { assert!(h.find("RULE_HIGH").unwrap() < h.find("RULE_LOW").unwrap()); }
#[test] fn html_has_no_external_resources() { assert!(!h.contains("<script") && !h.contains("<link") && !h.contains("src=\"http")); }
#[test] fn html_lists_not_checked() { assert!(h.contains(&*t!("report.notChecked.yara"))); }
#[test] fn rule_without_license_shows_placeholder() { assert!(h.contains(&*t!("report.noLicense"))); }
#[test] #[ignore] fn write_sample() { fs::write("target/sample-report.html", render_html(&sample()).unwrap()).unwrap(); }
```

- [ ] **Step 2:** `cargo test report::html` → FAIL.
- [ ] **Step 3:** Implementar lo de Interfaces y las claves `report.*`.
- [ ] **Step 4:** `cargo test report` → PASS.
- [ ] **Step 5: Mirarlo:** `cargo test report::html::tests::write_sample -- --ignored` y abrir `target/sample-report.html` en el navegador: se lee bien, con un hallazgo de cada severidad.
- [ ] **Step 6: Commit** `feat: html report`

### Task 9: Comando scan de punta a punta (Diego)

**Files:** Modify `src/commands.rs`, `src/lib.rs`, `locales/es.json`; Create `scripts/smoke.ps1`

**Interfaces:**
- Consumes: todo lo anterior.
- Produces:
```rust
pub fn scan(args: &ScanArgs, cfg: &Config) -> u8;
pub fn findings_from(matches: &[FileMatch], cfg: &Config) -> Vec<Finding>;   // uno por archivo y regla
```
- Orden: `Config::load`, `create_dirs`, `restrict_to_admins(data_dir)` → prioridad baja con `SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS)` → `rules::yara::ensure(cfg, false)` → destinos (`--path` → `custom`; `--full` → `full`; si no, `quick`) → `files::scan` con un spinner de indicatif («`scan.progress`», `%{count}`); sin reglas, se salta y va `report.notChecked.yara` → `system::collect` → `Report` ordenado → `render_html` → `save(…, cfg.reports_dir(), args.out)` → imprime las rutas (`report.savedAt`) → abre el HTML → `report.exit_code()`.
- Abrir: solo sin `--no-open` y con escritorio (`ProcessIdToSessionId(GetCurrentProcessId())` distinto de 0; por SSH es 0). Se abre con `explorer.exe <ruta>`, que entrega el archivo al navegador de la sesión sin elevarlo; nada de abrir el navegador como administrador.

- [ ] **Step 1: Write the failing test**

```rust
#[test] fn findings_from_matches_one_per_rule() {
    /* un FileMatch con dos RuleRef distintas */
    assert_eq!(f.len(), 2); assert_ne!(f[0].id, f[1].id);
}
```

- [ ] **Step 2:** `cargo test commands` → FAIL.
- [ ] **Step 3:** Implementar lo de Interfaces y conectar `Command::Scan` en `run()`.
- [ ] **Step 4:** `cargo test` → PASS (todo).
- [ ] **Step 5: Smoke real con `scripts/smoke.ps1`:** compila en release, corre elevado `xngel.exe scan --no-open --out $env:TEMP\xngel-smoke` y verifica: código 0 o 1; el JSON existe con `formatVersion` 1, `rules.state` `"current"` y `stats.scanned` mayor que 0; `icacls $env:ProgramData\Xngel` muestra solo SYSTEM y Administradores. Imprime la duración.
- [ ] **Step 6: Medir en la PC de Diego:** revisión rápida (meta: menos de 10 minutos) y completa; anotar tiempos, archivos revisados y hallazgos en el PR. Abrir el HTML y revisar que los hallazgos tengan sentido.
- [ ] **Step 7: Commit** `feat: scan command`

### Task 10: Firma, licencias y release (Diego)

**Files:** Create `scripts/new-cert.ps1`, `scripts/release.ps1`, `certs/xngel-signing.cer`, `about.toml`, `about.hbs`, `README.md`, `CHANGELOG.md`

- `new-cert.ps1 -Pfx <ruta>` (una sola vez, en la PC de Diego): `New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=Xynitra Xngel" -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(5) -CertStoreLocation Cert:\CurrentUser\My`, exporta el `.pfx` con contraseña pedida por `Read-Host -AsSecureString` y la parte pública a `certs/xngel-signing.cer`. Se niega si `-Pfx` cae dentro del repo o bajo `$env:OneDrive`. Por defecto `$env:USERPROFILE\.xngel\xngel-signing.pfx`.
- `release.ps1 -Pfx <ruta>`: versión desde `Cargo.toml`; `cargo build --release`; `signtool sign /fd SHA256 /f <pfx> /p <clave> /tr http://timestamp.digicert.com /td SHA256` (signtool de `C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64`); `signtool verify /pa`; `cargo about generate about.hbs -o THIRD-PARTY-LICENSES.html`; ZIP `dist/xngel-<versión>.zip` con `xngel.exe`, `LICENSE`, `THIRD-PARTY-LICENSES.html`, `xngel-signing.cer`, `README.md`; imprime el SHA-256 del ZIP.
- `about.toml`: solo las licencias que reporte `cargo about` para el árbol real; una licencia nueva tiene que fallar.
- `README.md` en español: qué es y qué no es; uso (`scan`, `--full`, `--path`, `--out`, `--no-open`, `rules` y códigos de salida 0, 1 y 2); instalar el certificado en una PC (consola de administrador: `certutil -addstore -f Root xngel-signing.cer` y `certutil -addstore -f TrustedPublisher xngel-signing.cer`); Smart App Control (apagarlo durante el mantenimiento y volver a encenderlo, en Seguridad de Windows > Control de aplicaciones y navegador); qué hacer si ESET lo marca (exclusión del proceso); reglas de terceros (cada PC las baja, el informe nombra autor y licencia); no sube nada.

- [ ] **Step 1:** `cargo install cargo-about --locked`, escribir `about.toml` y `about.hbs`, y `cargo about generate about.hbs -o THIRD-PARTY-LICENSES.html` → sin licencias rechazadas.
- [ ] **Step 2:** Diego corre `scripts/new-cert.ps1` e instala `certs/xngel-signing.cer` en su PC con los dos `certutil` del README.
- [ ] **Step 3:** `scripts/release.ps1` → `signtool verify /pa` pasa y aparece `dist/xngel-0.1.0.zip`.
- [ ] **Step 4: Smoke real:** descomprimir el ZIP en una carpeta suelta (como si fuera el USB) y correr `xngel.exe scan` elevado con ESET activo → ESET no lo pone en cuarentena, el informe se abre y la firma aparece en las propiedades del .exe.
- [ ] **Step 5: Cierre del plan:** `find_comments`, `find_hardcoded`, `find_inconsistent`, `find_format` y `find_duplication` del devkit sobre `src/`, y una revisión de código de toda la rama; arreglar lo que salga.
- [ ] **Step 6: Commit** `docs: readme and release scripts`
- [ ] **Step 7: Release, solo con el OK de Diego:** `CHANGELOG.md` con lo agregado; commit `chore: release 0.1.0`; etiqueta `0.1.0` sin «v»; `gh release create 0.1.0 dist/xngel-0.1.0.zip -R xynitra/xngel --notes-file CHANGELOG.md`.
- [ ] **Step 8: Listo cuando** (spec, punto 6): corrió en la PC de Diego y en una PC de la familia, con un informe legible y los tiempos anotados. Después Diego pide SignPath Foundation.
