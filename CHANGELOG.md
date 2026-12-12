# Changelog

Todos los cambios relevantes de este proyecto se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa [versionado semántico](https://semver.org/lang/es/). Mientras la versión mayor sea 0, una versión menor puede introducir cambios incompatibles.

## [Unreleased]

## [0.3.0] - 2026-12-12
### Cambiado (incompatible) en [0.3.0]
- La compatibilidad con las variables `CYBERMIRROR_*` y con las rutas antiguas se retirará en la 0.5.0.


### Cambiado (incompatible)

- **El proyecto se llama ahora Teskat** (antes CyberMirror). El funcionamiento no cambia, pero sí:
  - El comando y el paquete: `cybermirror` pasa a `teskat` (`pip uninstall cybermirror` retira el antiguo).
  - Las rutas: `~/.config/cybermirror/` pasa a `~/.config/teskat/` y `~/.local/share/cybermirror/cybermirror.db` a `~/.local/share/teskat/teskat.db`. Las rutas antiguas ya no se leen.
  - Las variables de entorno: `CYBERMIRROR_*` pasan a `TESKAT_*` (`TESKAT_DB`, `TESKAT_CONFIG`, `TESKAT_SCOPE`, `TESKAT_SUPPRESSIONS`, `TESKAT_PROFILE`, `TESKAT_FAIL_ON`, `TESKAT_WALK_MAX_ENTRIES` y `TESKAT_WALK_MAX_SECONDS`). Las antiguas se siguen leyendo, con un aviso de obsolescencia, si la nueva no está definida.
  - SARIF: la herramienta se llama `Teskat` y la huella parcial `teskat/v1` (con el mismo valor que `cybermirror/v1`); GitHub code scanning la trata como una herramienta nueva. Markdown titula `# Teskat audit` y el User-Agent del inspector web es `Teskat/<versión>`.
  - La remediación de sysctl sugiere `/etc/sysctl.d/99-hardening.conf` en lugar de `99-cybermirror.conf`, para que lo guardado en el historial no dependa del nombre.
- Las huellas de los hallazgos no cambian, así que el historial migrado se sigue comparando con las ejecuciones nuevas.

### Eliminado

- El cargador de configuración YAML de `core/config.py`, que no se usaba, y la dependencia de ejecución `PyYAML` (queda solo en `[dev]` para los tests).

### Cambiado

- El job de bandit de la CI es bloqueante ante hallazgos de severidad media o superior, con la configuración en `[tool.bandit]` de `pyproject.toml`; pip-audit sigue siendo informativo.
- La CI fija `actions/checkout` (v7.0.1) y `actions/setup-python` (v7.1.0) por SHA de commit completo y Dependabot mantiene al día las acciones y las dependencias pip.
- `diff` en texto muestra solo los cambios; los persistentes sin cambio de severidad se resumen en una línea y `--all` los lista.

### Añadido

- La línea base SUID/SGID por defecto acepta `chrome-sandbox` (bajo `/opt` o `/usr/share`), `nvidia-modprobe` y `spice-client-glib-usb-acl-helper` cuando pertenecen a un paquete dpkg.
- Con `--follow-redirects` desde una URL `http://`, las comprobaciones TLS se ejecutan también sobre la URL final si es HTTPS y está dentro del scope.
- `teskat migrate [--dry-run]` mueve la configuración, las supresiones, el scope y la base de datos de las rutas de CyberMirror a las nuevas, conservando los permisos. No sobrescribe nada y rechaza enlaces simbólicos y journals de SQLite pendientes; ante cualquier problema no cambia nada. Mientras solo existan las rutas antiguas, cada comando avisa por stderr con la orden exacta. Véase «Renombrado» en el README.

## [0.2.0] - 2026-12-12

Primera versión de CyberMirror como CLI local y autónoma. **Rompe la compatibilidad con el MVP 0.1.0**: ya no hay interfaz web, integración con Supabase ni despliegue en Vercel.

### Eliminado

- La interfaz web (`cybermirror/web`), la integración con Supabase (`cybermirror/integrations`, migraciones y políticas RLS), la gestión de sesiones, el despliegue en Vercel y las dependencias `python-dotenv` y `keyring`. Todo el funcionamiento es local y no requiere cuentas ni servicios externos.

### Cambiado

- **Incompatible:** los informes JSON usan un modelo nuevo en el que cada resultado tiene `check_id`, `subject` y estado `pass`/`fail`/`unknown`. `cybermirror report` no puede leer los informes del MVP.
- **Incompatible:** se requiere Python 3.11 o superior.
- **Incompatible:** las comprobaciones con varios elementos (escuchas, SUID/SGID, directorios escribibles, shells de servicio, cron y claves SSH) generan un resultado por sujeto en lugar de uno agregado. Los historiales antiguos se migran sin reinterpretarse y `diff` marca como `unknown` las comparaciones entre ambos formatos.
- La salida visible de la herramienta está en inglés; la documentación, en español, con un README en inglés.
- HSTS solo falla si falta la cabecera o si `max-age` está por debajo del mínimo; la ausencia de `includeSubDomains` es una nota.
- `web.http_unencrypted` baja a `low` solo cuando se confirma una cadena de redirecciones permanentes a HTTPS dentro del scope.

### Añadido

- Motor con registro explícito de módulos, scope obligatorio y fail-closed para objetivos remotos (URL base, `host:puerto`, host, IP y CIDR) y resultados validados con huellas estables.
- Historial SQLite local y privado, con migraciones, etiquetas y `diff` con los estados new, regression, persistent, resolved, unknown y suppressed.
- Formatos text, JSON, JSONL, Markdown y SARIF; `--fail-on` y códigos de salida para CI.
- Inspector Linux de solo lectura con perfiles `basic`, `standard` y `deep`: SSH, cuentas, sudo, sysctl, escuchas con contexto de firewall (UFW, nftables, iptables), montajes, AppArmor/SELinux, auditd, actualizaciones automáticas, cron, SUID/SGID con procedencia dpkg y directorios escribibles, con recorridos acotados y `--root` para fixtures.
- Inspector web pasivo: TLS (verificación, caducidad configurable con emisor, versión, cifrado y TLS 1.0/1.1 en `deep`), redirecciones dentro del scope con evaluación de la respuesta final, cabeceras evaluadas por valor y solo donde aplican, cookies, Cache-Control, CORS, divulgación de versiones y crawl pasivo del mismo origen como metadato del informe.
- `config.toml` estricto con precedencia CLI > entorno > archivo > valores por defecto y `cybermirror config show`.
- Supresiones de riesgo aceptado con caducidad obligatoria y globs por `subject` (`cybermirror suppress add|list|remove|prune`); no se aplican si el archivo es escribible por el grupo o por otros.
- `cybermirror checks list [--format text|md|json]` y la tabla de comprobaciones del README generada con `scripts/gen_checks_doc.py`.
- CI con pytest y ruff en Python 3.11–3.14 y un job no bloqueante con bandit y pip-audit; plantillas de issue y de PR, y guía para añadir comprobaciones.

### Seguridad

- La base de datos se mantiene en 0600 y su directorio en 0700 (corregidos al abrirla); se rechazan directorios escribibles por otros usuarios sin bit sticky y archivos de otros propietarios.
- `--output`, `--db`, `--scope`, `--config` y el archivo de supresiones no siguen enlaces simbólicos, tampoco rotos; los informes de `--output` se crean con 0600.
- Los informes, logs e historial guardan solo los nombres de las cookies, nunca sus valores; las URL de redirección se muestran sin query string ni fragmento, y se neutralizan los caracteres de control y el Markdown no confiable.

## [0.1.0] - 2026-12-10

MVP creado en un evento de desarrollo de 90 minutos.

### Añadido

- CLI con inspección web básica de una URL y comprobaciones básicas del sistema.
- Interfaz web con filtros de hallazgos, persistencia en Supabase con RLS y despliegue en Vercel.

[Unreleased]: https://github.com/MN03SGO/teskat/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/MN03SGO/teskat/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/MN03SGO/teskat/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/MN03SGO/teskat/releases/tag/v0.1.0
