# Arquitectura

Teskat es una CLI Python para Linux sin servicios externos. El núcleo registra de forma explícita los inspectores incluidos, comprueba el scope antes de ejecutarlos, valida cada resultado y reúne resultados, errores y metadatos en un `AuditResult`. Una excepción en un módulo se registra como error de ese módulo y no detiene a los demás.

## Flujo

1. La CLI (`teskat/cli/main.py`) carga `config.toml` con precedencia CLI > entorno > archivo > valores por defecto y las supresiones activas.
2. `AuditEngine.run` verifica el scope (`core/scope.py`) y ejecuta cada módulo registrado.
3. Cada módulo produce `CheckResult` (un resultado por `check_id` y `subject`), `ModuleIssue` (incidencias parciales) o `ModuleMetadata` (contexto del informe, como la cadena de redirecciones o el resumen del crawl). El motor fija el módulo y el objetivo de cada resultado y rechaza identidades duplicadas.
4. `core/storage.py` guarda la ejecución en SQLite y `core/output.py` la presenta. Las supresiones solo afectan a la presentación, a `--fail-on` y a `diff`.

## Componentes

- `teskat/cli`: comandos, opciones, códigos de salida y presentación.
- `teskat/core/engine.py`: registro, control previo del scope, ejecución y estado de los módulos.
- `teskat/core/scope.py`: URL base, `host:puerto`, host, IP y CIDR; falla de forma cerrada para objetivos remotos.
- `teskat/core/models.py`: `Finding`, `CheckResult` (`pass`/`fail`/`unknown`, con un hallazgo solo en `fail`), `ModuleMetadata` y `AuditResult`. La huella SHA-256 combina módulo, `check_id`, objetivo normalizado y `subject`, sin evidencia ni severidad.
- `teskat/core/checks.py`: construcción de resultados y `CheckSpec`, la descripción estática de cada comprobación que usan `checks list` y la tabla del README.
- `teskat/core/storage.py`: SQLite privado (directorio 0700, archivo 0600, sin enlaces simbólicos), transacciones y migraciones hasta `PRAGMA user_version = 5`. Las migraciones añaden columnas sin reescribir filas; `runs.result_format` distingue las ejecuciones agregadas antiguas de las granulares.
- `teskat/core/comparison.py`: comparación por huella. Un fallo solo se considera resuelto con un `pass` posterior o cuando la ejecución nueva evaluó la comprobación completa (sin `unknown` ni resumen `:overflow`), y nunca entre formatos distintos.
- `teskat/core/user_config.py` y `core/suppressions.py`: configuración estricta y supresiones con caducidad, ambas con control de permisos de grupo y otros.
- `teskat/core/legacy.py`: compatibilidad con el nombre anterior (CyberMirror, hasta la 0.2.0): lee las variables `CYBERMIRROR_*` obsoletas cuando falta la `TESKAT_*` equivalente, avisa si solo existen las rutas antiguas e implementa `teskat migrate`. Es el único módulo que conoce el nombre anterior.
- `teskat/core/output.py`: text, JSON, JSONL, Markdown y SARIF, con saneamiento de caracteres de control y escape de Markdown.
- `teskat/modules/web_inspector`: peticiones GET pasivas con httpx (sin variables de entorno de proxy y con verificación TLS), cuerpos limitados a 1 MiB, redirecciones y crawl dentro del scope. `WEB_CHECKS` describe sus comprobaciones.
- `teskat/modules/system_inspector`: lectura de archivos mediante un mapeo de rutas que permite auditar un árbol de prueba (`--root`) sin seguir enlaces, comandos con `PATH` fijo y tiempo límite, y reglas declarativas (`Rule`) para cada comprobación. Las comprobaciones con varios elementos usan `granular_check`, con un tope de 200 resultados y un resumen `:overflow`.
- `teskat/modules/catalog.py`: catálogo explícito de módulos y comprobaciones.

## Principios

- Solo lectura y sin escalada de privilegios: sin root, las comprobaciones que lo requieren quedan `unknown`.
- Un `unknown` nunca se presenta como `pass` ni se oculta, tampoco con supresiones.
- No se ejecuta código ni configuración externos de forma dinámica. Los importadores y plugins son propuestas del [roadmap](../ROADMAP.md).
- Las cadenas que ve el usuario están en inglés; la documentación está en español, con un README también en inglés.

`core/config.py` contiene los ajustes validados de tiempos de espera que usan los inspectores; aún no se exponen en `config.toml`.
