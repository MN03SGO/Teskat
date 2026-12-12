# Contribuir

Gracias por ayudar a construir Teskat. Abre un issue para propuestas grandes y mantén los cambios pequeños y verificables. Usa solo objetivos propios o autorizados y evita pruebas intrusivas.

1. Crea un entorno virtual e instala `python -m pip install -e '.[dev]'`.
2. Añade pruebas locales, sin depender de servicios externos, para cada cambio de comportamiento.
3. Ejecuta `pytest -q` y `ruff check .`; la CI ejecuta ambos en Python 3.11–3.14. También ejecuta `bandit -c pyproject.toml -r teskat scripts -ll`, que falla ante cualquier hallazgo de severidad media o superior. Un falso positivo se justifica con un `# nosec <ID> # - <motivo>` en la línea concreta, nunca con un skip global.
4. Si cambias el catálogo de comprobaciones, regenera la tabla de los README con `python scripts/gen_checks_doc.py` (un test falla si está desactualizada).
5. Añade una entrada en `[Unreleased]` de [CHANGELOG.md](CHANGELOG.md) si el cambio es visible para el usuario.
6. Envía un pull request que explique el problema, los cambios y las pruebas.

Las cadenas visibles para el usuario están en inglés. La documentación está en español, con [README.en.md](README.en.md) como versión inglesa del README. No incluyas secretos, datos reales de auditorías ni dependencias innecesarias. Los módulos se registran de forma explícita y no se ejecuta código ni configuración externos dinámicamente. Sigue el [código de conducta](CODE_OF_CONDUCT.md).

## Cómo añadir una comprobación

Una comprobación es pasiva o de solo lectura, nunca explota ni modifica el sistema y produce resultados que el usuario puede verificar por sí mismo.

### Contrato

| Campo | Requisito |
| --- | --- |
| `check_id` | Estable, en minúsculas y con prefijo de módulo: `sys.<área>.<nombre>` o `web.<nombre>`. No se renombra: forma parte de la huella y de las supresiones. |
| `subject` | El elemento revisado. Es fijo para comprobaciones de un solo elemento (`/etc/ssh`, `strict-transport-security`) y variable para las de varios (`tcp:0.0.0.0:22`, una ruta, una cuenta). |
| `severity` | `informational`, `low`, `medium`, `high` o `critical`. Si depende del contexto (procedencia, firewall), declara todas las posibles en `CheckSpec.severities` o `VARIABLE_SEVERITIES`. |
| `confidence` | `high`, `medium` o `low`, según la fiabilidad de la fuente (por ejemplo, `sshd -T` frente a leer `sshd_config`). |
| `evidence` | Lo observado, breve y sin secretos: nunca valores de cookies, tokens ni contenido de archivos sensibles. Trunca por elementos completos con "and N more". |
| `remediation` | Una acción concreta y segura. Si un cambio puede romper algo, propón primero una vía gradual (por ejemplo, `Content-Security-Policy-Report-Only` o `max-age=300`). |
| `verify` | Un comando que el usuario puede ejecutar para comprobar el resultado (`stat`, `ss`, `curl -sI`, `openssl s_client`…). |
| `references` | Al menos una: CIS, RFC, OWASP o documentación oficial. |

### Estados

- `pass`: se evaluó todo y no hay problema. En una comprobación de varios elementos, es un único resultado de resumen con el `subject` por defecto.
- `fail`: hay un problema. Crea **un `CheckResult` por sujeto** con `granular_check`/`granular_results`, que aplica el tope de 200 resultados y el resumen `:overflow`.
- `unknown`: no se pudo determinar (sin root, herramienta ausente, salida ilegible, recorrido incompleto). Lanza `Unknown` con un motivo claro; nunca conviertas una duda en `pass`.

### Pasos

1. **Linux:** añade una `Rule` en la tupla correspondiente de `teskat/modules/system_inspector/hardening.py`, con `privileged=True` si necesita root y el `profile` mínimo. Escribe la función que devuelve `(status, evidence, …)` o, si hay varios elementos, `(offenders, pass_evidence)`, y conéctala en `run_checks`.
2. **Web:** emite el resultado con `check(...)` en `teskat/modules/web_inspector/scanner.py` y añade su `CheckSpec` a `WEB_CHECKS`.
3. Ejecuta `teskat checks list` para revisar cómo se describe y regenera los README con `python scripts/gen_checks_doc.py`.
4. **Tests:** cubre `pass`, `fail` y `unknown`. En Linux, usa el fixture `lab` de `tests/test_linux_hardening.py` (árbol de archivos en `--root` y un ejecutor de comandos falso), y el test parametrizado `test_each_check_pass_fail_and_unknown` debe incluir el nuevo `check_id`. En web, usa servidores locales en loopback o cabeceras construidas con `httpx.Headers`, nunca servicios externos. `tests/test_checks_catalog.py` falla si la comprobación no está en el catálogo o le falta `verify`, `remediation` o una referencia.
