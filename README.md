# Teskat

[English](README.en.md) · **Español**

**Comprobaciones de seguridad locales y verificables para Linux y servicios web propios, con historial y comparación.**

## Qué es

Teskat es una CLI de código abierto, escrita en Python, que:

- Inspecciona de forma pasiva una URL HTTP(S) autorizada: TLS, redirecciones, cabeceras de seguridad, cookies y CORS.
- Revisa la configuración de seguridad del equipo Linux local en modo de solo lectura: SSH, cuentas, sudo, sysctl, escuchas de red, firewall, montajes, MAC, auditoría, actualizaciones, cron, SUID/SGID y directorios escribibles por todos.
- Da a cada comprobación un resultado `pass`, `fail` o `unknown`, con severidad, confianza, evidencia, remediación, un comando `verify` y referencias.
- Guarda las auditorías en una base de datos SQLite local y compara ejecuciones para detectar hallazgos nuevos, persistentes, resueltos o desconocidos.
- Genera texto, JSON, JSONL, Markdown y SARIF, con umbrales y códigos de salida pensados para scripts e integración continua.

Todo funciona localmente: no hay cuentas, telemetría ni servicios externos. El inspector web solo se conecta al objetivo indicado.

## Qué no es

- No es un escáner de vulnerabilidades ni un sustituto de una auditoría profesional o de una revisión humana.
- No explota nada, no hace fuerza bruta ni envía cargas maliciosas. Con `--crawl` solo sigue enlaces del mismo origen con GET y con límites estrictos.
- No inspecciona otros equipos por SSH ni agentes remotos: `system` revisa solo la máquina donde se ejecuta.
- No incluye interfaz web, cuentas ni sincronización en la nube. El prototipo inicial con frontend y Supabase se retiró (véase el [CHANGELOG](CHANGELOG.md)).
- Un `pass` indica que la comprobación concreta no encontró un problema, no que el sistema sea seguro.

Úsalo solo en sistemas propios o con autorización expresa.

## Instalación

Requisitos: Linux, Python 3.11 o superior y `pip`. Algunas comprobaciones usan herramientas del sistema cuando están disponibles (`ss`, `sshd`, `ufw`, `nft`, `iptables`, `aa-status`, `getenforce`, `auditctl`, `apt`); si faltan, la comprobación queda `unknown`.

```bash
git clone https://github.com/MN03SGO/Supa-builday.git
cd Supa-builday
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .            # uso
python -m pip install -e '.[dev]'     # desarrollo (pytest, ruff)
teskat --help
```

## Renombrado

Hasta la versión 0.2.0 el proyecto se llamaba **CyberMirror**. Desde la 0.3.0 se llama Teskat. El funcionamiento no cambia, pero sí el comando, las rutas y las variables de entorno:

| Antes | Ahora |
| --- | --- |
| comando `cybermirror` | comando `teskat` (paquete `teskat`) |
| `~/.config/cybermirror/` (`config.toml`, `suppressions.toml`, `scope.txt`) | `~/.config/teskat/` |
| `~/.local/share/cybermirror/cybermirror.db` | `~/.local/share/teskat/teskat.db` |
| `CYBERMIRROR_DB`, `_CONFIG`, `_SCOPE`, `_SUPPRESSIONS`, `_PROFILE`, `_FAIL_ON`, `_WALK_MAX_ENTRIES`, `_WALK_MAX_SECONDS` | `TESKAT_DB`, `TESKAT_CONFIG`, etc. |

Para conservar el historial y la configuración:

```bash
python -m pip uninstall cybermirror   # retira el comando antiguo
python -m pip install -e .            # o la forma de instalación que uses
teskat migrate --dry-run              # muestra qué se movería, sin cambiar nada
teskat migrate
```

`teskat migrate` mueve la configuración, las supresiones, el scope y la base de datos a las rutas nuevas conservando el permiso de cada archivo (la base de datos sigue en 0600), y crea los directorios nuevos en 0700. No sobrescribe nada: si una ruta de destino ya existe, si encuentra un enlace simbólico o un journal de SQLite pendiente, no cambia nada y explica el motivo. Los archivos que no reconoce se quedan donde estaban. Mientras solo existan las rutas antiguas, cada comando muestra un aviso por stderr con la orden exacta. Migra antes del primer análisis con `teskat`: un análisis crea un historial nuevo y vacío, y la migración no lo sobrescribirá.

Las huellas de los hallazgos no dependen del nombre del producto, así que el historial migrado se compara con las ejecuciones nuevas igual que antes. Las variables `CYBERMIRROR_*` se siguen leyendo, con un aviso de obsolescencia, mientras no esté definida la `TESKAT_*` equivalente; se retirarán en una versión futura. Revisa también las tareas de cron, las unidades systemd y los scripts que llamen a `cybermirror`. En SARIF, la herramienta se llama ahora `Teskat` y la huella parcial `teskat/v1` (mismo valor que `cybermirror/v1`): GitHub code scanning la trata como una herramienta nueva, por lo que las alertas antiguas se cierran a mano.

## Uso rápido

```bash
# Web: una URL autorizada (loopback no necesita scope)
python3 -m http.server 8000 --bind 127.0.0.1 &
teskat scan http://127.0.0.1:8000 --label inicial
teskat scan http://127.0.0.1:8000 --label segunda
teskat scan https://app.example --scope ./scope.txt --follow-redirects --profile deep

# Sistema Linux local (sin root, las comprobaciones que lo necesitan quedan unknown)
teskat system
sudo .venv/bin/teskat system --profile deep --format md

# Historial y comparación
teskat history --target http://127.0.0.1:8000
teskat diff inicial segunda
teskat diff inicial segunda --all
teskat diff --format json --fail-on any

# Revisar un informe guardado con --output
teskat scan http://127.0.0.1:8000 --output informe.json --no-save
teskat report informe.json --severity medium --format sarif

# Supresiones de riesgo aceptado
teskat suppress add --check-id sys.mount.tmp --subject /tmp --reason "Requerido por el escritorio" --expires 2027-06-01
teskat suppress list

# Configuración efectiva y catálogo de comprobaciones
teskat config show
teskat checks list --format md
```

`modules list` y `modules info NOMBRE` describen los dos módulos incluidos (`web_inspector` y `system_inspector`).

## Perfiles

`--profile basic|standard|deep` (o `profile` en `config.toml`; por defecto `standard`).

| Perfil | `system` | `scan` |
| --- | --- | --- |
| `basic` | SSH, cuentas, sudo, permisos de `/etc/passwd` y `/etc/shadow`, claves de host SSH, sysctl | Cabeceras, cookies, CORS, TLS |
| `standard` | `basic` + escuchas, firewall, cron, montajes, MAC, auditd, actualizaciones automáticas, paquetes pendientes y recorrido de `/usr`, `/bin`, `/sbin`, `/lib*`, `/opt`, `/etc` | Igual que `basic` |
| `deep` | `standard` + recorrido de `/home`, `/tmp` y `/var/tmp` | Añade la prueba de TLS 1.0/1.1 y permite `--crawl` |

En `scan`, `--follow-redirects` sigue hasta 5 redirecciones dentro del scope y evalúa las cabeceras y cookies sobre la respuesta final. Si la URL de partida es `http://` y la final es `https://` dentro del scope, también se ejecutan las comprobaciones TLS sobre la URL final, y la evidencia lo indica. Sin esa opción, una respuesta 3xx deja CSP, framing, Permissions-Policy y Cache-Control como `unknown` ("redirect response"). CSP, framing y Permissions-Policy solo se evalúan en respuestas HTML. La cadena de redirecciones, la URL final y el resumen del crawl aparecen como metadatos del informe, no como hallazgos.

## Catálogo de comprobaciones

Generado con `teskat checks list --format md` mediante `python scripts/gen_checks_doc.py`; no lo edites a mano. `<URL>`, `<HOST>` y `<PORT>` se sustituyen por el objetivo en cada resultado.

<!-- checks:start -->
| check_id | Module | Severity | Confidence | Root | Enabled by | Verify |
| --- | --- | --- | --- | --- | --- | --- |
| `web.http_unencrypted` | web_inspector | medium (varies: low, medium) | high | no | always | `curl -sI <URL>` |
| `web.http_response` | web_inspector | informational | medium | no | always | `curl -sI <URL>` |
| `web.http_to_https_redirect` | web_inspector | medium | high | no | HTTP URL with --follow-redirects | `curl -sIL --max-redirs 5 <URL>` |
| `web.strict_transport_security_missing` | web_inspector | medium | high | no | HTTPS response | `curl -sI <URL> \| grep -i strict-transport-security` |
| `web.content_security_policy_missing` | web_inspector | medium | high | no | HTML response | `curl -sI <URL> \| grep -i content-security-policy` |
| `web.permissions_policy_missing` | web_inspector | low | medium | no | HTML response | `curl -sI <URL> \| grep -i permissions-policy` |
| `web.referrer_policy_missing` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -i referrer-policy` |
| `web.x_content_type_options_missing` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -i x-content-type-options` |
| `web.framing_missing` | web_inspector | medium | high | no | HTML response | `curl -sI <URL> \| grep -iE 'x-frame-options\|content-security-policy'` |
| `web.cookies_insecure` | web_inspector | medium | high | no | always | `curl -sI <URL> \| grep -i set-cookie` |
| `web.cookies_cache_control` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -iE 'set-cookie\|cache-control'` |
| `web.cors_permissive` | web_inspector | high (varies: low, high) | high | no | always | `curl -sI <URL> \| grep -i access-control-allow` |
| `web.server_disclosure` | web_inspector | low | high | no | always | `curl -sI <URL> \| grep -iE '^(server\|x-powered-by):'` |
| `web.tls_invalid` | web_inspector | high | high | no | HTTPS URL or in-scope HTTPS final URL (--follow-redirects) | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_expiring` | web_inspector | low (varies: low, high) | high | no | HTTPS URL or in-scope HTTPS final URL (--follow-redirects) | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_version` | web_inspector | high | high | no | HTTPS URL or in-scope HTTPS final URL (--follow-redirects) | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_cipher` | web_inspector | medium | medium | no | HTTPS URL or in-scope HTTPS final URL (--follow-redirects) | `openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `web.tls_legacy_protocols` | web_inspector | high | high | no | HTTPS URL or in-scope HTTPS final URL, with --profile deep | `openssl s_client -tls1_1 -connect <HOST>:<PORT> -servername <HOST> </dev/null` |
| `sys.unsafe_permissions` | system_inspector | high | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/passwd /etc/shadow` |
| `sys.ssh.permit_root_login` | system_inspector | high | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^permitrootlogin '` |
| `sys.ssh.password_authentication` | system_inspector | medium | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^passwordauthentication '` |
| `sys.ssh.empty_passwords` | system_inspector | high | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^permitemptypasswords '` |
| `sys.ssh.x11_forwarding` | system_inspector | low | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^x11forwarding '` |
| `sys.ssh.max_auth_tries` | system_inspector | low | high | yes | profiles: basic, standard, deep | `sshd -T \| grep '^maxauthtries '` |
| `sys.ssh.weak_algorithms` | system_inspector | high (varies: low, high) | high | yes | profiles: basic, standard, deep | `sshd -T \| grep -E '^(ciphers\|macs\|kexalgorithms) '` |
| `sys.ssh.directory_permissions` | system_inspector | medium | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/ssh` |
| `sys.ssh.host_key_permissions` | system_inspector | high | high | no | profiles: basic, standard, deep | `stat -c '%a %U:%G' /etc/ssh/ssh_host_*_key` |
| `sys.files.cron_permissions` | system_inspector | high | high | no | profiles: standard, deep | `stat -c '%a %U:%G %n' /etc/crontab /etc/cron.d /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* 2>/dev/null` |
| `sys.accounts.uid_zero` | system_inspector | high | high | no | profiles: basic, standard, deep | `awk -F: '$3 == 0 {print $1}' /etc/passwd` |
| `sys.accounts.empty_passwords` | system_inspector | critical | high | yes | profiles: basic, standard, deep | `sudo awk -F: '$2 == "" {print $1}' /etc/shadow` |
| `sys.accounts.service_shells` | system_inspector | medium | medium | no | profiles: basic, standard, deep | `awk -F: '$3 > 0 && $3 < 1000 {print $1, $3, $7}' /etc/passwd` |
| `sys.accounts.sudo_nopasswd` | system_inspector | high | medium | yes | profiles: basic, standard, deep | `sudo grep -R -n NOPASSWD /etc/sudoers /etc/sudoers.d` |
| `sys.network.exposed_listeners` | system_inspector | low (varies: low, medium) | high | no | profiles: standard, deep | `ss -tln` |
| `sys.network.firewall` | system_inspector | medium (varies: medium, high) | medium | yes | profiles: standard, deep | `sudo nft list ruleset; sudo ufw status; sudo iptables -S` |
| `sys.kernel.kernel_randomize_va_space` | system_inspector | medium | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/randomize_va_space` |
| `sys.kernel.kernel_kptr_restrict` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/kptr_restrict` |
| `sys.kernel.kernel_yama_ptrace_scope` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/kernel/yama/ptrace_scope` |
| `sys.kernel.net_ipv4_conf_all_rp_filter` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/net/ipv4/conf/all/rp_filter` |
| `sys.kernel.net_ipv4_tcp_syncookies` | system_inspector | medium | high | no | profiles: basic, standard, deep | `cat /proc/sys/net/ipv4/tcp_syncookies` |
| `sys.kernel.fs_suid_dumpable` | system_inspector | low | high | no | profiles: basic, standard, deep | `cat /proc/sys/fs/suid_dumpable` |
| `sys.mount.tmp` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /tmp` |
| `sys.mount.var_tmp` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /var/tmp` |
| `sys.mount.dev_shm` | system_inspector | low | high | no | profiles: standard, deep | `findmnt -no TARGET,OPTIONS --target /dev/shm` |
| `sys.kernel.mac_enforcement` | system_inspector | high | medium | no | profiles: standard, deep | `sudo aa-status --json; getenforce` |
| `sys.kernel.auditd` | system_inspector | low | high | yes | profiles: standard, deep | `sudo auditctl -s` |
| `sys.system.automatic_updates` | system_inspector | medium | medium | no | profiles: standard, deep | `apt-config dump \| grep -E 'Update-Package-Lists\|Unattended-Upgrade'` |
| `sys.files.unexpected_suid_sgid` | system_inspector | high (varies: low, medium, high) | medium | no | profiles: standard, deep | `find /usr /opt /etc -xdev -type f -perm /6000 -print` |
| `sys.files.world_writable_directories` | system_inspector | high | high | no | profiles: standard, deep | `find /usr /opt /etc -xdev -type d -perm -0002 ! -perm -1000 -print` |
| `sys.package_updates` | system_inspector | low | medium | no | profiles: standard, deep | `apt list --upgradable` |
<!-- checks:end -->

### Resultados por sujeto

Las comprobaciones con varios elementos generan un resultado por elemento, cada uno con su `subject` y su huella, para que `diff` detecte elementos nuevos y resueltos:

| Comprobación | Subject en `fail` |
| --- | --- |
| `sys.network.exposed_listeners` | `tcp:<dirección>:<puerto>` |
| `sys.files.unexpected_suid_sgid`, `sys.files.world_writable_directories` | ruta |
| `sys.accounts.service_shells` | cuenta |
| `sys.files.cron_permissions`, `sys.ssh.host_key_permissions` | ruta |

Solo se desglosan los fallos; sin fallos se emite un único `pass` de resumen. Cada comprobación genera como máximo 200 resultados y el resto se resume en uno con subject terminado en `:overflow`.

### Detalles relevantes

- **Escuchas:** se leen con `ss -tln` sin privilegios y se intenta obtener el proceso con `ss -tlnp`. Las escuchas generales son `low`; puertos o procesos de administración y bases de datos, `medium`. Si UFW o iptables tienen una política entrante denegatoria verificable y no hay regla de aceptación, la escucha baja a `low`. En IPv6, eso solo ocurre si UFW indica cobertura IPv6.
- **Listas permitidas:** `--listener-allowlist` admite `port:443`, `port:1714-1764`, `process:nginx` y `subject:tcp:127.0.0.1:*`. `--suid-allowlist` y `--service-account-allowlist` admiten rutas, nombres o globs. En `config.toml`, `allowed_listener_ports`, `allowed_listener_processes`, `suid_baseline` y `service_shell_exceptions` se suman a esas listas. Una lista ilegible o inválida produce `unknown`.
- **SUID/SGID:** fuera de la línea base se consulta `/var/lib/dpkg/info/*.list`. Un archivo de un paquete es `low`, uno sin propietario es `high` y uno de procedencia desconocida es `medium` con confianza baja. La línea base por defecto incluye además `chrome-sandbox` (bajo `/opt` o `/usr/share`), `nvidia-modprobe` y `spice-client-glib-usb-acl-helper`, pero solo cuando dpkg confirma que pertenecen a un paquete; una copia sin paquete se sigue informando. Los ayudantes de VirtualBox no están en la línea base y se informan como `low` si son de un paquete. `--suid-allowlist` sustituye toda la línea base por defecto, incluidos estos casos.
- **Recorrido de archivos:** no sigue enlaces simbólicos, no cruza sistemas de archivos y excluye montajes de red y nombres como `.git`, `node_modules` o `.venv` (ampliables con `walk_pruned_names`). `--exclude-path` añade rutas absolutas. Los límites son `--walk-max-entries` (2 000 000 por raíz) y `--walk-timeout` (120 s). Un recorrido incompleto conserva los fallos encontrados y, si no hay ninguno, da `unknown`.
- **HSTS:** falla si falta la cabecera o si `max-age` es menor que 31536000 (configurable con `hsts_min_max_age`, nunca por debajo de 15552000). La ausencia de `includeSubDomains` se indica como nota, porque solo debe añadirse si todos los subdominios usan HTTPS.
- **Certificados:** `web.tls_expiring` es `low` por debajo de `cert_warn_days` (14) y `high` por debajo de `cert_critical_days` (7). La evidencia incluye el emisor.
- **HTTP sin cifrar:** es `medium`. Baja a `low` con la evidencia "redirects to HTTPS" solo si se confirma con `--follow-redirects` una cadena de 301/308 hasta HTTPS dentro del scope.

## Formatos

`scan`, `system` y `report` aceptan `--format text|json|jsonl|md|sarif`.

- `text` (por defecto): hallazgos agrupados por severidad, comprobaciones `unknown` con su motivo y metadatos del informe. Solo usa color en una terminal y respeta `NO_COLOR`.
- `json`: el informe completo, con todos los estados y los metadatos. `--output ARCHIVO` guarda siempre este JSON, sea cual sea el formato de stdout.
- `jsonl`: una línea por hallazgo (`"type": "finding"`), más `report_metadata` y, con `--include-results`, registros `check_result` de `pass` y `unknown`.
- `md`: Markdown escapado, apto para issues o wikis.
- `sarif`: SARIF 2.1.0 con huellas estables, supresiones como `accepted` y los `unknown` como notificaciones.

Los resultados van a stdout y los errores y el progreso, a stderr. `--quiet` silencia el progreso y `--verbose` muestra el estado de los módulos.

## Códigos de salida

| Código | Significado |
| --- | --- |
| 0 | Ejecución correcta; no se alcanzó el umbral. |
| 1 | Se alcanzó `--fail-on` (`informational` … `critical`) o, en `diff`, hay hallazgos nuevos o regresiones (con `--fail-on any`, también persistentes). |
| 2 | Argumentos, configuración, scope con sintaxis inválida o selección de ejecuciones inválidos. |
| 3 | Error de módulo, de conexión web, de archivo de informe o de almacenamiento, o una migración rechazada por `teskat migrate`. |
| 4 | El objetivo está fuera del scope o el scope no se puede leer. |

Los errores de ejecución tienen prioridad sobre los umbrales. Un `unknown` por sí solo no es un error; una respuesta HTTP que no se pudo obtener sí devuelve 3. Los hallazgos suprimidos no cuentan para `--fail-on`.

## Scope

El motor rechaza cualquier objetivo remoto que no esté en el archivo de scope: `--scope ARCHIVO`, `scope` en `config.toml`, `TESKAT_SCOPE` o `~/.config/teskat/scope.txt` (respeta `XDG_CONFIG_HOME`). Una entrada por línea; `#` inicia un comentario:

```text
https://app.example:8443/app   # URL base: esquema, host, puerto y ruta (y sus rutas hijas)
api.example:8443               # host:puerto
servidor.example               # host en cualquier puerto
192.0.2.10                     # IP literal
198.51.100.0/24                # CIDR (solo IP literales, no nombres resueltos por DNS)
```

`localhost`, `127.0.0.0/8` y `::1` están exentos. Una entrada inválida da un error con su número de línea (código 2), nunca "fuera de scope". Las redirecciones y el crawl también respetan el scope. El scope no demuestra que tengas autorización: debes obtenerla antes de analizar.

## Historial y comparación

`scan` y `system` guardan cada ejecución en `~/.local/share/teskat/teskat.db` (respeta `XDG_DATA_HOME`). La ubicación se cambia con `--db`, `db` en `config.toml` o `TESKAT_DB`. `--no-save` evita guardar y `--label` asigna una etiqueta única por objetivo. `system` identifica el equipo como `host:<hostname>`.

La huella de cada resultado combina módulo, `check_id`, objetivo normalizado y `subject`. `diff [A B]` compara dos IDs o etiquetas del mismo objetivo (por defecto, las dos últimas ejecuciones) y clasifica cada hallazgo:

- **new**: nuevo.
- **regression**: pasa de `pass` a `fail`.
- **persistent**: sigue fallando; se indica si cambió la severidad.
- **resolved**: pasa de `fail` a `pass`, o desaparece un sujeto de una comprobación que se evaluó por completo.
- **unknown**: no se pudo verificar.
- **suppressed**: coincide con una supresión.

Un fallo nunca se da por resuelto sin una evaluación posterior completa.

En texto, `diff` muestra por defecto solo lo que cambió: **new**, **regression**, **resolved**, **suppressed**, **unknown** y los **persistent** cuya severidad cambió. Los persistentes sin cambios se resumen en una línea final, `N persistent (use --all to list)`; `--all` los lista todos. `--format json` siempre incluye todos los cambios, y `--fail-on` no depende de lo que se muestre.

Al abrir una base de datos antigua, Teskat la migra (versión actual: 5) sin reescribir ni reinterpretar sus filas. Las ejecuciones anteriores a los resultados por sujeto quedan marcadas como agregadas. Al compararlas con una ejecución nueva, sus sujetos agregados y los nuevos sujetos de esa comprobación aparecen como `unknown`, no como resueltos ni nuevos.

## Configuración

`~/.config/teskat/config.toml` (respeta `XDG_CONFIG_HOME` y `TESKAT_CONFIG`; `--config` elige otro archivo). La precedencia es **CLI > entorno > `config.toml` > valores por defecto**. Las claves desconocidas o los valores inválidos son un error que indica la línea. `teskat config show` muestra cada valor y su origen.

```toml
profile = "standard"                 # basic | standard | deep
fail_on = "medium"                   # informational | low | medium | high | critical
db = "/home/yo/.local/share/teskat/teskat.db"
scope = "/home/yo/.config/teskat/scope.txt"
allowed_listener_ports = [22, "1714-1764"]
allowed_listener_processes = ["nginx"]
suid_baseline = ["/opt/vendor/bin/*"]
service_shell_exceptions = ["svc-*"]
walk_pruned_names = ["build"]
walk_max_entries = 1000000
walk_max_seconds = 90.0
cert_warn_days = 14
cert_critical_days = 7
hsts_min_max_age = 31536000          # mínimo aceptado: 15552000
```

Si el archivo es escribible por el grupo o por otros, se muestra un aviso y se sugiere `chmod go-w`.

## Supresiones

Las supresiones de riesgo aceptado viven en `~/.config/teskat/suppressions.toml` (o `--suppressions`, `TESKAT_SUPPRESSIONS`) y se gestionan con `teskat suppress add|list|remove|prune`. Cada entrada exige un `check_id` exacto, un motivo y una caducidad de 365 días como máximo. `subject` admite globs y `target` limita la supresión a un objetivo.

```toml
[[suppressions]]
check_id = "sys.network.exposed_listeners"
subject = "tcp:0.0.0.0:80*"
reason = "Servidor de desarrollo aceptado hasta la migración"
expires = "2027-06-01"
created = "2026-12-12"
```

Las supresiones se aplican al presentar resultados, en `--fail-on` y en `diff` (`SUPPRESSED`). **Nunca** modifican lo que se guarda en SQLite ni ocultan errores de módulo o resultados `unknown`. Las caducadas se avisan y se ignoran. Un archivo escribible por el grupo o por otros **no se aplica**, porque otro usuario podría ocultar hallazgos con él. `suppress add` crea el archivo con permisos 0600.

## Ejecución periódica

Con cron (cada lunes a las 03:00):

```cron
0 3 * * 1 /ruta/a/.venv/bin/teskat system --quiet --fail-on medium --suppressions ~/.config/teskat/suppressions.toml
```

Con un timer de systemd del usuario (`~/.config/systemd/user/`):

```ini
# teskat.service
[Unit]
Description=Teskat local audit

[Service]
Type=oneshot
ExecStart=%h/.local/venvs/teskat/bin/teskat system --quiet --fail-on high
```

```ini
# teskat.timer
[Unit]
Description=Weekly Teskat audit

[Timer]
OnCalendar=Mon 03:00
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now teskat.timer
journalctl --user -u teskat.service
```

Un código de salida 1 marca el servicio como fallido, lo que sirve como alerta. Para las comprobaciones que requieren root, usa un servicio del sistema en lugar del de usuario.

## Limitaciones

- **Probado en Debian y Ubuntu.** Las rutas, la línea base SUID, la procedencia de paquetes (dpkg) y las actualizaciones (APT) asumen esas distribuciones. En Fedora, Arch, Alpine u otras, varias comprobaciones darán `unknown` o necesitarán ajustar las listas permitidas.
- Sin root, las comprobaciones marcadas con "Root: yes" quedan `unknown`. Sin `sshd -T`, la lectura de SSH tiene confianza media y no evalúa todos los bloques `Match`.
- El análisis del firewall interpreta UFW, nftables e iptables de forma conservadora y no garantiza que un puerto sea inaccesible desde todas las redes.
- El inspector web hace peticiones pasivas: la presencia de una cabecera no demuestra que su política sea efectiva, y una sola URL no representa toda la aplicación.
- Los resultados dependen del estado en el momento de la ejecución; un `pass` no garantiza la ausencia de vulnerabilidades.

## Privacidad de la base de datos

La base de datos y los informes contienen información sensible: nombres de host, puertos, cuentas, rutas y configuración. Teskat:

- Mantiene la base de datos en 0600 y el directorio de datos (y cualquier directorio que cree) en 0700, y los corrige cada vez que abre la base de datos. Un directorio que elijas y ya exista no se modifica, pero se rechaza si otros usuarios pueden escribir en él sin el bit sticky.
- No sigue enlaces simbólicos: rechaza una base de datos o un directorio de datos enlazados, y un `--output`, `--scope`, `--config` o archivo de supresiones que sea un enlace (aunque esté roto). Los informes de `--output` se crean con permisos 0600.
- No guarda valores de cookies, cabeceras de la respuesta ni cuerpos: solo nombres de cookie y atributos ausentes. Las URL de las redirecciones se muestran sin query string ni fragmento (`?[redacted]`), porque pueden contener tokens.
- No envía nada fuera del equipo.

Aun así, no compartas la base de datos ni los informes sin revisarlos y guárdalos fuera de repositorios públicos.

## Desarrollo

```bash
python -m pip install -e '.[dev]'
pytest -q
ruff check .
python scripts/gen_checks_doc.py   # regenera la tabla de comprobaciones de los README
```

`teskat system --root RUTA` audita un árbol de archivos de prueba sin ejecutar comandos del equipo ni guardar historial; el informe lo marca como `test-root:`. Consulta la [arquitectura](docs/architecture.md), el [roadmap](ROADMAP.md), la [guía de contribución](CONTRIBUTING.md) (incluye cómo añadir una comprobación), la [política de seguridad](SECURITY.md) y el [CHANGELOG](CHANGELOG.md). Licencia [MIT](LICENSE).
