# Seguridad

Teskat está destinado a sistemas propios o evaluaciones autorizadas. Los informes pueden revelar configuraciones y objetivos: restringe su acceso y evita subirlos a repositorios públicos.

Para informar de una vulnerabilidad, utiliza el mecanismo de divulgación privada de seguridad del repositorio cuando esté disponible; no publiques detalles explotables en un issue público. Describe el problema, versiones afectadas y pasos reproducibles sobre un laboratorio controlado. No incluyas credenciales ni datos reales.

Teskat no sustituye una auditoría profesional. La base de datos y los informes contienen información sensible: la herramienta mantiene la base de datos en 0600 dentro de un directorio 0700, crea los informes de `--output` con 0600, no sigue enlaces simbólicos al leer ni escribir sus archivos y no guarda valores de cookies ni query strings de las redirecciones. Aun así, protege los informes que compartas.
