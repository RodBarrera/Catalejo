# Catalejo

Escáner de puertos y correlación de vulnerabilidades **escrito en Python puro**
(sin dependencias externas de runtime). Como un catalejo, sirve para observar de
lejos y en detalle: descubre los servicios expuestos de un objetivo autorizado,
infiere su producto y versión, los correlaciona con CVEs conocidos del
**NVD (NIST)** y traduce los hallazgos a **criticidad de negocio** con una acción
recomendada.

> Proyecto de portafolio orientado a perfiles de Red Team / GRC: une la
> automatización ofensiva con el lenguaje de gestión de riesgo.

## Demostración

Escaneo realizado contra `scanme.nmap.org`, el host que el proyecto Nmap mantiene
explícitamente autorizado para probar escáneres de puertos.

### Vista terminal

Descubrimiento de servicios, identificación de versiones, correlación de CVEs
reales (incluso recientes) y clasificación del riesgo, en tiempo real:

![Vista terminal: escaneo y resumen ejecutivo](docs/reporte-scanme.png)

### Reporte PDF

A partir del mismo escaneo, Catalejo genera un informe ejecutivo en PDF con el
inventario de puertos, el resumen de riesgo y los hallazgos priorizados:

![Reporte ejecutivo en PDF](docs/scan-scanme.png)

### Reporte HTML

El mismo informe en formato HTML, autocontenido y con los CVE enlazados al NVD:

![Reporte ejecutivo en HTML](docs/reporte-apache.png)

## Uso responsable

Catalejo realiza conexiones TCP completas (escaneo *connect*) contra el objetivo.
**Escanear sistemas sin autorización del propietario puede ser ilegal.** La
herramienta incorpora salvaguardas que reflejan las *rules of engagement* de un
pentest real:

- Exige confirmar la autorización antes de escanear (o la bandera `--authorized`).
- Por defecto **solo permite objetivos en rangos privados** (RFC 1918 / loopback);
  para una IP pública hace falta `--allow-public` y, en la vida real, permiso por
  escrito.
- Acota el tamaño de los rangos para evitar barridos masivos accidentales.

Recuerda: Úsala únicamente en laboratorios propios, máquinas de práctica (p. ej. tu propia
VM) o entornos donde tengas permiso explícito.

## Instalación

Para escanear y generar reportes HTML no requiere dependencias de runtime;
basta Python 3.10+. El reporte en **PDF** es opcional y solo necesita `fpdf2`.

```bash
git clone https://github.com/RodBarrera/Catalejo.git
cd Catalejo
python3 -m venv .venv && source .venv/bin/activate

# Opcional: solo si quieres reportes en PDF y para correr los tests
pip install -r requirements.txt
```

## Uso

```bash
# Escaneo de los puertos comunes a un host de tu laboratorio
python -m catalejo scan 192.168.1.10 --authorized

# Rango de puertos y exportar el resultado a JSON
python -m catalejo scan 192.168.1.10 --ports 1-1024 --authorized --json salida.json

# Una subred pequeña (requiere objetivos privados; expande el CIDR)
python -m catalejo scan 192.168.1.0/28 --authorized

# Solo descubrimiento de servicios, sin consultar el NVD
python -m catalejo scan 192.168.1.10 --authorized --no-cve

# Con clave de API del NVD (sube el límite de tasa de 5 a 50 req/30 s)
python -m catalejo scan 192.168.1.10 --authorized --api-key TU_CLAVE

# Escanear y generar el reporte ejecutivo en un paso (html | pdf | both)
python -m catalejo scan 192.168.1.10 --authorized --report pdf

# Generar un reporte desde un JSON ya existente, sin volver a escanear
python -m catalejo report salida.json --format both -o reporte_cliente
```

### Opciones principales

| Opción | Descripción |
|---|---|
| `--ports` | `common`, lista `22,80,443` o rango `1-1024`. |
| `--authorized` | Declara autorización y omite la confirmación interactiva. |
| `--allow-public` | Permite objetivos con IP pública (requiere permiso real). |
| `--api-key` | Clave del NVD para subir el límite de tasa. |
| `--no-cve` | Solo descubre servicios, sin correlación de CVEs. |
| `--json ARCHIVO` | Exporta el resultado completo a JSON. |
| `--report {html,pdf,both}` | Genera el reporte ejecutivo (sin valor, lo pregunta). |
| `--timeout`, `--threads` | Ajustan velocidad y agresividad del escaneo. |

También existe el subcomando `report` para generar el informe desde un JSON
guardado: `python -m catalejo report salida.json --format html`.

## Cómo funciona

El flujo se divide en módulos desacoplados, cada uno con una responsabilidad:

```
  scanner   →  fingerprint  →  enricher  →  risk  →  reporter
 (sockets)     (producto/      (NVD API)   (CVSS →   (HTML / PDF
               versión)                    criticidad) / JSON)
```

1. **`scanner`** — escaneo TCP *connect* concurrente (hilos) por sockets puros,
   con banner grabbing (lectura pasiva + sonda HTTP de respaldo). No requiere root.
2. **`fingerprint`** — identifica el servicio por puerto y extrae producto y
   versión del banner con expresiones regulares (OpenSSH, Apache, nginx, IIS,
   vsftpd, MySQL/MariaDB, Redis, etc.).
3. **`enricher`** — consulta la API pública del NVD 2.0 por producto + versión,
   con control de tasa, reintentos con backoff ante fallos transitorios y parsing
   del mejor CVSS disponible (v3.1 > v3.0 > v2).
4. **`risk`** — mapea el CVSS a criticidad de negocio (Crítica/Alta/Media/Baja)
   según los cortes estándar y añade una recomendación de acción.
5. **`reporter`** — genera el reporte ejecutivo en HTML (sin dependencias) o PDF
   (con `fpdf2`): inventario de puertos, resumen por criticidad y hallazgos.
6. **`scope`** — el guardrail de autorización y alcance descrito arriba.

## Ejemplo de salida (consola)

```
============================================================
RESUMEN EJECUTIVO
============================================================
Puertos abiertos: 4  |  CVEs encontrados: 4
  Críticas: 0  Altas: 1  Medias: 3  Bajas: 0

Hallazgos prioritarios:

  • 45.33.32.156:80  [Apache httpd 2.4.7]  → riesgo máx: Alta (CVSS 8.2)
      - CVE-2021-44224  CVSS 8.2 (Alta)
      acción: Remediar con prioridad alta (días).
```

## Tests

```bash
pytest -q
```

Cubren el parsing de banners, el cliente del NVD (con una respuesta de muestra),
los cortes de criticidad CVSS, la validación de alcance y la generación de reportes.

## Limitaciones y siguiente paso

- La identificación de versión depende del banner; servicios que no lo exponen
  no se correlacionan (igual que cualquier escáner pasivo).
- La correlación por palabra clave del NVD puede traer falsos positivos; la
  evolución natural es usar **CPE** para mayor precisión.
- Siguiente paso previsto: una **interfaz web** (FastAPI + frontend) sobre el
  mismo núcleo, reaprovechando la lógica que ya alimenta el CLI y los reportes.

## Aviso legal

Software con fines educativos y de evaluación autorizada. El autor no se
responsabiliza por usos indebidos. Escanea solo lo que te pertenece o lo que
tienes permiso explícito de evaluar.

---

**Jorge Barrera Espinoza** — Ingeniero en Ciberseguridad
