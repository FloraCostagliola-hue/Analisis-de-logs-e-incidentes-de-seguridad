# Informe administrativo y ejecutivo de análisis de logs e incidentes de seguridad

**Autor:** Flora Costagliola\
**Proyecto:** Análisis forense de logs y respuesta a incidentes (infraestructura web, API, SSH y firewall)\
**Tipo de análisis:** Análisis de log multi-servicio con Splunk Enterprise y validación manual\
**Entorno:** Laboratorio (kali-lab, índice `soc_lab`)\
**Fecha del informe:** 18/12/2026\
**Periodo analizado:** 10/12/2026, 08:00:01 – 09:57:19 UTC\
**Autor:** Analista de Seguridad SOC\
**Clasificación:** CONFIDENCIAL – USO INTERNO

---

## 1. Resumen ejecutivo

Se analizó un único fichero de log (599 eventos de Apache, Nginx, la aplicación, SSHD y el firewall perimetral) con el objetivo de detectar ataques, distinguirlos de la actividad legítima y evaluar su impacto sobre la organización.

La evaluación combinó la ingesta del log en Splunk, la normalización de campos, el triaje de alertas, el análisis por origen y la correlación entre servicios.

**Veredicto: se confirma un compromiso crítico y múltiple de la infraestructura.** Varios atacantes externos, y tres equipos internos que requieren investigación, comprometieron cuentas privilegiadas, ejecutaron código en el servidor, exportaron datos personales, crearon una cuenta de acceso persistente y eliminaron huellas.

Como resultado se clasificaron 36 hallazgos:

| Categoría | Cantidad | Referencias |
| --- | --- | --- |
| Ataques confirmados (con impacto) | **19** | INC-01 a INC-19 |
| Intentos fallidos, bloqueados o sin impacto confirmado | **13** | ATT-01 a ATT-13 |
| Falsos positivos descartados | **4** | FP-01 a FP-04 |
| **Total de hallazgos clasificados** | **36** |  |

De los 19 ataques confirmados, **7 son de severidad crítica, 9 alta y 3 media**.

Los incidentes de mayor impacto fueron:

| ID | Incidente | Severidad | Estado |
| --- | --- | --- | --- |
| INC-05 | Toma de control de `admin`, exportación de 48.210 usuarios, cuenta backdoor y auditoría deshabilitada | Crítica | Confirmado |
| INC-12 | Webshell, ejecución remota de comandos y conexión saliente al puerto 4444 | Crítica | Confirmado |
| INC-11 | Acceso SSH como `root` tras fuerza bruta | Crítica | Confirmado |
| INC-16 | Purga de logs con la cuenta backdoor `support_svc` | Crítica | Confirmado |
| INC-06 | Inyección de comandos del sistema operativo | Crítica | Confirmado |
| INC-07 | SSRF hacia metadatos cloud y servicio interno | Crítica | Confirmado |
| INC-09 | Bypass de autenticación por inyección NoSQL | Crítica | Confirmado |

Además se identificaron 13 intentos que no produjeron daño y 4 alertas que correspondían a actividad legítima.

Las actuaciones de mayor prioridad son aislar el servidor 10.10.20.15, eliminar la cuenta persistente creada por el atacante y rotar todas las credenciales y secretos expuestos.

El análisis se limitó al contenido de un único log: no se realizaron pruebas sobre los sistemas ni se dispone de datos posteriores al acceso `root`.

---

## 2. Objetivo del trabajo

El objetivo principal fue determinar, a partir de los registros disponibles, si la infraestructura había sufrido ataques y, en tal caso, con qué alcance e impacto. En concreto, se buscó:

- Identificar los ataques que tuvieron éxito.
- Identificar los intentos que fueron bloqueados o no produjeron daño.
- Distinguir las alertas falsas de la actividad maliciosa real.
- Reconstruir la secuencia de los hechos y las relaciones entre incidentes.
- Obtener evidencias verificables de cada conclusión.
- Proporcionar recomendaciones de contención y reducción del riesgo.

---

## 3. Alcance

La evaluación se realizó sobre el fichero de log `2026-12-10T080001Zlog25458841.txt`, que recoge la actividad de los siguientes servicios:

| Servicio | Eventos |
| --- | --- |
| Apache (10.10.20.15:443) | 264 |
| Aplicación web/API (`app`) | 154 |
| Nginx (10.10.20.16:443) | 154 |
| Firewall perimetral | 17 |
| SSHD (10.10.20.15:22) | 10 |
| **Total** | **599** |

El alcance incluyó:

- Aplicación web y API.
- Sistema de autenticación (contraseña, MFA y SSH).
- Acciones administrativas de la aplicación.
- Tráfico bloqueado y permitido por el firewall.

Quedaron fuera del alcance: pruebas activas sobre los sistemas, captura de tráfico, registros del sistema operativo y de la base de datos, enriquecimiento de las IP (geolocalización o reputación) y cualquier actividad posterior al acceso `root` por SSH.

Las horas están en UTC, tal como figuran en el log.

---

## 4. Metodología

El análisis se dividió en varias fases:

- Preservación e integridad de la evidencia (tamaño y hash SHA-256 del fichero)
- Ingesta en Splunk Enterprise
- Normalización de campos
- Triaje de alertas
- Análisis por origen (IP y usuario)
- Correlación entre servicios
- Validación manual
- Clasificación y evaluación del impacto
- Informe

La herramienta principal fue Splunk Enterprise con consultas SPL. Cada hallazgo se contrastó con líneas literales del log y se documentó con una captura de la consulta y sus resultados.

Las alertas generadas por la propia aplicación no se consideraron ataques confirmados hasta comprobar que existía evidencia de éxito o de impacto.

---

## 5. Resultado general

El análisis permitió identificar problemas tanto en la seguridad de la aplicación como en la configuración y el control de la infraestructura.

### Ataques confirmados

**1. Compromiso de cuentas privilegiadas y de usuarios (Crítica/Alta).** Las cuentas `admin`, `administrator`, `root`, `guest`, `marta`, `raul`, `sofia` y `juan` fueron comprometidas mediante fuerza bruta, *credential stuffing*, *password spraying*, fatiga de MFA y bypass de autenticación.

**2. Ejecución de código en el servidor (Crítica).** Se ejecutaron comandos mediante inyección de comandos y una webshell, y el firewall permitió una conexión saliente del servidor al puerto 4444 del atacante.

**3. Acceso a datos y secretos (Crítica/Alta).** Se exportaron los datos de 48.210 usuarios, se descargaron reportes históricos con una cuenta ajena y se accedió a ficheros de configuración, credenciales y al servicio de metadatos cloud.

**4. Persistencia y ocultación de huellas (Crítica).** Se creó la cuenta `support_svc` con rol administrador, se deshabilitó la auditoría y se purgaron los logs.

**5. Vulnerabilidades de aplicación explotadas (Alta/Media).** Inyección SQL, XSS, SSTI, path traversal y LFI, y enumeración de objetos de otros usuarios (BOLA/IDOR). Además, el endpoint `/api/users` respondía sin autenticación aparente.

---

## 6. Intentos sin impacto y falsos positivos

Durante el análisis aparecieron resultados que inicialmente podían indicar un ataque exitoso, pero que no lo eran.

### Intentos sin impacto confirmado (13)

Sondeos de archivos sensibles, escaneos automatizados, métodos HTTP peligrosos, fuerza bruta detenida por *rate limit*, Log4Shell y Shellshock, manipulación de JWT, escaneo de puertos, ráfagas de peticiones, RFI y varios intentos de inyección SQL sin datos devueltos.

Todos ellos fueron bloqueados o no mostraron impacto en el log.

Dos de ellos requieren seguimiento:

- **ATT-07 (XXE):** resultado no concluyente. La primera petición devolvió HTTP 200, por lo que no puede descartarse una lectura de ficheros.
- **ATT-10 (open redirect):** la redirección a dominios externos es funcional, aunque no hay evidencia de víctimas.

### Falsos positivos descartados (4)

| ID | Alerta | Motivo del descarte |
| --- | --- | --- |
| FP-01 | Actividad administrativa de `admin` | Origen interno habitual; pendiente de confirmar el ticket de cambio |
| FP-02 | Firma SQLi en una búsqueda | Búsqueda legítima de una usuaria (`select chair union jack`) |
| FP-03 | Fallos de contraseña de `pedro` y `manuel` | Usuarios internos desde sus IP habituales |
| FP-04 | Escaneo de vulnerabilidades | Escáner OpenVAS autorizado (ticket SEC-2041) |

Estos resultados se mantienen documentados para explicar por qué una alerta no figura como ataque.

---

## 7. Riesgo para la organización

Los incidentes identificados afectan principalmente a:

- **Confidencialidad:** exportación de datos personales de 48.210 usuarios y acceso a credenciales y secretos.
- **Integridad:** cuentas creadas por el atacante, configuración modificada y ejecución de código en el servidor.
- **Disponibilidad:** riesgo asociado al control total del servidor 10.10.20.15.
- **Trazabilidad:** auditoría deshabilitada y logs purgados.
- **Cumplimiento normativo:** posible obligación de notificar la brecha de datos personales.
- **Seguridad de las cuentas:** al menos ocho cuentas legítimas comprometidas.

La severidad técnica no debe confundirse directamente con la prioridad empresarial. Para fijar la prioridad deben considerarse conjuntamente:

- Severidad técnica.
- Exposición del sistema.
- Criticidad del activo.
- Datos afectados.
- Probabilidad de explotación.
- Impacto para el negocio.
- Controles de seguridad existentes.

---

## 8. Priorización de las actuaciones

Se recomienda abordar las acciones en el siguiente orden:

### Prioridad inmediata (0–24 horas)

**Contención del servidor 10.10.20.15** (INC-11, INC-12, INC-15). Aislar el equipo, preservar una imagen forense y reconstruirlo desde una base limpia. Cortar el tráfico saliente al puerto 4444.

**Eliminación de la persistencia** (INC-05, INC-16). Eliminar la cuenta `support_svc` y la webshell, e invalidar todas las sesiones y tokens.

**Credenciales y secretos** (INC-07, INC-08, INC-12, INC-15). Restablecer las contraseñas de las cuentas comprometidas y rotar los secretos expuestos (`.env`, configuración, base de datos y rol IAM).

**Bloqueo y auditoría.** Bloquear en el perímetro las IP atacantes y reactivar la auditoría.

**Brecha de datos** (INC-05, INC-13). Valorar con el DPO o asesoría legal la notificación por la exportación de datos personales.

### Prioridad alta (1–2 semanas)

- Corregir las vulnerabilidades de la aplicación: inyecciones, SSRF, subida de archivos, path traversal y control de acceso a objetos.
- Homogeneizar el *rate limiting* y el bloqueo de cuentas en Apache y Nginx.
- Reforzar la autenticación con MFA resistente a la fatiga y política de contraseñas.
- Investigar los equipos internos 172.16.50.21, 192.168.10.120 y 192.168.10.210.

### Prioridad planificada

- Filtrado de salida (*egress*) por defecto en el firewall.
- Registro inmutable y alertas de correlación en Splunk.
- Plan formal de respuesta a incidentes.

---

## 9. Medidas de seguridad complementarias

Además de corregir los incidentes concretos, se recomienda reforzar los controles defensivos.

**Protección de infraestructura**

- Restringir SSH: `PermitRootLogin no`, solo clave pública y acceso desde una red de administración.
- Filtrar el tráfico saliente por defecto.
- Mantener controles homogéneos en todos los servicios.
- Revisar las reglas del firewall y la segmentación de red.

**Protección de aplicación**

- Consultas parametrizadas y validación de entradas.
- Autorización a nivel de objeto en la API.
- Validación del contenido de los ficheros subidos y bloqueo de la ejecución de PHP en `/uploads/`.
- Restricción de las peticiones del servidor a destinos internos (SSRF).

**Monitorización**

Se recomienda enviar los eventos de seguridad a un destino fuera del alcance de la aplicación, para que una purga local no destruya la evidencia:

```
Aplicación / Servidores / Firewall
          │
          ▼
   Splunk (logs inmutables)
          │
    ┌─────┴─────┐
    ▼           ▼
 Alertas   Investigación
```

Esto permite detectar comportamientos anómalos con rapidez y reconstruir los hechos aunque los logs locales se eliminen.

---

## 10. Impacto de los principales incidentes

### Toma de control administrativa (INC-05 e INC-16)

Un atacante accedió como `admin` mediante fuerza bruta con Hydra. Una hora después exportó los datos de 48.210 usuarios (≈ 5,8 MB), creó la cuenta persistente `support_svc`, deshabilitó la auditoría y, veinte minutos más tarde, purgó los logs desde otra IP.

Es el incidente de mayor impacto: combina fuga de datos, persistencia y ocultación de huellas.

### Compromiso del servidor 10.10.20.15 (INC-11, INC-12, INC-15)

El mismo servidor fue atacado por tres vías independientes en 35 minutos: acceso SSH como `root`, webshell con ejecución de comandos y lectura de ficheros locales. El firewall permitió una conexión saliente del servidor al puerto 4444 del atacante.

El log no permite conocer la actividad posterior al acceso `root`, por lo que debe asumirse el control total del equipo.

### Exposición de credenciales y secretos (INC-07, INC-08, INC-12, INC-15)

Varias vías llevaron a la lectura de `/etc/passwd`, `.env`, configuración de la aplicación y credenciales del rol IAM. Todos los secretos deben considerarse comprometidos.

### Compromiso de cuentas (INC-01, INC-09, INC-10, INC-13, INC-14, INC-17, INC-18)

Las cuentas fueron comprometidas por métodos distintos, incluida la aprobación de una notificación MFA tras ocho solicitudes seguidas. La cuenta `admin` fue comprometida por tres vías independientes, por lo que no debe confiarse en ninguna de sus sesiones.

### Acceso a datos de otros usuarios (INC-04, INC-13, INC-19)

Se enumeraron usuarios y pedidos ajenos y se descargaron 2,48 MB de reportes históricos (≈ 272 veces el tamaño habitual). El endpoint `/api/users` devolvió un listado de usuarios sin autenticación aparente.

---

## 11. Criterios de severidad

A diferencia de una prueba de penetración, este análisis parte de eventos ya ocurridos, por lo que la severidad se asignó según el impacto observado en el log y no mediante puntuaciones CVSS.

| Severidad | Significado | Nº de ataques |
| --- | --- | --- |
| **Crítica** | Control del sistema, ejecución de código, acceso a credenciales/secretos, persistencia u ocultación de huellas | 7 |
| **Alta** | Compromiso de cuentas o acceso a datos de otros usuarios | 9 |
| **Media** | Vulnerabilidad explotable con impacto acotado o no confirmado en el log | 3 |

La severidad es una valoración técnica. La organización deberá combinarla con el contexto del negocio para establecer su plan de actuación.

Criterios de clasificación utilizados:

- **INC (ataque confirmado):** hay evidencia de éxito o impacto.
- **ATT (intento):** el ataque fue bloqueado o no se observa impacto.
- **FP (falso positivo):** la alerta se explica por actividad legítima con evidencia que lo respalda.

---

## 12. Falsos positivos y resultados no concluyentes

Un aspecto importante del análisis fue la validación manual de las alertas. No toda alerta de seguridad es un ataque, y no todo ataque detectado tiene éxito.

```
Alertas del log
      │
      ▼
 Investigación
      │
 ┌────┴─────┬───────────┐
 ▼          ▼           ▼
Ataque   Intento sin   Falso
confirmado impacto    positivo
```

Esto evita presentar como ataque un comportamiento legítimo y, a la inversa, minimizar uno que sí tuvo impacto.

Hay dos casos que se mantienen abiertos hasta disponer de más información:

- **ATT-07:** posible lectura de ficheros mediante XXE (no concluyente).
- **FP-01:** actividad administrativa interna, a la espera de confirmar el ticket de cambio.

---

## 13. Recomendaciones de gestión

Se recomienda que la organización establezca un plan de respuesta y remediación que contemple:

### Corto plazo

- Aislar y reconstruir el servidor comprometido.
- Eliminar la persistencia (cuenta `support_svc`, webshell y binario descargado).
- Invalidar sesiones y restablecer credenciales.
- Rotar los secretos expuestos.
- Bloquear las IP atacantes y el tráfico saliente al puerto 4444.
- Iniciar el análisis de notificación de la brecha de datos.

### Medio plazo

- Corregir las vulnerabilidades de la aplicación.
- Homogeneizar los controles de autenticación entre servicios.
- Implantar MFA resistente a la fatiga y política de contraseñas.
- Investigar los equipos internos señalados.

### Continuo

- Centralizar los logs en un destino inmutable.
- Mantener alertas de correlación en Splunk.
- Controlar las excepciones autorizadas (escáneres y cambios con ticket).
- Revisar periódicamente la superficie de exposición.
- Realizar pruebas de seguridad tras cambios importantes.

---

## 14. Verificación posterior

Una vez aplicadas las medidas de contención y corrección, se recomienda una prueba de verificación cuyo objetivo será comprobar que:

1. Los accesos y la persistencia del atacante han sido eliminados.
2. Las vulnerabilidades explotadas han sido corregidas.
3. Las correcciones no pueden evitarse mediante otra vía equivalente.
4. No se han introducido nuevos problemas de seguridad.

La verificación debería centrarse inicialmente en:

- Servidor 10.10.20.15 (SSH, subida de archivos, LFI y comandos).
- Autenticación (`/login` y `/api/auth/login` en Apache y Nginx).
- Endpoints vulnerables: `/tools/ping`, `/api/preview`, `/greeting`, `/download`, `/page`, `/api/users`.
- Reglas de salida del firewall.

Después deberían revisarse los resultados no concluyentes (ATT-07) y el open redirect (ATT-10).

---

## 15. Estado esperado tras la remediación

El objetivo de la remediación es pasar de:

**Incidente detectado → Contención → Erradicación → Corrección → Verificación → Incidente cerrado**

Un incidente no debería considerarse definitivamente cerrado solo porque se haya aplicado un cambio. Debe existir una comprobación posterior que confirme que el comportamiento malicioso ya no puede reproducirse y que no quedan accesos del atacante.

---

## 16. Conclusiones

El análisis ha permitido confirmar un compromiso múltiple y crítico de la infraestructura en solo dos horas de actividad.

Los problemas que requieren mayor atención son:

- **Toma de control administrativa**, por la exportación de datos personales, la persistencia y la eliminación de huellas.
- **Compromiso del servidor 10.10.20.15**, atacado por tres vías independientes y con una conexión saliente permitida hacia el atacante.
- **Debilidades de autenticación**, que permitieron comprometer al menos ocho cuentas con técnicas distintas.

También se identificaron vulnerabilidades de aplicación, controles inconsistentes entre servicios (el *rate limiting* detuvo a Hydra en Apache pero no en Nginx), 13 intentos sin impacto y 4 falsos positivos.

El análisis demuestra la importancia de combinar la detección automática con la validación manual y de conservar los registros en un lugar que el atacante no pueda alterar.

---

## 17. Mensaje para dirección

La infraestructura analizada sufrió ataques con éxito el 10 de diciembre de 2026. Los atacantes obtuvieron acceso administrativo, extrajeron datos personales de 48.210 usuarios, crearon un acceso oculto y borraron parte de las huellas.

Las primeras actuaciones deben centrarse en contener el incidente: aislar el servidor afectado, eliminar los accesos del atacante, cambiar todas las credenciales y valorar con el área legal la obligación de notificar la brecha de datos.

La organización debería establecer un plan de respuesta, asignar responsables y realizar posteriormente una prueba de verificación.

Además de resolver este incidente, se recomienda continuar reforzando las medidas preventivas y de detección mediante:

- actualización y endurecimiento de sistemas;
- segmentación y filtrado de salida;
- autenticación fuerte y autorización por objeto;
- logging inmutable;
- monitorización y alertas en Splunk;
- respuesta a incidentes;
- revisiones periódicas de seguridad.

El objetivo no debe ser únicamente corregir los hallazgos de este log, sino reducir de forma sostenible la probabilidad y el impacto de incidentes similares en el futuro.

---

## 18. Declaración de uso

Este documento se ha elaborado con fines formativos a partir de un log de laboratorio. Los nombres de usuario, direcciones IP, servicios y demás información incluidos no corresponden a una empresa real.

Las conclusiones se basan exclusivamente en un único fichero de log. Cuando una conclusión es una inferencia y no un hecho observable en el log, así se indica en el informe técnico.
