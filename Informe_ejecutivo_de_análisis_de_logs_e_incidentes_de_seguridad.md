# Informe ejecutivo de incidentes de seguridad

**Proyecto:** Análisis de seguridad de infraestructura web, API y servicios asociados  
**Entorno:** Laboratorio `kali-lab` – Splunk Enterprise  
**Fecha del informe:** 18/12/2026  
**Periodo analizado:** 10/12/2026, de 08:00:01 a 09:57:19 UTC  
**Autora:** Flora Costagliola  
**Clasificación:** CONFIDENCIAL – USO INTERNO

---

## 1. Resumen ejecutivo

Durante el análisis de los registros de actividad de la infraestructura se identificaron múltiples incidentes de seguridad que afectan a la protección de las cuentas, los datos, los servidores y los mecanismos de control interno.

El análisis abarcó 599 eventos procedentes de Apache, Nginx, la aplicación web/API, SSHD y el firewall. A partir de estos registros se clasificaron 36 hallazgos:

| Clasificación | Número |
|---|---:|
| Incidentes con evidencia de impacto (INC) | 19 |
| Intentos sin impacto confirmado (ATT) | 13 |
| Falsos positivos (FP) | 4 |
| **Total** | **36** |

Los incidentes identificados presentan una situación de riesgo elevado. Destacan especialmente la actividad administrativa no autorizada, la exposición de información, la ejecución de comandos en servidores y la creación de mecanismos de acceso persistente.

Entre los hechos de mayor relevancia se encuentran:

- La exportación registrada de información correspondiente a 48.210 usuarios.
- La creación de una cuenta con privilegios administrativos y la posterior desactivación de la auditoría.
- La presencia de una webshell y de actividad de ejecución de comandos en un servidor.
- Un acceso SSH con privilegios `root` tras una secuencia de intentos fallidos.
- La eliminación de registros mediante la cuenta administrativa creada previamente.

Estos resultados requieren una respuesta prioritaria, especialmente para contener los sistemas afectados, revisar los accesos y determinar el alcance real de la información comprometida.

El análisis se basa exclusivamente en un fichero de registros. Por tanto, las conclusiones describen lo observado en esa fuente y no sustituyen una investigación forense completa de los sistemas afectados.

## 2. Situación identificada

Los hallazgos muestran problemas en varias áreas de seguridad que, consideradas conjuntamente, pueden facilitar el acceso no autorizado y dificultar su detección.

### 2.1. Control de accesos y cuentas

Se observaron compromisos de distintas cuentas mediante técnicas como fuerza bruta, reutilización de credenciales, *password spraying* y abuso del mecanismo MFA.

La situación resulta especialmente preocupante en las cuentas privilegiadas, ya que su utilización puede permitir modificar configuraciones, acceder a información sensible y alterar los mecanismos de seguridad.

También se identificó actividad administrativa desde una dirección IP privada que requiere una comprobación adicional para determinar si corresponde a una actuación autorizada.

### 2.2. Seguridad de los servidores

Los registros muestran actividad de ejecución de comandos y la utilización de una webshell en el servidor `10.10.20.15`.

Asimismo, se registró una conexión saliente permitida hacia el puerto 4444. Este comportamiento es compatible con una comunicación asociada a una herramienta de acceso remoto, aunque los registros disponibles no permiten reconstruir el contenido de dicha comunicación.

También se observó un acceso SSH con privilegios `root`. No se dispone de información posterior suficiente para determinar todas las acciones realizadas desde esa sesión.

### 2.3. Protección de la información

Se registró la exportación de datos de 48.210 usuarios y la descarga de reportes históricos mediante una cuenta que no parecía corresponder al usuario legítimo.

Además, se observaron accesos a ficheros de configuración y solicitudes dirigidas al servicio de metadatos cloud.

Estos hechos justifican tratar como potencialmente expuestos los datos y secretos relacionados con los incidentes, hasta que una investigación complementaria permita determinar su alcance.

### 2.4. Trazabilidad y capacidad de investigación

La creación de una cuenta con privilegios administrativos, la desactivación de la auditoría y la posterior purga de registros representan un riesgo especialmente importante.

La pérdida o alteración de los registros dificulta reconstruir los acontecimientos y determinar con precisión qué información fue consultada o modificada.

Por este motivo, la conservación de evidencias fuera de los sistemas afectados debe considerarse una prioridad.

## 3. Impacto potencial para la organización

Los incidentes identificados pueden afectar a las siguientes áreas:

| Área | Riesgo identificado |
|---|---|
| Confidencialidad | Exposición de datos de usuarios, reportes y posibles secretos de configuración. |
| Integridad | Modificación de cuentas, configuración y mecanismos de auditoría. |
| Disponibilidad | Posible pérdida de control sobre el servidor comprometido. |
| Trazabilidad | Eliminación o alteración de registros necesarios para investigar. |
| Cumplimiento | Necesidad de valorar las obligaciones derivadas de una posible brecha de datos personales. |
| Continuidad operativa | Riesgo de que los accesos no autorizados permanezcan activos. |

La información disponible permite identificar un escenario de riesgo elevado, pero no permite cuantificar por completo las consecuencias operativas, económicas o legales.

En particular, el registro de una exportación de datos no permite determinar por sí solo quién recibió posteriormente esa información ni si fue utilizada fuera de la infraestructura.

## 4. Prioridades de actuación

Se recomienda abordar la respuesta en tres fases, comenzando por las medidas destinadas a limitar el acceso no autorizado y preservar la evidencia.

### Prioridad inmediata – Contención

1. Aislar el servidor `10.10.20.15` de la red, preservando previamente la evidencia necesaria para la investigación.
2. Revisar y eliminar los mecanismos de persistencia identificados, incluida la cuenta `support_svc` y la webshell, una vez preservadas las evidencias.
3. Invalidar las sesiones y tokens que puedan seguir activos.
4. Restablecer las credenciales de las cuentas afectadas y rotar los secretos que puedan haberse expuesto.
5. Revisar las reglas del firewall y bloquear las comunicaciones salientes no autorizadas, incluida la conexión observada hacia el puerto 4444.
6. Recuperar y proteger los mecanismos de auditoría y registro.

### Prioridad alta – Corrección

1. Corregir las vulnerabilidades identificadas en la aplicación web y la API.
2. Revisar los mecanismos de autenticación y reforzar la protección frente a fuerza bruta y abuso de MFA.
3. Homogeneizar los controles de limitación de peticiones entre Apache y Nginx.
4. Revisar los permisos y privilegios de las cuentas administrativas.
5. Investigar los equipos internos señalados en los registros para determinar si su actividad fue legítima.

### Prioridad planificada – Mejora continua

1. Centralizar los registros en una plataforma protegida frente a modificaciones o eliminaciones desde los sistemas de origen.
2. Establecer alertas para detectar accesos privilegiados, exportaciones masivas, cambios de cuentas y desactivación de auditoría.
3. Aplicar políticas de filtrado del tráfico saliente y segmentación de red.
4. Formalizar un procedimiento de respuesta a incidentes con responsables y criterios de escalado.
5. Realizar revisiones periódicas de seguridad y pruebas de verificación después de cada corrección.

## 5. Aspectos que requieren seguimiento

Además de los incidentes con impacto identificado, existen resultados que necesitan comprobaciones adicionales:

- **ATT-07 – XXE:** el resultado no es concluyente. La respuesta HTTP 200 observada no permite confirmar por sí sola una lectura de ficheros.
- **ATT-10 – Open Redirect:** se observó una redirección funcional hacia dominios externos, pero no hay evidencia de que haya sido utilizada contra víctimas.
- **FP-01 – Actividad administrativa interna:** es necesario confirmar el ticket de cambio correspondiente.
- **Equipos internos señalados:** debe comprobarse si la actividad observada desde esas direcciones IP corresponde a operaciones autorizadas.

Estos puntos no deben darse por resueltos hasta disponer de la información adicional necesaria.

## 6. Conclusión y decisión recomendada

El análisis identifica una situación de seguridad grave que requiere atención prioritaria. Los principales riesgos se concentran en el compromiso de cuentas privilegiadas, la actividad de ejecución de comandos en servidores, la exposición de información y la pérdida de trazabilidad.

La recomendación principal es iniciar un proceso formal de respuesta a incidentes, comenzando por la contención del servidor afectado, la revisión de los accesos privilegiados y la rotación de credenciales y secretos.

Paralelamente, debe evaluarse con los responsables de protección de datos y asesoría legal si los hechos relacionados con la información personal implican obligaciones de notificación.

Las medidas correctivas deberán ir acompañadas de una verificación posterior que permita confirmar que los accesos no autorizados han sido eliminados y que las vulnerabilidades identificadas ya no pueden explotarse.

**El incidente no debería considerarse cerrado hasta que exista evidencia de la contención, erradicación y verificación de las medidas aplicadas.**

---

