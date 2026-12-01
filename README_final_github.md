# Gestión de un incidente de ciberseguridad
**Phishing con malware y posible fuga de datos personales en una empresa de 100 empleados**

- **Autor:** Pablo López Sánchez
- **Módulo / Curso:** Ciberseguridad
- **Rol:** Responsable del equipo de ciberseguridad
- **Fecha:** 1 de diciembre de 2026

> Escenario simulado. Las pruebas prácticas se han realizado exclusivamente en equipos y entornos autorizados.
> Las IP y dominios del caso son ficticios o están reservados para documentación (RFC 5737).

## Índice
- [1. Prevención y concienciación](#1-prevención-y-concienciación)
  - [1.1 Riesgos y amenazas principales](#11-riesgos-y-amenazas-principales)
  - [1.2 Normas de seguridad para los puestos de trabajo](#12-normas-de-seguridad-para-los-puestos-de-trabajo)
  - [1.3 Plan de formación y concienciación](#13-plan-de-formación-y-concienciación)
  - [1.4 Guía de buenas prácticas de ciberseguridad](#14-guía-de-buenas-prácticas-de-ciberseguridad)
  - [1.5 Fundamentos criptográficos y su utilidad en el caso](#15-fundamentos-criptográficos-y-su-utilidad-en-el-caso)
  - [1.5.1 Cifrado simétrico y asimétrico](#151-cifrado-simétrico-y-asimétrico)
  - [1.5.2 Funciones hash](#152-funciones-hash)
  - [1.5.3 Firmas electrónicas](#153-firmas-electrónicas)
  - [1.5.4 Infraestructura de clave pública (PKI)](#154-infraestructura-de-clave-pública-pki)
  - [1.5.5 Certificados digitales X.509](#155-certificados-digitales-x509)
  - [1.5.6 Intercambio de claves Diffie-Hellman](#156-intercambio-de-claves-diffie-hellman)
  - [Práctica con OpenSSL (apartado 1.5)](#práctica-con-openssl-apartado-15)
- [2. Detección y auditoría](#2-detección-y-auditoría)
  - [2.1 y 2.2 Clasificación del incidente, gravedad y sistemas afectados](#21-y-22-clasificación-del-incidente-gravedad-y-sistemas-afectados)
  - [2.3 y 2.4 Herramientas de detección y registros a consultar](#23-y-24-herramientas-de-detección-y-registros-a-consultar)
  - [2.5 Investigación OSINT de IP y dominios sospechosos](#25-investigación-osint-de-ip-y-dominios-sospechosos)
  - [2.6 Ficha de registro del incidente](#26-ficha-de-registro-del-incidente)
- [3. Investigación y análisis](#3-investigación-y-análisis)
  - [3.1, 3.2 y 3.5 Evidencias, integridad y cadena de custodia](#31-32-y-35-evidencias-integridad-y-cadena-de-custodia)
  - [3.3 Análisis del correo electrónico](#33-análisis-del-correo-electrónico)
  - [3.3 y 3.6 Análisis del archivo malicioso y hash SHA-256](#33-y-36-análisis-del-archivo-malicioso-y-hash-sha-256)
  - [3.4 Análisis de las conexiones sospechosas](#34-análisis-de-las-conexiones-sospechosas)
- [4. Respuesta y recuperación](#4-respuesta-y-recuperación)
  - [4.1 Procedimiento de respuesta y recuperación](#41-procedimiento-de-respuesta-y-recuperación)
  - [4.2 Ciberresiliencia: anticipación, resistencia, recuperación y evolución](#42-ciberresiliencia-anticipación-resistencia-recuperación-y-evolución)
- [5. Notificación y organismos de respuesta](#5-notificación-y-organismos-de-respuesta)
  - [5.1 Modelo de comunicación interna del incidente](#51-modelo-de-comunicación-interna-del-incidente)
  - [5.2 Cuándo notificar una brecha de datos personales a la AEPD](#52-cuándo-notificar-una-brecha-de-datos-personales-a-la-aepd)
  - [5.3 y 5.4 Organismos CERT/CSIRT](#53-y-54-organismos-certcsirt)
- [6. Simulación de una reunión del equipo de respuesta a incidentes](#6-simulación-de-una-reunión-del-equipo-de-respuesta-a-incidentes)
- [7. Conclusiones](#7-conclusiones)
- [8. Fuentes consultadas](#8-fuentes-consultadas)
- [Anexo A. Scripts de apoyo en Python](#anexo-a-scripts-de-apoyo-en-python)
  - [A.1 Análisis del correo](#a1-análisis-del-correo)
  - [A.2 Detección de beaconing y exfiltración](#a2-detección-de-beaconing-y-exfiltración)
  - [A.3 Verificación de integridad de las evidencias](#a3-verificación-de-integridad-de-las-evidencias)
- [Anexo B. Script de auditoría del puesto Windows (PowerShell)](#anexo-b-script-de-auditoría-del-puesto-windows-powershell)

## Caso
Varios empleados reciben un correo que simula proceder de Recursos Humanos. Uno abre el adjunto y ejecuta un archivo malicioso. Informática detecta conexiones a IP externas, alertas del antivirus e intentos de acceso a carpetas compartidas, con sospecha de extracción de datos personales de clientes. La empresa carece de procedimiento formal de prevención y respuesta.

## Herramientas utilizadas

### En las prácticas realizadas
| Herramienta | Uso | Apartado |
|---|---|---|
| `sha256sum` / `Get-FileHash` | Hash de archivos y de la muestra | 1.5 y 3.3/3.6 |
| OpenSSL | Firma digital y cifrado simétrico | 1.5 |
| PowerShell (`Get-ComputerInfo`, `Get-LocalUser`, `Get-MpComputerStatus`, `Get-NetFirewallProfile`, `Get-HotFix`, `Get-Package`…) | Auditoría del puesto Windows | 2.3 y 2.4 |
| PowerShell (`Get-Content`, `Select-String`) y Outlook | Análisis del correo simulado | 3.3 |
| PowerShell (`Get-NetTCPConnection`) y `netstat` | Conexiones activas y puertos en escucha | 3.4 |
| Wireshark | Análisis de tráfico | 3.4 |
| Python 3 (scripts propios) | Análisis automático del correo, detección de beaconing y verificación de integridad | Anexo A |

### Herramientas descritas en la metodología
| Herramienta | Uso | Apartado |
|---|---|---|
| VirusTotal, AbuseIPDB, Shodan, `whois`, `dig` | OSINT de IP y dominios; reputación del hash | 2.5 y 3.3/3.6 |
| MXToolbox | Análisis de cabeceras y SPF/DKIM/DMARC | 3.3 |
| GPG | Cifrado y firma de correo | 1.5 |

## Contenido del repositorio
```text
├── README.md                          # informe técnico completo
├── capturas/                          # capturas de pantalla de las prácticas
├── muestras/                          # muestras inofensivas y datos simulados
│   ├── adjunto-simulado.bin
│   ├── correo-phishing-simulado.eml
│   ├── firewall-simulado.csv
│   └── hashes-muestras.txt
└── scripts/                           # scripts de apoyo
    ├── analizar_correo.py
    ├── detectar_beaconing.py
    ├── generar_log_simulado.py
    ├── hash_integridad.py
    └── auditoria-puesto.ps1
```

---

## 1. Prevención y concienciación

### 1.1 Riesgos y amenazas principales

Riesgo = probabilidad (P) × impacto (I), escala 1-5: **≥15 crítico, 8-14 alto, 4-7 medio, ≤3 bajo**.

| # | Amenaza | Descripción | P | I | Riesgo | Control principal |
|---|---|---|---|---|---|---|
| 1 | Phishing / spear phishing | Correos que suplantan a RR. HH. o proveedores para robar credenciales o ejecutar malware | 5 | 4 | 20 (crítico) | Filtrado de correo, SPF/DKIM/DMARC, formación y simulacros |
| 2 | Malware (troyanos, RAT, infostealers) | Ejecución de adjuntos o descargas maliciosas | 4 | 5 | 20 (crítico) | EDR, bloqueo de ejecutables/macros, mínimo privilegio |
| 3 | Ransomware | Cifrado con extorsión; a menudo precedido de exfiltración | 3 | 5 | 15 (crítico) | Copias offline, segmentación, parcheo, EDR |
| 4 | Fuga o exfiltración de datos personales | Salida de datos de clientes (RGPD) | 3 | 5 | 15 (crítico) | Cifrado, DLP, control de accesos, monitorización de salida |
| 5 | Credenciales débiles, reutilizadas o robadas | Acceso legítimo con contraseñas comprometidas | 4 | 4 | 16 (crítico) | MFA, gestor de contraseñas, política de claves |
| 6 | Software sin parchear | Explotación de vulnerabilidades conocidas | 4 | 4 | 16 (crítico) | Gestión de parches, inventario, escaneo |
| 7 | Exceso de privilegios | Permisos de administrador o carpetas innecesarias | 4 | 4 | 16 (crítico) | Mínimo privilegio, revisión periódica, LAPS |
| 8 | Movimiento lateral por recursos compartidos | Red plana y carpetas accesibles desde cualquier equipo | 3 | 4 | 12 (alto) | Segmentación, ACL, desactivar SMBv1 |
| 9 | Error humano | Envío erróneo, pérdida de datos, mala configuración | 4 | 3 | 12 (alto) | Formación, procedimientos, doble verificación |
| 10 | Amenaza interna | Empleado malintencionado o descuidado | 2 | 4 | 8 (alto) | Registro de accesos, separación de funciones |
| 11 | Pérdida o robo de dispositivos | Portátiles y móviles sin cifrar | 3 | 3 | 9 (alto) | BitLocker, MDM, borrado remoto |
| 12 | Ausencia de procedimiento de respuesta | La empresa no sabe cómo actuar | 5 | 4 | 20 (crítico) | Plan de respuesta, roles, simulacros |
| 13 | Shadow IT | Servicios en la nube o software no autorizado | 3 | 3 | 9 (alto) | Catálogo de software aprobado, control de aplicaciones |
| 14 | Pérdida de disponibilidad | Fallo o ataque que deja los servicios caídos | 3 | 4 | 12 (alto) | Copias, redundancia, plan de continuidad |

#### Conclusión
El incidente materializa a la vez los riesgos 1, 2, 4, 7, 8 y 12. Las medidas con mejor relación coste-beneficio: MFA, filtrado de correo y formación, EDR, mínimo privilegio, copias offline y un procedimiento de respuesta formal.

**Marcos de referencia:** ISO/IEC 27001 y 27005, NIST CSF, ENS y CIS Controls v8.

---

### 1.2 Normas de seguridad para los puestos de trabajo

#### 1. Acceso y contraseñas
| Norma | Motivo |
|---|---|
| Contraseña de al menos 12 caracteres; se recomienda frase de paso | Resiste fuerza bruta |
| Una contraseña distinta por servicio; gestor de contraseñas corporativo | Evita credential stuffing |
| MFA obligatorio en correo, VPN, acceso remoto y aplicaciones críticas | Una contraseña robada no basta |
| Prohibido compartir credenciales | Trazabilidad |
| Bloqueo de pantalla a los 5 min y `Win + L` al levantarse | Evita accesos físicos |

#### 2. Equipos y software
| Norma | Motivo |
|---|---|
| Usuarios sin permisos de administrador; administrador local con LAPS | Limita el daño de un malware ejecutado |
| Antivirus/EDR siempre activo; el usuario no puede desactivarlo | Detección y respuesta |
| Actualizaciones automáticas; parches críticos en máximo 7 días | Cierra vulnerabilidades |
| Solo software de la lista aprobada | Evita shadow IT y malware |
| Disco cifrado (BitLocker) en portátiles | Protege datos si se pierde el equipo |
| Firewall activado en todos los perfiles | Defensa en profundidad |
| Macros de Office bloqueadas; ejecución desde temporales y Descargas restringida | Vector habitual de malware |
| USB no autorizados bloqueados | Evita introducción de malware |

#### 3. Correo e internet
| Norma | Motivo |
|---|---|
| No abrir adjuntos/enlaces inesperados; verificar por otro canal | Reduce el éxito del phishing |
| Botón «Reportar phishing» | Notificación rápida |
| No usar el correo corporativo para registros personales | Menor exposición |
| Bloquear `.exe`, `.scr`, `.js`, `.vbs`, `.iso` en el filtro de correo | Corta el vector del caso |

#### 4. Datos
| Norma | Motivo |
|---|---|
| Datos de clientes solo en repositorios autorizados | Cumplimiento RGPD |
| Acceso a carpetas según mínimo privilegio | Limita la exfiltración |
| Copias automáticas con una copia offline | Recuperación ante ransomware |
| Mesa limpia y destrucción segura de documentos | Confidencialidad |

#### 5. Incidentes
| Norma | Motivo |
|---|---|
| Ante algo sospechoso: no apagar, desconectar la red y avisar a Informática | Contención sin perder evidencias |
| Avisar inmediatamente, sin temor a represalias | Cada minuto cuenta |
| Teléfono y correo del equipo de respuesta visibles en cada puesto | Rapidez |

**Verificación:** revisión trimestral con el script de auditoría del Anexo: firewall, Defender, parches, administradores locales y software.

---

### 1.3 Plan de formación y concienciación

**Meta del primer año:** clics en simulacros de phishing **< 5 %** y reportes **> 60 %**.

| Fase | Cuándo | Contenido | Público | Formato | Duración |
|---|---|---|---|---|---|
| 0. Punto de partida | Mes 1 | Simulacro inicial y test de conocimientos | Todos | Campaña interna | – |
| 1. Formación inicial | Mes 1-2 | Phishing, ingeniería social, contraseñas y MFA, correo seguro, reportar, RGPD básico | Todos | Taller presencial + vídeo | 90 min |
| 2. Roles críticos | Mes 2-3 | Fraude del CEO (BEC), pagos, datos de clientes, nóminas | RR. HH., Finanzas, Admin., Dirección | Taller práctico | 2 h |
| 3. Técnicos | Mes 3 | Procedimiento de respuesta, logs, evidencias | Informática | Taller + ejercicio de mesa | 4 h |
| 4. Microaprendizaje | Mensual | Píldora con caso real, cartel del mes | Todos | Correo / intranet | 5 min |
| 5. Simulacros | Trimestral | Campañas con dificultad creciente | Todos | Simulacro + feedback | – |
| 6. Ejercicio de mesa | Semestral | Simulación de incidente | Dirección + Informática | Reunión de crisis | 2 h |
| 7. Reciclaje | Anual | Repaso y novedades | Todos | Taller | 1 h |
| Nuevas incorporaciones | 1.ª semana | Normas y firma de aceptación | Nuevos | Sesión de acogida | 45 min |

#### Contenidos del taller inicial
1. Por qué somos objetivo: el caso real (sin culpabilizar).
2. Anatomía de un phishing: remitente, urgencia, adjunto, enlace.
3. Qué hacer si ya he hecho clic.
4. Contraseñas, gestor y MFA.
5. Datos de clientes y RGPD.
6. Práctica: identificar 5 correos reales entre legítimos y fraudulentos.

#### KPI
| Indicador | Objetivo |
|---|---|
| % que hacen clic en el simulacro | < 5 % |
| % que reportan el simulacro | > 60 % |
| % de asistencia a la formación | 100 % |
| Tiempo medio entre recepción y reporte | < 15 min |
| Resultado de tests de conocimiento | > 80 % |
| Incidentes por error humano | Descendente |

**Principios:** cultura sin culpa, mensajes breves y repetidos, ejemplos reales y apoyo visible de la dirección.

---

### 1.4 Guía de buenas prácticas de ciberseguridad

![Cartel: ¿Es phishing?](capturas/cartel-phishing.png)

_Cartel pensado para imprimirse en A4 y colocarse en zonas comunes y puestos de trabajo._

#### Cómo detectar un correo de phishing
1. **Remitente:** comprueba la dirección completa. `rrhh@empresa-demo-rrhh.com` no es `rrhh@empresa-demo.es`.
2. **Urgencia o amenaza:** «hoy», «último aviso», «su cuenta será bloqueada».
3. **Adjuntos inesperados:** ZIP, `.exe`, `.scr`, `.iso` o documentos que piden «habilitar contenido».
4. **Enlaces:** pasa el ratón sin pulsar y mira la URL real.
5. **Petición de datos:** nadie legítimo pide contraseñas o códigos MFA por correo.
6. **Formas:** saludo genérico, faltas, tono inusual.
7. **Reply-To** distinto al remitente.

#### Qué hacer
| Situación | Acción |
|---|---|
| Correo sospechoso | No abrir, no responder, reportar |
| Dudas sobre un correo de RR. HH. o directivo | Verificar por otro canal |
| He abierto el adjunto o pulsado el enlace | **Desconectar la red, no apagar y avisar a Informática** |
| He introducido mi contraseña en una web falsa | Avisar y cambiarla desde otro equipo; revisar MFA |

#### Hábitos básicos
- Contraseñas largas, únicas, en gestor y con MFA.
- Actualiza sistema y aplicaciones.
- Bloquea el equipo al levantarte (`Win + L`).
- Datos de clientes solo en sitios autorizados.
- Wi-Fi públicas: VPN corporativa.
- No instales programas no autorizados ni uses USB desconocidos.
- Teletrabajo: red doméstica robusta y router actualizado.
- Reportar es responsabilidad, nunca una falta.

#### Contactos de emergencia (ejemplo)
| Qué | Dónde |
|---|---|
| Informática / equipo de respuesta | soporte@empresa-demo.es · ext. 100 |
| Delegado de Protección de Datos | dpo@empresa-demo.es |
| Línea de ayuda INCIBE | 017 (gratuita) |

---

### 1.5 Fundamentos criptográficos y su utilidad en el caso

La criptografía protege **confidencialidad**, **integridad** y **autenticidad / no repudio**.

| Técnica | Propiedad | Ejemplo | Utilidad en este incidente |
|---|---|---|---|
| Cifrado simétrico | Confidencialidad | AES-256 | Cifrar discos y copias para que los datos extraídos sean ilegibles |
| Cifrado asimétrico | Confidencialidad, intercambio de claves, firma | RSA, ECC | Correo cifrado y base de TLS |
| Funciones hash | Integridad | SHA-256 | Probar que las evidencias no se alteraron; identificar el malware |
| Firma electrónica | Autenticidad, integridad, no repudio | RSA/ECDSA + SHA-256 | Comunicados de RR. HH. verificables; evita suplantación |
| Certificados X.509 | Vinculan identidad y clave pública | Certificado TLS emitido por una CA | Validar que el portal HTTPS pertenece al dominio esperado |
| PKI | Gestión y confianza | CA raíz e intermedias, CRL/OCSP | Emitir, validar y revocar certificados comprometidos |
| Diffie-Hellman | Acuerdo de clave | DH / ECDHE | Establecer una clave de sesión sin transmitirla directamente |

#### 1.5.1 Cifrado simétrico y asimétrico

#### Cifrado simétrico
Misma clave para cifrar y descifrar; muy rápido. AES-128/256 (GCM o CBC con autenticación), ChaCha20-Poly1305. DES y 3DES, obsoletos. Problema: compartir la clave.
**En el caso:** con discos y copias cifrados y claves gestionadas aparte, el robo de archivos no implicaría una brecha utilizable. Puede influir en la comunicación a afectados (art. 34 RGPD).

#### Cifrado asimétrico
Par de claves pública/privada. Más lento: se usa para intercambiar claves simétricas y firmar (cifrado híbrido, como TLS). RSA ≥ 2048 bits, ECDSA, Ed25519.
**En el caso:** correo cifrado (S/MIME, PGP), HTTPS/VPN, firmas. DKIM se basa en firmas asimétricas.

#### 1.5.2 Funciones hash
Resumen de longitud fija (SHA-256 → 256 bits): determinista, irreversible, efecto avalancha, resistente a colisiones. MD5 y SHA-1 están rotos. Para contraseñas: bcrypt, scrypt, Argon2 (lentas y con sal), no SHA-256 a secas.
**En el caso:** integridad de evidencias e identificación del malware por hash (IoC).

#### 1.5.3 Firmas electrónicas
Una firma digital se genera aplicando una operación criptográfica a un resumen (hash) del documento con la clave privada del firmante. Se verifica con la clave pública correspondiente. No debe describirse simplemente como «cifrar el documento con la clave privada»: la firma y el cifrado son operaciones distintas. En la Unión Europea, eIDAS distingue firmas electrónicas simples, avanzadas y cualificadas. La firma aporta evidencias de autenticidad e integridad; el no repudio depende también del contexto, la identificación del firmante, la custodia de claves y las garantías jurídicas.
**En el caso:** con comunicados de RR. HH. firmados, el correo falso carecería de firma válida.

#### 1.5.4 Infraestructura de clave pública (PKI)
Una PKI es el conjunto de políticas, personas, procedimientos, sistemas y servicios que permiten crear, distribuir, validar, renovar y revocar certificados digitales. Sus componentes habituales son:

- **Autoridad de certificación (CA):** firma certificados y establece la relación de confianza.
- **Autoridad de registro (RA):** comprueba la identidad o autorización del solicitante antes de emitir el certificado.
- **CA raíz e intermedias:** forman una cadena jerárquica; la raíz suele mantenerse especialmente protegida, incluso desconectada.
- **Repositorio:** publica certificados y listas de revocación.
- **CRL y OCSP:** mecanismos para consultar si un certificado ha sido revocado.
- **Políticas y auditoría:** definen usos permitidos, renovación, protección de claves y responsabilidades.

**En el caso:** la empresa podría usar una PKI para autenticar servidores, equipos y usuarios. Si se compromete una clave privada o un dispositivo, el certificado asociado debe revocarse y sustituirse; no basta con borrar el certificado del equipo afectado.

#### 1.5.5 Certificados digitales X.509
X.509 es el formato estándar más utilizado para certificados de clave pública, por ejemplo en HTTPS/TLS, VPN, correo seguro y autenticación de equipos. Un certificado X.509 vincula una identidad (por ejemplo, un nombre DNS o una organización) con una clave pública; esa vinculación está firmada por una autoridad certificadora. **El certificado no cifra por sí mismo los datos ni demuestra que una web sea segura en todos los sentidos**: permite validar una identidad y una clave dentro de una cadena de confianza.

Campos y extensiones relevantes:

| Campo | Función |
|---|---|
| Subject | Identidad a la que se expide el certificado |
| Subject Alternative Name (SAN) | Nombres DNS/IP para los que es válido; es esencial en certificados TLS actuales |
| Issuer | CA que lo ha emitido |
| Serial Number | Identificador único asignado por la CA |
| Validity (Not Before / Not After) | Periodo de validez |
| Subject Public Key Info | Algoritmo y clave pública del titular |
| Signature Algorithm / Signature | Algoritmo y firma de la CA sobre el certificado |
| Key Usage / Extended Key Usage | Usos autorizados, por ejemplo servidor TLS o firma de correo |
| Basic Constraints | Indica si el certificado puede actuar como CA |

**Validación de un certificado TLS:** el cliente comprueba que el nombre solicitado coincide con el SAN, que está dentro de su periodo de validez, que la firma encadena hasta una CA raíz de confianza, que los usos son adecuados y que no está revocado (según la política y disponibilidad de CRL/OCSP). Un certificado válido no garantiza que el contenido de la web sea legítimo ni que el servidor esté libre de malware.

**En el caso:** si el correo dirige a una página que imita el portal de RR. HH., el navegador debe validar el certificado y el nombre del dominio. Un certificado válido para un dominio fraudulento solo acredita el control de ese dominio, no que pertenezca a la empresa. La organización también puede usar certificados de cliente para autenticar dispositivos y revocar los de equipos comprometidos.

#### 1.5.6 Intercambio de claves Diffie-Hellman
Diffie-Hellman (DH) es un protocolo de acuerdo de claves: permite que dos partes que se comunican por un canal público calculen un secreto compartido sin transmitir ese secreto directamente. Ambas partes combinan sus valores privados con valores públicos y obtienen el mismo secreto, que después se introduce en una función de derivación de claves (KDF) para generar claves de sesión. Las variantes habituales son DH sobre grupos finitos y ECDH sobre curvas elípticas.

En TLS moderno se utiliza habitualmente **ECDHE** (Diffie-Hellman efímero sobre curvas elípticas). La propiedad *forward secrecy* significa que, si la clave privada de largo plazo del servidor se compromete posteriormente, las sesiones pasadas que usaron claves efímeras no deberían poder descifrarse por ese solo hecho.

**Limitación importante:** DH por sí solo no autentica a las partes y puede sufrir un ataque de intermediario (*man-in-the-middle*). Por eso TLS combina el acuerdo de claves con autenticación, normalmente mediante certificados X.509 y firmas digitales.

**En el caso:** HTTPS/TLS puede utilizar ECDHE para acordar claves de sesión y un certificado X.509 para autenticar el servidor. Esto protege la confidencialidad del tráfico entre el equipo y el servidor, pero no convierte en legítimo un servidor de phishing ni impide que un equipo infectado envíe datos a un C2 cifrado. Por eso también hacen falta filtrado, EDR, análisis de certificados, reputación e inspección de metadatos de red.

---

### Práctica con OpenSSL (apartado 1.5)
Prácticas realizadas con archivos de prueba inofensivos: P1 a P3 en Kali Linux (`sha256sum` y OpenSSL) y P1 también en Windows con PowerShell. No se sube ninguna clave privada.

#### P1. Hash y efecto avalancha
En Kali creé `documento.txt`, calculé su SHA-256, hice una copia, la modifiqué con `nano` y volví a calcular el hash.
```bash
touch documento.txt
sha256sum documento.txt
cp documento.txt documento_modificado.txt
nano documento_modificado.txt
sha256sum documento_modificado.txt
```
![P1 en Kali: sha256sum del original y del modificado](capturas/p1-kali-sha256sum.png)

`documento.txt` estaba vacío, por eso su hash (`e3b0c442…`) es el SHA-256 de un archivo vacío. Tras modificar la copia, su hash (`b68d49f4…`) es totalmente distinto: cualquier modificación de un archivo, por pequeña que sea, cambia el resultado (efecto avalancha). Por eso el hash sirve para comprobar la integridad de una evidencia.

Lo mismo en Windows con `Get-FileHash`:
```powershell
Out-File documento.txt
Copy-Item documento.txt documento_modificado.txt
Add-Content documento_modificado.txt "Pablo" -NoNewline
Get-FileHash .\documento.txt -Algorithm SHA256
Get-FileHash .\documento_modificado.txt -Algorithm SHA256
```
![P1 en Windows: Get-FileHash del original y del modificado](capturas/p1-windows-get-filehash.png)

Los hashes (`B3D510EF…` y `DCF90951…`) vuelven a ser completamente distintos tras añadir el texto «Pablo» a la copia. El hash de `documento.txt` en Windows no coincide con el de Kali porque no es el mismo archivo: el de Kali está vacío y `Out-File` guarda el archivo con su propia codificación de texto.

#### P2. Par de claves RSA y firma digital
```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out clave_privada.pem
openssl pkey -in clave_privada.pem -pubout -out clave_publica.pem
openssl dgst -sha256 -sign clave_privada.pem -out documento.firma documento.txt
openssl dgst -sha256 -verify clave_publica.pem -signature documento.firma documento.txt            # Verified OK
openssl dgst -sha256 -verify clave_publica.pem -signature documento.firma documento_modificado.txt # Verification failure
```
![P2 en Kali: firma RSA y verificación](capturas/p2-kali-firma-rsa.png)

Generé un par de claves RSA de 2048 bits, firmé `documento.txt` con la clave privada y verifiqué la firma con la pública. Con el original el resultado es `Verified OK` y con el modificado `Verification failure` (las líneas `bad signature` son el error esperado). La firma digital garantiza integridad y autenticidad: si cambia un solo carácter, deja de validar. Aplicado al caso, si los comunicados de RR. HH. llevaran firma digital, el correo falso carecería de firma válida y sería detectable de inmediato.

#### P3. Cifrado simétrico AES-256
```bash
openssl enc -aes-256-cbc -pbkdf2 -salt -in documento.txt -out documento.enc -pass pass:Hola_1234
openssl enc -d -aes-256-cbc -pbkdf2 -in documento.enc -pass pass:Hola_1234
```
![P3 en Kali: cifrado y descifrado AES-256](capturas/p3-kali-aes256.png)

La captura muestra el cifrado de `documento.txt` con AES-256-CBC (clave derivada con PBKDF2 y sal) y su descifrado con la misma clave, sin errores. En el cifrado simétrico se usa la misma clave para cifrar y descifrar, y sin ella el contenido cifrado no se puede leer. Aplicado al caso, cifrar los discos y las copias del servidor de ficheros haría inútiles los datos robados y puede influir en la obligación de comunicar la brecha a los afectados (art. 34 RGPD). En un entorno real la clave no se escribe en la línea de comandos, porque queda en el historial de la shell.

---

## 2. Detección y auditoría

### 2.1 y 2.2 Clasificación del incidente, gravedad y sistemas afectados

> Los equipos, usuarios, IP y horas son del escenario simulado (rangos RFC 5737 y dominios ficticios).

#### 1. Clasificación
| Criterio | Valoración |
|---|---|
| Tipo principal | Código dañino (malware): ejecución de archivo malicioso por ingeniería social |
| Vector de entrada | Phishing por correo con adjunto (suplanta a RR. HH.) |
| Tipos secundarios | Intrusión / intento de acceso a carpetas compartidas; compromiso de la información (posible exfiltración) |
| C / I / D | C: afectada o probable · I: en riesgo · D: de momento no afectada |
| MITRE ATT&CK | T1566.001 · T1204.002 · T1071 (C2) · T1135 · T1021.002 · T1041 · persistencia posible T1053 / T1547 |
| Datos personales | Sí (clientes): activa el análisis RGPD |

Taxonomía: Guía Nacional de Notificación y Gestión de Ciberincidentes (CCN-CERT / INCIBE).

#### 2. Gravedad
| Factor | Evidencia actual | Puntuación (1-5) |
|---|---|---|
| Alcance (equipos) | ≥1 equipo ejecutó el malware; 12 usuarios recibieron el correo | 3 |
| Criticidad de los activos | Acceso a servidor de ficheros con datos de clientes | 5 |
| Datos personales | Posible exfiltración (no confirmada) | 5 |
| Capacidad de propagación | Intentos de acceso a carpetas compartidas | 4 |
| Persistencia / control del atacante | Conexiones salientes periódicas (posible C2) | 4 |
| Impacto en el negocio | Servicios operativos por ahora | 2 |
| **Valoración global** | | **ALTA (provisional)** |

**Decisión:** gravedad ALTA, con revisión inmediata a CRÍTICA si se confirma exfiltración, movimiento lateral o afectación del servidor de ficheros/DC.

| Nivel | Criterio | Respuesta |
|---|---|---|
| Bajo | Un equipo, sin datos sensibles, contenido | Gestión ordinaria de TI |
| Medio | Varios equipos o amenaza contenida | Equipo de seguridad |
| Alto | Malware activo con C2 y riesgo para datos personales | Equipo de respuesta + dirección + DPO |
| Crítico | Exfiltración confirmada, servicios críticos o todo el dominio | Gestión de crisis, notificación a AEPD, apoyo externo |

#### 3. Sistemas y servicios potencialmente afectados
| Activo | Estado | Prioridad | Motivo |
|---|---|---|---|
| PC-ADM-07 | Comprometido | Inmediata | Ejecución del malware, origen de conexiones |
| Otros 11 equipos que recibieron el correo | Sin confirmar | Inmediata | Posibles aperturas sin detectar |
| Cuenta de dominio `alopez` | Probablemente comprometida | Inmediata | Credenciales y sesión de la víctima |
| SRV-FICHEROS (datos de clientes) | En riesgo | Inmediata | Objetivo de los accesos |
| Controlador de dominio / AD | En riesgo | Alta | Escalada o robo de credenciales |
| Servidor y buzones de correo | Afectado (vector) | Alta | Retirar correo y bloquear remitente |
| Firewall / proxy / DNS | Fuente de evidencias | Alta | Logs de conexiones salientes |
| Copias de seguridad | A proteger | Alta | Verificar que no estén comprometidas |
| CRM / aplicaciones con datos de clientes | En riesgo | Media | Reutilización de credenciales |
| Servicios en la nube (M365, VPN) | En riesgo | Media | Inicios de sesión sospechosos |

---

### 2.3 y 2.4 Herramientas de detección y registros a consultar

#### Herramientas
| Categoría | Herramienta | Uso en este caso |
|---|---|---|
| EDR / antivirus | Defender for Endpoint, SentinelOne, CrowdStrike; Wazuh | Detección, aislamiento remoto, búsqueda de IoC |
| SIEM | Wazuh, Elastic Security, Splunk, Sentinel | Correlar «correo → ejecución → conexión externa» |
| Red (IDS/IPS) | Suricata, Zeek, Wireshark, Security Onion | C2, DNS anómalo, exfiltración |
| Firewall / proxy | Logs perimetrales y del proxy | Conexiones salientes sospechosas |
| Sysinternals | Autoruns, Process Explorer, TCPView, Sysmon | Persistencia, procesos y conexiones |
| Forense | FTK Imager, Velociraptor, KAPE, Volatility 3, Autopsy | Adquisición y análisis |
| Malware | VirusTotal, Hybrid Analysis, ANY.RUN, CyberChef | Reputación y sandbox |
| OSINT | AbuseIPDB, Shodan, urlscan.io, whois/RDAP, crt.sh, MISP, OTX | IP y dominios |
| Correo | Visor de cabeceras, MXToolbox | Análisis del correo |
| Gestión | TheHive, GLPI u hoja de seguimiento | Registro y cronología |
| PowerShell | Script del Anexo | Auditoría rápida |

#### Registros que se consultan
| Fuente | Dónde / cómo | Qué se busca |
|---|---|---|
| Antivirus / EDR | `Get-MpThreatDetection`, `Get-MpComputerStatus`; eventos 1116, 1117, 5001 | Amenaza, ruta, usuario, hora, protección desactivada |
| Firewall perimetral | Logs de tráfico saliente | IP sospechosas, puertos inusuales, beaconing, volumen subido |
| Firewall de Windows | Evento 5156 (con auditoría) | Proceso que inicia la conexión |
| SO (Seguridad) | 4624/4625, 4648, 4672, 4688, 4698, 4720, 4732, 5140/5145 | Accesos a carpetas, fallidos, cuentas o tareas nuevas |
| SO (Sistema) | 7045 | Persistencia por servicios |
| PowerShell | 4104 (Script Block Logging) | Comandos ofuscados |
| Sysmon | 1 (proceso), 3 (red), 11 (archivo), 22 (DNS) | Cadena Outlook → adjunto → proceso hijo → conexión |
| Tráfico de red | pcap, Zeek `conn.log`, `dns.log` | Destino, volumen, frecuencia, DNS |
| DNS | Logs de DNS / proxy | Dominios recientes o aleatorios |
| Servidor de ficheros | Auditoría de acceso a objetos | Ficheros leídos o copiados |
| Servidor de correo | Trazas de mensajes | Quién recibió y abrió |
| AD / Azure AD | Logs de autenticación | Inicios anómalos |

#### Correlación esperada
`Correo recibido → apertura del adjunto → 4688 / Sysmon 1 → alerta Defender (1116) → conexión saliente (Sysmon 3 / firewall) → intentos SMB (5140, 4625)`

#### Auditoría de un puesto Windows (PowerShell, solo lectura)
Script completo en el Anexo.

| # | Comando | Qué comprueba | Qué buscar |
|---|---|---|---|
| 1 | `Get-ComputerInfo` | SO, nombre, dominio, BIOS | Identificar el equipo para la ficha |
| 2 | `Get-LocalUser` | Cuentas locales | Cuentas nuevas o habilitadas indebidamente |
| 3 | `Get-LocalGroupMember -Group administradores` | Administradores | Usuarios añadidos sin autorización |
| 4 | `Get-Service \| where status -eq running` | Servicios | Desconocidos o que imitan legítimos |
| 5 | `Get-NetFirewallProfile` | Firewall | Perfiles desactivados |
| 6 | `Get-MpComputerStatus` | Defender | Protección desactivada, firmas antiguas |
| 7 | `Get-HotFix` | Parches | Equipo sin actualizar |
| 8 | `Get-Package` | Software | Programas no autorizados |

Complementos: `Get-MpThreatDetection`, `Get-WinEvent` (4625, 5140/5145), `Get-NetTCPConnection -State Established`, `Get-FileHash`, `Get-ScheduledTask`.

> **Nota:** el nombre del grupo depende del idioma. Alternativa universal: `Get-LocalGroupMember -SID S-1-5-32-544`.

#### Resultados
Auditoría realizada en PowerShell, como administrador, sobre un servidor de laboratorio con Windows Server 2022 Standard Evaluation en VirtualBox (25/11/2026).

##### 1. `Get-ComputerInfo`
![Get-ComputerInfo](capturas/audit-01-get-computerinfo.png)

El equipo es un Windows Server 2022 Standard Evaluation (build 20348, versión 21H2), instalado el 20/10/2026 y ejecutándose en una máquina virtual VirtualBox. Estos datos identifican el equipo para la ficha del incidente (2.6).

##### 2 y 3. `Get-LocalUser` y `Get-LocalGroupMember -Group administradores`
![Usuarios locales y administradores](capturas/audit-02-03-usuarios-y-administradores.png)

Hay cuatro cuentas locales y solo `Administrador` está habilitada; `DefaultAccount`, `Invitado` y `WDAGUtilityAccount` están deshabilitadas. El grupo Administradores solo contiene a `Administrador`, así que no hay cuentas nuevas ni administradores añadidos sin autorización. Aun así, trabajar siempre con la cuenta de administrador incumple el mínimo privilegio (norma 1.2): lo correcto sería usar una cuenta estándar y elevar privilegios solo cuando haga falta.

##### 4. `Get-Service | where status -eq running`
![Servicios en ejecución](capturas/audit-04-get-service.png)

En la parte capturada aparecen servicios propios de Windows Server (cliente DHCP, cliente DNS, registro de eventos, motor de filtrado…) y no hay nombres desconocidos ni que imiten a servicios legítimos. El servicio `LanmanServer` (Servidor) está activo, es decir, el equipo ofrece recursos compartidos por SMB, lo que es relevante por el movimiento lateral del caso.

##### 5. `Get-NetFirewallProfile`
![Perfiles del firewall](capturas/audit-05-get-netfirewallprofile.png)

En la parte capturada, los perfiles Domain y Private tienen `Enabled = True`: el firewall está activo y no hay indicio de que un malware lo haya desactivado.

##### 6. `Get-MpComputerStatus`
![Estado de Microsoft Defender](capturas/audit-06-get-mpcomputerstatus.png)

El servicio antimalware y el antivirus están habilitados (`AMServiceEnabled` y `AntivirusEnabled` en True) y las firmas están al día (actualizadas el 25/11/2026, `AntivirusSignatureAge = 0`). Sin embargo, `RealTimeProtectionEnabled`, `OnAccessProtectionEnabled`, `BehaviorMonitorEnabled` e `IoavProtectionEnabled` están en False, y `IsTamperProtected` también. Es un hallazgo importante: sin protección en tiempo real, un archivo malicioso como el adjunto del caso no se bloquearía al ejecutarse y solo se detectaría en un análisis posterior. Además, `FullScanAge = 4294967295` indica que nunca se ha hecho un análisis completo (solo uno rápido el 25/11/2026). Recomendación: activar la protección en tiempo real y la protección contra manipulación, y programar análisis completos.

##### 7. `Get-HotFix`
![Parches instalados](capturas/audit-07-get-hotfix.png)

Solo hay tres actualizaciones (KB5008882, KB5011497 de seguridad y KB5010523), todas instaladas el 03/03/2022. El equipo lleva más de cuatro años sin parches: es una vía de entrada probable para vulnerabilidades conocidas e incumple la norma de aplicar los parches críticos en un máximo de 7 días.

##### 8. `Get-Package`
![Software instalado](capturas/audit-08-get-package.png)

El software instalado es Google Chrome, Microsoft Edge, Npcap y una actualización de inteligencia de seguridad (msu). Npcap es la librería de captura que usan herramientas como Wireshark, coherente con el análisis de tráfico del apartado 3. No hay programas desconocidos.

---

### 2.5 Investigación OSINT de IP y dominios sospechosos

#### Indicadores (escenario simulado)
| Tipo | Indicador | Origen |
|---|---|---|
| IP | `203.0.113.45` | Servidor que envió el correo y destino de las conexiones |
| IP | `198.51.100.77` | Primer salto del correo (`Received`) |
| Dominio | `empresa-demo-rrhh.com` | Return-Path (parecido al legítimo) |
| Dominio | `rrhh-portal-empresa-demo.example.com` | Enlace del correo (captura de credenciales) |
| Correo | `nominas.rrhh.soporte@mailbox-example.org` | Reply-To |

> `203.0.113.0/24` y `198.51.100.0/24` son rangos reservados para documentación (RFC 5737) y los dominios son ficticios, por lo que una consulta real no devolvería resultados. Por eso el análisis de este escenario se basa en la estructura de los indicadores (tabla «Análisis de los indicadores del escenario»); con indicadores reales y públicos (INCIBE, CCN-CERT, URLhaus, ThreatFox) se aplicaría la metodología descrita a continuación.

#### Ejemplo OSINT con un indicador público (consulta externa)

Para demostrar el uso de una fuente de reputación con un indicador real, se toma como **ejemplo independiente del incidente simulado** la IP pública `185.220.101.56`. No se debe confundir con `203.0.113.45` ni `198.51.100.77`, que pertenecen a rangos reservados para documentación y no son IoC reales del caso.

- **Fuente consultada:** [AbuseIPDB – ficha de 185.220.101.56](https://www.abuseipdb.com/check/185.220.101.56).
- **Resultado visible en la consulta:** la fuente identifica la dirección como nodo de salida de Tor, muestra una puntuación de confianza de abuso del 100 % y múltiples reportes comunitarios. La ficha también presenta ASN `AS60729`, nombre de host `tor-exit-56.for-privacy.net` y ubicación de red en Berlín (Alemania).
- **Interpretación:** el dato permite clasificar la IP como infraestructura de salida Tor con numerosos reportes, pero no identifica a una persona ni demuestra que el titular de la red sea responsable de cada actividad. Una IP de salida Tor puede ser compartida por usuarios legítimos y terceros; el contexto, la fecha y el tipo de actividad son imprescindibles.
- **Decisión defensiva:** no bloquear automáticamente cualquier nodo Tor sin valorar el servicio y el riesgo de falsos positivos. En un servicio corporativo expuesto se pueden aplicar controles adicionales, límites de tasa, MFA y reglas específicas según el caso.
- **Evidencia para la entrega:** realizar una captura propia de la ficha el día de la consulta y guardarla como `capturas/osint-abuseipdb-185-220-101-56.png`. Las cifras de reputación cambian con el tiempo; la captura y la fecha son la evidencia que debe acompañar al informe.

**Fecha de consulta de referencia de esta redacción:** 01/12/2026. La reputación es dinámica y debe volver a comprobarse al entregar el trabajo.

#### Metodología
| Paso | Herramienta | Qué mirar |
|---|---|---|
| 1. Registro del dominio | `whois`, RDAP | Fecha de creación, registrador, país, privacidad |
| 2. DNS | `nslookup`, `dig`, `dig MX`, `dig TXT` | IP, servidores de correo, SPF/DMARC |
| 3. Reputación | VirusTotal, AbuseIPDB, Talos, OTX | Detecciones, denuncias, etiquetas |
| 4. Infraestructura de la IP | Shodan, Censys, whois IP | ASN, hosting, puertos, país |
| 5. Certificados | crt.sh | Fecha de emisión, dominios hermanos |
| 6. Página web | urlscan.io | ¿Copia del portal?, redirecciones |
| 7. Historial | Wayback, DomainTools, SecurityTrails | Cambios de IP, dominios asociados |
| 8. Pivotar | MISP, OTX | Otros IoC de la campaña |

```bash
whois empresa-demo-rrhh.com
dig +short empresa-demo-rrhh.com
dig TXT empresa-demo-rrhh.com +short   # SPF/DMARC
whois 203.0.113.45
```

**Buenas prácticas:** investigar desde una máquina aislada o servicios web, no visitar el enlace desde la red corporativa y registrar fecha y hora de cada consulta.

#### Análisis de los indicadores del escenario
| Indicador | Observación | Conclusión |
|---|---|---|
| `empresa-demo-rrhh.com` | Imita a `empresa-demo.es` (`-rrhh` y otro TLD) | Typosquatting; no es el dominio de la empresa |
| From ≠ Return-Path | Visible `empresa-demo.es`, sobre `empresa-demo-rrhh.com` | Suplantación (spoofing) |
| Reply-To en `mailbox-example.org` | Respuestas a buzón ajeno | Robo de información |
| URL `.example.com` con prefijo `rrhh-portal` | Imita un portal interno | Captura de credenciales |
| IP `203.0.113.45` | Falla SPF | Origen no legítimo |

---

### 2.6 Ficha de registro del incidente

| Campo | Valor |
|---|---|
| ID | INC-2026-001 |
| Detección | 16/11/2026, 10:30 |
| Inicio estimado | 16/11/2026, 08:12 (recepción); ejecución hacia las 08:40 |
| Detectado por | Informática (alertas del antivirus y del firewall) |
| Reportado por | Informática → responsable de ciberseguridad |
| Tipo | Código dañino por phishing; posible compromiso de la información |
| Vector | Correo con adjunto que suplanta a RR. HH. |
| Gravedad | ALTA (provisional; CRÍTICA si se confirma exfiltración o movimiento lateral) |
| Estado | En contención / investigación |
| Responsable | Responsable de ciberseguridad |
| Equipo de respuesta | Ciberseguridad, Admin. de sistemas, DPO, Dirección, Comunicación/RR. HH., Asesoría legal |
| Sistemas afectados | PC-ADM-07 (confirmado); SRV-FICHEROS, cuenta `alopez` y otros 11 destinatarios (por verificar) |
| Usuarios afectados | `alopez` (abrió el adjunto); 11 destinatarios más |
| Datos afectados | Posibles datos personales de clientes (no confirmado) |
| IoC | IP `203.0.113.45`, `198.51.100.77`; dominios `empresa-demo-rrhh.com`, `rrhh-portal-empresa-demo.example.com`; remitente `rrhh@empresa-demo-rrhh.com`; adjunto `Nomina_Noviembre_2026.zip`; SHA-256 `786f93111ff894c6a90dda77dafd867c2648e62cadde9f291c5d32a4ad8d2561` |
| Evidencias | Correo (.eml), muestra del adjunto, logs de firewall y antivirus, volcado de RAM de PC-ADM-07 |
| Notificación AEPD | Pendiente de valoración por el DPO. Plazo 72 h. Límite orientativo: 19/11/2026, 10:30 |
| Notificación CERT | INCIBE-CERT; denuncia a Policía o Guardia Civil si procede |
| Comunicación interna | Aviso a la plantilla a las 11:15 |
| Lecciones aprendidas | Tras el cierre |

#### Cronología
| Fecha / hora | Evento | Responsable |
|---|---|---|
| 16/11 08:12 | 12 empleados reciben el correo falso de RR. HH. | – |
| 16/11 08:40 | `alopez` abre el adjunto y ejecuta el archivo | – |
| 16/11 09:05 | Alerta del antivirus en PC-ADM-07 | Antivirus |
| 16/11 09:20 | Conexiones salientes periódicas a 203.0.113.45:443 | Firewall |
| 16/11 10:15 | Intentos de acceso a SRV-FICHEROS desde PC-ADM-07 (3 denegados) | Servidor |
| 16/11 10:30 | Informática correlaciona las alertas y declara el incidente | Informática |
| 16/11 10:45 | Se activa el equipo de respuesta; se aísla PC-ADM-07 (sin apagarlo) | Resp. ciberseguridad |
| 16/11 11:00 | Bloqueo de IP y dominios; se retira el correo de los buzones | Admin. sistemas |
| 16/11 11:15 | Aviso a la plantilla | Comunicación |
| 16/11 11:30 | Restablecimiento de contraseña de `alopez` y cierre de sesiones | Admin. sistemas |
| 16/11 12:00 | Adquisición de RAM y copia forense; apertura de cadena de custodia | Analista forense |
| 16/11 13:00 | Revisión del servidor de ficheros | Admin. sistemas |

---

## 3. Investigación y análisis

### 3.1, 3.2 y 3.5 Evidencias, integridad y cadena de custodia

> **Automatización:** la verificación de los hashes en cada traspaso puede hacerse con `scripts/hash_integridad.py` (véase el [Anexo A](#anexo-a-scripts-de-apoyo-en-python), apartado A.3).


#### 1. Evidencias por orden de volatilidad (RFC 3227)
| Orden | Evidencia | Por qué | Cómo |
|---|---|---|---|
| 1 | RAM de PC-ADM-07 | Procesos, conexiones, claves, malware descifrado | WinPmem / FTK Imager antes de apagar |
| 2 | Conexiones, procesos, sesiones, caché DNS | Se pierden al reiniciar | `Get-NetTCPConnection`, `Get-Process`, `Get-DnsClientCache`, `netstat -ano` |
| 3 | Tareas programadas, claves Run, servicios, usuarios | Persistencia | Autoruns, `Get-ScheduledTask`, script de auditoría del Anexo |
| 4 | Imagen forense del disco | Archivos, historial, artefactos | FTK Imager (E01 o dd) con bloqueo de escritura |
| 5 | Logs de Windows, Defender, Sysmon, firewall, proxy, DNS, servidor de ficheros | Línea de tiempo | Exportar `.evtx` y logs del SIEM/firewall |
| 6 | Correo original (.eml con cabeceras) | Prueba del vector | Exportar desde el servidor, no reenviar |
| 7 | Adjunto y ejecutable | Análisis del malware | Copiar a contenedor aislado y protegido |
| 8 | Capturas de tráfico (pcap) | Prueba de la exfiltración | Puerto espejo, Wireshark/Zeek |
| 9 | Trazas de correo y auditoría del servidor de ficheros | Alcance real | Exportar con fecha y hora |
| 10 | Capturas, testimonios, hora de los hechos | Contexto | Acta firmada con el usuario |

#### 2. Cómo se preserva la integridad
1. No trabajar sobre el original: copia bit a bit; el original queda sellado.
2. Bloqueador de escritura al adquirir discos.
3. SHA-256 de cada evidencia al adquirirla y antes de cada análisis.
4. Almacenamiento cifrado, con acceso restringido y registrado; copia secundaria.
5. Registro de cada acción (quién, cuándo, herramienta y versión), con NTP y zona horaria.
6. Mínima alteración: no apagar, no «limpiar» el antivirus, no abrir archivos en el equipo comprometido; aislar de la red.
7. Documentar comandos y guardar sus salidas.
8. Malware en contenedores con contraseña y extensión neutralizada (`.zip` con clave `infected`).
9. Separar adquisición y análisis.

#### 3. Hashes de las muestras
```text
786f93111ff894c6a90dda77dafd867c2648e62cadde9f291c5d32a4ad8d2561  adjunto-simulado.bin
ce4b46815767c28844f49dd991cf838f325b8c708b54a56e1aa296142ebf1f5c  correo-phishing-simulado.eml
```
Los mismos hashes figuran en el archivo `hashes-muestras.txt` de la carpeta `muestras`.

#### 4. Formulario de cadena de custodia
##### Ficha de la evidencia
| Campo | Valor |
|---|---|
| ID | EV-001 |
| Caso | INC-2026-001 |
| Descripción | Adjunto simulado `adjunto-simulado.bin` extraído del correo |
| Origen | Buzón de `alopez` (PC-ADM-07) |
| Recogida | 16/11/2026, 12:00 (CET), por el analista forense |
| Método | Copia desde el servidor de correo con herramienta de solo lectura |
| Tamaño | 152 bytes |
| SHA-256 | `786f93111ff894c6a90dda77dafd867c2648e62cadde9f291c5d32a4ad8d2561` |
| MD5 (referencia) | `a722d64ac067ca11f8756aff3c1ccf35` |
| Soporte y precinto | USB cifrado nº 03, bolsa precintada nº 0021 |
| Custodia | Caja fuerte de Informática |

##### Registro de traspasos
| Nº | Fecha / hora | Entrega | Recibe | Motivo | Hash ✔ |
|---|---|---|---|---|---|
| 1 | 16/11 12:00 | Analista forense | Resp. ciberseguridad | Custodia inicial | ✔ |
| 2 | 16/11 15:30 | Resp. ciberseguridad | Analista (lab. aislado) | Análisis estático | ✔ |
| 3 | 17/11 09:00 | Analista | Resp. ciberseguridad | Devolución | ✔ |

Cada traspaso se firma en el acta de custodia en papel.

##### Otras evidencias
| ID | Descripción | Origen | SHA-256 |
|---|---|---|---|
| EV-002 | Correo original `.eml` | Servidor de correo | `ce4b46815767c28844f49dd991cf838f325b8c708b54a56e1aa296142ebf1f5c` |
| EV-003 | Volcado de RAM de PC-ADM-07 | PC-ADM-07 | Se calcula en la adquisición |
| EV-004 | Imagen forense del disco | PC-ADM-07 | Se calcula en la adquisición |
| EV-005 | Logs de firewall del 16/11 | Firewall | Se calcula en la exportación |
| EV-006 | Eventos de seguridad `.evtx` | PC-ADM-07 / SRV-FICHEROS | Se calcula en la exportación |

---

### 3.3 Análisis del correo electrónico

> **Automatización:** este análisis puede repetirse con `scripts/analizar_correo.py` (véase el [Anexo A](#anexo-a-scripts-de-apoyo-en-python), apartado A.1).


Muestra analizada: `correo-phishing-simulado.eml` (carpeta `muestras`), un correo simulado con direcciones e IP ficticias o reservadas para documentación (RFC 5737).

#### 1. Cómo se analiza
1. Obtener el `.eml` (Outlook: Archivo → Guardar como; Gmail: Mostrar original). No reenviar como adjunto desde el equipo infectado.
2. Abrir cabeceras completas; leer los `Received` de abajo hacia arriba.
3. Comparar `From`, `Return-Path`, `Reply-To` y `Message-ID`.
4. Revisar `Authentication-Results`: SPF, DKIM, DMARC.
5. Extraer enlaces y adjuntos sin abrirlos; calcular hashes.
6. Investigar dominios e IP (ver OSINT).

#### 2. Hallazgos
| Campo | Valor | Interpretación |
|---|---|---|
| From | `"Recursos Humanos" <rrhh@empresa-demo.es>` | Suplanta a RR. HH. con el dominio legítimo |
| Return-Path | `rrhh@empresa-demo-rrhh.com` | No coincide con From: dominio parecido del atacante |
| Reply-To | `nominas.rrhh.soporte@mailbox-example.org` | Respuestas a buzón externo |
| Received (1.er salto) | `mail.srv-relay-example.net [203.0.113.45]` | Servidor ajeno |
| Received (origen) | `198.51.100.77`, HELO `localhost` | HELO genérico, típico de envío masivo/bot |
| SPF | fail | IP no autorizada |
| DKIM | none | Sin firma |
| DMARC | fail | No supera la alineación |
| Asunto | «URGENTE… acción requerida hoy» | Ingeniería social |
| Hora | 08:12 (07:12 UTC) | Envío a primera hora laboral |
| Cuerpo | Saludo genérico | Envío masivo |
| Enlace | `http://rrhh-portal-empresa-demo.example.com/login` | Sin HTTPS, dominio ajeno que imita un portal |
| Adjunto | `Nomina_Noviembre_2026.zip` → `Nomina_Noviembre_2026.pdf.exe` | Doble extensión: ejecutable disfrazado de PDF |

**Conclusión:** phishing con `From` falsificado y adjunto ejecutable disfrazado de PDF. Que SPF y DMARC fallen y no haya DKIM indica que el servidor de entrada no aplicaba política de rechazo (`action=none`), lo que permitió la entrega.

#### 3. IoC extraídos
| Tipo | Valor |
|---|---|
| IP | `203.0.113.45`, `198.51.100.77` |
| Dominio | `empresa-demo-rrhh.com`, `rrhh-portal-empresa-demo.example.com`, `mailbox-example.org`, `srv-relay-example.net` |
| Correo | `rrhh@empresa-demo-rrhh.com`, `nominas.rrhh.soporte@mailbox-example.org` |
| Asunto | «URGENTE: Revision de su nomina de noviembre - accion requerida hoy» |
| Adjunto | `Nomina_Noviembre_2026.zip` |
| Message-ID | `<20261116071230.GA1234@srv-relay-example.net>` |

#### 4. Acciones derivadas
- Buscar el mismo Message-ID / asunto / remitente y retirarlo de todos los buzones.
- Bloquear dominio e IP en el filtro de correo y el firewall.
- Identificar quién lo recibió, abrió y ejecutó.
- Aplicar SPF, DKIM y DMARC con `p=reject` al dominio de la empresa.

#### 5. Capturas del análisis

##### Vista del correo
![Correo simulado abierto en Outlook](capturas/correo.png)

Así ve el empleado el correo simulado en Outlook: remitente «Recursos Humanos», asunto «URGENTE: Revision de su nomina de noviembre - accion requerida hoy», recibido el lunes 16/11/2026 a las 8:12, con el adjunto `Nomina_Noviembre_2026.zip` (70 bytes). El cuerpo reúne varias señales de phishing: tono de urgencia («confirmar sus datos HOY», «el pago será retrasado»), saludo genérico («Estimado empleado»), un adjunto comprimido y un enlace sin HTTPS (`http://rrhh-portal-empresa-demo.example.com/login`) a un dominio ajeno que imita un portal de RR. HH.

##### Cabeceras del correo
```powershell
Get-Content .\correo-phishing-simulado.eml -TotalCount 17
```
![Cabeceras del correo simulado](capturas/cabeceras_correo_simulado.png)

Las cabeceras muestran el recorrido del mensaje: el primer salto (`Received`) es `mail.srv-relay-example.net [203.0.113.45]`, un servidor ajeno a la empresa, y el origen es `198.51.100.77` con HELO `localhost`. El campo `Authentication-Results` registra `spf=fail` (la IP `203.0.113.45` no está autorizada para enviar por `empresa-demo-rrhh.com`), `dkim=none` (sin firma) y `dmarc=fail (p=none; action=none)`. Como la política DMARC es `none`, el servidor de entrada no rechazó el mensaje y llegó al buzón. Además, `From` usa el dominio legítimo `empresa-demo.es`, pero `Return-Path` usa `empresa-demo-rrhh.com` y `Reply-To` apunta a `mailbox-example.org`: el remitente visible está falsificado y las respuestas irían a un buzón del atacante.

##### Extracción de los campos clave
```powershell
Select-String -Path .\correo-phishing-simulado.eml -Pattern '^(From|Return-Path|Reply-To|Subject|Message-ID|Received|Authentication-Results)'
Select-String -Path .\correo-phishing-simulado.eml -Pattern 'http://'
```
![Campos clave del correo con Select-String](capturas/campos_clave_correo.png)

Con `Select-String` filtré los campos relevantes y los enlaces, con el número de línea de cada uno: `Received` (líneas 1 y 4), `Authentication-Results` (6), `Return-Path` (10), `From` (11), `Reply-To` (12), `Subject` (14), `Message-ID` (16) y la URL del enlace (30). Es una forma rápida de extraer los indicadores de compromiso sin abrir el adjunto ni visitar el enlace.

---

### 3.3 y 3.6 Análisis del archivo malicioso y hash SHA-256

> **Automatización:** el cálculo y la comprobación de hashes puede hacerse con `scripts/hash_integridad.py` (véase el [Anexo A](#anexo-a-scripts-de-apoyo-en-python), apartado A.3).


> **Seguridad:** no se ha usado malware real. `adjunto-simulado.bin` (carpeta `muestras`) es un archivo de texto inofensivo. Cualquier análisis dinámico de malware real debe hacerse solo en un laboratorio aislado y autorizado.

#### 1. Cálculo del hash
```powershell
Get-FileHash .\adjunto-simulado.bin -Algorithm SHA256
Get-FileHash .\adjunto-simulado.bin -Algorithm MD5
Get-Content .\adjunto-simulado.bin
```
![Hashes de la muestra con Get-FileHash](capturas/hashes_adjunto_simulado.png)

| Algoritmo | Hash |
|---|---|
| SHA-256 | `786f93111ff894c6a90dda77dafd867c2648e62cadde9f291c5d32a4ad8d2561` |
| MD5 | `a722d64ac067ca11f8756aff3c1ccf35` |

Calculé el SHA-256 y el MD5 de la muestra con `Get-FileHash`. El SHA-256 coincide con el registrado en `hashes-muestras.txt` y en la ficha de evidencia EV-001 (apartado 3.1), lo que confirma que la muestra no se ha modificado desde que se registró. `Get-Content` muestra su contenido: texto legible que la identifica como muestra simulada y no como un ejecutable. En Linux/macOS el equivalente es `sha256sum archivo` o `shasum -a 256 archivo`.

#### 2. Para qué sirve el hash
| Uso | Explicación |
|---|---|
| Integridad de la evidencia | Si coincide al adquirir y analizar, no se modificó (base de la cadena de custodia) |
| Identificación del malware | Mismo archivo = mismo hash; se busca en todos los equipos |
| Reputación | Se busca en VirusTotal sin subir el archivo |
| Intercambio de IoC | Se comparte con CERT y MISP sin enviar el binario |
| Detección de manipulación | Un bit cambiado genera otro hash (práctica P1) |
| Bloqueo / allowlist | El EDR puede bloquear un hash conocido |

**Limitación:** el malware polimórfico cambia de hash en cada copia; se complementa con YARA, comportamiento y otros IoC.

#### 3. Procedimiento de análisis
##### 3.1 Estático (sin ejecutar)
```bash
file adjunto-simulado.bin
strings -n 8 adjunto-simulado.bin
sha256sum adjunto-simulado.bin
```

`file` identifica el tipo real a partir del contenido, no de la extensión. `strings -n 8` extrae secuencias imprimibles de al menos ocho caracteres; pueden aparecer dominios, rutas, comandos o mensajes incrustados. `sha256sum` calcula la huella para compararla con el registro de evidencias.

**Resultado conocido de esta entrega:** el README identifica `adjunto-simulado.bin` como una muestra de texto inofensiva, no como malware ejecutable, y registra su SHA-256 como `786f93111ff894c6a90dda77dafd867c2648e62cadde9f291c5d32a4ad8d2561`. Para completar la evidencia práctica, ejecuta los dos primeros comandos en Kali/Linux desde la carpeta `muestras/`, guarda la salida real y añade una captura. No se debe inventar la salida exacta de `file` o `strings` sin ejecutar los comandos sobre el archivo entregado.

En Windows se puede obtener información complementaria con:
```powershell
Get-Item .\adjunto-simulado.bin | Select-Object Name,Length,LastWriteTime
Get-FileHash .\adjunto-simulado.bin -Algorithm SHA256
Format-Hex .\adjunto-simulado.bin | Select-Object -First 8
```

En un caso real, se buscarían cabecera `MZ`/formato PE, doble extensión (`.pdf.exe`), firma Authenticode, metadatos de compilación, bibliotecas/imports sospechosos (`WinExec`, `InternetOpen`, `CreateRemoteThread`), empaquetadores y ofuscación. La presencia de una cadena aislada no demuestra por sí sola actividad maliciosa.

##### 3.2 Reputación
1. Buscar el SHA-256 en VirusTotal (Detection, Behavior, Relations).
2. Consultar MalwareBazaar y Hybrid Analysis.
3. Anotar familia, técnicas MITRE e IP/dominios contactados.

##### 3.3 Dinámico (solo laboratorio aislado)
VM sin red real y con instantánea: Process Monitor, Process Explorer, Regshot, Wireshark, ANY.RUN o Cuckoo/CAPE. Observar procesos, archivos y claves modificadas, dominios resueltos y persistencia.

#### 4. Resultado esperado (hipótesis a verificar)
| Aspecto | Comportamiento esperado |
|---|---|
| Tipo | Ejecutable de Windows con icono de PDF y doble extensión |
| Persistencia | Clave Run o tarea programada |
| Comunicación | HTTPS periódico a `203.0.113.45:443` (C2) |
| Objetivo | Descubrimiento de red/carpetas y recolección de datos |

---

### 3.4 Análisis de las conexiones sospechosas

> **Automatización:** la detección de beaconing puede repetirse con `scripts/detectar_beaconing.py` (véase el [Anexo A](#anexo-a-scripts-de-apoyo-en-python), apartado A.2).


#### 1. Qué se sabe
- **Origen:** PC-ADM-07 (`10.10.20.37`).
- **Destino:** `203.0.113.45:443/TCP`, misma IP que envió el correo.
- **Patrón:** conexiones cada ~60 s con duración y tamaño similares.
- **Inicio:** 09:20, unos 40 min tras abrir el adjunto.
- **Posterior:** intentos SMB (445/TCP) hacia SRV-FICHEROS, 3 denegados.

#### 2. Interpretación
| Indicio | Significado |
|---|---|
| Conexión periódica y regular | Beaconing hacia el servidor C2 |
| Puerto 443 | Se camufla entre tráfico web |
| Mismo servidor que el correo | Infraestructura reutilizada: refuerza la correlación |
| Subida mayor a lo normal (a confirmar) | Posible exfiltración |
| Acceso a 445 de otros equipos | Descubrimiento y movimiento lateral |
| Proceso con nombre/ruta inusual | No es el navegador |

#### 3. Cómo se analiza
##### 3.1 En el equipo (PowerShell, solo lectura)
```powershell
# Conexiones establecidas con el proceso responsable
Get-NetTCPConnection -State Established |
  Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess,
    @{n='Proceso';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path}} |
  Where-Object RemoteAddress -eq '203.0.113.45'

# Caché DNS
Get-DnsClientCache | Select-Object Entry, Data

# Alternativa clásica
netstat -ano | findstr 203.0.113.45
```
Después: `Get-Process -Id <PID> | Select Path`, `Get-AuthenticodeSignature <ruta>` y el proceso padre (Process Explorer).

##### 3.2 En firewall / SIEM
- Filtrar por IP de destino y equipo de origen (24-72 h).
- Contar conexiones por intervalo y comprobar regularidad.
- Sumar bytes enviados y comparar con la línea base.
- Buscar otros equipos que hablen con la misma IP.

##### 3.3 Wireshark / Zeek
```text
ip.addr == 203.0.113.45
tcp.port == 443 && ip.dst == 203.0.113.45
dns.qry.name contains "empresa-demo-rrhh"
smb2 || tcp.port == 445
tls.handshake.extensions_server_name
```
En Zeek: `conn.log` (duración, bytes), `dns.log`, `ssl.log` (SNI y certificado).

#### 4. Ejemplo ilustrativo de beaconing (extracto simulado)
| Hora | Origen | Destino | Puerto | Bytes enviados |
|---|---|---|---|---|
| 09:20:03 | 10.10.20.37 | 203.0.113.45 | 443 | 812 |
| 09:21:03 | 10.10.20.37 | 203.0.113.45 | 443 | 815 |
| 09:22:04 | 10.10.20.37 | 203.0.113.45 | 443 | 810 |
| 09:23:03 | 10.10.20.37 | 203.0.113.45 | 443 | 814 |
| … | … | … | … | … |
| 10:02:11 | 10.10.20.37 | 203.0.113.45 | 443 | **4 380 112** |

Intervalos de ~60 s con tamaño casi constante = beacon. El pico de 4,3 MB es indicio de exfiltración a contrastar con los accesos a ficheros.

#### 5. Conclusión
Patrón compatible con malware con C2 sobre HTTPS y reconocimiento interno. Las conexiones no demuestran qué datos salieron: hay que cruzar el volumen de subida con la auditoría del servidor de ficheros (eventos 5140/5145). Esto es decisivo para la obligación de notificar.

#### 6. Conexiones activas del equipo (PowerShell)
```powershell
Get-NetTCPConnection -State Established
netstat -ano
```
![Conexiones activas con Get-NetTCPConnection y netstat -ano](capturas/conexiones-powershell.png)

Listé las conexiones TCP establecidas de mi equipo (`192.168.0.17`) con `Get-NetTCPConnection` y los puertos en escucha con `netstat -ano`; ambos comandos muestran el PID del proceso propietario de cada conexión. La mayoría de las conexiones salen hacia IP públicas por el puerto 443 (HTTPS), con alguna por el 80, y hay varias conexiones locales entre puertos de `127.0.0.1`. Destacan tres conexiones a puertos menos habituales: `136.92.5.107:7500` (PID 4524), `155.133.246.36:27018` (PID 17484) y `74.125.71.188:5228` (PID 22252). `netstat` muestra además puertos en escucha como el 135 y el 445 (SMB, PID 4), este último relevante por el movimiento lateral del caso.

Esta captura es una instantánea, así que no permite ver la periodicidad de las conexiones, que es lo que delata el beaconing. Sí permite el primer paso del análisis de este apartado: identificar qué proceso abre cada conexión (con `Get-Process -Id <PID>` y `Get-AuthenticodeSignature`, como se describe en «Cómo se analiza») y descartar las que corresponden a programas conocidos. Sin resolver los PID no se puede determinar qué programa abre cada conexión. A diferencia del escenario simulado, aquí no se ha filtrado por ninguna IP concreta: en PC-ADM-07 se filtraría por `203.0.113.45`.

##### Resolución de los PID observados

Para completar la comprobación de las tres conexiones anotadas, ejecutar en PowerShell en el mismo equipo donde se tomó la captura:
```powershell
Get-Process -Id 4524,17484,22252 -ErrorAction SilentlyContinue |
  Select-Object Id, ProcessName, Path, StartTime
```

Si algún PID ya no existe, el comando no devolverá ese proceso: los PID pueden cambiar o terminar entre capturas. Para comprobar la firma de un ejecutable cuando se conozca su ruta:
```powershell
Get-AuthenticodeSignature -FilePath "C:\RUTA\AL\PROGRAMA.exe" |
  Select-Object Status, StatusMessage, SignerCertificate
```

| Conexión observada | PID | Proceso / ruta | Firma | Evaluación |
|---|---:|---|---|---|
| `136.92.5.107:7500` | 4524 | Pendiente de ejecutar y documentar | Pendiente | No clasificar hasta identificar el proceso |
| `155.133.246.36:27018` | 17484 | Pendiente de ejecutar y documentar | Pendiente | No clasificar hasta identificar el proceso |
| `74.125.71.188:5228` | 22252 | Pendiente de ejecutar y documentar | Pendiente | No clasificar hasta identificar el proceso |

**Importante:** no se han podido consultar esos PID desde este informe porque pertenecen a una sesión de Windows del usuario y no son accesibles desde el repositorio. Añade una captura de la salida real como `capturas/procesos-pid.png` y completa la tabla. La aparición de una IP pública o de un puerto poco habitual no basta para declarar un proceso malicioso.

#### 7. Captura de tráfico con Wireshark
Capturé tráfico en la interfaz Wi-Fi de mi equipo mientras navegaba y apliqué el filtro `tcp.port == 443`, que aísla el tráfico HTTPS.

![Wireshark con el filtro tcp.port == 443](capturas/wireshark_tcp443.png)

Con el filtro aplicado solo quedan conexiones TCP y TLS por el puerto 443 desde mi equipo (`192.168.0.17`) hacia IP públicas. El contenido va cifrado (`Application Data`), así que no se puede leer, pero sí se ven el origen, el destino, el tamaño y el momento de cada paquete. En el paquete 73 (`Client Hello`) el campo SNI revela el dominio de destino, un servicio de actualizaciones de Microsoft, y el paquete en rojo (64, `RST, ACK`) es el cierre abrupto de una conexión, algo normal en tráfico web. En el escenario del caso, el mismo filtro aislaría las conexiones a `203.0.113.45:443` para analizar su periodicidad (beaconing) y el volumen enviado.

---

## 4. Respuesta y recuperación

### 4.1 Procedimiento de respuesta y recuperación

Basado en NIST SP 800-61 (preparación → detección y análisis → contención, erradicación y recuperación → lecciones aprendidas), adaptado a ~100 empleados.

#### Principios
1. Contener antes de erradicar; preservar evidencias antes de limpiar.
2. No avisar al atacante prematuramente: primero alcance, luego acción coordinada.
3. Una decisión, un responsable, un registro.
4. Reinstalar es más seguro que limpiar.

#### Resumen
| Fase | Objetivo | Acciones | Responsable | Criterio de finalización |
|---|---|---|---|---|
| 1. Aislamiento | Frenar propagación y fuga | Desconectar PC-ADM-07 y afectados (EDR/switch/cable) sin apagarlos; VLAN de cuarentena | Admin. sistemas | Sin tráfico del equipo |
| 2. Bloqueo | Cortar el canal | Bloquear IP y dominios en firewall, proxy y DNS; bloquear remitente y retirar correo | Admin. / Seguridad | Sin conexiones a IoC |
| 3. Revocación | Retirar el acceso | Restablecer contraseñas, invalidar sesiones y tokens, reiniciar MFA, rotar cuentas de servicio | Admin. sistemas | Credenciales renovadas |
| 4. Eliminación | Erradicar | Reinstalar desde imagen limpia; eliminar persistencia; buscar IoC en toda la red | Seguridad / Forense | Ningún equipo con IoC |
| 5. Recuperación | Volver a la normalidad | Restaurar desde copia limpia, reintegrar por fases, vigilar | Admin. sistemas | Servicios operativos y monitorizados |
| 6. Prevención | Evitar recurrencia | Medidas de la sección 6 | Dirección + Seguridad | Plan de mejora aprobado |

#### 1. Aislamiento
- Aislar, no apagar (apagar destruye la RAM). Sin EDR: desconectar cable y Wi-Fi.
- Adquirir RAM (EV-003) y luego disco (EV-004).
- Evitar iniciar sesión con cuentas privilegiadas en equipos comprometidos.
```powershell
Disable-NetAdapter -Name "Ethernet" -Confirm:$false
```

#### 2. Bloqueo de conexiones maliciosas
| Dónde | Acción |
|---|---|
| Firewall perimetral | Bloquear salida a 203.0.113.45 y 198.51.100.77 |
| DNS / proxy | Sinkhole o bloqueo de los dominios IoC |
| Filtro de correo | Bloquear remitente, dominio y asunto; purgar buzones |
| Endpoints | Regla de Windows Firewall o bloqueo de hash en EDR |

```powershell
New-NetFirewallRule -DisplayName "INC-2026-001 Bloqueo C2" -Direction Outbound `
  -RemoteAddress 203.0.113.45,198.51.100.77 -Action Block
```
Se registran los intentos bloqueados: indican otros equipos infectados.

#### 3. Revocación de credenciales
| Elemento | Acción |
|---|---|
| `alopez` | Restablecer contraseña, cerrar sesiones y tokens, revisar reglas de reenvío y MFA |
| Quienes abrieron el correo | Cambio de contraseña obligatorio |
| Cuentas de administración | Revisar uso reciente; rotar si hubo sesión en equipos infectados |
| Cuentas de servicio y secretos | Rotar contraseñas, claves de API y tokens |
| `krbtgt` (solo si hay compromiso de dominio) | Doble restablecimiento espaciado, con apoyo especializado |
| Certificados y claves en el equipo | Revocar y reemitir (PKI) |
| Cuentas/grupos nuevos | Eliminar los no autorizados (4720, 4732) |
| Navegadores | Asumir contraseñas guardadas expuestas |

#### 4. Eliminación de la amenaza
1. Buscar persistencia: claves Run, tareas, servicios, inicio, WMI, cuentas nuevas.
2. Reinstalación completa desde imagen limpia y parcheada.
3. Barrido con EDR y búsqueda de IoC en toda la red.
4. Revisar correo, servidor de ficheros y AD.
5. Confirmar con monitorización que no hay conexiones al atacante.

#### 5. Recuperación
Orden por criticidad (RTO/RPO): 1) identidad y correo, 2) servidor de ficheros y apps con datos de clientes, 3) resto.

| Paso | Detalle |
|---|---|
| Verificar la copia | Anterior al compromiso y libre de malware |
| Restaurar | Desde copia limpia a sistemas reconstruidos |
| Validación | Pruebas funcionales y de integridad (hashes) |
| Reintegración gradual | Grupo piloto y luego el resto |
| Monitorización reforzada | Al menos 30 días con alertas por IoC |
| Cierre | Informe, lecciones aprendidas y ficha cerrada |

#### 6. Medidas para evitar nuevos incidentes
| Área | Medida |
|---|---|
| Correo | SPF, DKIM y DMARC `p=reject`; antiphishing con sandbox; bloquear ejecutables; aviso «Correo externo» |
| Identidad | MFA para todos; contraseñas robustas; mínimo privilegio; LAPS; cuentas de administración separadas |
| Endpoint | EDR; AppLocker/WDAC; macros bloqueadas; cifrado de disco; parches ≤ 7 días |
| Red | Segmentación; cerrar SMB entre estaciones; filtrado egress y DNS; IDS |
| Datos | Acceso por roles y auditoría; cifrado; DLP básico |
| Copias | Regla 3-2-1-1-0; pruebas de restauración trimestrales |
| Personas | Formación y simulacros |
| Gobernanza | Procedimiento de respuesta, roles, contactos CERT, ejercicios semestrales |
| Monitorización | SIEM: ejecución desde adjuntos, beaconing, acceso masivo a ficheros |

#### Playbook (lista rápida)
- [ ] Declarar incidente y abrir ficha
- [ ] Activar equipo de respuesta y comunicación interna
- [ ] Adquirir RAM antes de apagar
- [ ] Aislar equipos
- [ ] Bloquear IoC
- [ ] Retirar el correo de los buzones
- [ ] Revocar credenciales
- [ ] Preservar evidencias y abrir cadena de custodia
- [ ] Determinar alcance (accesos a ficheros, volumen de salida)
- [ ] Valorar notificación (DPO)
- [ ] Erradicar y reconstruir
- [ ] Recuperar por fases
- [ ] Informe y lecciones aprendidas

---

### 4.2 Ciberresiliencia: anticipación, resistencia, recuperación y evolución

Capacidad de seguir cumpliendo la misión aunque haya ataques (anticipate, withstand, recover, adapt; NIST SP 800-160 Vol. 2 y MITRE).

| Principio | Qué significa | Aplicación al incidente |
|---|---|---|
| 1. Anticipación | Conocer amenazas y prepararse | Análisis de riesgos; inteligencia (INCIBE, CCN-CERT); plan y roles; simulacros; inventario; contactos CERT |
| 2. Resistencia | Aguantar limitando el daño | MFA, mínimo privilegio, segmentación; filtrado de correo; EDR; contención rápida |
| 3. Recuperación | Restablecer servicios con rapidez y seguridad | Copias offline verificadas, RTO/RPO, reconstrucción desde imágenes limpias, recuperación por fases |
| 4. Evolución | Aprender y adaptarse | Lecciones aprendidas, actualizar procedimiento y reglas de detección, refuerzo de formación, métricas |

#### Por fases del incidente
| Momento | Anticipación | Resistencia | Recuperación | Evolución |
|---|---|---|---|---|
| Antes | Formación y plan de respuesta | Filtro y MFA | Copias offline | – |
| Durante | Playbook y roles listos | Aislar PC-ADM-07 y bloquear IoC | Priorizar servicios críticos | Registrar todo en la ficha |
| Después | – | Reforzar controles | Reintegración por fases | Lecciones aprendidas y mejora |

#### Indicadores
| Indicador | Objetivo |
|---|---|
| MTTD (detección) | < 1 h |
| MTTR (contención) | < 4 h |
| RTO servicios críticos | < 8 h |
| RPO | < 24 h |
| % equipos con EDR y parches al día | > 95 % |
| % de clics en simulacros | < 5 % |
| Pruebas de restauración superadas | 100 % |

**Idea clave:** la resiliencia no consiste en evitar todos los incidentes, sino en estar preparados, limitar el daño, recuperarse rápido y salir más fuertes.

---

## 5. Notificación y organismos de respuesta

### 5.1 Modelo de comunicación interna del incidente

#### Principios
- Una sola voz: las comunicaciones las aprueba el responsable de ciberseguridad con la dirección.
- Claridad y sin alarmismo: qué pasa, qué hacer, qué no hacer.
- Por audiencias y canales alternativos (si el correo está comprometido: teléfono, chat o aviso presencial).
- Frecuencia fija de actualizaciones y registro de todo lo enviado.
- Sin detalles técnicos que ayuden al atacante ni especulación sobre culpables.

#### Audiencias y canal
| Audiencia | Mensaje | Canal | Cuándo |
|---|---|---|---|
| Equipo de respuesta | Estado técnico detallado | Reunión / canal privado | Continuo |
| Dirección | Impacto, decisiones, riesgo legal | Reunión y resumen | Cada 2-4 h |
| Toda la plantilla | Aviso y normas | Correo + aviso presencial | Al inicio y en cada hito |
| Usuarios afectados | Instrucciones personales | Llamada | Inmediato |
| DPO / Legal | Datos afectados y plazos | Reunión | Inmediato |
| Clientes / terceros | Solo si procede (tras DPO) | Carta o correo oficial | Según RGPD |

#### Plantilla 1. Aviso inicial a toda la plantilla
**Asunto:** [Aviso de seguridad] Correo fraudulento de «Recursos Humanos» sobre su nómina. Acción inmediata

Hola a todos:

Hoy 16/11 se ha recibido un correo que simula ser de Recursos Humanos con el asunto «URGENTE: Revisión de su nómina de noviembre» y un adjunto `Nomina_Noviembre_2026.zip`. Es fraudulento.

**Qué debes hacer:**
1. No abras el adjunto ni pulses ningún enlace del mensaje.
2. Si ya lo has abierto o ejecutado: desconecta el cable de red o el Wi-Fi, no apagues el equipo y llama de inmediato a Informática (ext. 100). No pasa nada por avisar: es lo que más ayuda.
3. No respondas ni reenvíes el correo. Informática lo está retirando de los buzones.
4. Si has introducido tu contraseña en algún enlace, avísanos para cambiarla.

**Qué estamos haciendo:** investigando el alcance y tomando medidas de contención. Seguiremos informando.

**Qué no debes hacer:** no comentes el asunto fuera de la empresa ni en redes sociales y no intentes «investigar» por tu cuenta.

Gracias por vuestra colaboración. Equipo de Ciberseguridad · soporte@empresa-demo.es · ext. 100

#### Plantilla 2. Informe a la dirección
| Campo | Contenido |
|---|---|
| Situación | Phishing con malware activo (INC-2026-001), gravedad ALTA |
| Qué sabemos | 1 equipo comprometido, conexiones a servidor externo, intentos de acceso a datos de clientes |
| Qué no sabemos aún | Si se han extraído datos personales y cuáles |
| Acciones tomadas | Aislamiento, bloqueo, retirada del correo, cambio de credenciales, preservación de evidencias |
| Decisiones requeridas | Apoyo externo / notificación a la AEPD si se confirma / recuperación por fases |
| Riesgos | Obligación de notificar en 72 h; sanciones y daño reputacional |
| Próxima actualización | En 2 horas |

#### Plantilla 3. Cierre
**Asunto:** [Seguridad] Incidente de phishing resuelto y medidas

El incidente ha sido contenido y los sistemas se han recuperado. Se han reforzado las medidas (MFA, filtrado de correo y formación). Agradecemos vuestro aviso rápido. Se convocan sesiones breves de formación. Recordad: ante la duda, reportad.

---

### 5.2 Cuándo notificar una brecha de datos personales a la AEPD

Referencias: RGPD (Reglamento UE 2016/679, arts. 33 y 34), LOPDGDD (LO 3/2018) y las guías de la AEPD.

#### 1. Concepto
Violación de la seguridad que provoque destrucción, pérdida o alteración accidental o ilícita de datos personales, o su comunicación o acceso no autorizados (confidencialidad, integridad o disponibilidad).

#### 2. Regla general
| Pregunta | Respuesta |
|---|---|
| ¿Quién notifica? | El responsable del tratamiento; el encargado avisa al responsable sin dilación |
| ¿A quién? | A la AEPD y, si el riesgo es alto, también a los afectados |
| ¿Cuándo? | Sin dilación indebida y, si es posible, en 72 h desde la constancia |
| ¿Cuándo no? | Si es improbable un riesgo para derechos y libertades |
| ¿Por fases? | Sí, si no se dispone de toda la información |
| ¿Pasadas 72 h? | Debe indicarse el motivo del retraso |
| ¿Documentar siempre? | Sí, todas las brechas en un registro interno (art. 33.5) |

#### 3. Aplicación al caso
| Hecho | ¿Brecha? | ¿Notificar a la AEPD? |
|---|---|---|
| Equipo infectado sin acceso a datos personales ni salida | No (incidente de seguridad) | No; se documenta |
| Accesos denegados a la carpeta de clientes, sin exfiltración | Probablemente no | Valorar según evidencia |
| El atacante accedió a ficheros de datos personales | Sí | Sí, salvo riesgo improbable |
| Indicios de extracción de datos de clientes (nuestro caso, si se confirma) | Sí | Sí, en 72 h |
| Datos extraídos cifrados de forma robusta y clave no comprometida | Sí, técnicamente | Puede no haber riesgo; lo valora el DPO |
| Cifrado por ransomware con datos no recuperables | Sí (disponibilidad) | Sí |

##### Valoración del riesgo
| Factor | En el caso |
|---|---|
| Tipo de datos | Identificativos y de contacto; ¿categorías especiales o financieras? |
| Volumen | Número de clientes afectados |
| Facilidad de identificación | Datos directamente identificables |
| Consecuencias | Suplantación, fraude, phishing dirigido, daño reputacional |
| Personas vulnerables | ¿Menores u otros colectivos? |
| Medidas previas | ¿Cifrado, seudonimización? |

#### 4. Informar a los afectados (art. 34)
Cuando haya **alto riesgo** para sus derechos y libertades, sin dilación y en lenguaje claro. No es necesario si los datos estaban cifrados de forma ininteligible, si medidas posteriores eliminan el alto riesgo, o si supone un esfuerzo desproporcionado (comunicación pública).

#### 5. Contenido mínimo (art. 33.3)
1. Naturaleza de la brecha: categorías y número aproximado de afectados y registros.
2. Contacto del DPO u otro punto de contacto.
3. Consecuencias probables.
4. Medidas adoptadas o propuestas.

#### 6. Reloj del caso
| Hito | Fecha y hora |
|---|---|
| Detección | 16/11, 10:30 |
| Indicios de extracción («constancia razonable») | Cuando el análisis lo confirme |
| Plazo orientativo de 72 h | 19/11, 10:30 |
| Primera notificación (si procede) | Antes del plazo, aunque sea incompleta |
| Actualizaciones | Según se avance |

**Decisión del DPO:** notificar a la AEPD de forma preventiva con la información disponible si no se puede descartar el acceso a datos de clientes, y completarla después.

#### 7. Otras comunicaciones
- Denuncia ante Policía Nacional (BIT) o Guardia Civil (Delitos Telemáticos).
- INCIBE-CERT.
- Aseguradora (póliza de ciberriesgos, con plazos propios).
- NIS2: según sector y tamaño, posibles obligaciones adicionales (comprobar su transposición en España).
- Clientes y socios, si el contrato lo exige.

---

### 5.3 y 5.4 Organismos CERT/CSIRT

Un **CERT/CSIRT** es un equipo especializado en prevenir, detectar, analizar y responder a incidentes para una comunidad concreta (sector, país, organización).

| Función | Descripción |
|---|---|
| Respuesta a incidentes | Apoyo en contención, análisis y recuperación |
| Coordinación | Entre afectados, proveedores, otros CERT y fuerzas de seguridad |
| Alerta temprana | Avisos de vulnerabilidades y campañas |
| Análisis de amenazas | Inteligencia, malware e IoC |
| Concienciación y formación | Guías, campañas y ejercicios |
| Punto de contacto | Canal único de notificación |
| Estadísticas | Visión del panorama de amenazas |

#### INCIBE-CERT (España)
- **Organismo:** INCIBE, dependiente del Ministerio para la Transformación Digital.
- **Ámbito:** CSIRT de referencia para ciudadanos, empresas y entidades de derecho privado.
- **Servicios:** gestión y apoyo ante incidentes, alertas, guías, análisis de malware, línea **017**.
- **Cuándo:** notificar, pedir orientación, obtener IoC de la campaña.
- **Web:** https://www.incibe.es/incibe-cert

#### CCN-CERT (España)
- **Organismo:** Centro Criptológico Nacional (CCN), vinculado al CNI.
- **Ámbito:** sector público, empresas estratégicas y proveedores del sector público; gestiona el ENS.
- **Servicios:** incidentes, alertas, guías CCN-STIC, herramientas (LUCIA, CARMEN, CLARA, MARIA), formación.
- **Cuándo:** si la empresa es proveedora de la administración o estratégica.
- **Web:** https://www.ccn-cert.cni.es

#### CERT-EU / Red de CSIRT de la UE
CERT-EU atiende a instituciones europeas; la Red de CSIRT y ENISA coordinan entre Estados miembros. Útil para inteligencia de amenazas, guías de ENISA y coordinación transfronteriza.
https://cert.europa.eu · https://www.enisa.europa.eu

#### Otros equipos internacionales
| Equipo | Ámbito | Utilidad |
|---|---|---|
| CISA / US-CERT | Infraestructuras de EE. UU. y avisos globales | Alertas y guías (StopRansomware) |
| FIRST | Comunidad mundial de CSIRT | Directorio y buenas prácticas |
| Trusted Introducer / TF-CSIRT | CSIRT europeos | Acreditación y colaboración |

#### Cuándo y cómo contactar en este caso
| Situación | Con quién |
|---|---|
| Notificación y orientación (empresa privada) | INCIBE-CERT (017 o formulario web) |
| Obligaciones de seguridad nacional o proveedor público | CCN-CERT |
| Delito (extorsión, fraude, robo de datos) | Policía Nacional / Guardia Civil |
| Datos personales afectados | AEPD (ver 5.2) |
| Impacto transfronterizo | CSIRT nacional → Red de CSIRT de la UE |

#### Información a aportar al notificar
Datos de contacto, descripción, cronología, sistemas afectados, IoC (IP, dominios, hashes), tipo de ataque, medidas tomadas y si hay datos personales afectados.

---

## 6. Simulación de una reunión del equipo de respuesta a incidentes

**Duración:** 15-20 min · **Formato:** reunión de crisis con 4 «inyectos» · **Objetivo:** justificar decisiones bajo presión.

### Participantes
| Rol | Función |
|---|---|
| Responsable de ciberseguridad (líder) | Dirige, prioriza y decide la estrategia técnica |
| Analista forense / SOC | Hechos técnicos, evidencias e IoC |
| Administrador de sistemas | Aislamiento, bloqueos, restauraciones |
| DPO / Asesoría legal | Obligaciones RGPD y plazos |
| Directora general (CEO) | Decide sobre el negocio y asume riesgos |
| Comunicación / RR. HH. | Comunicación interna y externa |

### Situación inicial (minuto 0)
> **Líder:** «Son las 12:30 del 16/11. Incidente INC-2026-001, gravedad ALTA. Un empleado ejecutó un archivo de un correo falso de RR. HH. PC-ADM-07 está aislado, hemos bloqueado la IP y el dominio, retirado el correo y restablecido la contraseña de `alopez`. Seguimos preservando evidencias.»

### Inyecto 1: se descubre otro equipo infectado
> **Analista:** «El hash da positivo en el EDR en PC-FIN-03 (Finanzas), con conexiones a la misma IP desde las 09:50. El usuario abrió el correo y no dijo nada.»

| Aspecto | Decisión |
|---|---|
| Qué hago | 1) Aislar PC-FIN-03 sin apagarlo. 2) Ampliar la búsqueda de IoC a todos los equipos. 3) Revisar a qué datos accede ese usuario. 4) Reclasificar a MUY ALTA. 5) Adquirir RAM y disco. |
| Justificación | Un segundo equipo implica propagación o varios usuarios que ejecutaron el adjunto. Aislar es rápido y barato; la RAM se pierde si se apaga. |
| Preguntas | ¿Cuántos abrieron el correo según el servidor? ¿Se usaron credenciales en ambos equipos? |
| Acciones adicionales | Recordar a la plantilla: «si lo abriste, avísanos, no habrá sanción». Cambio de contraseña de afectados. |

### Inyecto 2: indicios de extracción de información
> **Analista:** «El firewall muestra una subida de 4,3 MB hacia 203.0.113.45 a las 10:02 y la auditoría del servidor de ficheros registra lecturas masivas en `\\SRV-FICHEROS\Clientes` con la cuenta `alopez` entre las 09:55 y las 10:10.»

| Aspecto | Decisión |
|---|---|
| Qué hago | 1) Tratar como brecha probable: informar al DPO ya. 2) Determinar ficheros, clientes y categorías de datos. 3) Preservar logs (hashes, custodia). 4) Reclasificar a CRÍTICA. 5) Preparar la primera notificación a la AEPD. |
| Justificación | El RGPD exige notificar sin dilación y en 72 h si es probable un riesgo; se puede por fases. Esperar certeza absoluta es arriesgado. |
| DPO | «El reloj corre desde la constancia razonable. Recomiendo notificar a la AEPD antes del 19/11 con la información disponible y evaluar si el riesgo es alto para informar a clientes (art. 34).» |
| Acciones adicionales | Denuncia a Policía/Guardia Civil; INCIBE-CERT; aseguradora; apoyo forense externo. Una sola persona habla con el exterior. |

### Inyecto 3: el atacante mantiene acceso
> **Administrador:** «Hemos bloqueado la IP original, pero hay conexiones nuevas a otro dominio desde PC-FIN-03, un inicio de sesión de `alopez` desde una IP desconocida en la VPN a las 12:10 y una tarea programada desconocida en SRV-FICHEROS.»

| Aspecto | Decisión |
|---|---|
| Qué hago | 1) Asumir compromiso más amplio. 2) No bloquear piezas sueltas: ventana de contención coordinada y simultánea. 3) Antes, mapear persistencia y acceso (cuentas, tareas, servicios, VPN, nuevos IoC). 4) Ejecutar a la vez: bloqueo de IoC, cierre de sesiones/VPN, reset de credenciales (afectados, admins, servicio), aislamiento y eliminación de la tarea. 5) Valorar rotación de `krbtgt` y apoyo DFIR. 6) Monitorización 24/7. |
| Justificación | Si el atacante sigue dentro, bloquear piezas sueltas le alerta. Un acceso VPN con credenciales robadas indica que un cambio de contraseña no basta: revisar MFA y sesiones. |
| Prioridades | Cerrar la VPN salvo admins con MFA; servidor de ficheros en solo lectura/segmento restringido. |

### Inyecto 4: la dirección exige recuperar ya
> **CEO:** «Llevamos medio día parados en Finanzas y los comerciales no acceden a los ficheros. Necesito que todo funcione ya.»

| Aspecto | Decisión |
|---|---|
| Qué respondo | «Entiendo la presión y vamos a recuperar cuanto antes, pero de forma segura. Si restauro con el atacante dentro, nos comprometerán de nuevo y el coste será mayor. Propongo recuperación por fases con criterios go/no-go.» |
| Propuesta | **Fase A (hoy):** correo y servicios mínimos con identidades renovadas y MFA. **Fase B (24-48 h):** servidor de ficheros reconstruido y restaurado desde copia limpia, con acceso restringido. **Fase C:** resto de equipos reinstalados por grupos. Mientras, ficheros imprescindibles en lectura desde un entorno limpio. |
| Criterios para reabrir | (1) Ningún IoC activo y sin conexiones al C2 durante X horas. (2) Credenciales renovadas. (3) Sistema reconstruido o verificado. (4) Monitorización activa. (5) Copia anterior al compromiso. |
| Justificación | La decisión final del riesgo es de la dirección, pero informada y registrada. La continuidad se cuida con priorización por criticidad, no con prisas. |
| Comunicación | Estimaciones realistas, actualizaciones cada 2 h, mensaje a la plantilla y, si procede, a clientes. |

### Cierre
> **Líder:** «(1) PC-FIN-03 aislado y búsqueda de IoC ampliada; (2) brecha probable: el DPO prepara la notificación a la AEPD antes del 19/11; (3) contención coordinada y simultánea a las 15:00; (4) recuperación por fases. Próxima reunión: 14:00. Todo en la ficha.»

### Registro de decisiones
| Hora | Inyecto | Decisión | Responsable | Justificación |
|---|---|---|---|---|
| 12:35 | 1 | Aislar PC-FIN-03; IoC global; gravedad MUY ALTA | Admin. / Analista | Contener la propagación |
| 12:50 | 2 | Gravedad CRÍTICA; notificación AEPD; denuncia; INCIBE-CERT | DPO / Líder | Riesgo para datos; plazo 72 h |
| 13:15 | 3 | Contención coordinada y simultánea; reset masivo; VPN y MFA | Líder / Admin. | No alertar al atacante; asegurar su expulsión |
| 13:40 | 4 | Recuperación por fases con criterios de reapertura | CEO / Líder | Continuidad con seguridad |

### Lecciones
1. Preparar el plan antes del incidente ahorra horas.
2. Conocer el alcance antes de contener cuando el atacante sigue dentro.
3. La notificación RGPD corre desde la constancia razonable: se decide con el DPO desde el primer indicio.
4. La presión de negocio se gestiona con información clara y un plan por fases.

---

## 7. Conclusiones

1. El fallo principal fue humano y de proceso: un correo suplantando a RR. HH. superó los filtros porque SPF y DMARC fallaron sin que el servidor rechazara el mensaje, y no había una norma clara ante un adjunto sospechoso.
2. La ausencia de un procedimiento de respuesta habría alargado el incidente: sin roles, ficha, cadena de custodia ni criterio de notificación se pierden horas decisivas.
3. Las medidas con más retorno: MFA, filtrado de correo con DMARC en rechazo, EDR, mínimo privilegio, segmentación, copias offline y formación continua con simulacros.
4. La preservación de evidencias (RAM primero, hashes SHA-256 y cadena de custodia) permite investigar con rigor y defender las decisiones ante la AEPD o un juez.
5. El RGPD marca el ritmo: si se confirma la extracción de datos de clientes, el plazo de 72 h obliga a decidir con información incompleta; el DPO se implica desde el primer indicio.
6. La ciberresiliencia (anticipar, resistir, recuperar, evolucionar) es el criterio guía: limitar el daño, recuperarse con seguridad y mejorar.
7. Las simulaciones demuestran que la contención debe ser coordinada y que la presión de la dirección se gestiona con recuperación por fases y criterios de reapertura.

---

## 8. Fuentes consultadas
### Normativa
- Reglamento (UE) 2016/679 (RGPD), arts. 4, 32, 33 y 34. https://eur-lex.europa.eu
- Ley Orgánica 3/2018 (LOPDGDD). https://www.boe.es
- Reglamento (UE) 910/2014 (eIDAS), sobre identificación electrónica y servicios de confianza.
- RFC 5280, Internet X.509 Public Key Infrastructure Certificate and CRL Profile: https://www.rfc-editor.org/rfc/rfc5280
- RFC 8446, The Transport Layer Security (TLS) Protocol Version 1.3: https://www.rfc-editor.org/rfc/rfc8446
- NIST SP 800-56A Rev. 3, Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography: https://csrc.nist.gov/pubs/sp/800/56/a/r3/final
- Real Decreto 311/2022, Esquema Nacional de Seguridad (ENS). https://www.boe.es
- Directiva (UE) 2022/2555 (NIS2).

### Organismos y guías
- AEPD, Guía para la gestión y notificación de brechas de datos personales. https://www.aepd.es
- INCIBE-CERT. https://www.incibe.es/incibe-cert
- CCN-CERT y guías CCN-STIC. https://www.ccn-cert.cni.es
- CCN-CERT / INCIBE, Guía Nacional de Notificación y Gestión de Ciberincidentes.
- CERT-EU https://cert.europa.eu · ENISA https://www.enisa.europa.eu
- FIRST https://www.first.org · CISA https://www.cisa.gov

### Estándares y marcos
- NIST SP 800-61, Computer Security Incident Handling Guide. https://csrc.nist.gov
- NIST SP 800-160 Vol. 2, Developing Cyber-Resilient Systems.
- NIST Cybersecurity Framework 2.0.
- RFC 3227 (recogida de evidencias) · RFC 5737 (bloques IPv4 de documentación).
- ISO/IEC 27001, 27002, 27005 y 27035.
- CIS Controls v8. https://www.cisecurity.org
- MITRE ATT&CK. https://attack.mitre.org

### Herramientas
- OpenSSL https://www.openssl.org
- Microsoft, documentación de PowerShell. https://learn.microsoft.com
- Wireshark https://www.wireshark.org · Zeek https://zeek.org · Suricata https://suricata.io
- Wazuh https://wazuh.com · Sysinternals https://learn.microsoft.com/sysinternals
- VirusTotal, AbuseIPDB, Shodan, urlscan.io, crt.sh, MXToolbox.
- AbuseIPDB, consulta pública de reputación de `185.220.101.56`: https://www.abuseipdb.com/check/185.220.101.56
- VirusTotal, documentación de objetos IP y sus campos de reputación: https://docs.virustotal.com/reference/ip-object

### Material de apoyo
- Enunciado: Trabajo práctico: Gestión de un incidente de ciberseguridad.

---

## Anexo de evidencias pendientes de incorporar antes de entregar

El contenido técnico y los comandos quedan documentados, pero las siguientes capturas deben obtenerse en el equipo o laboratorio donde se realizaron las pruebas. No se deben sustituir por resultados inventados ni por capturas de ejemplo:

| Evidencia | Acción | Nombre recomendado |
|---|---|---|
| Consulta OSINT | Abrir la ficha AbuseIPDB del indicador público y capturar fecha y resultado | `capturas/osint-abuseipdb-185-220-101-56.png` |
| Tipo de archivo | Ejecutar `file adjunto-simulado.bin` en Kali/Linux | `capturas/file-muestra.png` |
| Cadenas imprimibles | Ejecutar `strings -n 8 adjunto-simulado.bin` | `capturas/strings-muestra.png` |
| Identificación de procesos | Ejecutar `Get-Process -Id 4524,17484,22252` en el equipo original | `capturas/procesos-pid.png` |

Antes de subir, comprueba que todas las imágenes enlazadas desde el README existen en `capturas/` y se ven correctamente en la vista previa de GitHub. Las direcciones IP de documentación del escenario ficticio no deben consultarse como si fueran indicadores públicos reales.

---

## Anexo A. Scripts de apoyo en Python

Para repetir de forma automática lo que en los apartados 3.1, 3.3 y 3.4 se hace a mano, se han creado cuatro scripts en Python 3 que están en la carpeta `scripts/`. Usan solo la librería estándar (no hay que instalar nada), son de solo lectura y trabajan sobre las muestras simuladas de la carpeta `muestras/`: no ejecutan adjuntos ni visitan enlaces. Se ejecutan desde la raíz del repositorio con `python` (o `py` en Windows).

| Script | Apartado | Qué hace |
|---|---|---|
| `scripts/analizar_correo.py` | 3.3 | Analiza un `.eml`: suplantación, SPF/DKIM/DMARC, enlaces y adjuntos; puntúa el riesgo y extrae los IoC |
| `scripts/detectar_beaconing.py` | 3.4 | Busca conexiones periódicas (beaconing) y envíos anómalos de datos en un log de firewall |
| `scripts/hash_integridad.py` | 3.1 y 3.3/3.6 | Verifica los SHA-256 de las evidencias frente a una lista de hashes (cadena de custodia) |
| `scripts/generar_log_simulado.py` | 3.4 | Genera `muestras/firewall-simulado.csv`, el log simulado que analiza el script anterior |

### A.1 Análisis del correo
```powershell
python scripts/analizar_correo.py muestras/correo-phishing-simulado.eml
```
```text
Archivo : muestras/correo-phishing-simulado.eml
Asunto  : URGENTE: Revision de su nomina de noviembre - accion requerida hoy
From    : Recursos Humanos <rrhh@empresa-demo.es>
Return-P: <rrhh@empresa-demo-rrhh.com>
Reply-To: nominas.rrhh.soporte@mailbox-example.org
SPF/DKIM/DMARC: fail / none / fail

HALLAZGOS
  [+2] From (empresa-demo.es) y Return-Path (empresa-demo-rrhh.com) no coinciden: suplantacion
  [+2] Reply-To apunta a otro dominio (mailbox-example.org)
  [+2] SPF = fail
  [+1] DKIM = none
  [+2] DMARC = fail
  [+1] Enlace sin HTTPS
  [+1] Enlace a un dominio distinto del remitente
  [+2] Adjunto con extension de riesgo (comprimido o ejecutable)
  [+1] Lenguaje de urgencia o amenaza

PUNTUACION: 14  ->  MUY PROBABLE PHISHING

INDICADORES DE COMPROMISO (IoC)
  IP       203.0.113.45
  IP       198.51.100.77
  URL      http://rrhh-portal-empresa-demo.example.com/login
  Dominio  empresa-demo-rrhh.com
  Dominio  mailbox-example.org
  Adjunto  Nomina_Noviembre_2026.zip (70 bytes)  SHA-256: 0d7a01b697a3a5104f982d2bc6db45b964047c5a06d0dc39abd1362f3f762d5c
```
El script lee las cabeceras y el cuerpo del correo y suma puntos por cada indicio de phishing: suplantación del remitente (`From` distinto de `Return-Path`, +2), `Reply-To` a otro dominio (+2), SPF fallido (+2), DKIM ausente (+1), DMARC fallido (+2), enlace sin HTTPS (+1), enlace a un dominio distinto del remitente (+1), adjunto con extensión de riesgo (+2) y lenguaje de urgencia (+1). Con 8 puntos o más lo califica como «muy probable phishing» y de 4 a 7 como «sospechoso». El correo simulado obtiene 14 de 14 puntos. Además extrae los indicadores de compromiso (IP, URL y dominios) y calcula el SHA-256 del contenido del adjunto sin abrirlo ni ejecutarlo. Los resultados coinciden con los hallazgos del análisis manual del apartado 3.3.

### A.2 Detección de beaconing y exfiltración
```powershell
python scripts/detectar_beaconing.py muestras/firewall-simulado.csv
```
```text
Conexiones analizadas: 83
Pares origen->destino: 24

[BEACONING] 10.10.20.37 -> 203.0.113.45:443
   conexiones: 43  | intervalo medio: 60.2 s  | variacion: 0.017
   primera: 2026-11-16 09:20:02  ultima: 2026-11-16 10:02:11
   bytes enviados: mediana 812, maximo 4380112
   [POSIBLE EXFILTRACION] 2026-11-16 10:02:11: 4380112 bytes (4.2 MiB)
```
El script agrupa las conexiones por origen, destino y puerto y, en los grupos de 5 o más conexiones, calcula el intervalo medio entre ellas y su coeficiente de variación. Si el intervalo está entre 5 y 900 segundos y la variación es menor de 0,15, lo marca como beaconing. Además señala como posible exfiltración cualquier envío de más de 1 MB y de más de 20 veces la mediana de ese grupo. En el log simulado detecta 43 conexiones de `10.10.20.37` a `203.0.113.45:443` con un intervalo medio de 60,2 s y una variación de 0,017 (casi perfectamente regular), y un envío de 4 380 112 bytes (4,2 MiB) a las 10:02:11 frente a una mediana de 812 bytes. Es exactamente el patrón descrito en el apartado 3.4, mezclado con 40 conexiones de tráfico normal que el script descarta correctamente.

El log lo genera `generar_log_simulado.py` a partir de los datos del caso (IP reservadas para documentación, RFC 5737), con una semilla fija para que sea reproducible: `python scripts/generar_log_simulado.py`.

### A.3 Verificación de integridad de las evidencias
```powershell
python scripts/hash_integridad.py muestras/hashes-muestras.txt muestras
```
```text
OK (integro)                        adjunto-simulado.bin
OK (integro)                        correo-phishing-simulado.eml

Resultado: todas las evidencias son integras
```
El script lee una lista de hashes en formato `sha256sum`, calcula el SHA-256 de cada archivo y comprueba si coincide. Se usa en cada traspaso de la cadena de custodia (apartado 3.1): si una evidencia se ha modificado, indica «MODIFICADO (el hash no coincide)» y termina con código de salida 1. Por ejemplo, al añadir un solo carácter a `adjunto-simulado.bin`, el resultado deja de ser «OK». Con `--generar` produce la línea de hash de cualquier archivo: `python scripts/hash_integridad.py --generar muestras/adjunto-simulado.bin`.

Estos scripts son didácticos: en un entorno real, estas comprobaciones las harían un SIEM o un EDR (apartado 2.3).

## Anexo B. Script de auditoría del puesto Windows (PowerShell)
Script de solo lectura utilizado en los apartados 2.3 y 2.4 (archivo `scripts/auditoria-puesto.ps1`). Se ejecuta como administrador, en un equipo propio o autorizado.

```powershell
<#
.SYNOPSIS
  Auditoría rápida de un puesto Windows (solo lectura).
.NOTES
  Ejecutar en un equipo propio o autorizado, con PowerShell como administrador.
  Caso: INC-2026-001 (phishing con malware).
#>

function Show-Section($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }

Show-Section '1. Información del equipo'
Get-ComputerInfo | Select-Object CsName, CsDomain, OsName, OsVersion, BiosVersion

Show-Section '2. Cuentas locales'
Get-LocalUser | Select-Object Name, Enabled, LastLogon

Show-Section '3. Administradores locales'
# El SID funciona en cualquier idioma de Windows
Get-LocalGroupMember -SID S-1-5-32-544

Show-Section '4. Servicios en ejecución'
Get-Service | Where-Object Status -eq 'Running' | Select-Object Name, DisplayName

Show-Section '5. Firewall de Windows'
Get-NetFirewallProfile | Select-Object Name, Enabled

Show-Section '6. Microsoft Defender'
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AntivirusSignatureLastUpdated, QuickScanEndTime

Show-Section '7. Parches instalados'
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, InstalledOn

Show-Section '8. Software instalado'
Get-Package | Select-Object Name, Version | Sort-Object Name

# --- Complementos para el caso de phishing ---
Show-Section 'Detecciones recientes de Defender'
Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatID, Resources

Show-Section 'Inicios de sesión fallidos (4625)'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 50 -ErrorAction SilentlyContinue

Show-Section 'Accesos a recursos compartidos (5140, 5145)'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5140,5145} -MaxEvents 100 -ErrorAction SilentlyContinue

Show-Section 'Conexiones activas y proceso asociado'
Get-NetTCPConnection -State Established |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess,
    @{n='Proceso';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path}}

Show-Section 'Caché DNS'
Get-DnsClientCache | Select-Object Entry, Data

Show-Section 'Tareas programadas (persistencia)'
Get-ScheduledTask | Where-Object State -ne 'Disabled' | Select-Object TaskName, TaskPath, State
```
