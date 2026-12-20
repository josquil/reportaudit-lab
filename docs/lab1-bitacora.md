# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Jose Luis Quiles Lorente
- **Repositorio:** https://github.com/josquil/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04.5 LTS (noble), Python 3.12.3

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte B — Auditoría manual (antes de usar ninguna herramienta)

| # | Función / archivo (línea) | Sospecha | Source | Sink | Categoría | Impacto en el negocio |
|---|---|---|---|---|---|---|
| 1 | `buscar_reportes_cliente` (`reporte_auditoria.py`, L__) | Inyección SQL: la consulta se construye concatenando texto | `request.args.get("cliente")` en `reportes()` de `servicio.py` | `cursor.execute(query)` | SAST | Se podrían leer datos de otros clientes de la base de datos |
| 2 | `convertir_a_pdf` (`reporte_auditoria.py`, L__) | Inyección de comandos: el nombre llega a la shell | `request.args.get("archivo")` en `convertir()` de `servicio.py` | `os.system(comando)` | SAST | Se podrían ejecutar órdenes en el servidor |
| 3 | `cargar_configuracion` (`reporte_auditoria.py`, L__) | YAML inseguro: `Loader=yaml.Loader` puede construir objetos de Python | Contenido de `config.yaml` | `yaml.load(f, Loader=yaml.Loader)` | SAST | Un `config.yaml` alterado podría ejecutar código al arrancar el servicio |
| 4 | `hash_password_legacy` (`reporte_auditoria.py`, L__) | Hash débil: MD5 y sin sal | Parámetro `password` | `hashlib.md5(...)` | SAST | Si se filtra la base de datos, las contraseñas de clientes se descifran con rapidez |
| 5 | Constantes del principio y `notificar_cliente` (`reporte_auditoria.py`, L__) | Credenciales escritas en el código; además se imprime parte de la clave en el log | Código fuente del repositorio | `NOTIFICATION_API_KEY`, `SMTP_PASSWORD` y el `print` | Secreto expuesto | Quien vea el repositorio público obtiene la clave de la API y la contraseña SMTP |

**Síntoma observado:** `GET /reportes?cliente=o'brien_ltd` devuelve Internal Server Error y en la terminal del servicio aparece `sqlite3.OperationalError` (error de sintaxis por el apóstrofo). Esto confirma la inyección SQL del punto 1.


---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (B) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ | ✗ | ✓ pythonsecurity:S3649 (Ln 41, Col 3) | ✓ pythonsecurity:S3649 (L42, "SQL Injection via URL query parameter in buscar_reportes_cliente()") | ✓ #4, "SQL query built from user-controlled sources", High, L42 | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ | ✗ | ✓ pythonsecurity:S2076 (Ln 55, Col 7) | ✓ pythonsecurity:S2076 (L51, "Command Injection via URL query parameter in convertir_a_pdf()") | ✓ #2, "Uncontrolled command line", Critical, L51 | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ | ✗ | ✗ | ✗ | ✗ | ✓ python.lang.security.deserialization.avoid-pyyaml-load.avoid-pyyaml-load (L33) | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ |✓ python:S4790 (Ln 57, Col 20) | ✓ python:S4790 (Ln 57, Col 20) | ✓ python:S4790 (L57, "Make sure that hashing data is safe here") | ✓ #1, "Use of a broken or weak cryptographic hashing algorithm on sensitive data", High, L57 | ✓ python.lang.security.insecure-hash-algorithms-md5.insecure-hash-algorithm-md5 y python.lang.security.audit.md5-used-as-password.md5-used-as-password (L57) | n/a |
| H5 Clave de API escrita en el código | ✓ | ✗ | ✗ | ✗ | ✓ parcial: py/clear-text-logging-sensitive-data (alerta #3), L62 | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ | ✓ python:S2068 (Ln 22, Col 1) | ✓ python:S2068 (Ln 22, Col 1) y secrets:S7552 (Ln 22, Col 1)| ✓ python:S2068 y secrets:S7552 (L22, dos avisos: "Make sure this SMTP password gets revoked…" y "password detected here…") | ✗ | ✗ | ✗ |

Nota H5 Clave de API - CodeQL (F) :  CodeQL ve el log de la clave, no que esté escrita en el código.

**Conclusión de la matriz** (Parte K): ¿alguna herramienta lo detectó todo? ¿Qué
te dice eso sobre depender de una sola herramienta?
Ninguna herramienta detectó los seis hallazgos. CodeQL cubrió H1, H2 y H4, y H5 solo de forma parcial (ve el log de la clave, no que esté escrita en el código). SonarQube Cloud cubrió H1, H2, H4 y H6, pero no H3 ni H5. Semgrep fue el único que detectó H3 (`yaml.load` inseguro) y no vio H1, H2, H5 ni H6. Trivy confirmó las 13 vulnerabilidades de dependencias que ya había encontrado Grype, pero no detectó ninguna de las dos credenciales, porque no siguen el formato de ningún proveedor conocido. Un escaneo de secretos limpio no demuestra que no haya secretos. Depender de una sola herramienta habría dejado huecos, por eso se combinan en capas (defensa en profundidad).

---
## Parte F — SonarQube Cloud

| Dato | Valor |
|---|---|
| Organization Key | josquil |
| Project Key | josquil_reportaudit-lab |

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (flask, pyyaml) |
| Componentes Python en el SBOM | 9 (blinker, click, colorama, flask, itsdangerous, jinja2, markupsafe, pyyaml, werkzeug), 7 de ellos transitivos |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 acciones de GitHub de .github/workflows/cadena-suministro.yml (sonarqube-scan-action v7, checkout v6, codeql-action/init v4 y analyze v4) y 2 de tipo file |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | bomFormat y specVersion: bomFormat: CycloneDX, specVersion: 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | transitiva --(via flask) | GHSA-2g68-c3qc-8985 / CVE-2024-34069 | High | 3.0.3 | No. El servicio arranca con debug=False (app/servicio.py, L64), así que el depurador interactivo de Werkzeug no está activo. El servicio escucha solo en 127.0.0.1 | Actualizar (PR Dependabot) |
| werkzeug | 3.0.1 | Transitiva (via flask) | GHSA-q34m-jh98-gwm2 / CVE-2024-49767 | Medium | 3.0.6 | Afecta al parseo de multipart/form-data. ReportAudit lee parámetros de URL, no formularios con archivos. | Actualizar |
| jinja2 | 3.1.2 | transitiva (via flask) | GHSA-h75v-3vvj-5mfj / CVE-2024-34064 | Medium | 3.1.4 | Requiere el filtro xmlattr con claves del usuario en una plantilla. ReportAudit no renderiza plantillas. | Actualizar |
| jinja2 | 3.1.2 | transitiva (via flask) | GHSA-h5c8-rqwp-cp95 / CVE-2024-22195 | Medium | 3.1.3 | Mismo caso: xmlattr en plantillas. | Actualizar |
| werkzeug | 3.0.1 | transitiva (via flask) | GHSA-f9vj-2wh5-fj8j / CVE-2024-49766 | Medium | 3.0.6 | Solo Windows con Python menor que 3.11. ReportAudit corre en Ubuntu con Python 3.12. | Actualizar |
| werkzeug | 3.0.1 | transitiva (via flask) | GHSA-29vq-49wr-vm6x / CVE-2026-27199 | Medium | 3.1.6 | Nombres de dispositivo de Windows vía send_from_directory. Solo Windows. | Actualizar |
| werkzeug | 3.0.1 | transitiva (via flask) | GHSA-hgf8-39gv-g3f2 / CVE-2025-66221 | Medium | 3.1.4 | Mismo problema de nombres de dispositivo de Windows. | Actualizar |
| jinja2 | 3.1.2 | transitiva (via flask) | GHSA-q2x7-8rv6-6q7h / CVE-2024-56326 | Medium | 3.1.5 | El atacante debe controlar el contenido de una plantilla. ReportAudit responde con jsonify, sin plantillas (ejemplo de la guía). | Actualizar |
| werkzeug | 3.0.1 | transitiva (via flask) | GHSA-87hc-h4r5-73f7 / CVE-2026-21860 | Medium | 3.1.5 | Nombres de dispositivo de Windows con extensiones. Solo Windows. | Actualizar |
| jinja2 | 3.1.2 | transitiva (via flask) | GHSA-cpwx-vrp4-4pq7 / CVE-2025-27516 | Medium | 3.1.6 | Requiere controlar el contenido de una plantilla. | Actualizar |
| werkzeug | 3.0.1 | transitiva (via flask) | GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | Dispositivos de Windows con marcador ADS en NTFS. Solo Windows y NTFS. | Actualizar |
| jinja2 | 3.1.2 | transitiva (via flask) | GHSA-gmj6-6f8f-6699 / CVE-2024-56201 | Medium | 3.1.5 | El atacante debe controlar contenido y nombre de una plantilla. | Actualizar |
| flask | 3.0.0 | directa (-r requirements.in) | GHSA-68rp-wp8r-4726 / CVE-2026-27205 | Low | 3.1.3 | No. ReportAudit no usa session (sin coincidencias en app/), y la vulnerabilidad exige acceso a la sesión detrás de un proxy de caché.| Actualizar |

**Comparación con Dependabot** (Parte H): ¿las alertas coinciden con Grype? Explica
cualquier diferencia.
Sí, coinciden. Dependabot abrió 13 alertas (Werkzeug 7, Jinja2 5, Flask 1), las mismas 13 vulnerabilidades que Grype encontró sobre el SBOM: 1 alta, 11 medias y 1 baja. Dependabot marca Flask como directa y Werkzeug y Jinja2 como transitivas, igual que el `# via` de `requirements.txt`. La única diferencia es de vocabulario: Dependabot usa "moderate" donde Grype usa "Medium". Grype añade además EPSS para priorizar.

**Documento VEX:** [docs/evidencias/reportaudit.openvex.json](../docs/evidencias/reportaudit.openvex.json). Declara `not_affected` para werkzeug 3.0.1 (GHSA-2g68-c3qc-8985 / CVE-2024-34069): el depurador de Werkzeug no se ejecuta porque `app/servicio.py` arranca con `debug=False` y escucha solo en 127.0.0.1.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 | 0 |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 | 0 |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 | 0 |
| Alertas abiertas de Dependabot | 13 | 0 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. ¿Qué vive en Windows, en Ubuntu WSL2 y en GitHub? ¿Por qué se trabaja en Ubuntu? 
   En Windows: VS Code, el navegador: github, la descarga del zip y el documento de capturas.
   En Ubuntu: la carpeta reportaudit-lab, python con su venv, Git, Semgrep, Syft, Grype, Trivy y la base de datos. Se ejecutan todos los comandos aquí.
   GitHub: repositorio público, los pull request, pipeline de actions, protección de main, Dependabot y resultados de CodeQl.
   SonarQube Cloud: organización, proyecto, token y panel de resultados.
   Todos los servidores y herramientas de seguridad de GitHub Actions son  Linux, consiguiendo que el comportamiento sea igual que el pipeline. Grype y Trivy no tienen versión para Windows sobre ARM.
2. Diferencia entre dependencia directa y transitiva, con un ejemplo de tu SBOM y de requirements.txt
   Dependencias directas son las que eligió el equipo: Flask y PyYAML líneas de requirements.in
   Dependencias transitivas llegan sin pedirlas como Werkzeug y Jinja2, que vienen dentro de Flask.
   El SBOM de antes tiene 9 componentes Python frente a 2 directas, por lo que 7 son transitivas; el de después tiene 8.
   En requirements.txt se estipula que cada uno trajo su paquete por ejemplo: werkzeug 3.0.1 aparece como # via flask y flask 3.0.0 aparece # via -r requirements.in que son las versiones antiguas, actualmente está en 3.1.9.
3. ¿Qué son un source y un sink? Señala un ejemplo real que atraviese servicio.py y reporte_auditoria.py.
   El source es por donde entra un dato que no es de confianza, como un parámetro de la URL. El sink es el punto peligroso al que llega, como una consulta SQL o una llamada al sistema operativo. Por ejemplo, request.args.get("cliente") en reportes() (servicio.py) es el source, y llega sin filtrar a cursor.execute(query) en buscar_reportes_cliente (reporte_auditoria.py), que es el sink
4. ¿Por qué o'brien_ltd hacía fallar la consulta original, y por qué eso demuestra una inyección SQL?
   Porque pegaba el nombre dentro del texto SQL, el apóstrofo cerraba antes de tiempo la cadena, y el resto se leía como orden SQL, lo que provocaba sqlite3.OperationalError. Si un apóstrofo legítimo cambia el significado de la consulta, un texto malicioso también puede hacerlo. La solución es separar dato y orden con una consulta parametrizada.
5. ¿Qué aporta el hook de Semgrep que no aportan SonarQube Cloud y CodeQL? ¿Por qué el hook solo no basta?
   El hook actúa antes del commit y lo bloquea. Así el código inseguro ni siquiera llega a existir en el historial. SonarQube Cloud y CodeQL actúan después, en el PR. No basta porque vive solo en tu copia local y se puede saltar con --no-verify. Además, la matriz muestra que Semgrep no vio H1, H2, H5 ni H6.
6. ¿Es un error que las herramientas no detecten lo mismo? Justifica con la matriz.
   No es un error ya que cada motor razona de forma distinta. SonarQube Cloud y CodeQL siguen el flujo de datos de extremo a extremo y cazaron H1 y H2. Semgrep, con reglas de patrón, fue el único que detectó H3 (yaml.load). CodeQL solo vio H5 de forma parcial, y Trivy no vio ninguna credencial porque no tienen formato de proveedor. Ninguna herramienta cubrió los seis hallazgos, por eso se combinan.
7. ¿Por qué tu PR de código no cerró las alertas de Dependabot, ni el PR de Dependabot cerró las de CodeQL?
   Son categorías distintas: los Pull Request corrigen código propio (SAST y secretos) y no cambia versiones, así que las alertas de dependencias (SCA) siguen abiertas. El pull request de Dependabot solo cambia versiones en requirements.txt, así que cierra las alertas de dependencias (SCA) pero no las de CodeQL. Estas viven en el código y se cierran solas cuando el análisis de main deja de encontrar el problema.
8. ¿Qué diferencia hay entre borrar un secreto del código y corregir de verdad el problema?
   Borrar la línea no basta, porque la credencial sigue visible en el historial de Git, en clones y en forks. La corrección real es rotar la credencial en el proveedor y sacarla del repositorio hacia variables de entorno.
9. ¿Qué problema resuelve un VEX que ignorar la alerta no resuelve? Explica el que redactaste.
   Ignorar una alerta la silencia sin dejar constancia, y es la vía más común por la que se cuela un riesgo real. El VEX convierte la decisión en un documento revisable: qué, quién, cuándo y con qué argumento. Declaré not_affected para werkzeug 3.0.1 (CVE-2024-34069 / GHSA-2g68-c3qc-8985) porque app/servicio.py arranca con debug=False y escucha solo en 127.0.0.1, así que el depurador no se ejecuta.
10. ¿Qué comprueba el instalador antes de ejecutar un binario, y qué no puede garantizar, a la luz del caso Trivy de 2026?
    Comprueba que la huella SHA-256 de lo descargado coincide con la publicada, y descarga solo versiones fijadas. No puede garantizar nada si el atacante compromete la propia publicación oficial, como pasó con Trivy en 2026: la huella publicada sería la del archivo malicioso. Por eso se fijan versiones revisadas, y los equipos más exigentes verifican también la firma criptográfica.
11. ¿Por qué gitleaks dir app no encuentra nada y gitleaks git . sí?¿Qué medida de la Parte M cierra el riesgo, y por qué borrar la línea no basta?
dir app analiza los archivos tal como están, y las credenciales ya estaban fuera tras la Parte M. git . recorre todos los commits, y el de importación (ec266eb) todavía las contiene en app/reporte_auditoria.py. Cierra el riesgo la rotación de las credenciales en su proveedor. Borrar la línea no basta, porque siguen en el historial, en clones y en forks.
12. Exigir pip-audit desde la Parte G habría bloqueado todos los PR, porque las dependencias eran vulnerables hasta la Parte M. Un ratchet primero lleva el sistema al nivel deseado y luego prohíbe retroceder. En mi repositorio, en G.6 exigí los dos checks SAST y en P.4 añadí SCA - pip-audit y Secretos - Gitleaks, con las dependencias ya limpias.
13.  Dependabot avisa y propone un PR de corrección, pero no impide fusionar. SCA - pip-audit es un check del PR: si el PR introduce una vulnerabilidad conocida se pone en rojo y, al ser obligatorio, bloquea la fusión. Lo demuestra tu PR #25, donde werkzeug 3.0.1 lo puso en rojo.
14. Un Issue es público, así que expondría la vulnerabilidad antes de que exista el parche. SECURITY.md dice dónde informar (el canal privado), qué plazos esperar (3 y 10 días hábiles, y 90 días de divulgación) y hasta cuándo hay soporte. Además da garantías al investigador (safe harbour), y GitHub la muestra en Security Policy.
15.  Demuestra que el archivo lo produjo tu workflow publicar-version.yml, desde tu repositorio y la etiqueta v1.0.0, y que nadie lo modificó después. No demuestra que el código sea seguro: eso lo garantizan los checks y el SBOM. SHA256SUMS no basta porque un atacante que cambie el archivo también puede cambiar las huellas. La firma Sigstore, en cambio, no se puede falsificar.
16. No, no es un problema de seguridad: el repositorio tiene menos de 90 días y Maintained mide actividad reciente. Enseña que Scorecard mide prácticas, no seguridad real, y que cada nota se lee con su motivo y su contexto.
17. Es personal: compara tu respuesta B5 de la Práctica 2 con el expediente. Lo que sigue sin existir, según la guía, es la evaluación de riesgos documentada, la documentación técnica del Anexo VII, la declaración UE de conformidad y el marcado CE.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 |
| #4 | Enable Dependabot alerts and security updates | PR #17, cierre manual |
| #5 | Remediate the findings of the security audit | PR #21 |
| #6 | Upgrade the vulnerable dependencies | PR#20 (Dependabot), cierre manual  |
| #7 | Publish the audit log and the before/after evidence | PR#22 |
| #8 | Detect ReportAudit credentials in the whole Git history | PR#23 |
| #9 | Make SCA and secret scanning required checks on main | PR#24, cierre manual; PR de prueba #25 cerrado sin fusionar |
| #10 | Publish a security policy and a private vulnerability reporting channel | PR #26, cierre manual; simulacro de divulgación con borrador GHSA-9w38-xh2v-c425 |
| #11 | Release v1.0.0 with an SBOM and signed provenance |PR #27, cierre manual; Release v1.0.0 verificada con sha256sum y gh attestation verify|
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | PR #28 |
| #13 | Build the CRA evidence index | PR #29 |

## Bloque final — Publicar y demostrar (Partes O–T) 
### O. Secretos en el historial (Gitleaks) 
| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen | 
|---|---|---|---| 
| Código actual, reglas por defecto | `gitleaks dir app` | 0 | - | 
| Historial, reglas por defecto | `gitleaks git .` |1 (generic-api-key, línea 21) | ec266eb | 
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 2 (reportaudit-hardcoded-credential, líneas 21 y 22) | ec266eb | 
| Historial, tras .gitleaksignore | `gitleaks git . -c .gitleaks.toml` | 0 (no leaks found) | - | 
¿Por qué el código actual está limpio y el historial no? ¿Qué medida de la Parte M cierra el riesgo  y cuál no lo cierra?
El código actual está limpio porque la Parte M sacó las credenciales a variables de entorno, pero el historial conserva el commit de importación con ellas. La medida que cierra el riesgo es rotar las credenciales en su proveedor. Sacarlas del código evita que se repita, pero no lo cierra, porque los commits antiguos siguen en GitHub, en clones y en forks.

### P. Puertas obligatorias en main 
| Check | ¿Exigido en main? | Resultado en el PR de prueba (test/puerta-sca) |
|---|---|---|
| SAST - SonarQube Cloud | Sí | Verde |
| SAST - CodeQL | Sí | Verde |
| SCA - pip-audit | Sí | Rojo: werkzeug 3.0.1 |
| Secretos - Gitleaks | Sí | Verde | 

### Q. Divulgación coordinada (simulacro) 
- Informe recibido de (usuario de GitHub): prin22
- Identificador del borrador de aviso (GHSA-…): GHSA-9w38-xh2v-c425#advisory-comment-461050 
- Severidad y vector CVSS: 
- CWE: CWE-89
- Versiones afectadas / versión corregida: < 1.0.0 / 1.0.0

### R. Versión 1.0.0 verificable

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | `reportaudit-1.0.0.tar.gz: OK` y `reportaudit-sbom.cdx.json: OK` |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo josquil/reportaudit-lab` | `Verification succeeded!` con 1 atestación. Workflow `.github/workflows/publicar-version.yml@refs/tags/v1.0.0` y predicado `https://slsa.dev/provenance/v1` |
| SBOM atestado | `gh attestation verify reportaudit-1.0.0.tar.gz --repo josquil/reportaudit-lab --predicate-type https://cyclonedx.org/bom` | `Verification succeeded!` con 1 atestación. Mismo workflow y etiqueta `v1.0.0` |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo josquil/reportaudit-lab` | Falla: `HTTP 404: Not Found` al buscar atestaciones para el digest `sha256:43dd1510…fc71`, porque no existe ninguna atestación para ese archivo |

### S. Madurez (OpenSSF Scorecard) 
| Check | Puntuación (0–10) | Qué la explica | 
|---|---|---| 
| Puntuación global | 7.1 | | 
| Maintained | 0 | El repositorio se creó hace poco | 
| Contributors | 0 | No tiene ninguna contrinución | 
| CII-Best-Practices| 0 | No hay ninguna buena práctica según OpenSSF | 
| License | 0 | No hay ninguna licencia | 
| Fuzzing | 0 | No hay pruebas de fuzzing (pruebas automatizadas con entradas aleatorias o inesperadas). | 

### T. Expediente de evidencias

Ver `docs/cra/expediente-evidencias.md`.

Comparación con mi respuesta B5 de la Práctica 2:
- Evidencia que imaginé y ahora existe de verdad: la protección de `main` (Pull Request, una aprobación y cuatro checks obligatorios), el SBOM CycloneDX atestado en la Release v1.0.0, la política `SECURITY.md` con canal privado de vulnerabilidades y el borrador de aviso del simulacro.
- Evidencia que sigue sin existir: la evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.
