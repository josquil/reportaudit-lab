# Expediente de evidencias — ReportAudit 1.0.0
- Repositorio: https://github.com/josquil/reportaudit-lab
- Versión: v1.0.0
- Fecha: 2026-12-20
- Responsable: Jose Luis Quiles Lorente
> Índice de evidencias frente a la Cyber Resilience Act (Reglamento (UE) 2024/2847).
> No es una declaración de conformidad: dice qué está demostrado y cómo comprobarlo.
| # | Requisito | Referencia | Evidencia en ReportAudit | Enlace | Cómo lo verifica un tercero |
|---|---|---|---|---|---|
| 1 | Sin vulnerabilidades explotables conocidas al publicar | Anexo I, Parte I, 2.a | Checks SAST y SCA
en verde en el commit de v1.0.0; Grype y Trivy «después»; VEX | Ejecución verde de Actions sobre el commit de v1.0.0 | Abrir el run; grype sbom:docs/evidencias/sbom-despues.cyclonedx.json sin hallazgos |
| 2 | Configuración segura por defecto | Anexo I, Parte I, 2.b | PR de auditoría (yaml.safe_load,
secretos fuera del código); hotspots revisados | PR #21 (corrección de auditoría) | En Files changed: yaml.safe_load y os.environ.get |
| 3 | Protección frente a accesos no autorizados | Anexo I, Parte I, 2.d | Credenciales en variables de
entorno; regla propia de Gitleaks; push protection | PR #23 (regla de Gitleaks) | ./tools/gitleaks git . -c .gitleaks.toml responde no leaks found |
| 4 | Identificar y documentar los componentes (SBOM) | Anexo I, Parte II, 1 | SBOM CycloneDX atestado en
la Release v1.0.0 | Release v1.0.0 (reportaudit-sbom.cdx.json) | gh attestation verify reportaudit-1.0.0.tar.gz --repo josquil/reportaudit-lab --predicate-type https://cyclonedx.org/bom |
| 5 | Corregir las vulnerabilidades sin demora | Anexo I, Parte II, 2 | Dependabot activo; PR de
dependencias fusionado; puerta SCA obligatoria | PR #20 (Dependabot) y regla de main | Settings → Branches muestra SCA - pip-audit; Security sin alertas abiertas |
| 6 | Pruebas y revisiones periódicas | Anexo I, Parte II, 3 | Pipeline en cada PR; Scorecard semanal | Pestaña Actions y el visor de Scorecard | https://scorecard.dev/viewer/?uri=github.com/josquil/reportaudit-lab|
| 7 | Información sobre vulnerabilidades corregidas | Anexo I, Parte II, 4 | Borrador de aviso del
simulacro (en un caso real, se publicaría con la versión corregida) | Borrador GHSA-9w38-xh2v-c425 (privado: indícalo) | Visible solo para colaboradores, en Security → Advisories |
| 8 | Política de divulgación coordinada | Anexo I, Parte II, 5 | SECURITY.md y canal privado activado | [SECURITY.md](https://github.com/josquil/reportaudit-lab/blob/main/SECURITY.md), [formulario privado](https://github.com/josquil/reportaudit-lab/security/advisories/new) | Abrir SECURITY.md (canal, plazos de 3/10/90 días, safe harbour) y comprobar que el formulario Report a vulnerability se muestra |
| 9 | Dirección de contacto para vulnerabilidades | Anexo I, Parte II, 6 | SECURITY.md → Report a
vulnerability | SECURITY.md y el botón Report a vulnerability | Abrir la pestaña Security → Policy |
| 10 | Distribución segura de las actualizaciones | Anexo I, Parte II, 7 | Release firmada: SHA256SUMS y
procedencia Sigstore | Release v1.0.0 | sha256sum -c SHA256SUMS y gh attestation verify  |
| 11 | Período de soporte declarado | Art. 13.8 | SECURITY.md → Supported versions | SECURITY.md, sección Supported versions | Leer la tabla: 1.x con soporte hasta 2032-01-31 |
| 12 | Trazabilidad: cada cambio nace de un Issue y entra por un PR revisado | Buena práctica (no es un
requisito literal) | Milestone «Lab 1 - Secure supply chain» con sus Issues cerrados; PRs aprobados;
protección de main | Milestone Lab 1 - Secure supply chain | Issues → Milestones con los Issues cerrados |
## Lo que este expediente todavía no incluye
La evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE
de conformidad y el marcado CE. Los estudiaste en la Práctica 2.
