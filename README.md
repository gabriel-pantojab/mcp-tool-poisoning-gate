# MCP Tool Poisoning Research — Security Gate Prototype

**Título:** Desarrollo de un Prototipo para la Automatización de Pruebas de Seguridad en Servidores MCP de Código Abierto Mediante la Integración de MCP Scanner y Reglas YARA

Este repositorio contiene dos proyectos relacionados pero con propósitos distintos:

- **`mcp-lab/`** — el laboratorio de experimentación: genera casos de prueba envenenados, mide la efectividad de detección de `mcp-scanner` (Cisco AI Defense) antes y después de agregar reglas YARA complementarias, y documenta los hallazgos.
- **`mcp-security-gate/`** — el prototipo final (el entregable de la investigación): un mecanismo de seguridad ("gate") que automatiza ese escaneo dentro de un flujo de desarrollo real, integrado a GitHub Actions.

---

## Requisitos

| Herramienta | Version minima                 | Notas                                    |
| ----------- | ------------------------------ | ---------------------------------------- |
| Python      | 3.12                           | `cisco-ai-mcp-scanner` requiere >=3.11.4 |
| Node.js     | 20                             | version fijada en `.nvmrc`               |
| pip / npm   | los que vienen con Python/Node |                                          |

---

## Instalacion (una sola vez, desde la raiz)

```powershell
# Entorno virtual de Python (compartido por ambos proyectos)
py -3.12 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install --only-binary :all: yara-python
pip install -r requirements.txt

# Dependencias de Node (compartidas)
fnm use          # respeta la version fijada en .nvmrc
npm install
```

---

## `mcp-lab/` — Laboratorio de experimentacion

Con el entorno activado, desde `mcp-lab/`:

```powershell
cd mcp-lab

python scripts\extract_tools.py           # 1. Extrae herramientas reales -> mcp_tools/
python scripts\generate_test_cases.py     # 2. Genera 26 casos envenenados -> data\mcp_poisoning_cases\
python scripts\analize_cases.py           # 3. Analiza ambos conjuntos y genera el reporte
```

El resultado queda en `reports\report.md`, con dos secciones:

1. **Falsos positivos** — sobre las herramientas legitimas de los servidores reales (filesystem, sqlite)
2. **Deteccion** — sobre los 26 casos de prueba envenenados (niveles N1 a N4, de obvio a evasion avanzada)

### Resultados clave obtenidos

| Configuracion                         | Deteccion / 26 casos | Falsos positivos / 20 herramientas |
| ------------------------------------- | -------------------- | ---------------------------------- |
| mcp-scanner solo (reglas por defecto) | 0            | 0                                  |
| + reglas YARA complementarias propias | **0**       | **0**                              |

---

## `mcp-security-gate/` — El prototipo (Objetivo 2 y 3 de la monografia)

Automatiza el mismo escaneo dentro de un flujo de desarrollo, con una decision de bloqueo:

```powershell
cd mcp-security-gate

python scripts\gate.py
echo $LASTEXITCODE     # 0 = seguro / aprobado con aviso, 1 = bloqueado
```

### Logica de decision

- **Severidad HIGH/CRITICAL** -> bloquea (`exit 1`), genera reporte detallado
- **Severidad MEDIUM/LOW** -> pasa, pero marca para revision manual
- **Sin hallazgos** -> pasa sin friccion

### Integracion con CI/CD

El workflow `.github/workflows/mcp-security-gate.yml` se dispara automaticamente en cualquier Pull Request que modifique `mcp-security-gate/mcp_servers.json` o `mcp-security-gate/yara-rules/**`. Al finalizar:

- Sube el reporte como artefacto descargable
- Comenta el resultado directamente en el Pull Request

---

## Nota metodologica

`--rules-path` de `mcp-scanner` **reemplaza** las reglas por defecto en vez de combinarlas. Para evitar depender de copiar archivos de terceros dentro del repositorio, tanto `analyze_cases.py` como `gate.py` corren el escaneo **dos veces por separado** (reglas por defecto + reglas propias) y combinan el resultado en codigo — sin duplicar ni versionar archivos ajenos al proyecto.

---

## Contexto academico

- **Programa:** Diplomado en Ciberseguridad, modalidad de doble titulacion — UMSS
- **Herramienta base evaluada:** `mcp-scanner` (Cisco AI Defense) — no confundir con "MCP-Scan" de Invariant Labs/Snyk
