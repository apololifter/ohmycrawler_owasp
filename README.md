# 🕷️ OhMyCrawler OWASP

<p align="center">
  <img src="https://img.shields.io/badge/bash-5.0%2B-green?style=for-the-badge&logo=gnubash" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Kali%20%7C%20Docker-blue?style=for-the-badge" />
  <img src="https://img.shields.io/badge/license-MIT-orange?style=for-the-badge" />
  <img src="https://img.shields.io/badge/pentest-automation-red?style=for-the-badge" />
</p>

Script de automatizacion de pentesting enfocado en reconocimiento, descubrimiento de URLs, analisis de JS, fuzzing y escaneo de vulnerabilidades. Disenado con **rate limiting**, **paralelismo logico** y soporte completo de **autenticacion** (cookies y headers) para escanear aplicaciones protegidas por sesion.

---

## ✨ Caracteristicas

- 🔍 **Reconocimiento** de subdominios con `subfinder`
- 🌐 **Crawling autenticado** con `katana` y `gospider`
- 📦 **Extraccion de URLs** historicas con `waymore` y `gau`
- ✅ **Validacion de URLs vivas** con `httpx`
- 🔗 **Analisis de endpoints en JS** con `GoLinkFinder`
- 💣 **Fuzzing de directorios** con `ffuf`
- 🧬 **Descubrimiento de parametros** con `paramspider`, `ParamPamPam` y `arjun`
- ☢️ **Escaneo de vulnerabilidades** con `nuclei`
- 🔐 **Soporte de autenticacion** generica: cookies de sesion, Bearer tokens, headers custom
- 📊 **Logs detallados** por herramienta y reporte final estructurado
- ⚡ **Paralelismo** en todas las fases con control de rate limiting

---

## 📋 Requisitos

- Linux / Kali / Docker (recomendado: `kalilinux/kali-rolling`)
- `bash` 5.0+
- `go` 1.21+ (`apt install golang-go` o instalacion oficial)
- `python3` + `pip3` / `pipx`
- `git`

> El script instala automaticamente las herramientas faltantes al primer uso.

---

## 🚀 Instalacion

```bash
git clone https://github.com/apololifter/ohmycrawler_owasp.git
cd ohmycrawler_owasp
chmod +x ohmycrawler.sh
```

En Docker (recomendado para entorno limpio):

```bash
docker run -it --rm \
  -v "$(pwd):/tools" \
  kalilinux/kali-rolling /bin/bash

# Dentro del contenedor:
apt update && apt install -y golang-go python3-pip git
cd /tools
bash ohmycrawler.sh ejemplo.com
```

---

## 🧑‍💻 Uso

```
./ohmycrawler.sh <dominio> [opciones]
```

### Opciones

| Flag | Descripcion | Ejemplo |
|------|-------------|---------|
| `-C "..."` | Cookie string de sesion completo | `-C "session=abc; token=xyz"` |
| `-H "..."` | Header HTTP extra (repetible) | `-H "Authorization: Bearer eyJ..."` |
| `-t N` | Hilos concurrentes (default: 10) | `-t 5` |
| `-r N` | Rate limit req/s (default: 20) | `-r 10` |
| `-T N` | Timeout en segundos (default: 10) | `-T 15` |

---

## 📌 Ejemplos

### Sin autenticacion (recon anonimo)
```bash
./ohmycrawler.sh ejemplo.com
```

### Con cookies de sesion (Laravel, PHP sessions, etc.)
```bash
./ohmycrawler.sh ejemplo.com \
  -C "XSRF-TOKEN=eyJ...; laravel_session=eyJ..."
```

### Con Bearer Token (Azure AD, OAuth2, JWT)
```bash
./ohmycrawler.sh ejemplo.com \
  -H "Authorization: Bearer eyJ0eXAiOiJKV1Qi..."
```

### Combinando cookies + headers custom
```bash
./ohmycrawler.sh ejemplo.com \
  -C "session=abc123" \
  -H "Authorization: Bearer eyJ..." \
  -H "X-Tenant-ID: mi-empresa" \
  -t 5 -r 10
```

---

## 📂 Estructura de Resultados

```
ejemplo.com_20260826_120000/
├── auth_config.txt          ← Configuracion de auth usada (si aplica)
├── ejecucion_master.log     ← Log completo de la ejecucion
├── 1_recon/
│   └── subdomains.txt       ← Subdominios encontrados (subfinder)
├── 2_urls/
│   ├── all_unique_urls.txt  ← Todas las URLs unicas recolectadas
│   ├── alive_urls.txt       ← URLs que responden (httpx)
│   ├── httpx_details.txt    ← Detalles: status, titulo, tecnologia
│   ├── katana_raw.txt
│   ├── gospider_raw/
│   ├── waymore_raw.txt
│   └── gau_raw.txt
├── 3_js_analysis/
│   ├── js_endpoints.txt         ← Archivos JS encontrados
│   ├── golinkfinder_results.txt ← Endpoints extraidos de JS
│   └── js_secrets.log
├── 4_fuzzing/
│   ├── ffuf_results.json            ← Fuzzing de directorios
│   ├── paramspider_fuzz_templates.txt
│   └── parampampam_wordlist.txt     ← Wordlist custom de parametros
├── 5_vulns/
│   ├── nuclei_results.txt      ← Vulnerabilidades encontradas
│   ├── arjun_results.txt       ← Parametros ocultos descubiertos
│   └── arjun_custom_results.txt
└── logs/
    ├── subfinder.log
    ├── katana.log
    ├── httpx.log
    ├── nuclei.log
    ├── arjun_realtime.log      ← tail -f para monitoreo en vivo
    └── ...
```

---

## 🔐 Soporte de Autenticacion

El script propaga las credenciales a cada herramienta usando su sintaxis nativa:

| Herramienta | Cookie (`-C`) | Headers extra (`-H`) | Soporte |
|-------------|--------------|----------------------|---------|
| `katana` | `-H "Cookie: ..."` | `-H "..."` | ✅ Completo |
| `httpx` | `-H "Cookie: ..."` | `-H "..."` | ✅ Completo |
| `ffuf` | `-H "Cookie: ..."` | `-H "..."` | ✅ Completo |
| `nuclei` | `-H "Cookie: ..."` | `-H "..."` | ✅ Completo |
| `gospider` | `--cookie "..."` | `-H "..."` | ✅ Completo |
| `waymore` | `-c "..."` | `-H "..."` | ✅ Completo |
| `arjun` | `--headers "Cookie: ..."` | `--headers` | ✅ Completo |
| `gau` | `--cookie "..."` | *(no soportado)* | ⚠️ Parcial |
| `GoLinkFinder` | `-c "..."` | *(no soportado)* | ⚠️ Parcial |
| `subfinder` | *(APIs externas)* | *(APIs externas)* | N/A |
| `paramspider` | *(pasivo)* | *(pasivo)* | N/A |

> ⚠️ **Nota sobre tokens JWT/Bearer**: Los tokens de Azure AD / OAuth2 expiran en ~1 hora. Si el scan es largo, renueva el token antes de ejecutar.

---

## 🛠️ Fases de Ejecucion

```
Fase 1 (Paralelo)    →  subfinder + waymore + katana + gospider + gau
Fase 2 (Secuencial)  →  anew (dedup) → httpx (validacion)
Fase 3 (Paralelo)    →  GoLinkFinder + ffuf + nuclei + paramspider + ParamPamPam
Fase 4 (Background)  →  arjun (corre desatendido, no bloquea la terminal)
```

---

## ⚙️ Herramientas Integradas

| Herramienta | Proposito | Instalacion auto |
|------------|-----------|-----------------|
| [subfinder](https://github.com/projectdiscovery/subfinder) | Enumeracion de subdominios | `go install` |
| [katana](https://github.com/projectdiscovery/katana) | Web crawler avanzado | `go install` |
| [gospider](https://github.com/jaeles-project/gospider) | Web spider | `apt` / `go install` |
| [waymore](https://github.com/xnl-h4ck3r/waymore) | URLs historicas | `pipx` |
| [gau](https://github.com/lc/gau) | URLs de APIs publicas | `go install` |
| [httpx](https://github.com/projectdiscovery/httpx) | Validacion HTTP masiva | `go install` |
| [anew](https://github.com/tomnomnom/anew) | Deduplicacion de listas | `go install` |
| [ffuf](https://github.com/ffuf/ffuf) | Fuzzing web | `go install` |
| [nuclei](https://github.com/projectdiscovery/nuclei) | Escaneo de vulns por templates | `go install` |
| [GoLinkFinder](https://github.com/0xsha/GoLinkFinder) | Endpoints en JS | `go install` |
| [paramspider](https://github.com/devanshbatham/paramspider) | Parametros desde Wayback | `pip` |
| [ParamPamPam](https://github.com/Bo0oM/ParamPamPam) | Wordlist de parametros desde HTML/JS | `pip` |
| [arjun](https://github.com/s0md3v/Arjun) | Descubrimiento de parametros HTTP | `pipx` |

---

## ⚠️ Aviso Legal

Este script esta pensado exclusivamente para **pruebas de penetracion autorizadas** sobre sistemas de los cuales tienes permiso explicito. El uso sobre sistemas sin autorizacion es ilegal. Los autores no se responsabilizan del uso indebido de esta herramienta.

---

## 📝 Licencia

MIT License — libre para uso personal y profesional con atribucion.
