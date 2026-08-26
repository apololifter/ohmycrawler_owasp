#!/bin/bash

# ==============================================================================
# OhMyCrawler - Pentest Automation Script
# Rate Limited, Parallelized & Auth-Aware
# ==============================================================================
# Este script automatiza la fase de reconocimiento y descubrimiento de 
# vulnerabilidades cuidando los recursos del servidor (rate limiting) y 
# optimizando el tiempo de ejecucion mediante paralelismo logico.
#
# USO:
#   ./ohmycrawler.sh <dominio> [opciones]
#
# OPCIONES:
#   -C "COOKIE_NAME=val; OTRO=val"   Cookie(s) de sesion (string completo)
#   -H "Nombre: Valor"               Header HTTP extra (repetible para varios)
#   -t <num>                         Hilos concurrentes (default: 10)
#   -r <num>                         Rate limit req/s (default: 20)
#   -T <num>                         Timeout en segundos (default: 10)
#
# EJEMPLOS:
#   # Sin autenticacion
#   ./ohmycrawler.sh ejemplo.com
#
#   # Con cookies de sesion (Laravel, PHP, etc.)
#   ./ohmycrawler.sh ejemplo.com \
#     -C "XSRF-TOKEN=eyJ...; laravel_session=eyJ..."
#
#   # Con Bearer Token (Azure AD, JWT, OAuth2)
#   ./ohmycrawler.sh ejemplo.com \
#     -H "Authorization: Bearer eyJ..."
#
#   # Combinando cookies y headers extra
#   ./ohmycrawler.sh ejemplo.com \
#     -C "session=abc123" \
#     -H "Authorization: Bearer eyJ..." \
#     -H "X-Custom-Header: valor"
# ==============================================================================

export PATH=$HOME/go/bin:$HOME/.local/bin:$PATH

check_dependency() {
    TOOL=$1
    if ! command -v $TOOL &> /dev/null; then
        echo -e "\e[33m[!] $TOOL no esta instalado. Intentando instalar automaticamente...\e[0m"
        case $TOOL in
            "subfinder") go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest ;;
            "waymore") pipx install waymore || pip3 install --break-system-packages waymore || pip install --break-system-packages waymore ;;
            "katana") go install github.com/projectdiscovery/katana/cmd/katana@latest ;;
            "anew") go install -v github.com/tomnomnom/anew@latest ;;
            "httpx") go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest ;;
            "ffuf") go install github.com/ffuf/ffuf/v2@latest ;;
            "nuclei") go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest ;;
            "gospider") apt install -y gospider || go install github.com/jaeles-project/gospider@latest ;;
            "GoLinkFinder")
                go install github.com/0xsha/GoLinkFinder@latest 2>/dev/null || {
                    git clone https://github.com/0xsha/GoLinkFinder.git /tmp/GoLinkFinder && \
                    cd /tmp/GoLinkFinder && go mod init golinkfinder && go mod tidy && \
                    go build -o $HOME/go/bin/GoLinkFinder GoLinkFinder.go && \
                    cd - > /dev/null && rm -rf /tmp/GoLinkFinder
                } ;;
            "arjun") pipx install arjun || pip3 install --break-system-packages arjun || pip install --break-system-packages arjun ;;
            "gau") go install github.com/lc/gau/v2/cmd/gau@latest ;;
            "paramspider")
                git clone https://github.com/devanshbatham/paramspider /tmp/paramspider 2>/dev/null && \
                cd /tmp/paramspider && python3 -m pip install --break-system-packages . 2>/dev/null || python3 -m pip install . && \
                cd - > /dev/null && rm -rf /tmp/paramspider ;;
            "parampp.py")
                git clone https://github.com/Bo0oM/ParamPamPam.git $HOME/ParamPamPam 2>/dev/null
                cd $HOME/ParamPamPam && pip3 install --break-system-packages -r requirements.txt 2>/dev/null || python3 -m pip install -r requirements.txt
                chmod +x parampp.py
                ln -sf $HOME/ParamPamPam/parampp.py $HOME/.local/bin/parampp.py
                cd - > /dev/null ;;
            *) echo -e "\e[31m[!] No se encontro un metodo de instalacion para $TOOL.\e[0m"; exit 1 ;;
        esac
        export PATH=$HOME/go/bin:$HOME/.local/bin:$PATH
        if ! command -v $TOOL &> /dev/null; then
            echo -e "\e[31m[!] Error: No se pudo instalar $TOOL correctamente.\e[0m"
            exit 1
        fi
        echo -e "\e[32m[+] $TOOL instalado correctamente.\e[0m"
    fi
}

echo -e "\e[34m[*] Verificando herramientas necesarias...\e[0m"
for dep in subfinder waymore katana anew httpx ffuf nuclei gospider GoLinkFinder arjun gau paramspider parampp.py; do
    check_dependency "$dep"
done
echo -e "\e[32m[+] Todas las dependencias estan instaladas.\e[0m"

# ------------------------------------------------------------------------------
# Parseo de Argumentos
# ------------------------------------------------------------------------------
if [ -z "$1" ]; then
    echo -e "\e[31m[!] Error: Debes proveer un dominio.\e[0m"
    echo "Uso: ./ohmycrawler.sh <dominio> [-C \"cookie=val; ...\"] [-H \"Header: Valor\"] [-t hilos] [-r rate] [-T timeout]"
    exit 1
fi

DOMAIN=$(echo "$1" | sed -e 's|^[^/]*//||' -e 's|/.*$||')
shift

THREADS=10
RATE_LIMIT=20
TIMEOUT=10
COOKIE_STRING=""
EXTRA_HEADERS=()

while getopts ":C:H:t:r:T:" opt; do
    case $opt in
        C) COOKIE_STRING="$OPTARG" ;;
        H) EXTRA_HEADERS+=("$OPTARG") ;;
        t) THREADS="$OPTARG" ;;
        r) RATE_LIMIT="$OPTARG" ;;
        T) TIMEOUT="$OPTARG" ;;
        \?) echo -e "\e[31m[!] Opcion invalida: -$OPTARG\e[0m" >&2; exit 1 ;;
        :) echo -e "\e[31m[!] La opcion -$OPTARG requiere un argumento.\e[0m" >&2; exit 1 ;;
    esac
done

# ------------------------------------------------------------------------------
# Construir Flags de Autenticacion por Herramienta
# ------------------------------------------------------------------------------
AUTH_KATANA=(); AUTH_HTTPX=(); AUTH_FFUF=(); AUTH_NUCLEI=(); AUTH_GOSPIDER=(); AUTH_WAYMORE=()

if [ -n "$COOKIE_STRING" ]; then
    AUTH_KATANA+=("-H" "Cookie: $COOKIE_STRING")
    AUTH_HTTPX+=("-H" "Cookie: $COOKIE_STRING")
    AUTH_FFUF+=("-H" "Cookie: $COOKIE_STRING")
    AUTH_NUCLEI+=("-H" "Cookie: $COOKIE_STRING")
    AUTH_GOSPIDER+=("--cookie" "$COOKIE_STRING")
    AUTH_WAYMORE+=("-c" "$COOKIE_STRING")
fi

for h in "${EXTRA_HEADERS[@]}"; do
    AUTH_KATANA+=("-H" "$h"); AUTH_HTTPX+=("-H" "$h"); AUTH_FFUF+=("-H" "$h")
    AUTH_NUCLEI+=("-H" "$h"); AUTH_GOSPIDER+=("-H" "$h"); AUTH_WAYMORE+=("-H" "$h")
done

AUTH_GOLINKFINDER=()
[ -n "$COOKIE_STRING" ] && AUTH_GOLINKFINDER+=("-c" "$COOKIE_STRING")

AUTH_GAU=()
[ -n "$COOKIE_STRING" ] && AUTH_GAU+=("--cookie" "$COOKIE_STRING")

ARJUN_HEADERS_STR=""
[ -n "$COOKIE_STRING" ] && ARJUN_HEADERS_STR="Cookie: $COOKIE_STRING"
for h in "${EXTRA_HEADERS[@]}"; do
    [ -n "$ARJUN_HEADERS_STR" ] && ARJUN_HEADERS_STR="${ARJUN_HEADERS_STR}\n${h}" || ARJUN_HEADERS_STR="$h"
done
ARJUN_AUTH_FLAG=()
[ -n "$ARJUN_HEADERS_STR" ] && ARJUN_AUTH_FLAG=("--headers" "$ARJUN_HEADERS_STR")

# ------------------------------------------------------------------------------
# Setup de Directorios y Logging
# ------------------------------------------------------------------------------
DATE=$(date +%Y%m%d_%H%M%S)
DIR="${DOMAIN}_${DATE}"
LOG_FILE="$DIR/ejecucion_master.log"

echo -e "\e[34m[*] Creando estructura de directorios en $DIR...\e[0m"
mkdir -p "$DIR"/{1_recon,2_urls,3_js_analysis,4_fuzzing,5_vulns,logs}

if [ -n "$COOKIE_STRING" ] || [ ${#EXTRA_HEADERS[@]} -gt 0 ]; then
    { echo "=== Auth Config ==="; echo "Dominio: $DOMAIN"; echo "Cookie: $([ -n "$COOKIE_STRING" ] && echo "Si (${#COOKIE_STRING} chars)" || echo "No")"; echo "Headers extra: ${#EXTRA_HEADERS[@]}"; for h in "${EXTRA_HEADERS[@]}"; do echo "  - $h"; done; echo "Fecha: $DATE"; } > "$DIR/auth_config.txt"
    echo -e "\e[32m[+] Autenticacion configurada. Ver $DIR/auth_config.txt\e[0m"
else
    echo -e "\e[33m[!] Sin autenticacion. Ejecutando en modo anonimo.\e[0m"
fi

exec > >(tee -i $LOG_FILE)
exec 2>&1

echo -e "\e[34m[*] Dominio: $DOMAIN | Hilos: $THREADS | Rate: $RATE_LIMIT req/s | Timeout: ${TIMEOUT}s\e[0m"

# ------------------------------------------------------------------------------
# FASE 1: Recoleccion (En Paralelo)
# ------------------------------------------------------------------------------
echo -e "\e[33m[*] [Fase 1] Recoleccion de URLs y Subdominios...\e[0m"

subfinder -d "$DOMAIN" -all -o "$DIR/1_recon/subdomains.txt" 2> "$DIR/logs/subfinder.log" > /dev/null &
waymore -i "$DOMAIN" -mode U "${AUTH_WAYMORE[@]}" -oU "$DIR/2_urls/waymore_raw.txt" 2> "$DIR/logs/waymore.log" > /dev/null &
katana -u "https://$DOMAIN" -d 3 -jc -c $THREADS "${AUTH_KATANA[@]}" -o "$DIR/2_urls/katana_raw.txt" 2> "$DIR/logs/katana.log" > /dev/null &
gospider -s "https://$DOMAIN" -c $THREADS "${AUTH_GOSPIDER[@]}" -o "$DIR/2_urls/gospider_raw" 2> "$DIR/logs/gospider.log" > /dev/null &
gau --threads $THREADS "${AUTH_GAU[@]}" "$DOMAIN" > "$DIR/2_urls/gau_raw.txt" 2> "$DIR/logs/gau.log" &

wait
echo -e "\e[32m[+] Fase 1 completada.\e[0m"

# ------------------------------------------------------------------------------
# FASE 2: Filtrado y Limpieza
# ------------------------------------------------------------------------------
echo -e "\e[33m[*] [Fase 2] Limpiando y validando URLs vivas (httpx)...\e[0m"

cat "$DIR/2_urls/waymore_raw.txt" "$DIR/2_urls/katana_raw.txt" "$DIR/2_urls/gau_raw.txt" 2>/dev/null > "$DIR/2_urls/temp_merge.txt"
if ls "$DIR/2_urls/gospider_raw/"* 1> /dev/null 2>&1; then
    cat "$DIR/2_urls/gospider_raw/"* | grep -Eo '(http|https)://[^"]+' >> "$DIR/2_urls/temp_merge.txt"
fi
cat "$DIR/2_urls/temp_merge.txt" | anew "$DIR/2_urls/all_unique_urls.txt" > /dev/null
rm -f "$DIR/2_urls/temp_merge.txt"
touch "$DIR/2_urls/all_unique_urls.txt"

cat "$DIR/2_urls/all_unique_urls.txt" | httpx \
    -sc -title -td -mc 200,301,302,401,403 \
    -t $THREADS -rl $RATE_LIMIT -timeout $TIMEOUT \
    "${AUTH_HTTPX[@]}" \
    -o "$DIR/2_urls/httpx_details.txt" \
    2> "$DIR/logs/httpx.log" > /dev/null
awk '{print $1}' "$DIR/2_urls/httpx_details.txt" > "$DIR/2_urls/alive_urls.txt" 2>/dev/null
touch "$DIR/2_urls/alive_urls.txt"

echo -e "\e[32m[+] Fase 2 completada.\e[0m"

# ------------------------------------------------------------------------------
# FASE 3: Analisis, Fuzzing y Escaneo de Vulns (En Paralelo)
# ------------------------------------------------------------------------------
echo -e "\e[33m[*] [Fase 3] Analisis JS, Fuzzing y Nuclei...\e[0m"

(
    grep "\.js$" "$DIR/2_urls/alive_urls.txt" > "$DIR/3_js_analysis/js_endpoints.txt"
    GoLinkFinder -d "https://$DOMAIN" "${AUTH_GOLINKFINDER[@]}" -o "$DIR/3_js_analysis/golinkfinder_results.txt" 2> "$DIR/logs/golinkfinder.log" > /dev/null
    [ -s "$DIR/3_js_analysis/js_endpoints.txt" ] && echo "[+] JS endpoints extraidos." > "$DIR/3_js_analysis/js_secrets.log"
) &

(
    if [ -f "/usr/share/wordlists/dirb/common.txt" ]; then
        ffuf -w /usr/share/wordlists/dirb/common.txt -u "https://$DOMAIN/FUZZ" \
            -t $THREADS -rate $RATE_LIMIT "${AUTH_FFUF[@]}" \
            -o "$DIR/4_fuzzing/ffuf_results.json" > /dev/null 2>&1
    else
        echo "[-] Diccionario dirb/common.txt no encontrado. Saltando ffuf." > "$DIR/4_fuzzing/ffuf_error.log"
    fi
) &

(
    nuclei -l "$DIR/2_urls/alive_urls.txt" -c $THREADS -rl $RATE_LIMIT -timeout $TIMEOUT \
        "${AUTH_NUCLEI[@]}" -o "$DIR/5_vulns/nuclei_results.txt" > /dev/null 2>&1
) &

(
    mkdir -p "$DIR/4_fuzzing/paramspider_temp"
    cd "$DIR/4_fuzzing/paramspider_temp" || exit
    paramspider -d "$DOMAIN" > paramspider.log 2>&1
    [ -f "results/$DOMAIN.txt" ] && mv "results/$DOMAIN.txt" "../paramspider_fuzz_templates.txt"
    cd - > /dev/null || exit
    rm -rf "$DIR/4_fuzzing/paramspider_temp"
) &

(
    mkdir -p "$DIR/4_fuzzing/parampampam_temp"
    cd "$DIR/4_fuzzing/parampampam_temp" || exit
    PYTHONUNBUFFERED=1 timeout 15m parampp.py -u "https://$DOMAIN" > parampampam.log 2>&1
    [ -f "new_params.txt" ] && grep -v '^\s*$' new_params.txt > "../parampampam_wordlist.txt"
    cd - > /dev/null || exit
    rm -rf "$DIR/4_fuzzing/parampampam_temp"
) &

wait

# ------------------------------------------------------------------------------
# FASE 4: Arjun en Segundo Plano
# ------------------------------------------------------------------------------
if [ -s "$DIR/2_urls/alive_urls.txt" ]; then
    nohup arjun -i "$DIR/2_urls/alive_urls.txt" -t $THREADS "${ARJUN_AUTH_FLAG[@]}" \
        -oT "$DIR/5_vulns/arjun_results.txt" > "$DIR/logs/arjun_realtime.log" 2>&1 < /dev/null &

    if [ -s "$DIR/4_fuzzing/parampampam_wordlist.txt" ]; then
        nohup arjun -i "$DIR/2_urls/alive_urls.txt" -t $THREADS \
            -w "$DIR/4_fuzzing/parampampam_wordlist.txt" "${ARJUN_AUTH_FLAG[@]}" \
            -oT "$DIR/5_vulns/arjun_custom_results.txt" > "$DIR/logs/arjun_custom_realtime.log" 2>&1 < /dev/null &
    fi

    echo -e "\e[32m[=======================================================]\e[0m"
    echo -e "\e[32m[+] OhMyCrawler completado (Fase 1-3). Resultados en: $DIR\e[0m"
    echo -e "\e[32m[+] Log completo: $LOG_FILE\e[0m"
    echo -e "\e[32m[=======================================================]\e[0m"
    echo -e ""
    echo -e "\e[1;31m==========================================================================\e[0m"
    echo -e "\e[1;31m[!] ARJUN CORRIENDO EN SEGUNDO PLANO!\e[0m"
    echo -e "\e[1;36m    tail -f $DIR/logs/arjun_realtime.log\e[0m"
    echo -e "\e[1;36m    $DIR/5_vulns/arjun_results.txt\e[0m"
    if [ -s "$DIR/4_fuzzing/parampampam_wordlist.txt" ]; then
        echo -e "\e[1;35m[!] SEGUNDO Arjun con wordlist ParamPamPam:\e[0m"
        echo -e "\e[1;36m    tail -f $DIR/logs/arjun_custom_realtime.log\e[0m"
        echo -e "\e[1;36m    $DIR/5_vulns/arjun_custom_results.txt\e[0m"
    fi
    echo -e "\e[1;31m==========================================================================\e[0m"
else
    echo -e "\e[32m[=======================================================]\e[0m"
    echo -e "\e[32m[+] OhMyCrawler completado.\e[0m"
    echo -e "\e[1;31m[!] No se encontraron URLs vivas. Se omitio Arjun.\e[0m"
    echo -e "\e[32m[=======================================================]\e[0m"
fi
