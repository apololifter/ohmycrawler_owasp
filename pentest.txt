#!/bin/bash

# ==============================================================================
# Pentest Automation Script - Rate Limited & Parallelized
# ==============================================================================
# Este script automatiza la fase de reconocimiento y descubrimiento de 
# vulnerabilidades cuidando los recursos del servidor (rate limiting) y 
# optimizando el tiempo de ejecucion mediante paralelismo logico.
# ==============================================================================

# Priorizar Go y pip locales sobre los binarios del sistema para evitar conflictos (ej. python httpx vs go httpx)
export PATH=$HOME/go/bin:$HOME/.local/bin:$PATH

# ------------------------------------------------------------------------------
# 1. Comprobacion de Dependencias e Instalacion Automatica
# ------------------------------------------------------------------------------
check_dependency() {
    TOOL=$1
    if ! command -v $TOOL &> /dev/null; then
        echo -e "\e[33m[!] $TOOL no esta instalado. Intentando instalar automaticamente...\e[0m"
        
        case $TOOL in
            "subfinder")
                go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
                ;;
            "waymore")
                pipx install waymore || pip3 install --break-system-packages waymore || pip install --break-system-packages waymore
                ;;
            "katana")
                go install github.com/projectdiscovery/katana/cmd/katana@latest
                ;;
            "anew")
                go install -v github.com/tomnomnom/anew@latest
                ;;
            "httpx")
                go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
                ;;
            "ffuf")
                go install github.com/ffuf/ffuf/v2@latest
                ;;
            "nuclei")
                go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
                ;;
            "gospider")
                # GoSpider no provee un binario 'latest' facil para go install ultimamente en Kali, pero apt si lo tiene:
                apt install -y gospider || go install github.com/jaeles-project/gospider@latest
                ;;
            "GoLinkFinder")
                # GoLinkFinder carece de go.mod. Intentamos go install, si falla lo clonamos y compilamos manualmente.
                go install github.com/0xsha/GoLinkFinder@latest 2>/dev/null || {
                    git clone https://github.com/0xsha/GoLinkFinder.git /tmp/GoLinkFinder && \
                    cd /tmp/GoLinkFinder && go mod init golinkfinder && go mod tidy && \
                    go build -o $HOME/go/bin/GoLinkFinder GoLinkFinder.go && \
                    cd - > /dev/null && rm -rf /tmp/GoLinkFinder
                }
                ;;
            "arjun")
                pipx install arjun || pip3 install --break-system-packages arjun || pip install --break-system-packages arjun
                ;;
            "gau")
                go install github.com/lc/gau/v2/cmd/gau@latest
                ;;
            "paramspider")
                git clone https://github.com/devanshbatham/paramspider /tmp/paramspider 2>/dev/null && \
                cd /tmp/paramspider && python3 -m pip install --break-system-packages . 2>/dev/null || python3 -m pip install . && \
                cd - > /dev/null && rm -rf /tmp/paramspider
                ;;
            "parampp.py")
                git clone https://github.com/Bo0oM/ParamPamPam.git $HOME/ParamPamPam 2>/dev/null
                cd $HOME/ParamPamPam && pip3 install --break-system-packages -r requirements.txt 2>/dev/null || python3 -m pip install -r requirements.txt
                chmod +x parampp.py
                ln -sf $HOME/ParamPamPam/parampp.py $HOME/.local/bin/parampp.py
                cd - > /dev/null
                ;;
            *)
                echo -e "\e[31m[!] No se encontro un metodo de instalacion para $TOOL.\e[0m"
                exit 1
                ;;
        esac
        
        # Agregamos las rutas comunes de instalacion al PATH por si acaso
        export PATH=$HOME/go/bin:$HOME/.local/bin:$PATH
        
        if ! command -v $TOOL &> /dev/null; then
            echo -e "\e[31m[!] Error: No se pudo instalar $TOOL correctamente. Verifica si 'go' o 'pip' estan instalados.\e[0m"
            exit 1
        fi
        echo -e "\e[32m[+] $TOOL instalado correctamente.\e[0m"
    fi
}

echo -e "\e[34m[*] Verificando herramientas necesarias...\e[0m"
check_dependency "subfinder"
check_dependency "waymore"
check_dependency "katana"
check_dependency "anew"
check_dependency "httpx"
check_dependency "ffuf"
check_dependency "nuclei"
check_dependency "gospider"
check_dependency "GoLinkFinder"
check_dependency "arjun"
check_dependency "gau"
check_dependency "paramspider"
check_dependency "parampp.py"
echo -e "\e[32m[+] Todas las dependencias estan instaladas.\e[0m"

# Limpiar el input para asegurar que solo sea el dominio (quita http://, https:// y / final)
DOMAIN=$(echo "$1" | sed -e 's|^[^/]*//||' -e 's|/.*$||')

if [ -z "$DOMAIN" ]; then
    echo -e "\e[31m[!] Error: Debes proveer un dominio.\e[0m"
    echo "Uso: ./pentest.sh coopercarab.com"
    exit 1
fi

DATE=$(date +%Y%m%d_%H%M%S)
DIR="${DOMAIN}_${DATE}"
LOG_FILE="$DIR/ejecucion_master.log"

# Crear estructura antes de redirigir logs
echo -e "\e[34m[*] Creando estructura de directorios en $DIR...\e[0m"
mkdir -p "$DIR"/{1_recon,2_urls,3_js_analysis,4_fuzzing,5_vulns,logs}

# Redirigir toda la salida estandar y de error al archivo de log, 
# manteniendo la salida en consola mediante el comando tee
exec > >(tee -i $LOG_FILE)
exec 2>&1

# Configuracion de Hilos y Rate Limiting (Bajo impacto)
# Modifica estos valores segun la capacidad del servidor
THREADS=10          # Hilos concurrentes (Reducido para no saturar)
RATE_LIMIT=20       # Peticiones maximas por segundo (Bajo perfil)
TIMEOUT=10          # Segundos de timeout

# ------------------------------------------------------------------------------
# FASE 1: Recoleccion (En Paralelo)
# ------------------------------------------------------------------------------
echo -e "\e[33m[*] [Fase 1] Iniciando Recoleccion de URLs y Subdominios (Paralelo)...\e[0m"

# subfinder y waymore consultan APIs externas de terceros, no saturan al servidor objetivo.
subfinder -d "$DOMAIN" -all -o "$DIR/1_recon/subdomains.txt" 2> "$DIR/logs/subfinder.log" > /dev/null &
waymore -i "$DOMAIN" -mode U -oU "$DIR/2_urls/waymore_raw.txt" 2> "$DIR/logs/waymore.log" > /dev/null &

# Katana SI golpea al servidor, le aplicamos limite de concurrencia (-c).
katana -u "https://$DOMAIN" -d 3 -jc -c $THREADS -o "$DIR/2_urls/katana_raw.txt" 2> "$DIR/logs/katana.log" > /dev/null &

# GoSpider también golpea el servidor y se une al crawler
gospider -s "https://$DOMAIN" -c $THREADS -o "$DIR/2_urls/gospider_raw" 2> "$DIR/logs/gospider.log" > /dev/null &

# gau extrae URLs de multiples APIs externas sin tocar el servidor
gau --threads $THREADS "$DOMAIN" > "$DIR/2_urls/gau_raw.txt" 2> "$DIR/logs/gau.log" &

# El comando wait pausa el script hasta que los 3 procesos en background (&) terminen.
wait 
echo -e "\e[32m[+] Fase 1 completada.\e[0m"

# ------------------------------------------------------------------------------
# FASE 2: Filtrado y Limpieza (Secuencial, requiere Fase 1)
# ------------------------------------------------------------------------------
echo -e "\e[33m[*] [Fase 2] Limpiando duplicados y validando estado vivo (httpx)...\e[0m"

# Unir resultados y eliminar duplicados con anew. 
# Nota: gospider crea un archivo txt con metadatos. Usamos awk para extraer solo las URLs limpias (que suelen venir al final de la linea o despues de " - ")
cat "$DIR/2_urls/waymore_raw.txt" "$DIR/2_urls/katana_raw.txt" "$DIR/2_urls/gau_raw.txt" 2>/dev/null > "$DIR/2_urls/temp_merge.txt"
if ls "$DIR/2_urls/gospider_raw/"* 1> /dev/null 2>&1; then
    # Extraemos las URLs (http/https) de los logs de gospider
    cat "$DIR/2_urls/gospider_raw/"* | grep -Eo '(http|https)://[^"]+' >> "$DIR/2_urls/temp_merge.txt"
fi
cat "$DIR/2_urls/temp_merge.txt" | anew "$DIR/2_urls/all_unique_urls.txt" > /dev/null
rm -f "$DIR/2_urls/temp_merge.txt"
touch "$DIR/2_urls/all_unique_urls.txt"

# Httpx golpea al servidor. Le aplicamos control de hilos (-t) y rate limit (-rl).
# Guardamos los detalles con titulos y codigos en httpx_details.txt y extraemos las URLs limpias para alive_urls.txt
cat "$DIR/2_urls/all_unique_urls.txt" | httpx -sc -title -td -mc 200,301,302,401,403 -t $THREADS -rl $RATE_LIMIT -timeout $TIMEOUT -o "$DIR/2_urls/httpx_details.txt" 2> "$DIR/logs/httpx.log" > /dev/null
awk '{print $1}' "$DIR/2_urls/httpx_details.txt" > "$DIR/2_urls/alive_urls.txt" 2>/dev/null
touch "$DIR/2_urls/alive_urls.txt"

echo -e "\e[32m[+] Fase 2 completada.\e[0m"

# ------------------------------------------------------------------------------
# FASE 3: Analisis, Fuzzing y Escaneo de Vulns (En Paralelo)
# ------------------------------------------------------------------------------
echo -e "\e[33m[*] [Fase 3] Iniciando Analisis JS, Fuzzing y Nuclei (Paralelo y Limitado)...\e[0m"

# Tarea A: Extraer JS y buscar secretos / endpoints
(
    # Extraemos todos los JS descubiertos en las fases anteriores
    grep "\.js$" "$DIR/2_urls/alive_urls.txt" > "$DIR/3_js_analysis/js_endpoints.txt"
    
    # GoLinkFinder analiza dinamicamente el dominio para buscar más endpoints ocultos dentro de los JS
    GoLinkFinder -d "https://$DOMAIN" -o "$DIR/3_js_analysis/golinkfinder_results.txt" 2> "$DIR/logs/golinkfinder.log" > /dev/null
    
    if [ -s "$DIR/3_js_analysis/js_endpoints.txt" ]; then
        # Nota: Aqui asumo que podrias usar TruffleHog en el futuro. Por ahora dejo un marcador.
        # trufflehog filesystem "$DIR/3_js_analysis/" > "$DIR/3_js_analysis/js_secrets.log" 2>/dev/null
        echo "[+] JS endpoints extraidos. Listo para analisis de secretos manual." > "$DIR/3_js_analysis/js_secrets.log"
    fi
) &

# Tarea B: Fuzzing Limitado
# ffuf golpea al servidor. Limitamos hilos (-t) y peticiones por segundo (-rate).
# Asegurate de tener el diccionario /usr/share/wordlists/dirb/common.txt (o cambialo por el que uses)
(
    if [ -f "/usr/share/wordlists/dirb/common.txt" ]; then
        ffuf -w /usr/share/wordlists/dirb/common.txt -u "https://$DOMAIN/FUZZ" -t $THREADS -rate $RATE_LIMIT -o "$DIR/4_fuzzing/ffuf_results.json" > /dev/null 2>&1
    else
        echo "[-] Diccionario dirb/common.txt no encontrado. Saltando ffuf." > "$DIR/4_fuzzing/ffuf_error.log"
    fi
) &

# Tarea C: Escaneo de Vulnerabilidades Limitado
# Nuclei es agresivo. Controlamos templates en paralelo (-c) y peticiones (-rl).
(
    nuclei -l "$DIR/2_urls/alive_urls.txt" -c $THREADS -rl $RATE_LIMIT -timeout $TIMEOUT -o "$DIR/5_vulns/nuclei_results.txt" > /dev/null 2>&1
) &

# Tarea D: ParamSpider (Plantillas de Fuzzing pasivas)
# Aisla la ejecucion en una carpeta temporal porque paramspider crea una carpeta "results/" forzosamente
(
    mkdir -p "$DIR/4_fuzzing/paramspider_temp"
    cd "$DIR/4_fuzzing/paramspider_temp" || exit
    # Le pasamos el dominio limpio, paramspider no acepta "https://"
    paramspider -d "$DOMAIN" > paramspider.log 2>&1
    
    if [ -f "results/$DOMAIN.txt" ]; then
        mv "results/$DOMAIN.txt" "../paramspider_fuzz_templates.txt"
    fi
    cd - > /dev/null || exit
    rm -rf "$DIR/4_fuzzing/paramspider_temp"
) &

# Tarea E: ParamPamPam (Extraccion profunda de parametros desde HTML y JS)
# Aisla la ejecucion, usamos timeout de 15 minutos (para mayor cobertura).
# PYTHONUNBUFFERED=1 obliga a que el log se escriba en tiempo real para poder monitorearlo.
(
    mkdir -p "$DIR/4_fuzzing/parampampam_temp"
    cd "$DIR/4_fuzzing/parampampam_temp" || exit
    PYTHONUNBUFFERED=1 timeout 15m parampp.py -u "https://$DOMAIN" > parampampam.log 2>&1
    
    if [ -f "new_params.txt" ]; then
        # Limpiamos las lineas vacias para dejar un diccionario puro
        grep -v '^\s*$' new_params.txt > "../parampampam_wordlist.txt"
    fi
    cd - > /dev/null || exit
    rm -rf "$DIR/4_fuzzing/parampampam_temp"
) &

# Esperamos a que terminen estas tareas pesadas
wait

# ------------------------------------------------------------------------------
# FASE 4: Arjun (Descubrimiento de Parametros en Segundo Plano)
# ------------------------------------------------------------------------------
# Lanzamos Arjun desatendido para que la terminal te regrese el control.
# Redirigimos stdin, stdout y stderr para asegurar que se separe completamente del script.
if [ -s "$DIR/2_urls/alive_urls.txt" ]; then
    nohup arjun -i "$DIR/2_urls/alive_urls.txt" -t $THREADS -oT "$DIR/5_vulns/arjun_results.txt" > "$DIR/logs/arjun_realtime.log" 2>&1 < /dev/null &

    # Lanzamos la segunda instancia con la wordlist de ParamPamPam si se encontraron parametros
    if [ -s "$DIR/4_fuzzing/parampampam_wordlist.txt" ]; then
        nohup arjun -i "$DIR/2_urls/alive_urls.txt" -t $THREADS -w "$DIR/4_fuzzing/parampampam_wordlist.txt" -oT "$DIR/5_vulns/arjun_custom_results.txt" > "$DIR/logs/arjun_custom_realtime.log" 2>&1 < /dev/null &
    fi

    echo -e "\e[32m[=======================================================]\e[0m"
    echo -e "\e[32m[+] Pentest automatizado (Fase 1 a 3) completado con exito.\e[0m"
    echo -e "\e[32m[+] Los resultados limpios estan en la carpeta: $DIR\e[0m"
    echo -e "\e[32m[+] Revisa el log de ejecucion completo en: $LOG_FILE\e[0m"
    echo -e "\e[32m[=======================================================]\e[0m"
    echo -e ""
    echo -e "\e[1;31m==========================================================================\e[0m"
    echo -e "\e[1;31m[!] OYE, QUEDO ARJUN CORRIENDO EN SEGUNDO PLANO A TODAS LAS URLS VIVAS!\e[0m"
    echo -e "\e[1;33m[!] Puedes ver lo que encuentre en tiempo real ejecutando:\e[0m"
    echo -e "\e[1;36m    tail -f $DIR/logs/arjun_realtime.log\e[0m"
    echo -e "\e[1;33m[!] Y el reporte final con los parametros ocultos quedara en:\e[0m"
    echo -e "\e[1;36m    $DIR/5_vulns/arjun_results.txt\e[0m"
    if [ -s "$DIR/4_fuzzing/parampampam_wordlist.txt" ]; then
        echo -e "\e[1;35m[!] Tambien se lanzo un SEGUNDO Arjun usando el diccionario de ParamPamPam:\e[0m"
        echo -e "\e[1;36m    tail -f $DIR/logs/arjun_custom_realtime.log\e[0m"
        echo -e "\e[1;36m    $DIR/5_vulns/arjun_custom_results.txt\e[0m"
    fi
    echo -e "\e[1;31m==========================================================================\e[0m"
else
    echo -e "\e[32m[=======================================================]\e[0m"
    echo -e "\e[32m[+] Pentest automatizado (Fase 1 a 3) completado.\e[0m"
    echo -e "\e[1;31m[!] No se encontraron URLs vivas. Se omitio la ejecucion de Arjun.\e[0m"
    echo -e "\e[32m[=======================================================]\e[0m"
fi
