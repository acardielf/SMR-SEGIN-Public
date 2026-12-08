#!/usr/bin/env bash
#
# Comprobador del reto E2: cifrado simétrico con clave compartida
#
# Uso:
#   ./comprobar_E2.sh mensaje.asc     comprueba un fichero
#   ./comprobar_E2.sh                 pega el mensaje y pulsa Ctrl+D
#
# Comprueba que el mensaje:
#   1. está en formato ASCII (ARMOR)
#   2. se descifra con la clave compartida del reto
#   3. está cifrado solo de forma simétrica (sin clave pública)
#   4. usa el algoritmo que pide el reto
#
# No toca tu llavero ni tu configuración de gpg: trabaja en una carpeta temporal
# que se borra al terminar.

CLAVE="SMR-SEGIN-E2-shared-key"
ALGO_PEDIDO=10           # Identificador OpenPGP de TWOFISH (RFC 4880)
EJEMPLO="Este mensaje NO sirve como solucion al ejercicio"   # Mensaje del ejemplo de Moodle

ok()   { printf '\033[32m  ✔ %s\033[0m\n' "$*"; }
mal()  { printf '\033[31m  ✘ %s\033[0m\n' "$*"; }
info() { printf '    %s\n' "$*"; }

nombre_algo() {
    case "$1" in
        1) echo "IDEA" ;;          2) echo "3DES" ;;
        3) echo "CAST5" ;;         4) echo "BLOWFISH" ;;
        7) echo "AES128" ;;        8) echo "AES192" ;;
        9) echo "AES256" ;;       10) echo "TWOFISH" ;;
       11) echo "CAMELLIA128" ;;  12) echo "CAMELLIA192" ;;
       13) echo "CAMELLIA256" ;;   *) echo "desconocido ($1)" ;;
    esac
}

if ! command -v gpg >/dev/null 2>&1; then
    mal "No encuentro gpg."
    info "Ubuntu/Debian: sudo apt install gnupg"
    info "Fedora:        sudo dnf install gnupg2"
    exit 2
fi

TMP=$(mktemp -d) || exit 2
GH="$TMP/gnupg"
mkdir -m 700 "$GH"
trap 'gpgconf --homedir "$GH" --kill gpg-agent >/dev/null 2>&1; rm -rf "$TMP"' EXIT

if [ $# -ge 1 ]; then
    if [ ! -r "$1" ]; then
        mal "No puedo leer el fichero: $1"
        exit 2
    fi
    cp -- "$1" "$TMP/mensaje.asc"
else
    echo "Pega el mensaje cifrado (desde -----BEGIN PGP MESSAGE----- hasta -----END PGP MESSAGE-----)"
    echo "y después pulsa Ctrl+D:"
    echo
    cat > "$TMP/mensaje.asc"
fi

echo
echo "Comprobando el mensaje..."
echo

# 1. Formato ASCII (ARMOR)
if grep -q -- '-----BEGIN PGP MESSAGE-----' "$TMP/mensaje.asc" &&
   grep -q -- '-----END PGP MESSAGE-----' "$TMP/mensaje.asc"; then
    ok "Formato ASCII (ARMOR)"
else
    mal "Formato ASCII (ARMOR): no encuentro las líneas BEGIN/END PGP MESSAGE."
    info "Pista: ¿has usado la opción --armor (-a)? ¿Lo has copiado entero?"
    exit 1
fi

# 2. Descifrar con la clave compartida. Las líneas --status-fd no dependen del
#    idioma del sistema, así que el resultado es el mismo en español o en inglés.
LC_ALL=C gpg --homedir "$GH" --batch --no-tty --pinentry-mode loopback \
    --passphrase "$CLAVE" --status-fd 3 \
    --output "$TMP/claro.txt" --decrypt "$TMP/mensaje.asc" \
    3>"$TMP/status" 2>"$TMP/log"

if grep -q '^\[GNUPG:\] ENC_TO ' "$TMP/status"; then
    CLAVE_PUBLICA=1
else
    CLAVE_PUBLICA=0
fi

if ! grep -q '^\[GNUPG:\] DECRYPTION_OKAY' "$TMP/status"; then
    if grep -q '^\[GNUPG:\] NEED_PASSPHRASE_SYM' "$TMP/status"; then
        mal "Descifrado: la clave compartida no es la del reto."
        info "Pista: copia la clave del enunciado exactamente (mayúsculas, guiones bajos...)."
    elif [ "$CLAVE_PUBLICA" -eq 1 ]; then
        mal "Descifrado: el mensaje está cifrado con una clave pública, no con la clave compartida."
        info "Pista: el reto pide cifrado SIMÉTRICO (--symmetric, -c)."
    else
        mal "Descifrado: el mensaje está dañado o no es un mensaje cifrado de OpenPGP."
        info "Pista: comprueba que has copiado todas las líneas, sin añadir ni quitar nada."
    fi
    exit 1
fi
ok "Descifrado con la clave compartida"

# 3. Solo simétrico
if [ "$CLAVE_PUBLICA" -eq 1 ]; then
    mal "Cifrado simétrico: además de la clave compartida, está cifrado para una clave pública."
    info "Pista: usa solo --symmetric (-c), sin --encrypt (-e) ni --recipient (-r)."
    FALLO=1
else
    ok "Cifrado simétrico"
fi

# 4. Algoritmo
ALGO=$(awk '$2 == "DECRYPTION_INFO" { print $4 }' "$TMP/status" | head -n 1)
if [ "$ALGO" = "$ALGO_PEDIDO" ]; then
    ok "Algoritmo $(nombre_algo "$ALGO")"
else
    mal "Algoritmo: está cifrado con $(nombre_algo "$ALGO"), pero el reto pide $(nombre_algo "$ALGO_PEDIDO")."
    info "Pista: mira qué algoritmos tienes con 'gpg --version' y busca --cipher-algo en 'man gpg'."
    FALLO=1
fi

# Contenido
echo
if [ -s "$TMP/claro.txt" ]; then
    echo "Tu mensaje secreto dice:"
    echo "----------------------------------------"
    head -c 2000 "$TMP/claro.txt"
    [ "$(tail -c 1 "$TMP/claro.txt" | od -An -c | tr -d ' ')" = '\n' ] || echo
    echo "----------------------------------------"
    info "¿Aparecen tu nombre y apellidos? Son obligatorios: sin ellos no se sabe que el mensaje es tuyo."
    if [ "$(tr -d '\r' < "$TMP/claro.txt" | sed -e 's/[[:space:]]*$//' -e '/^$/d')" = "$EJEMPLO" ]; then
        echo
        mal "Este es el mensaje de ejemplo del enunciado. ¡Cifra tu propio mensaje!"
        FALLO=1
    fi
else
    mal "El mensaje descifrado está vacío. ¡Escribe algo!"
    FALLO=1
fi

echo
if [ "${FALLO:-0}" -eq 0 ]; then
    printf '\033[1;32m¡Todo correcto! Ya puedes pegar el mensaje cifrado en Moodle.\033[0m\n'
    exit 0
else
    printf '\033[1;31mTodavía hay algo que corregir antes de entregarlo.\033[0m\n'
    exit 1
fi
