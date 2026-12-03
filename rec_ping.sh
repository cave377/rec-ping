#!/usr/bin/env bash
# rec_ping.sh - Descoberta de hosts (ICMP) + varredura de portas (TCP)
#
# Uso:
#   ./rec_ping.sh <alvo> [-t threads] [-w timeout] [-p portas] [-P ptimeout] [-o arquivo]
#
# Alvo: 192.168.1.0/24 (CIDR /16-/32) | 192.168.1.10-50 (faixa) | 192.168.1.5 (IP)
#
# Opções:
#   -t N    pings em paralelo (padrao: 64)
#   -w N    timeout do ping em segundos (padrao: 1)
#   -p LST  varre portas TCP nos hosts vivos: "22,80,443" | "1-1024" | "top" (top-20)
#   -P N    timeout de conexao por porta em segundos (padrao: 1)
#   -o ARQ  salva os IPs ativos em ARQ (pronto para "nmap -iL ARQ")
#   -h      ajuda

set -uo pipefail

THREADS=64
TIMEOUT=1
PTIMEOUT=1
OUTFILE=""
PORTSPEC=""
DO_PORTS=0
TOP_PORTS="21,22,23,25,53,80,110,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443"

usage() { sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
die()   { echo "[-] $*" >&2; exit 1; }

valid_ip() {
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS=. o
    for o in $1; do (( 10#$o <= 255 )) || return 1; done
}

ip2int() {
    local IFS=. a b c d
    read -r a b c d <<< "$1"
    echo $(( (10#$a << 24) + (10#$b << 16) + (10#$c << 8) + 10#$d ))
}

int2ip() {
    local n=$1
    echo "$(( (n >> 24) & 255 )).$(( (n >> 16) & 255 )).$(( (n >> 8) & 255 )).$(( n & 255 ))"
}

guess_os() {
    local ttl=${1:-}
    [[ $ttl =~ ^[0-9]+$ ]] || { echo "?"; return; }
    if   (( ttl <= 64 ));  then echo "Linux/Unix/macOS"
    elif (( ttl <= 128 )); then echo "Windows"
    else                        echo "Equip. de rede"
    fi
}

svc_name() {
    case $1 in
        21) echo ftp;;    22) echo ssh;;     23) echo telnet;;  25) echo smtp;;
        53) echo dns;;    80) echo http;;    110) echo pop3;;   135) echo msrpc;;
        139) echo netbios;; 143) echo imap;; 443) echo https;;  445) echo smb;;
        993) echo imaps;; 995) echo pop3s;;  1723) echo pptp;;  3306) echo mysql;;
        3389) echo rdp;;  5900) echo vnc;;   8080) echo http-alt;; 8443) echo https-alt;;
        *) echo "?";;
    esac
}

expand_ports() {
    local spec=$1 part lo hi p
    [[ $spec == top ]] && spec=$TOP_PORTS
    local IFS=,
    for part in $spec; do
        if [[ $part =~ ^([0-9]+)-([0-9]+)$ ]]; then
            lo=${BASH_REMATCH[1]}; hi=${BASH_REMATCH[2]}
            (( lo >= 1 && hi <= 65535 && lo <= hi )) || die "faixa de portas invalida: $part"
            for (( p = lo; p <= hi; p++ )); do echo "$p"; done
        elif [[ $part =~ ^[0-9]+$ ]]; then
            (( part >= 1 && part <= 65535 )) || die "porta invalida: $part"
            echo "$part"
        else
            die "especificacao de portas invalida: $part"
        fi
    done
}

[[ $# -ge 1 ]] || usage 1
[[ $1 == "-h" || $1 == "--help" ]] && usage 0
TARGET=$1; shift

while getopts ":t:w:p:P:o:h" opt; do
    case $opt in
        t) THREADS=$OPTARG ;;
        w) TIMEOUT=$OPTARG ;;
        p) PORTSPEC=$OPTARG; DO_PORTS=1 ;;
        P) PTIMEOUT=$OPTARG ;;
        o) OUTFILE=$OPTARG ;;
        h) usage 0 ;;
        :) if [[ $OPTARG == p ]]; then PORTSPEC=top; DO_PORTS=1
           else die "opcao -$OPTARG exige um valor"; fi ;;
        *) die "opcao invalida: -$OPTARG" ;;
    esac
done

[[ $THREADS  =~ ^[0-9]+$ ]] && (( THREADS  > 0 )) || die "threads invalido: $THREADS"
[[ $TIMEOUT  =~ ^[0-9]+$ ]] && (( TIMEOUT  > 0 )) || die "timeout invalido: $TIMEOUT"
[[ $PTIMEOUT =~ ^[0-9]+$ ]] && (( PTIMEOUT > 0 )) || die "timeout de porta invalido: $PTIMEOUT"
command -v ping >/dev/null 2>&1 || die "comando 'ping' nao encontrado"

PORTS=()
if (( DO_PORTS )); then
    mapfile -t PORTS < <(expand_ports "$PORTSPEC")
    (( ${#PORTS[@]} > 0 )) || die "nenhuma porta para varrer"
fi

if [[ $TARGET =~ ^([0-9.]+)/([0-9]{1,2})$ ]]; then
    ip=${BASH_REMATCH[1]}; prefix=${BASH_REMATCH[2]}
    valid_ip "$ip" || die "IP invalido: $ip"
    (( prefix >= 16 && prefix <= 32 )) || die "prefixo deve estar entre /16 e /32"
    mask=$(( (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    net=$(( $(ip2int "$ip") & mask ))
    bcast=$(( net | (~mask & 0xFFFFFFFF) ))
    if (( prefix <= 30 )); then START=$(( net + 1 )); END=$(( bcast - 1 ))
    else                        START=$net;          END=$bcast
    fi
elif [[ $TARGET =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.([0-9]{1,3})-([0-9]{1,3})$ ]]; then
    base=${BASH_REMATCH[1]}; a=$(( 10#${BASH_REMATCH[2]} )); b=$(( 10#${BASH_REMATCH[3]} ))
    valid_ip "$base.$a" && valid_ip "$base.$b" || die "faixa invalida: $TARGET"
    (( a <= b )) || die "inicio da faixa maior que o fim"
    START=$(ip2int "$base.$a"); END=$(ip2int "$base.$b")
elif valid_ip "$TARGET"; then
    START=$(ip2int "$TARGET"); END=$START
else
    die "alvo nao reconhecido: $TARGET (use CIDR, faixa ou IP)"
fi

TOTAL=$(( END - START + 1 ))

if [[ $(uname -s) == "Darwin" ]]; then
    PING_OPTS=(-c 1 -W $(( TIMEOUT * 1000 )))
else
    PING_OPTS=(-c 1 -W "$TIMEOUT")
fi

probe() {
    local ip=$1 out ttl
    if out=$(ping "${PING_OPTS[@]}" "$ip" 2>/dev/null); then
        ttl=$(grep -oiE 'ttl=[0-9]+' <<< "$out" | head -n1 | cut -d= -f2)
        printf '%s\t%s\t%s\n' "$ip" "${ttl:--}" "$(guess_os "$ttl")"
    fi
}

scan_port() {
    local ip=$1 port=$2
    if timeout "$PTIMEOUT" bash -c "exec 3<>/dev/tcp/$ip/$port" 2>/dev/null; then
        exec 3>&- 3<&- 2>/dev/null
        printf '%s\t%s\t%s\n' "$ip" "$port" "$(svc_name "$port")"
    fi
}

scan_host_ports() {
    local ip=$1 port
    for port in "${PORTS[@]}"; do
        scan_port "$ip" "$port" &
        while (( $(jobs -rp | wc -l) >= THREADS )); do
            wait -n 2>/dev/null || sleep 0.05
        done
    done
    wait
}

TMP=$(mktemp)  || die "falha ao criar arquivo temporario"
PTMP=$(mktemp) || die "falha ao criar arquivo temporario"
trap 'rm -f "$TMP" "$PTMP"' EXIT
trap 'echo; echo "[!] Interrompido"; kill $(jobs -p) 2>/dev/null; exit 130' INT TERM

echo "[*] Alvo: $TARGET  ($(int2ip "$START") -> $(int2ip "$END"), $TOTAL hosts)"
echo "[*] Paralelismo: $THREADS | timeout ping: ${TIMEOUT}s"
(( DO_PORTS )) && echo "[*] Varredura de ${#PORTS[@]} porta(s)/host | timeout porta: ${PTIMEOUT}s"
T0=$SECONDS

echo "[*] Fase 1: descoberta de hosts (ICMP)..."
for (( i = START; i <= END; i++ )); do
    probe "$(int2ip "$i")" >> "$TMP" &
    while (( $(jobs -rp | wc -l) >= THREADS )); do
        wait -n 2>/dev/null || sleep 0.05
    done
done
wait

RESULTS=$(sort -t . -k1,1n -k2,2n -k3,3n -k4,4n "$TMP")
ALIVE=0
[[ -n $RESULTS ]] && ALIVE=$(wc -l <<< "$RESULTS")

if (( DO_PORTS && ALIVE > 0 )); then
    echo "[*] Fase 2: varredura de portas nos $ALIVE hosts vivos..."
    while IFS=$'\t' read -r ip _ _; do
        scan_host_ports "$ip" >> "$PTMP"
    done <<< "$RESULTS"
fi
PRESULTS=$(sort -t $'\t' -k1,1 -k2,2n "$PTMP" 2>/dev/null)

echo
if (( ALIVE > 0 )); then
    while IFS=$'\t' read -r ip ttl os; do
        printf '%-16s TTL=%-4s %s\n' "$ip" "$ttl" "$os"
        if (( DO_PORTS )); then
            open=$(awk -F'\t' -v h="$ip" '$1==h' <<< "$PRESULTS")
            if [[ -n $open ]]; then
                while IFS=$'\t' read -r _ port svc; do
                    printf '    %-9s aberta   %s\n' "$port/tcp" "$svc"
                done <<< "$open"
            else
                printf '    (nenhuma porta aberta entre as varridas)\n'
            fi
        fi
    done <<< "$RESULTS"
fi

echo
echo "[+] $ALIVE de $TOTAL hosts responderam ao ICMP em $(( SECONDS - T0 ))s"
if (( DO_PORTS )); then
    NOPEN=0; [[ -n $PRESULTS ]] && NOPEN=$(wc -l <<< "$PRESULTS")
    echo "[+] $NOPEN porta(s) aberta(s) no total"
fi

if [[ -n $OUTFILE ]]; then
    if (( ALIVE > 0 )); then cut -f1 <<< "$RESULTS" > "$OUTFILE"; else : > "$OUTFILE"; fi
    echo "[+] IPs salvos em: $OUTFILE"
fi
