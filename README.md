# Reconhecimento com ICMP e Escaner de portas

Script em Bash para a fase de reconhecimento de rede: descoberta de hosts ativos por ICMP (ping sweep) e varredura de portas TCP nos hosts que responderam. Sem dependências além do próprio Bash, `ping` e `timeout` (coreutils).

> **Uso autorizado apenas.** Ferramenta destinada a testes de intrusão autorizados, laboratórios, ranges e CTFs. Rode somente contra redes e hosts para os quais você tem permissão explícita por escrito. Varreduras ICMP e TCP são atividades facilmente detectáveis e, sem autorização, podem ser ilegais.

## Funcionalidades

- Descoberta de hosts por ICMP echo, em paralelo.
- Varredura de portas TCP (connect scan via `/dev/tcp`) somente nos hosts vivos.
- Alvo em CIDR (`/16` a `/32`), faixa no último octeto ou IP único.
- Palpite de sistema operacional pelo TTL observado.
- Identificação do serviço provável para as portas comuns.
- Exportação dos IPs ativos em formato pronto para `nmap -iL`.

## Requisitos

- Bash 4.3 ou superior (usa `wait -n`).
- `ping` no `PATH`.
- `timeout` (GNU coreutils).
- Linux ou macOS (a flag de timeout do `ping` é ajustada automaticamente).

## Instalação

```bash
git clone https://github.com/cave377/rec-ping.git
cd rec-ping
chmod +x rec_ping.sh
```

## Uso

```
./rec_ping.sh <alvo> [-t threads] [-w timeout] [-p portas] [-P ptimeout] [-o arquivo]
```

### Alvo

| Formato          | Exemplo             | Descrição                              |
|------------------|---------------------|----------------------------------------|
| CIDR             | `192.168.1.0/24`    | Prefixo de `/16` a `/32`               |
| Faixa            | `192.168.1.10-50`   | Variação no último octeto              |
| IP único         | `192.168.1.5`       | Um só host                             |

Em máscaras até `/30`, os endereços de rede e de broadcast são ignorados.

### Opções

| Opção     | Padrão | Descrição                                                        |
|-----------|--------|------------------------------------------------------------------|
| `-t N`    | 64     | Número de pings/conexões em paralelo                             |
| `-w N`    | 1      | Timeout do ping, em segundos                                     |
| `-p LST`  | —      | Varre portas TCP: `22,80,443`, `1-1024` ou `top` (top-20 comuns) |
| `-P N`    | 1      | Timeout de conexão por porta, em segundos                        |
| `-o ARQ`  | —      | Salva os IPs ativos no arquivo (um por linha)                    |
| `-h`      | —      | Ajuda                                                            |

`-p` sem valor equivale a `-p top`.

## Exemplos

```bash
# Descoberta simples de hosts em uma /24
./rec_ping.sh 192.168.56.0/24

# Hosts + top-20 portas, salvando os IPs vivos
./rec_ping.sh 192.168.56.0/24 -p top -o vivos.txt

# Faixa de hosts, portas específicas
./rec_ping.sh 192.168.56.10-100 -p 22,80,443,445,3389

# Host único, varredura das 1024 primeiras portas com 2s de timeout
./rec_ping.sh 192.168.56.10 -p 1-1024 -P 2
```

## Exemplo de saída

```
[*] Alvo: 192.168.56.0/30  (192.168.56.1 -> 192.168.56.2, 2 hosts)
[*] Paralelismo: 64 | timeout ping: 1s
[*] Varredura de 4 porta(s)/host | timeout porta: 1s
[*] Fase 1: descoberta de hosts (ICMP)...
[*] Fase 2: varredura de portas nos 2 hosts vivos...

192.168.56.1     TTL=64   Linux/Unix/macOS
    22/tcp    aberta   ssh
    8080/tcp  aberta   http-alt
192.168.56.2     TTL=128  Windows
    3389/tcp  aberta   rdp

[+] 2 de 2 hosts responderam ao ICMP em 1s
[+] 3 porta(s) aberta(s) no total
```

### Palpite de SO pelo TTL

| TTL observado | Palpite             |
|---------------|---------------------|
| ≤ 64          | Linux/Unix/macOS    |
| ≤ 128         | Windows             |
| > 128         | Equipamento de rede |

O TTL diminui a cada salto de roteamento, então é apenas uma pista, não uma identificação confiável.

## Limitações

- **Connect scan, sem privilégio.** Distingue porta aberta de sem resposta, mas não separa "fechada" (RST) de "filtrada" (drop) — em ambos os casos a porta não aparece. Para SYN scan furtivo use `nmap -sS`.
- **Sem detecção de versão.** Após encontrar as portas, rode `nmap -sV -sC` nos alvos para banner, versão e scripts.
- **Hosts que não respondem ao ICMP não são "mortos".** O firewall do Windows bloqueia ICMP echo por padrão e muitos labs filtram ICMP. Confirme na mesma rede com `arp-scan -l` ou `nmap -sn -PR`, e em redes roteadas com `nmap -sn -PS`.
- **Barulhento.** ICMP e TCP connect geram ruído e logs; em engagements monitorados isso levanta alertas.

## Fluxo de trabalho sugerido

```bash
# 1. Descobrir hosts e portas, salvando os vivos
./rec_ping.sh 10.0.0.0/24 -p top -o vivos.txt

# 2. Enumerar serviços dos hosts encontrados
nmap -sV -sC -iL vivos.txt -oA nmap_servicos
```

