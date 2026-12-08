#!/usr/bin/env python3
"""hackingtool — defensive local security helpers.

Use only on networks and systems you own or are explicitly authorized to test.
"""
import argparse
import getpass
import ipaddress
import re
import secrets
import socket
import string
import sys
from collections import Counter, defaultdict

SIMBOLOS = "!@#$%&*?+-="
TAMANHO_MINIMO = 8
TAMANHO_MAXIMO = 1024
MAX_PORTAS_POR_SCAN = 256

PORTAS_COMUNS = {
    21: ("FTP", "alto — transfere senha sem criptografia"),
    22: ("SSH", "médio — verifique se usa chave, não senha"),
    23: ("Telnet", "alto — nunca exponha Telnet"),
    80: ("HTTP", "baixo — prefira HTTPS"),
    443: ("HTTPS", "baixo"),
    3306: ("MySQL", "alto — não exponha banco à internet"),
    5432: ("PostgreSQL", "alto — não exponha banco à internet"),
    6379: ("Redis", "alto — não exponha sem senha"),
    8080: ("HTTP alternativo", "médio"),
}

PADRAO_FALHA = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from (\S+)"
)
COMMON_PASSWORDS = {
    "123456", "12345678", "password", "password123", "senha", "senha123",
    "admin", "admin123", "qwerty", "qwerty123", "letmein", "welcome",
    "iloveyou",
}


def avaliar_senha(senha):
    """Heuristic example-password score; not a password breach/dictionary check."""
    if not isinstance(senha, str) or not senha or len(senha) > TAMANHO_MAXIMO:
        raise ValueError("A senha deve ser texto com 1 a 1024 caracteres.")
    nota = 0
    pontos = []
    if len(senha) >= 12:
        nota += 2
        pontos.append("tamanho >= 12")
    elif len(senha) >= TAMANHO_MINIMO:
        nota += 1
        pontos.append("tamanho >= 8")
    else:
        pontos.append("curta demais (menos de 8 caracteres)")
    for nome, padrao in [
        ("letra maiúscula", r"[A-Z]"),
        ("letra minúscula", r"[a-z]"),
        ("número", r"\d"),
        ("símbolo", r"[!@#$%&*?+\-=]"),
    ]:
        if re.search(padrao, senha):
            nota += 1
            pontos.append(f"tem {nome}")
        else:
            pontos.append(f"falta {nome}")
    normalized = re.sub(r"[^a-z0-9]", "", senha.lower())
    if normalized in COMMON_PASSWORDS:
        nota = 0
        pontos.append("senha comum — não a utilize")
    veredito = "Forte (heurística) ✅" if nota >= 5 else "Média ⚠️" if nota >= 3 else "Fraca ❌"
    return veredito, nota, pontos


def gerar_senha(tamanho=16):
    """Gera uma senha forte com CSPRNG e tamanho validado."""
    if not isinstance(tamanho, int) or isinstance(tamanho, bool):
        raise ValueError("O tamanho deve ser um número inteiro.")
    if not TAMANHO_MINIMO <= tamanho <= TAMANHO_MAXIMO:
        raise ValueError(
            f"O tamanho deve estar entre {TAMANHO_MINIMO} e {TAMANHO_MAXIMO} caracteres."
        )
    grupos = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SIMBOLOS)
    caracteres = [secrets.choice(grupo) for grupo in grupos]
    alfabeto = "".join(grupos)
    caracteres.extend(secrets.choice(alfabeto) for _ in range(tamanho - len(caracteres)))
    secrets.SystemRandom().shuffle(caracteres)
    return "".join(caracteres)


def parse_private_host(value):
    """Accept private, loopback, or link-local IP literals only; never resolve DNS."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use um endereço IP literal, não um hostname.") from exc
    allowed_networks = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("::1/128"),
    )
    if not any(address.version == network.version and address in network for network in allowed_networks):
        raise argparse.ArgumentTypeError(
            "Por segurança, o scan aceita apenas RFC1918, ULA, loopback ou link-local."
        )
    if address.is_multicast or address.is_unspecified or address.is_reserved:
        raise argparse.ArgumentTypeError("Endereço IP não permitido para scan.")
    return str(address)


def parse_portas(value):
    try:
        raw = [item.strip() for item in value.split(",")]
        if not raw or any(not item for item in raw):
            raise ValueError
        portas = [int(item) for item in raw]
    except (AttributeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("Informe portas inteiras separadas por vírgula.") from exc
    if len(portas) > MAX_PORTAS_POR_SCAN:
        raise argparse.ArgumentTypeError(f"Limite de {MAX_PORTAS_POR_SCAN} portas por scan.")
    if any(porta < 1 or porta > 65535 for porta in portas):
        raise argparse.ArgumentTypeError("As portas devem estar entre 1 e 65535.")
    if len(set(portas)) != len(portas):
        raise argparse.ArgumentTypeError("Não repita portas na lista.")
    return portas


def positive_int(value):
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("Informe um inteiro positivo.") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("O limite deve ser maior que zero.")
    return parsed


# ---------- senha ----------
def cmd_senha(args):
    if args.avaliar:
        try:
            senha = getpass.getpass("Senha de exemplo (entrada oculta; não use sua senha real): ")
            veredito, nota, pontos = avaliar_senha(senha)
        except (EOFError, ValueError) as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            raise SystemExit(2)
        print(f"Nota: {nota}/6 — {veredito}")
        for ponto in pontos:
            print(f"  - {ponto}")
        print("A avaliação é heurística e não consulta bases de senhas vazadas.")
    if args.gerar is not None:
        try:
            senha = gerar_senha(args.gerar)
        except ValueError as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            raise SystemExit(2)
        print(f"Senha gerada ({args.gerar} caracteres): {senha}")
        print("Guarde-a num gerenciador de senhas. Não a reuse em outros sites.")
    if not args.avaliar and args.gerar is None:
        print("Use --avaliar (entrada oculta) ou --gerar 16")


# ---------- scan ----------
def cmd_scan(args):
    try:
        host = parse_private_host(args.host)
        portas = args.portas if isinstance(args.portas, list) else parse_portas(args.portas)
    except argparse.ArgumentTypeError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        raise SystemExit(2)

    print(f"Inventário defensivo de {host} — {len(portas)} portas")
    abertas = []
    for porta in portas:
        sock = None
        try:
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(0.5)
            destination = (host, porta, 0, 0) if family == socket.AF_INET6 else (host, porta)
            if sock.connect_ex(destination) == 0:
                abertas.append(porta)
        except OSError as exc:
            print(f"Aviso: não foi possível verificar {porta}/tcp: {exc}", file=sys.stderr)
        finally:
            if sock is not None:
                sock.close()
    if not abertas:
        print("Nenhuma porta aberta entre as verificadas.")
        return
    print(f"\nPortas abertas: {len(abertas)}")
    for porta in abertas:
        servico, risco = PORTAS_COMUNS.get(porta, ("Desconhecido", "verifique manualmente"))
        print(f"  - {porta}/tcp {servico}: risco {risco}")
    print("\nRecomendação: feche o que não usa e nunca exponha banco de dados à internet.")


# ---------- log ----------
def cmd_log(args):
    tentativas = Counter()
    usuarios_por_ip = defaultdict(set)
    total_falhas = 0
    try:
        with open(args.log, encoding="utf-8", errors="replace") as arquivo:
            for linha in arquivo:
                match = PADRAO_FALHA.search(linha)
                if not match:
                    continue
                usuario, ip_texto = match.groups()
                try:
                    ip = str(ipaddress.ip_address(ip_texto))
                except ValueError:
                    continue
                tentativas[ip] += 1
                usuarios_por_ip[ip].add(usuario)
                total_falhas += 1
    except OSError as exc:
        print(f"Não foi possível ler o log: {exc}", file=sys.stderr)
        raise SystemExit(2)

    print("=== hackingtool — Detector de força bruta SSH ===")
    print(f"Total de tentativas falhas: {total_falhas}")
    print(f"IPs distintos com falha: {len(tentativas)}")
    suspeitos = {ip: n for ip, n in tentativas.items() if n >= args.limite}
    print(f"IPs suspeitos (>= {args.limite} falhas): {len(suspeitos)}")
    for ip, quantidade in sorted(suspeitos.items(), key=lambda item: -item[1]):
        usuarios = ", ".join(sorted(usuarios_por_ip[ip]))
        print(f"  - {ip}: {quantidade} falhas | usuários tentados: {usuarios}")
    if not suspeitos:
        print("  Nenhum IP acima do limite.")


def main():
    parser = argparse.ArgumentParser(
        description="hackingtool — kit defensivo de segurança em Python"
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    p_senha = sub.add_parser("senha", help="Avaliar ou gerar senha forte")
    p_senha.add_argument("--avaliar", action="store_true", help="Solicitar senha de exemplo com entrada oculta")
    p_senha.add_argument("--gerar", type=int, metavar="N", help="Gerar senha com N caracteres")
    p_senha.set_defaults(func=cmd_senha)

    p_scan = sub.add_parser("scan", help="Inventário de portas privadas/locais")
    p_scan.add_argument("--host", required=True, type=parse_private_host,
                        help="IP privado, loopback ou link-local (sem hostname)")
    p_scan.add_argument("--portas", type=parse_portas,
                        default=parse_portas("21,22,23,80,443,3306,5432,6379,8080"))
    p_scan.set_defaults(func=cmd_scan)

    p_log = sub.add_parser("log", help="Detectar força bruta em log SSH")
    p_log.add_argument("--log", required=True, help="Caminho do arquivo de log")
    p_log.add_argument("--limite", type=positive_int, default=5)
    p_log.set_defaults(func=cmd_log)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
