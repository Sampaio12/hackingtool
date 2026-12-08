#!/usr/bin/env python3
"""
hackingtool — Kit defensivo de segurança em Python.

Um só comando, três ferramentas para estudar e proteger:
  1. senha — avalia uma senha de exemplo e gera uma senha forte
  2. scan  — inventário de portas abertas na SUA rede
  3. log   — detecta força bruta em logs SSH

Uso defensivo e educacional. Use apenas na sua rede, nos seus
servidores, ou com autorização explícita do dono.

Exemplos:
    python hackingtool.py senha --avaliar "Teste123!"
    python hackingtool.py senha --gerar 16
    python hackingtool.py scan --host 127.0.0.1
    python hackingtool.py log --log exemplo_auth.log --limite 5
"""
import argparse
import re
import secrets
import socket
import string
import sys
from collections import Counter, defaultdict

SIMBOLOS = "!@#$%&*?+-="
TAMANHO_MINIMO = 8
TAMANHO_MAXIMO = 1024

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
    r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
)
PADRAO_ACEITO = re.compile(
    r"Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)"
)


# ---------- senha ----------
def avaliar_senha(senha):
    nota = 0
    pontos = []
    if len(senha) >= 12:
        nota += 2
        pontos.append("tamanho >= 12")
    elif len(senha) >= 8:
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
    if senha.lower() in ("123456", "senha", "password", "admin", "12345678"):
        nota = 0
        pontos.append("senha muito comum — troque imediatamente")
    veredito = "Forte ✅" if nota >= 5 else "Média ⚠️" if nota >= 3 else "Fraca ❌"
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


def cmd_senha(args):
    if args.avaliar:
        veredito, nota, pontos = avaliar_senha(args.avaliar)
        print(f"Senha: {'*' * len(args.avaliar)}")
        print(f"Nota: {nota}/6 — {veredito}")
        for p in pontos:
            print(f"  - {p}")
    if args.gerar is not None:
        try:
            senha = gerar_senha(args.gerar)
        except ValueError as exc:
            print(f"Erro: {exc}", file=sys.stderr)
            raise SystemExit(2)
        print(f"Senha gerada ({args.gerar} caracteres): {senha}")
        print("Guarde-a num gerenciador de senhas. Não a reuse em outros sites.")
    if not args.avaliar and args.gerar is None:
        print("Use --avaliar \"Exemplo123!\" ou --gerar 16")


# ---------- scan ----------
def cmd_scan(args):
    portas = [int(p) for p in args.portas.split(",") if p.strip().isdigit()]
    print(f"Escaneando {args.host} ...")
    abertas = []
    for porta in portas:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            if s.connect_ex((args.host, porta)) == 0:
                abertas.append(porta)
        finally:
            s.close()
    if not abertas:
        print("Nenhuma porta aberta entre as verificadas. Bom sinal.")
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
        with open(args.log, encoding="utf-8", errors="ignore") as f:
            for linha in f:
                m = PADRAO_FALHA.search(linha)
                if m:
                    usuario, ip = m.groups()
                    tentativas[ip] += 1
                    usuarios_por_ip[ip].add(usuario)
                    total_falhas += 1
    except FileNotFoundError:
        print(f"Arquivo não encontrado: {args.log}", file=sys.stderr)
        sys.exit(2)

    print("=== hackingtool — Detector de força bruta SSH ===")
    print(f"Total de tentativas falhas: {total_falhas}")
    print(f"IPs distintos com falha: {len(tentativas)}")
    suspeitos = {ip: n for ip, n in tentativas.items() if n >= args.limite}
    print(f"IPs suspeitos (>= {args.limite} falhas): {len(suspeitos)}")
    for ip, n in sorted(suspeitos.items(), key=lambda x: -x[1]):
        usuarios = ", ".join(sorted(usuarios_por_ip[ip]))
        print(f"  - {ip}: {n} falhas | usuários tentados: {usuarios}")
    if not suspeitos:
        print("  Nenhum IP acima do limite. Bom sinal.")


def main():
    parser = argparse.ArgumentParser(
        description="hackingtool — kit defensivo de segurança em Python"
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    p_senha = sub.add_parser("senha", help="Avaliar ou gerar senha forte")
    p_senha.add_argument("--avaliar", help="Senha de exemplo (nunca a real)")
    p_senha.add_argument("--gerar", type=int, metavar="N", help="Gerar senha com N caracteres")
    p_senha.set_defaults(func=cmd_senha)

    p_scan = sub.add_parser("scan", help="Inventário de portas da rede local")
    p_scan.add_argument("--host", required=True, help="Host da sua rede")
    p_scan.add_argument("--portas", default="21,22,23,80,443,3306,5432,6379,8080")
    p_scan.set_defaults(func=cmd_scan)

    p_log = sub.add_parser("log", help="Detectar força bruta em log SSH")
    p_log.add_argument("--log", required=True, help="Caminho do arquivo de log")
    p_log.add_argument("--limite", type=int, default=5)
    p_log.set_defaults(func=cmd_log)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
