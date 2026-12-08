# hackingtool 🛡️

Kit defensivo de segurança em Python — um só comando, três ferramentas.

## O que ele faz

| Comando | Para que serve |
|---|---|
| `senha` | Avalia a força de uma senha de exemplo (nota 0–6) e gera uma senha forte com tamanho validado (8–1024) |
| `scan` | Inventário de portas abertas na sua rede, com serviço e risco |
| `log` | Detecta tentativas de força bruta em logs SSH e lista os IPs suspeitos |

## Como usar

```bash
# Senha
python hackingtool.py senha --avaliar "Teste123!"
python hackingtool.py senha --gerar 16

# Rede local
python hackingtool.py scan --host 127.0.0.1
python hackingtool.py scan --host 192.168.1.1 --portas 22,80,443,3306

# Log SSH
python hackingtool.py log --log exemplo_auth.log --limite 5
```

## Testes

Execute a suíte automatizada com a biblioteca padrão:

```bash
python -m unittest discover -s tests -v
```

## Por que é útil para uma empresa

Junta em um só lugar três tarefas que um analista júnior de segurança faz no dia a dia: cuidar de credencial, saber o que está exposto na rede e ler um log para detectar um ataque em andamento.

## Uso ético

Ferramenta defensiva e educacional. Escaneie e analise apenas a sua rede, os seus servidores, ou com autorização explícita do dono. Nunca use contra alvos de terceiros.

## Tecnologias

Python 3 (só biblioteca padrão, sem dependências) • `argparse` • `socket` • `secrets` • Regex
