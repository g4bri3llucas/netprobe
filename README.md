# netprobe

[![CI](https://github.com/g4bri3llucas/netprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/g4bri3llucas/netprobe/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/g4-netprobe)](https://pypi.org/project/g4-netprobe/)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-green)

Scanner de portas TCP assíncrono em Python, com captura de banner, identificação de
serviços, inspeção de certificados TLS e comparação entre varreduras.

Escrito só com a biblioteca padrão: **nenhuma dependência em tempo de execução**.

## Funcionalidades

- **Scan TCP assíncrono** com `asyncio`: centenas de conexões simultâneas, limite de
  taxa (`--rate`) e novas tentativas para portas filtradas.
- **Alvos flexíveis**: IP, CIDR (`10.0.0.0/24`), intervalo (`10.0.0.1-20`), hostname
  ou lista em arquivo (`@alvos.txt`), com exclusões (`--exclude`).
- **Captura de banner**: lê a saudação do serviço (SSH, FTP, SMTP...) ou envia um
  `HEAD` HTTP inofensivo quando o servidor espera o cliente falar primeiro.
- **Identificação de serviços** por assinatura (SSH, HTTP, FTP, SMTP, POP3, IMAP,
  MySQL, Redis, Telnet, VNC), com produto e versão.
- **Inspeção TLS**: versão do protocolo, cifra, subject, issuer, SANs e validade.
  Aponta certificado não confiável, protocolo obsoleto (SSLv3, TLS 1.0/1.1) e
  certificado perto de expirar.
- **Relatórios** em tabela colorida no terminal, JSON, CSV e Markdown.
- **Modo diff**: compara dois relatórios e mostra o que abriu, fechou ou mudou.
  Ideal para monitorar uma rede ao longo do tempo.

## Instalação

Requer Python 3.10 ou mais recente. O pacote se chama `g4-netprobe` no PyPI, e o
comando instalado é `netprobe`.

Com [pipx](https://pipx.pypa.io), que instala ferramentas de linha de comando
isoladas (recomendado):

```bash
pipx install g4-netprobe
```

Ou com pip, dentro de um ambiente virtual:

```bash
pip install g4-netprobe
```

Depois:

```bash
netprobe --version
```

## Uso

### Scan

```bash
# 100 portas mais comuns de uma rede /24
netprobe scan 192.168.0.0/24

# portas específicas, salvando relatório em JSON
netprobe scan scanme.nmap.org -p 22,80,443 -o relatorio.json

# intervalo de portas, mais devagar e sem banners
netprobe scan 10.0.0.1-20 -p 1-1024 --rate 200 --no-banners

# alvos de um arquivo, pulando um host
netprobe scan @alvos.txt --exclude 10.0.0.1
```

Exemplo de saída:

```text
HOST       PORT  SERVICE  VERSION        TLS                   BANNER
10.0.0.5   22    ssh      OpenSSH 9.6p1                        SSH-2.0-OpenSSH_9.6p1
10.0.0.5   443   https    nginx 1.24.0   TLSv1.3 UNTRUSTED 364d

Issues:
  10.0.0.5:443  untrusted certificate: self-signed certificate

1 host(s), ports top100 in 1.32s: 2 open, 98 closed, 0 filtered
```

Principais opções:

| Opção | Descrição | Padrão |
|---|---|---|
| `-p, --ports` | `22,80,8000-8100`, `top100` ou `all` | `top100` |
| `-t, --timeout` | segundos de espera por conexão | `1.0` |
| `-c, --concurrency` | conexões simultâneas | `500` |
| `--rate N` | no máximo N conexões novas por segundo | sem limite |
| `--retries` | tentativas extras para portas filtradas | `1` |
| `--exclude IP/CIDR` | nunca escanear estes endereços (repetível) | |
| `--no-banners` | não captura banners | |
| `--no-tls` | não inspeciona TLS | |
| `--cafile` | CA extra para validar certificados | |
| `--max-hosts` | recusa scans maiores que isso | `65536` |
| `-o, --output` | salva relatório (formato pela extensão) | |
| `--format` | força o formato: `json`, `csv` ou `md` | |
| `-q, --quiet` | sem progresso e sem tabela | |
| `--no-color` | saída sem cores (também respeita `NO_COLOR`) | |

### Diff

Compare dois relatórios JSON para ver o que mudou entre duas varreduras:

```bash
netprobe scan 192.168.0.0/24 -o scans/segunda.json -q
# ... alguns dias depois ...
netprobe scan 192.168.0.0/24 -o scans/sexta.json -q
netprobe diff scans/segunda.json scans/sexta.json
```

```text
comparing 2026-12-07T10:00:00+00:00 -> 2026-12-11T10:00:00+00:00

+ 192.168.0.10:6379  opened  redis
- 192.168.0.10:21  closed  ftp vsFTPd 3.0.3
~ 192.168.0.10:22  changed
    version: 9.6p1 -> 9.7p1

1 opened, 1 closed, 1 changed, 4 unchanged
```

- `+` porta que abriu, `-` porta que fechou, `~` porta que mudou (serviço, versão,
  certificado, protocolo TLS ou problemas encontrados).
- Uma porta fora do escopo do novo scan aparece como `?` em vez de "fechada".
- As portas são comparadas pelo **host** informado, então um domínio atrás de CDN
  que troca de IP não gera mudanças falsas.
- `--json` gera saída para outros programas.

### Códigos de saída

| Código | `scan` | `diff` |
|---|---|---|
| `0` | sucesso | nenhuma mudança |
| `1` | | há mudanças |
| `2` | erro (alvo, porta ou arquivo inválido) | erro (relatório inválido) |
| `130` | interrompido com Ctrl+C | interrompido com Ctrl+C |

O `diff` segue a convenção do `diff(1)`, então dá para usar em scripts e cron:

```bash
netprobe diff ontem.json hoje.json > /dev/null
[ $? -eq 1 ] && echo "a rede mudou!"
```

## Segurança

- **Connect scan**: usa conexões TCP completas do sistema operacional. Não precisa de
  root nem de pacotes crus.
- **Saída sanitizada**: banners vêm da máquina escaneada e podem conter códigos ANSI
  maliciosos. Todo texto externo passa por uma sanitização antes de ir ao terminal.
- **CSV injection**: células que começam com `=`, `+`, `-` ou `@` são escapadas, para
  que planilhas não executem fórmulas vindas de um banner hostil.
- **Markdown escapado**: `|` e crases em banners não quebram a tabela do relatório.
- **Relatórios validados**: o `diff` confere a estrutura do JSON antes de usar e
  sanitiza os valores, então um relatório adulterado não ataca o terminal.
- **Limites**: `--max-hosts` evita varreduras gigantes por engano (ex.: `/8`).

## Desenvolvimento

```bash
git clone https://github.com/g4bri3llucas/netprobe.git
cd netprobe
python3 -m venv .venv
source .venv/bin/activate        # no Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest              # testes
ruff check .        # lint
ruff format .       # formatação
```

O CI roda lint e testes em Ubuntu e Windows, com Python 3.10 a 3.14, a cada push.

Estrutura do código:

```text
src/netprobe/
├── cli.py        comandos scan e diff
├── targets.py    expansão de IPs, CIDR, intervalos e exclusões
├── ports.py      especificação de portas (22,80,1-1024,top100,all)
├── scanner.py    scanner TCP assíncrono, retries e rate limit
├── probes.py     captura de banner
├── services.py   identificação de serviços e sanitização de texto
├── tls.py        inspeção de certificados e protocolo TLS
├── output.py     tabela, JSON, CSV e Markdown
└── diff.py       comparação entre relatórios
```

### Publicando uma versão

1. Atualize `__version__` em `src/netprobe/__init__.py` e o `CHANGELOG.md`.
2. Faça o commit e crie a tag: `git tag -a v0.3.0 -m "netprobe 0.3.0"`.
3. Envie a tag: `git push origin v0.3.0`.

O workflow `release.yml` roda o CI, gera o pacote, publica no PyPI via
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/) (sem tokens
guardados no repositório) e cria a release no GitHub com os arquivos anexados.

## Aviso legal

Use apenas em sistemas que você possui ou para os quais tem **autorização explícita**
por escrito. Varreduras não autorizadas podem ser crime (no Brasil, Lei 12.737/2012).

## Licença

[MIT](https://github.com/g4bri3llucas/netprobe/blob/main/LICENSE) © 2026 Gabriel Lucas