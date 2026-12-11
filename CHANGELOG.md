# Changelog

Todas as mudanças relevantes deste projeto ficam registradas aqui.
O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/)
e o projeto usa [Versionamento Semântico](https://semver.org/lang/pt-BR/).

## [0.2.0] - 2026-12-11

### Adicionado

- Publicação no PyPI como `g4-netprobe` (`pipx install g4-netprobe`).
- Workflow de release: ao enviar uma tag `v*`, roda o CI, publica no PyPI via
  Trusted Publishing e cria a release no GitHub.
- Metadados do pacote: autor, classificadores e links do projeto.

### Alterado

- A versão agora fica só em `src/netprobe/__init__.py`; o `pyproject.toml` lê de lá.
- O CI deixou de rodar sozinho em push de tags (o workflow de release o chama).

## [0.1.0] - 2026-12-11

### Adicionado

- Scan TCP assíncrono com worker pool, rate limit e retries.
- Alvos por IP, CIDR, intervalo, hostname e arquivo, com exclusões.
- Banner grabbing e identificação de serviços.
- Inspeção de certificados TLS.
- Relatórios em tabela, JSON, CSV e Markdown.
- Comando `diff` para comparar dois scans.
- CI em Ubuntu e Windows, Python 3.10 a 3.14.

[0.2.0]: https://github.com/g4bri3llucas/netprobe/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/g4bri3llucas/netprobe/releases/tag/v0.1.0
