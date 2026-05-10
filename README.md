# OWASP 2025 Lab

Bancada didatica local para demonstrar e comparar comportamentos vulneraveis e mitigados das 10 categorias OWASP Top 10:2025 propostas para este laboratorio.

## Aviso etico e legal

Este projeto e exclusivamente educacional. Ele usa apenas usuarios, documentos, tokens, logs e arquivos ficticios. As ferramentas bloqueiam dominios publicos e so executam contra `localhost`, `127.0.0.1`, `host.docker.internal`, nomes internos aprovados do Docker Compose ou CIDRs privados explicitamente configurados por `ALLOWED_LAB_CIDRS`.

Nao use este codigo contra sistemas de terceiros.

## Execucao com Docker

Modo vulneravel:

```bash
make up
```

Modo corrigido:

```bash
make up-fixed
```

Portal: http://localhost:8000

Usuarios ficticios:

- `aluno` / `aluno123`
- `professor` / `professor123`
- `admin` / `admin123`
- `auditor` / `auditor123`
- `usuario_bloqueado` / `bloqueado123`

## Ferramentas

Todas as ferramentas aceitam:

```bash
--base-url --username --password --output-json --output-html --verbose
```

Executar todas:

```bash
make test-security-lab
```

Executar individualmente:

```bash
python tools/a01_access_control/test_a01.py --base-url http://localhost:8000
python tools/a02_misconfiguration/test_a02.py --base-url http://localhost:8000
python tools/a03_supply_chain/test_a03.py --base-url http://localhost:8000
python tools/a04_crypto_failures/test_a04.py --base-url http://localhost:8000
python tools/a05_injection/test_a05.py --base-url http://localhost:8000
python tools/a06_insecure_design/test_a06.py --base-url http://localhost:8000
python tools/a07_auth_failures/test_a07.py --base-url http://localhost:8000
python tools/a08_integrity_failures/test_a08.py --base-url http://localhost:8000
python tools/a09_logging_alerting/test_a09.py --base-url http://localhost:8000
python tools/a10_exceptional_conditions/test_a10.py --base-url http://localhost:8000
```

Os relatorios sao gravados em `reports/` nos formatos JSON e HTML. O agregador cria:

- `reports/security_lab_summary.json`
- `reports/security_lab_summary.html`

## Testes automatizados

```bash
python -m pip install -r requirements-dev.txt
make test
```

## Alternar modo vulneravel/corrigido

O portal le a variavel:

```bash
VULNERABLE=true
VULNERABLE=false
```

Em modo vulneravel, cada rota demonstra a falha de forma controlada. Em modo corrigido, o mesmo fluxo aplica autorizacao, validacao, escaping, integridade, logging ou tratamento seguro conforme a categoria.

## Estrutura

```text
portal/      Portal Flask, modelos, rotas, templates e testes
tools/       Validadores Python por categoria OWASP
reports/     Relatorios gerados
datasets/    Dados ficticios e artefatos didaticos
docs/        Guias de professor, aluno, gabarito tecnico e matriz OWASP
```

