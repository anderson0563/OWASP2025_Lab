# Guia do Aluno

## Passo a passo

1. Instale as dependencias de desenvolvimento:

```bash
python -m pip install -r requirements-dev.txt
```

2. Suba o portal vulneravel:

```bash
make up
```

3. Em outro terminal, execute:

```bash
make test-security-lab
```

4. Abra `reports/security_lab_summary.html` e leia o resultado de cada categoria.

5. Reinicie em modo corrigido:

```bash
make down
make up-fixed
```

6. Execute as ferramentas novamente e compare.

## Interpretando relatorios

Cada relatorio contem:

- categoria OWASP;
- endpoint ou fluxo testado;
- status HTTP;
- evidencia segura;
- classificacao `VULNERABLE`, `NOT_VULNERABLE`, `INCONCLUSIVE` ou `ERROR`;
- impacto didatico;
- recomendacao e mitigacao esperada.

## Exercicios

- A01: explique por que alterar `user_id` nao deve controlar autorizacao.
- A02: liste os headers que aparecem no modo corrigido.
- A03: compare dependencias fixadas e nao fixadas.
- A04: explique por que segredo em arquivo de configuracao e um risco.
- A05: compare a busca vulneravel com a busca parametrizada.
- A06: descreva por que tokens previsiveis sao uma falha de desenho.
- A07: teste logout e explique o resultado.
- A08: explique a diferenca entre schema e checksum.
- A09: localize um alerta no modo corrigido.
- A10: compare stack trace exposto com mensagem generica.

