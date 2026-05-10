# Guia do Professor

## Objetivos de aprendizagem

- Reconhecer as 10 categorias OWASP Top 10:2025 no contexto de uma aplicacao web.
- Comparar evidencia exploravel em laboratorio com mitigacao no servidor.
- Discutir limites eticos: testes apenas em ambiente proprio e autorizado.
- Ler relatorios JSON/HTML e transformar evidencias em recomendacoes tecnicas.

## Roteiro sugerido

1. Apresente o aviso etico e a trava de alvo local das ferramentas.
2. Suba o portal em modo vulneravel com `make up`.
3. Execute `make test-security-lab` e abra `reports/security_lab_summary.html`.
4. Divida a turma por categorias OWASP e peca que cada grupo explique causa raiz, evidencia e mitigacao.
5. Reinicie em modo corrigido com `make up-fixed`.
6. Execute novamente as ferramentas e compare as classificacoes.
7. Feche com discussao sobre controles no servidor, logs, cadeia de suprimentos e tratamento de excecoes.

## Perguntas para discussao

- Qual diferenca entre detectar uma falha e comprovar impacto de forma segura?
- Por que controles apenas no front-end nao bastam?
- Como logs podem ajudar ou atrapalhar uma resposta a incidentes?
- O que muda quando uma dependencia nao esta fixada ou assinada?
- Quais mitigacoes precisam ser automatizadas em CI/CD?

## Atividades praticas

- Mapear uma evidencia de cada ferramenta para o trecho de codigo correspondente.
- Criar uma pull request ficticia descrevendo a correcao de A01, A05 ou A07.
- Comparar JSON e HTML de modo vulneravel versus corrigido.
- Escrever uma politica curta de aprovacao de dependencias para A03.

