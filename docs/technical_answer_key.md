# Gabarito Tecnico

## A01 Broken Access Control

Causa raiz: `portal/app/routes/lab.py` confia em `user_id` em modo vulneravel e libera `/admin` sem RBAC. Evidencia esperada: aluno acessa documentos do professor e recebe 200 em `/admin`. Mitigacao: RBAC, verificacao de propriedade e 403.

## A02 Security Misconfiguration

Causa raiz: debug, CORS wildcard, headers ausentes, conta `default_admin` ativa e configuracao ficticia exposta. Evidencia esperada: `/config/dev-config.json` retorna segredo ficticio e `Access-Control-Allow-Origin: *`. Mitigacao: headers defensivos, CORS restrito, debug off e conta padrao desativada.

## A03 Software Supply Chain Failures

Causa raiz: dependencias sem versao fixa, lockfile/SBOM ausentes e pacote local sem assinatura simulados em `/api/a03/supply-chain`. Mitigacao: pins exatos, lockfile, SBOM e verificacao de integridade.

## A04 Cryptographic Failures

Causa raiz: senha ficticia em texto claro, hash fraco, segredo em arquivo e cookie didatico sem flags. Mitigacao: hash forte, segredos em ambiente, mascaramento de logs e cookie com `HttpOnly`, `Secure`, `SameSite`.

## A05 Injection

Causa raiz: SQL montado por concatenacao e comentario exibido com `safe` em modo vulneravel. Mitigacao: ORM/parametrizacao, escaping contextual e CSP.

## A06 Insecure Design

Causa raiz: token previsivel, workflow sem estado servidor, troca de email sem confirmacao e limite confiado ao cliente. Mitigacao: token aleatorio com expiracao, validacao de estado e regras no servidor.

## A07 Authentication Failures

Causa raiz: senha fraca aceita, enumeracao de usuario, logout sem invalidar sessao e ausencia de lockout. Mitigacao: politica minima, erro generico, sessao limpa e lockout progressivo.

## A08 Software or Data Integrity Failures

Causa raiz: importacao sem schema/checksum, plugin local sem assinatura e atualizacao sem checksum. Mitigacao: schema, checksum, assinatura didatica e allowlist.

## A09 Security Logging and Alerting Failures

Causa raiz: eventos sensiveis ignorados em modo vulneravel e token ficticio em log. Mitigacao: eventos de autenticacao/autorizacao/perfil, alertas e mascaramento.

## A10 Mishandling of Exceptional Conditions

Causa raiz: fail open, stack trace ao cliente, estado parcial em upload e timeout sem rollback. Mitigacao: fail closed, handler centralizado, rollback e mensagens genericas.

