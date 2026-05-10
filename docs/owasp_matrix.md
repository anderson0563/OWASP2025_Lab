# Matriz OWASP Top 10:2025

| Categoria | Rota vulneravel principal | Ferramenta | Risco demonstrado | Mitigacao implementada |
|---|---|---|---|---|
| A01 Broken Access Control | `/api/documents`, `/admin`, `/api/profile/role` | `tools/a01_access_control/test_a01.py` | IDOR, RBAC ausente, alteracao indevida de papel | Propriedade do recurso e RBAC servidor |
| A02 Security Misconfiguration | `/health`, `/config/dev-config.json`, `/public-bucket/demo.txt` | `tools/a02_misconfiguration/test_a02.py` | Debug, CORS aberto, headers ausentes, conta padrao | Headers, CORS restrito, debug off |
| A03 Software Supply Chain Failures | `/api/a03/supply-chain` | `tools/a03_supply_chain/test_a03.py` | Dependencias sem pin, sem lockfile/SBOM | Pins, lockfile, SBOM e integridade |
| A04 Cryptographic Failures | `/api/a04/crypto-state`, `/api/a04/cookie-demo` | `tools/a04_crypto_failures/test_a04.py` | Segredo exposto, hash fraco, cookie inseguro | Hash forte, mascaramento, flags de cookie |
| A05 Injection | `/api/search`, `/comments` | `tools/a05_injection/test_a05.py` | SQL injection didatico e reflexao sem escaping | ORM parametrizado e escaping |
| A06 Insecure Design | `/api/password-reset/*`, `/api/approval/finalize`, `/api/operations/transfer` | `tools/a06_insecure_design/test_a06.py` | Token previsivel, pulo de etapa, regra no cliente | Token forte, estado servidor, limite servidor |
| A07 Authentication Failures | `/login`, `/logout`, `/api/register` | `tools/a07_auth_failures/test_a07.py` | Senha fraca, enumeracao, sessao persistente | Politica de senha, erro generico, logout real |
| A08 Software or Data Integrity Failures | `/api/config/import`, `/api/plugins/load`, `/api/update/apply` | `tools/a08_integrity_failures/test_a08.py` | Artefatos sem schema, assinatura ou checksum | Schema, assinatura e checksum |
| A09 Security Logging and Alerting Failures | `/api/logs` | `tools/a09_logging_alerting/test_a09.py` | Falta de alerta e dados sensiveis em log | Auditoria completa e mascaramento |
| A10 Mishandling of Exceptional Conditions | `/api/a10/*` | `tools/a10_exceptional_conditions/test_a10.py` | Fail open, stack trace e estado parcial | Fail closed, handler e rollback |

