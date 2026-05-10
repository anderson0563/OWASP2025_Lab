# Portal OWASP 2025 Lab

Portal Flask didatico com dados ficticios e comportamento alternavel por `VULNERABLE=true` ou `VULNERABLE=false`.

## Execucao local

```bash
python -m portal.app.main
```

Usuarios ficticios:

- `aluno` / `aluno123`
- `professor` / `professor123`
- `admin` / `admin123`
- `auditor` / `auditor123`
- `usuario_bloqueado` / `bloqueado123`

Em modo vulneravel, `default_admin` / `default123` fica ativo para demonstrar configuracao insegura. Em modo corrigido, essa conta fica bloqueada.

