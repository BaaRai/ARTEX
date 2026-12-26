# Laboratório

Três alvos e um toolbox com as ferramentas já instaladas. Rede fixa 172.28.0.0/24.

| Serviço | IP | Papel |
|---|---|---|
| `web` | 172.28.0.20 | soft-404 estável, `/admin` 401, `/private` 403, SQLi error-based em `/api/item?id=` |
| `smb` | 172.28.0.21 | Samba standalone, signing desligado, share `public` legível |
| `dc` | 172.28.0.10 | Samba AD DC, domínio `CORP.LOCAL`, `Administrator:LabPassw0rd!`, DCSync habilitado |
| `dns` | 172.28.0.53 | DNS interno para os registros A/SRV de teste do domínio |
| `member` | 172.28.0.22 | host membro do domínio, signing desligado, share `financeiro` com ACL de domínio |
| `toolbox` | 172.28.0.30 | ffuf, nuclei, sqlmap, netexec, impacket, bloodhound-python, pytest |

> **Aviso:** este laboratório é intencionalmente vulnerável e usa credenciais de teste. Use somente em ambiente isolado; não exponha os serviços a redes não confiáveis.

## Uso

```bash
make lab-up          # sobe o laboratório base e espera ficar pronto
make lab-e2e         # suíte ponta a ponta no toolbox
make lab-down        # derruba e apaga volumes

make lab-ad-up       # base + host membro, provisiona svc.lab e entra no domínio
make lab-ad-e2e      # suíte ponta a ponta da variante AD
make lab-ad-down
```

Fora do toolbox: `127.0.0.1:8080` (web), `127.0.0.1:4445` (smb), `127.0.0.1:1389` (ldap), `127.0.0.1:4446` (smb do dc), `127.0.0.1:4447` (smb do member).

## Resultado esperado

- `enum_content`: `soft404.status == 200`, `/api/item` em `routes`, `/admin` e `/private` em `protected_routes`.
- `validate_sqli`: `baseline.value == "1"`, `confirmed: true`, `confirmation.strong >= 1`, `sqlmap_ran: true`.
- `enum_ad` no DC: `secretsdump_ran: true` e resultado em `secretsdump_ok`; o Samba do laboratório pode rejeitar a extração DRSUAPI, e o erro fica na evidência. `bloodhound_ran: true` com zip quando o DNS do laboratório está disponível.
- `enum_ad` no smb: `signing_disabled: true`, `relay_candidate: true`, `stopped_at` preenchido.
- `enum_ad` no member com credencial: `relay_candidate: true` e `financeiro` em `shares_raw`.
- `enum_ad` no member sem credencial: `relay_candidate: false` (share exige domínio).
