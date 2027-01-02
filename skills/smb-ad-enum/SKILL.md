---
name: smb-ad-enum
description: Enumera SMB e Active Directory (sessão, shares, usuários, grupos, BloodHound) e avalia relay.
quando_usar: Alvo Windows ou DC em escopo; após descobrir 445/389/88 abertos.
pre_requisitos: nxc ou crackmapexec; impacket (`impacket-secretsdump` ou `secretsdump.py`); credencial ou sessão nula; escopo com o DC.
ferramentas: nxc, crackmapexec, impacket-secretsdump, bloodhound-python, responder
saida: <out>/evidence.json, <out>/evidence.txt, <out>/raw/, <out>/bloodhound/
risco: high
exit: 0 ok, 2 args, 3 ferramenta ausente
---

# Enumeração SMB e AD

## Procedimento
1. `scripts/enum_ad.py --target <host> --domain <dominio> --out <dir>` (credencial opcional).
2. Ordem fixa: assinatura SMB, shares, usuários e grupos por LDAP, secretsdump se houver credencial, BloodHound se pedido.
3. `relay_candidate` é calculado antes do corte por falta de credencial: sessão nula com signing desligado e share legível já é candidato.
4. Mapeie relação de confiança e caminho compartilhado antes de sugerir relay.
5. Finding só com a resposta do DC capturada.

## Regras
- Sem credencial, o script para depois de shares e grava `stopped_at`. `relay_candidate` sai preenchido nesse caminho — é o cenário de relay.
- `secretsdump` é ruidoso e pode travar conta: `-just-dc-user <user>` sempre que houver usuário.
- Quando executado, `secretsdump_ok` sinaliza saída sem erro explícito; `null` significa que foi pulado. Consulte `secretsdump_tail` e `tool_log` antes de tratar como sucesso.
- `--no-secretsdump` para alvo sensível a lockout; a evidência grava `secretsdump_skip`.
- Sem `--user` o secretsdump é pulado: o alvo do impacket exige `dominio/usuario@host`.
- Alvo por nome: o script resolve e passa `-target-ip`, com o nome no posicional.
- Senha com `:` ou `@` quebra o alvo `dominio/user:senha@host`: a evidência marca `sd_target_unsafe: true`. Com hash, prefira `--hashes`.
- BloodHound só roda com `--bloodhound` **e** credencial utilizável **e** `bloodhound-python` no PATH. Caso contrário a evidência grava `bloodhound_skip` com o motivo — nunca falha calado. Use `--dns-server` quando o DNS do domínio não estiver no servidor do alvo.
- Relay só é candidato com **assinatura SMB desligada**. Sem isso, não sugira.
- Assinatura é detectada pela saída padrão do `nxc smb` (`signing:False`). Se o cliente não informa signing, a evidência não deve inferir que relay é possível.

## Falhas comuns
- `responder` não é executável pelo script (precisa de interface); é só diagnóstico.
- `bloodhound_files: []` com `bloodhound_ran: true`: falha de DNS. Passe `--target` como IP do DC, não como nome.
- Coleção parcial (`-c All` em DC grande): reduza para `-c Group,Trusts,ACL` e colete o resto depois.
- `nxc` e `crackmapexec` são o mesmo projeto: o script prefere `nxc`.
- `SMB Signing: Enabled` em todos os hosts: relay não é vetor; descarte e siga para creds.
- Shares vazio com signing desligado não gera `relay_candidate`: sem share legível o relay não tem alvo.
