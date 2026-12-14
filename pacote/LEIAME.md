# Pacote pfSense (ALL Filtros)

`all-filtros.sh` é o instalador publicado na Central (3.0.8, sha256 `ba5389d0...`), com os
arquivos do filtro embutidos em tar.gz/base64. `mudancas-sobre-3.0.7.patch` mostra o que a 3.0.8 mudou.

## Regra que não pode se perder

No `usr/local/pkg/allfiltro_dns.py`, as categorias `publicite` e `dns-criptografado` respondem
resposta nula (`0.0.0.0` / `::`), nunca a página de bloqueio. Com a página, o app do banco recebe
um certificado estranho e derruba a sessão. A Central recusa publicar pacote sem isso
(`allfiltro/pacotes.py`, teste `tests/test_trava_pacote.py`).

## Ao corrigir algo num firewall

O ajuste feito à mão some no próximo reinício ou queda de link, porque o pfSense reinstala o pacote.
Leve a correção ao pacote, gere versão nova, teste num firewall no canal `teste`, promova a `estavel`
e atualize este diretório.
