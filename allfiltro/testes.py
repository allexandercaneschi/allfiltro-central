"""Links de teste de bloqueio por categoria (tela Testes de bloqueio).

Cada categoria ganha um dominio de teste proprio, <chave>.allfiltro.test, incluido
a mao na categoria (entrada manual: nao passa pelos protegidos). O TLD .test e
reservado (RFC 6761): nao existe na internet, nao cai na whitelist do pfBlockerNG
(que libera *.alltecnologias.com.br e *.alltecnologias.online) e o coletor do
pfSense nao manda esses acessos para o painel de navegacao. No aparelho do cliente:
  - bloqueado     -> aparece a pagina de bloqueio do ALL Filtros
  - nao bloqueado -> o navegador diz que o site nao foi encontrado
Ao lado, alguns sites reais da categoria na versao ativa, que respondem no DNS.
"""
import random
import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as FuturesTimeout

from .arquivos import contem
from .montagem import _desinv, _inv, dir_versao

BASE = "allfiltro.test"
COMENTARIO = "Domínio de teste do ALL Filtros (tela Testes de bloqueio)"
EXEMPLOS = 4          # sites reais mostrados por categoria
AMOSTRA = 40          # candidatos sorteados antes de conferir o DNS
LIMITE_LEITURA = 2_000_000  # arquivo .rev menor que isso e lido inteiro
ESPERA_DNS = 4        # segundos procurando sites que respondem
# Categorias perigosas: so o dominio de teste, nunca um site real para abrir no cliente
SEM_EXEMPLOS = {"malware", "phishing", "ataques-ddos", "mineracao-cripto", "hacking", "material-perigoso"}

_SUFIXO2 = {"com", "net", "org", "gov", "edu", "mil", "art", "blog", "app", "eco", "emp", "eng", "ind", "inf",
            "med", "adv", "arq", "jus", "leg", "mp", "tv", "nom", "co", "ac", "or", "ne", "go"}
_cache: dict = {}
_trava = threading.Lock()


def dominio_teste(chave: str) -> str:
    return f"{chave}.{BASE}"


def _registravel(d: str) -> bool:
    """So o dominio do site (uol.com.br, tiktok.com), sem subdominios: e o que o
    tecnico digita e o que mais provavelmente existe."""
    p = d.split(".")
    if len(p) == 2:
        return not p[1].isdigit()
    return len(p) == 3 and len(p[2]) == 2 and p[1] in _SUFIXO2


def _amostra(rev, n: int, semente: str) -> list:
    tam = rev.stat().st_size
    if tam == 0:
        return []
    rnd = random.Random(semente)
    fonte = []
    with open(rev, "rb") as f:
        if tam <= LIMITE_LEITURA:
            fonte = [l.decode("utf-8", "ignore").rstrip("\n") for l in f]
            rnd.shuffle(fonte)
        else:
            # lista grande (adulto tem milhoes): pula para pontos sorteados do arquivo
            for _ in range(n * 8):
                f.seek(rnd.randrange(tam))
                f.readline()  # descarta o pedaco de linha
                l = f.readline().decode("utf-8", "ignore").rstrip("\n")
                if l:
                    fonte.append(l)
    vistos, out = set(), []
    for l in fonte:
        d = _desinv(l)
        if d in vistos or not _registravel(d) or d.endswith("." + BASE):
            continue
        vistos.add(d)
        out.append(d)
        if len(out) >= n:
            break
    return out


def _responde(d: str) -> bool:
    try:
        socket.getaddrinfo(d, 80, type=socket.SOCK_STREAM)
        return True
    except OSError:
        return False


def exemplos(v, chave: str) -> list:
    """Ate EXEMPLOS sites reais da categoria na versao v que respondem no DNS.
    Para no primeiro que juntar EXEMPLOS ou em ESPERA_DNS segundos (dominio morto
    demora a dar erro); os mais curtos primeiro (costumam ser os mais conhecidos)."""
    if chave in SEM_EXEMPLOS:
        return []
    k = (v.versao, chave)
    with _trava:
        if k in _cache:
            return _cache[k]
    rev = dir_versao(v.versao) / "cat" / chave / "dominios.rev"
    if not rev.exists():
        return []
    cands = sorted(_amostra(rev, AMOSTRA, f"{v.versao}:{chave}"), key=len)
    ordem = {d: i for i, d in enumerate(cands)}
    achados = []
    ex = ThreadPoolExecutor(max_workers=len(cands) or 1)
    futuros = {ex.submit(_responde, d): d for d in cands}
    try:
        for f in as_completed(futuros, timeout=ESPERA_DNS):
            if f.result():
                achados.append(futuros[f])
                if len(achados) >= EXEMPLOS:
                    break
    except FuturesTimeout:
        pass
    ex.shutdown(wait=False, cancel_futures=True)
    res = sorted(achados, key=ordem.get)[:EXEMPLOS]
    with _trava:
        if len(_cache) > 1000:
            _cache.clear()
        _cache[k] = res
    return res


def teste_na_versao(v, chave: str) -> bool:
    """O dominio de teste da categoria ja esta na lista publicada?"""
    rev = dir_versao(v.versao) / "cat" / chave / "dominios.rev"
    return contem(rev, _inv(dominio_teste(chave)))
