import base64
import io
import tarfile
from pathlib import Path

import pytest

from allfiltro import pacotes

BOM = """SILENCIOSAS = ('publicite', 'dns-criptografado')
if cat in SILENCIOSAS:
    msg = 'A 0.0.0.0'
"""


def instalador(modulo):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        dados = modulo.encode()
        item = tarfile.TarInfo("usr/local/pkg/allfiltro_dns.py")
        item.size = len(dados)
        tar.addfile(item, io.BytesIO(dados))
    bloco = base64.b64encode(buf.getvalue()).decode()
    return f'#!/bin/sh\n# ALL Filtros\nVERSION="9.9.9"\nprintf \'%s\' \'{bloco}\'\n'.encode()


def test_aceita_pacote_com_a_correcao():
    assert pacotes.validar(instalador(BOM)) == "9.9.9"


@pytest.mark.parametrize("modulo", ["", BOM.replace("'publicite', ", ""), BOM.replace("A 0.0.0.0", "A 10.10.10.1")])
def test_recusa_pacote_sem_a_correcao(modulo):
    with pytest.raises(pacotes.PacoteInvalido):
        pacotes.validar(instalador(modulo))


def test_pacote_do_repositorio_passa():
    arquivo = Path(__file__).resolve().parent.parent / "pacote" / "all-filtros.sh"
    assert pacotes.validar(arquivo.read_bytes())
