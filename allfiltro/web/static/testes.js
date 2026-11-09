/* Tela Testes de bloqueio: busca os sites reais de cada categoria (4 por vez)
 * e copia links para a area de transferencia. Sem script inline (CSP). */
(function () {
  "use strict";

  function copiar(texto, botao) {
    function ok() {
      var antes = botao.textContent;
      botao.textContent = "Copiado";
      setTimeout(function () { botao.textContent = antes; }, 1500);
    }
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(texto).then(ok, function () { manual(texto); ok(); });
    } else {
      manual(texto);
      ok();
    }
  }

  function manual(texto) {
    var t = document.createElement("textarea");
    t.value = texto;
    t.setAttribute("readonly", "");
    t.style.position = "fixed";
    t.style.opacity = "0";
    document.body.appendChild(t);
    t.select();
    try { document.execCommand("copy"); } catch (e) { /* sem suporte */ }
    document.body.removeChild(t);
  }

  document.addEventListener("click", function (ev) {
    var b = ev.target.closest(".js-copiar");
    if (b) {
      ev.preventDefault();
      copiar(b.getAttribute("data-texto"), b);
    }
  });

  function botao(texto, rotulo) {
    var b = document.createElement("button");
    b.type = "button";
    b.className = "botao pequeno js-copiar";
    b.setAttribute("data-texto", texto);
    b.textContent = rotulo;
    return b;
  }

  function preencher(celula, lista, perigosa) {
    celula.textContent = "";
    if (!lista.length) {
      var s = document.createElement("span");
      s.className = "suave";
      s.textContent = perigosa ? "categoria perigosa: use só o domínio de teste"
                               : "nenhum site da lista respondeu no DNS agora";
      celula.appendChild(s);
      return;
    }
    lista.forEach(function (d, i) {
      var a = document.createElement("a");
      a.href = "http://" + d + "/";
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.className = "quebra";
      a.textContent = d;
      celula.appendChild(a);
      if (i < lista.length - 1) {
        celula.appendChild(document.createTextNode(" · "));
      }
    });
    celula.appendChild(document.createTextNode(" "));
    celula.appendChild(botao(lista.map(function (d) { return "http://" + d + "/"; }).join("\n"), "Copiar todos"));
  }

  var fila = Array.prototype.slice.call(document.querySelectorAll(".js-exemplos[data-ativa='1']"));
  function proximo() {
    var c = fila.shift();
    if (!c) { return; }
    fetch("/admin/testes/" + encodeURIComponent(c.getAttribute("data-chave")) + "/exemplos",
          { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (r) { if (!r.ok) { throw new Error(r.status); } return r.json(); })
      .then(function (j) { preencher(c, j.exemplos || [], !!j.perigosa); })
      .catch(function () { c.textContent = "erro ao buscar"; })
      .then(proximo);
  }
  for (var i = 0; i < 4; i++) { proximo(); }
})();
