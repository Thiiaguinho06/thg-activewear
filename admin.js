// THG Activewear — painel do dono (admin.html).
//
// Segurança: login pelo Supabase Auth (e-mail+senha) e leitura/escrita
// direto no PostgREST com o JWT do usuário. Quem autoriza é o RLS no
// banco (policies restritas ao dono, ver supabase-admin.sql) — a chave
// pública do config.js sozinha não escreve nada, e a service_role
// nunca aparece aqui. Sem login válido, o banco recusa.
(function () {
  "use strict";

  var STATUSES = ["novo", "aguardando_pagamento", "pago", "pagamento_recusado", "cancelado"];
  var STATUS_LABEL = {
    novo: "Novo",
    aguardando_pagamento: "Aguardando pagamento",
    pago: "Pago",
    pagamento_recusado: "Pagamento recusado",
    cancelado: "Cancelado"
  };
  var SESSION_KEY = "thg-admin-session";

  function isId(v) { return Number.isInteger(Number(v)) && Number(v) > 0; }

  function validPrice(v) {
    var n = Number(String(v).replace(",", "."));
    return Number.isFinite(n) && n > 0 && n <= 10000 ? Math.round(n * 100) / 100 : null;
  }
  function validStock(v) {
    var n = Number(v);
    return Number.isInteger(n) && n >= 0 && n <= 9999 ? n : null;
  }
  // Foto de avaliação só vale se for do bucket da própria loja.
  function validReviewPhotoUrl(url, base) {
    var prefix = String(base || "").replace(/\/+$/, "") +
      "/storage/v1/object/public/avaliacoes/";
    return typeof url === "string" && url.length <= 300 &&
      url.indexOf(prefix) === 0 ? url : null;
  }

  // Cliente da API do painel. fetch/storage injetáveis para teste.
  function createClient(opts) {
    var base = String(opts.url || "").replace(/\/+$/, "");
    var anonKey = String(opts.anonKey || "");
    var fetchFn = opts.fetch;
    var storage = opts.storage;
    var session = null;
    try { session = JSON.parse(storage.getItem(SESSION_KEY) || "null"); } catch (e) { session = null; }

    function saveSession(s) {
      session = s;
      if (s) storage.setItem(SESSION_KEY, JSON.stringify(s));
      else storage.removeItem(SESSION_KEY);
    }
    function configured() {
      return !!base && !!anonKey && anonKey.indexOf("COLAR_AQUI") === -1;
    }
    function loggedIn() { return !!(session && session.access_token); }

    async function authRequest(path, body) {
      var resp = await fetchFn(base + path, {
        method: "POST",
        headers: { apikey: anonKey, "Content-Type": "application/json" },
        body: JSON.stringify(body)
      });
      var data = await resp.json().catch(function () { return null; });
      if (!resp.ok || !data || !data.access_token) {
        throw new Error("E-mail ou senha incorretos.");
      }
      saveSession({
        access_token: data.access_token,
        refresh_token: data.refresh_token,
        expires_at: Date.now() + (Number(data.expires_in || 3600) * 1000),
        email: data.user && data.user.email
      });
      return session;
    }

    async function ensureFresh() {
      if (!loggedIn()) throw new Error("Faça login para continuar.");
      if (session.expires_at && Date.now() < session.expires_at - 60000) return;
      if (!session.refresh_token) { saveSession(null); throw new Error("Sessão expirada. Faça login de novo."); }
      try {
        await authRequest("/auth/v1/token?grant_type=refresh_token",
          { refresh_token: session.refresh_token });
      } catch (e) {
        saveSession(null);
        throw new Error("Sessão expirada. Faça login de novo.");
      }
    }

    async function rest(path, init) {
      await ensureFresh();
      init = init || {};
      init.headers = Object.assign({
        apikey: anonKey,
        Authorization: "Bearer " + session.access_token,
        "Content-Type": "application/json",
        Prefer: "return=representation"
      }, init.headers || {});
      var resp = await fetchFn(base + "/rest/v1" + path, init);
      var data = await resp.json().catch(function () { return null; });
      if (resp.status === 401 || resp.status === 403) {
        throw new Error("Acesso negado. Confira se o SQL do painel foi rodado e se este é o login do dono.");
      }
      if (!resp.ok) throw new Error("O banco recusou a operação (HTTP " + resp.status + ").");
      return data;
    }

    // PATCH que exige a linha de volta: se o RLS barrar, volta [] e
    // a gente avisa em vez de fingir que salvou.
    async function patchOne(table, id, fields) {
      if (!isId(id)) throw new Error("Registro inválido.");
      var data = await rest("/" + table + "?id=eq." + Number(id), {
        method: "PATCH", body: JSON.stringify(fields)
      });
      if (!Array.isArray(data) || !data.length) {
        throw new Error("Nada foi alterado — este login não tem permissão de dono.");
      }
      return data[0];
    }

    return {
      configured: configured,
      loggedIn: loggedIn,
      email: function () { return session && session.email; },
      login: function (email, password) {
        if (!configured()) throw new Error("Painel sem configuração do banco (config.js).");
        return authRequest("/auth/v1/token?grant_type=password",
          { email: String(email || "").trim(), password: String(password || "") });
      },
      logout: function () { saveSession(null); },
      listProducts: function () {
        return rest("/produtos?select=id,nome,categoria,preco,ativo,variantes(id,cor,estoque)&order=nome.asc");
      },
      updatePrice: function (id, price) {
        var p = validPrice(price);
        if (p === null) throw new Error("Preço inválido.");
        return patchOne("produtos", id, { preco: p });
      },
      setActive: function (id, ativo) {
        return patchOne("produtos", id, { ativo: !!ativo });
      },
      setStock: function (variantId, estoque) {
        var n = validStock(estoque);
        if (n === null) throw new Error("Estoque inválido (0 a 9999).");
        return patchOne("variantes", variantId, { estoque: n });
      },
      adjustStock: function (variantId, current, delta) {
        var n = validStock(Number(current) + Number(delta));
        if (n === null) throw new Error("Estoque não pode ficar negativo.");
        return patchOne("variantes", variantId, { estoque: n });
      },
      listOrders: async function () {
        try {
          // recebimento mostra entrega/retirada no painel.
          return await rest("/pedidos?select=id,cliente_nome,cliente_whatsapp,itens,total,forma_pagamento,status,criado_em,recebimento&order=criado_em.desc&limit=50");
        } catch (e) {
          // Coluna recebimento ainda não existe (SQL da retirada
          // não rodado): lista como antes, sem a escolha.
          return rest("/pedidos?select=id,cliente_nome,cliente_whatsapp,itens,total,forma_pagamento,status,criado_em&order=criado_em.desc&limit=50");
        }
      },
      setOrderStatus: function (id, status) {
        if (STATUSES.indexOf(status) === -1) throw new Error("Status inválido.");
        return patchOne("pedidos", id, { status: status });
      },
      listReviews: async function (approved) {
        var filter = "&aprovado=eq." + (approved ? "true" : "false") +
          "&order=criado_em.desc&limit=100";
        try {
          // thg-edicao-unica-v1: editada_em mostra o selo
          // "Editada (1x)" no painel.
          return await rest("/avaliacoes?select=id,produto_id,cliente_nome,nota,comentario,foto_url,aprovado,criado_em,editada_em,produtos(nome)" + filter);
        } catch (e) {
          try {
            // Coluna editada_em ainda não existe (SQL da edição
            // única não rodado): lista sem o selo.
            return await rest("/avaliacoes?select=id,produto_id,cliente_nome,nota,comentario,foto_url,aprovado,criado_em,produtos(nome)" + filter);
          } catch (e2) {
            // Coluna foto_url ainda não existe (SQL da foto não
            // rodado): lista sem foto em vez de quebrar o painel.
            return rest("/avaliacoes?select=id,produto_id,cliente_nome,nota,comentario,aprovado,criado_em,produtos(nome)" + filter);
          }
        }
      },
      approveReview: function (id) { return patchOne("avaliacoes", id, { aprovado: true }); },
      hideReview: function (id) { return patchOne("avaliacoes", id, { aprovado: false }); },
      removeReviewPhoto: function (id) {
        return patchOne("avaliacoes", id, { foto_url: null });
      },
      updateReviewComment: function (id, comentario) {
        var text = String(comentario == null ? "" : comentario).trim();
        if (text.length > 500) throw new Error("Comentário muito longo (máx. 500 letras).");
        return patchOne("avaliacoes", id, { comentario: text || null });
      },
      // thg-edit-link-v1: grava só o hash do novo link de edição.
      // O token em si nunca sai do navegador do dono (vai direto
      // pro link que ele manda pra cliente); quem autoriza o
      // update é o RLS com o JWT do dono.
      setReviewEditTokenHash: function (id, hash) {
        if (!/^[a-f0-9]{64}$/.test(String(hash || ""))) {
          throw new Error("Não consegui gerar o link. Tenta de novo.");
        }
        return patchOne("avaliacoes", id, { edit_token_hash: hash });
      },
      rejectReview: async function (id) {
        if (!isId(id)) throw new Error("Registro inválido.");
        var data = await rest("/avaliacoes?id=eq." + Number(id), { method: "DELETE" });
        if (!Array.isArray(data) || !data.length) {
          throw new Error("Nada foi apagado — este login não tem permissão de dono.");
        }
        return data[0];
      }
    };
  }

  var api = {
    createClient: createClient, STATUSES: STATUSES, STATUS_LABEL: STATUS_LABEL,
    validReviewPhotoUrl: validReviewPhotoUrl
  };
  if (typeof module !== "undefined" && module.exports) { module.exports = api; return; }

  // ---------- Interface (só no navegador) ----------
  var cfg = window.THG_CONFIG || {};
  var client = createClient({
    url: cfg.SUPABASE_URL, anonKey: cfg.SUPABASE_ANON_KEY,
    fetch: window.fetch.bind(window), storage: window.localStorage
  });
  var $ = function (id) { return document.getElementById(id); };
  var products = [], orders = [], reviews = [], reviewsApproved = true;

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function money(v) {
    return Number(v || 0).toLocaleString("pt-BR", { style: "currency", currency: "BRL" });
  }
  function toast(msg, err) {
    var t = $("toast"); t.textContent = msg; t.className = "show" + (err ? " err" : "");
    setTimeout(function () { t.className = ""; }, 2600);
  }
  function showError(id, msg) {
    var el = $(id); el.textContent = msg || ""; el.classList.toggle("hidden", !msg);
  }
  async function act(fn, okMsg) {
    try { var r = await fn(); if (okMsg) toast(okMsg); return r; }
    catch (e) { toast(e.message, true); throw e; }
  }

  // Link de edição da avaliação (thg-edit-link-v1): token de 32
  // bytes em base64url (43 letras, mesmo formato que a loja
  // aceita); no banco entra só o SHA-256 dele.
  function newEditToken() {
    var bytes = new Uint8Array(32);
    window.crypto.getRandomValues(bytes);
    var bin = "";
    bytes.forEach(function (b) { bin += String.fromCharCode(b); });
    return window.btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  async function sha256Hex(text) {
    var buf = await window.crypto.subtle.digest(
      "SHA-256", new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf)).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }
  async function copyText(text, inputEl) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      if (inputEl) {
        inputEl.focus(); inputEl.select();
        try { return document.execCommand("copy"); } catch (e2) { return false; }
      }
      return false;
    }
  }

  function renderProducts() {
    var q = $("search").value.trim().toLowerCase();
    var html = "";
    products.forEach(function (p) {
      var vars = (p.variantes || []).slice().sort(function (a, b) {
        return String(a.cor).localeCompare(String(b.cor));
      });
      var hay = (p.nome + " " + vars.map(function (v) { return v.cor; }).join(" ")).toLowerCase();
      if (q && hay.indexOf(q) === -1) return;
      html += '<article class="card"><div class="row"><h3>' + esc(p.nome) + '</h3>' +
        '<span class="badge shrink' + (p.ativo ? "" : " off") + '">' + (p.ativo ? "Na loja" : "Oculto") + "</span></div>" +
        '<p class="meta">' + esc(p.categoria || "") + "</p>" +
        '<label>Preço de venda (R$)</label><div class="row">' +
        '<input inputmode="decimal" id="price-' + p.id + '" value="' + Number(p.preco).toFixed(2).replace(".", ",") + '">' +
        '<button type="button" class="shrink" data-price="' + p.id + '">Salvar preço</button></div>' +
        '<p><label class="switch"><input type="checkbox" data-active="' + p.id + '"' +
        (p.ativo ? " checked" : "") + "> Aparecer na loja</label></p>";
      vars.forEach(function (v) {
        html += '<div class="variant"><span class="cor">' + esc(v.cor) +
          (Number(v.estoque) === 0 ? ' <span class="stock-zero">esgotado</span>' : "") + "</span>" +
          '<button type="button" class="secondary" data-stock-delta="' + v.id + '" data-delta="-1" aria-label="Diminuir estoque">−</button>' +
          '<input inputmode="numeric" id="stock-' + v.id + '" value="' + Number(v.estoque) + '" aria-label="Estoque de ' + esc(v.cor) + '">' +
          '<button type="button" class="secondary" data-stock-delta="' + v.id + '" data-delta="1" aria-label="Aumentar estoque">+</button>' +
          '<button type="button" data-stock-save="' + v.id + '">OK</button></div>';
      });
      html += "</article>";
    });
    $("products").innerHTML = html || '<p class="meta">Nenhuma peça encontrada.</p>';
  }

  function renderOrders() {
    $("orders").innerHTML = orders.map(function (o) {
      var items = Array.isArray(o.itens) ? o.itens : [];
      var when = o.criado_em ? new Date(o.criado_em).toLocaleString("pt-BR") : "";
      var opts = STATUSES.map(function (s) {
        return '<option value="' + s + '"' + (o.status === s ? " selected" : "") + ">" +
          STATUS_LABEL[s] + "</option>";
      }).join("");
      return '<article class="card"><div class="row"><h3>Pedido nº ' + o.id + '</h3>' +
        '<span class="badge shrink ' + esc(o.status) + '">' + esc(STATUS_LABEL[o.status] || o.status) + "</span></div>" +
        '<p class="meta">' + esc(when) + " · " + esc(o.cliente_nome || "Sem nome") +
        (o.cliente_whatsapp ? " · " + esc(o.cliente_whatsapp) : "") + "</p>" +
        '<ul class="items">' + items.map(function (i) {
          return "<li>" + Number(i.quantidade || 1) + "× " + esc(i.produto) + " (" + esc(i.cor) + ") — " +
            money(Number(i.preco_unitario || 0) * Number(i.quantidade || 1)) + "</li>";
        }).join("") + "</ul>" +
        '<p><strong>' + money(o.total) + "</strong> · " + esc(o.forma_pagamento || "") +
        (o.recebimento === "retirada" ? " · Retirada sem taxa"
          : o.recebimento === "entrega" ? " · Entrega no DF" : "") + "</p>" +
        '<label>Status</label><select data-order-status="' + o.id + '">' + opts + "</select></article>";
    }).join("") || '<p class="meta">Nenhum pedido ainda.</p>';
  }

  function renderReviews() {
    $("reviews").innerHTML = reviews.map(function (r) {
      var nome = r.produtos && r.produtos.nome ? r.produtos.nome : "Peça";
      var foto = validReviewPhotoUrl(r.foto_url, cfg.SUPABASE_URL);
      return '<article class="card"><div class="row"><h3>' + esc(nome) + '</h3>' +
        '<span class="stars shrink">' + "★".repeat(Math.max(0, Math.min(5, Number(r.nota) || 0))) + "</span></div>" +
        '<p class="meta">' + esc(r.cliente_nome || "Cliente") +
        (r.editada_em ? ' <span class="badge shrink">Editada (1x)</span>' : "") + "</p>" +
        (foto
          ? '<img class="review-photo" src="' + esc(foto) + '" alt="Foto enviada pela cliente" loading="lazy">' +
            '<p><button type="button" class="secondary" data-review-remove-photo="' + r.id + '">Remover foto</button></p>'
          : "") +
        '<label for="review-comment-' + r.id + '">Comentário (dá pra editar antes de aprovar)</label>' +
        '<textarea id="review-comment-' + r.id + '" rows="3" maxlength="500">' +
        esc(r.comentario || "") + "</textarea>" +
        '<p><button type="button" class="secondary" data-review-save-comment="' + r.id + '">Salvar texto</button> ' +
        '<button type="button" class="secondary" data-review-edit-link="' + r.id + '">Gerar link de edição</button></p>' +
        '<div id="review-edit-link-box-' + r.id + '" class="hidden"></div>' +
        (r.aprovado
          ? '<div class="row"><span class="badge pago shrink">No site</span>' +
            '<button type="button" class="secondary" data-review-hide="' + r.id + '">Ocultar do site</button>' +
            '<button type="button" class="secondary" data-review-reject="' + r.id + '">Apagar</button></div>'
          : '<div class="row"><button type="button" data-review-approve="' + r.id + '">Mostrar no site</button>' +
            '<button type="button" class="secondary" data-review-reject="' + r.id + '">Apagar</button></div>') +
        "</article>";
    }).join("") || '<p class="meta">' + (reviewsApproved ? "Nenhuma avaliação no site ainda." : "Nenhuma avaliação oculta. 🎉") + "</p>";
  }

  async function loadAll() {
    showError("panel-error", "");
    try {
      products = await client.listProducts();
      orders = await client.listOrders();
      reviews = await client.listReviews(reviewsApproved);
      renderProducts(); renderOrders(); renderReviews();
    } catch (e) {
      showError("panel-error", e.message);
      if (!client.loggedIn()) showLogin();
    }
  }
  function showPanel() {
    $("login-view").classList.add("hidden");
    $("panel-view").classList.remove("hidden");
    $("logout").classList.remove("hidden");
    loadAll();
  }
  function showLogin() {
    $("login-view").classList.remove("hidden");
    $("panel-view").classList.add("hidden");
    $("logout").classList.add("hidden");
  }

  document.addEventListener("DOMContentLoaded", function () {
    if (!client.configured()) {
      showError("login-error", "Painel sem configuração do banco (config.js).");
    }
    if (client.loggedIn()) showPanel(); else showLogin();

    $("login-form").addEventListener("submit", async function (ev) {
      ev.preventDefault(); showError("login-error", "");
      $("login-btn").disabled = true;
      try {
        await client.login($("email").value, $("password").value);
        $("password").value = "";
        showPanel();
      } catch (e) { showError("login-error", e.message); }
      $("login-btn").disabled = false;
    });
    $("logout").addEventListener("click", function () { client.logout(); showLogin(); });
    $("search").addEventListener("input", renderProducts);

    document.querySelectorAll("[data-tab]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        document.querySelectorAll("[data-tab]").forEach(function (b) {
          b.setAttribute("aria-selected", b === btn ? "true" : "false");
        });
        ["produtos", "pedidos", "avaliacoes"].forEach(function (t) {
          $("tab-" + t).classList.toggle("hidden", t !== btn.dataset.tab);
        });
        loadAll();
      });
    });
    $("reviews-pending").addEventListener("click", async function () {
      reviewsApproved = false; reviews = await act(function () { return client.listReviews(false); }); renderReviews();
    });
    $("reviews-approved").addEventListener("click", async function () {
      reviewsApproved = true; reviews = await act(function () { return client.listReviews(true); }); renderReviews();
    });

    document.body.addEventListener("click", async function (ev) {
      var t = ev.target;
      var findVariant = function (id) {
        for (var i = 0; i < products.length; i++) {
          var vs = products[i].variantes || [];
          for (var j = 0; j < vs.length; j++) if (String(vs[j].id) === String(id)) return vs[j];
        }
        return null;
      };
      if (t.dataset.price) {
        var pid = t.dataset.price;
        await act(function () { return client.updatePrice(pid, $("price-" + pid).value); }, "Preço salvo ✔");
        products = await client.listProducts(); renderProducts();
      } else if (t.dataset.stockDelta) {
        var v = findVariant(t.dataset.stockDelta);
        if (!v) return;
        var updated = await act(function () {
          return client.adjustStock(v.id, v.estoque, Number(t.dataset.delta));
        }, "Estoque atualizado ✔");
        v.estoque = updated.estoque; renderProducts();
      } else if (t.dataset.stockSave) {
        var vid = t.dataset.stockSave, v2 = findVariant(vid);
        var up = await act(function () { return client.setStock(vid, $("stock-" + vid).value); }, "Estoque salvo ✔");
        if (v2) v2.estoque = up.estoque;
        renderProducts();
      } else if (t.dataset.reviewRemovePhoto) {
        if (!window.confirm("Remover a foto desta avaliação? O texto continua.")) return;
        await act(function () { return client.removeReviewPhoto(t.dataset.reviewRemovePhoto); }, "Foto removida ✔");
        reviews = await client.listReviews(reviewsApproved); renderReviews();
      } else if (t.dataset.reviewSaveComment) {
        var rid = t.dataset.reviewSaveComment;
        await act(function () {
          return client.updateReviewComment(rid, $("review-comment-" + rid).value);
        }, "Texto salvo ✔");
        reviews = await client.listReviews(reviewsApproved); renderReviews();
      } else if (t.dataset.copyEditLink) {
        var linkInput = $("review-edit-link-input-" + t.dataset.copyEditLink);
        var copied = await copyText(linkInput ? linkInput.value : "", linkInput);
        toast(copied ? "Link copiado ✔ Manda no privado da cliente."
          : "Não consegui copiar — toca no link e copia na mão.", !copied);
      } else if (t.dataset.reviewEditLink) {
        var eid = t.dataset.reviewEditLink;
        if (!window.confirm("Gerar um novo link de edição pra esta avaliação?\n\n" +
          "Se a cliente já tiver um link antigo, ele para de funcionar. " +
          "O novo link aparece uma vez só — copia e manda no privado dela.")) return;
        try {
          var token = newEditToken();
          var hash = await sha256Hex(token);
          await client.setReviewEditTokenHash(eid, hash);
        } catch (e) {
          toast(e.message || "Não consegui gerar o link.", true);
          return;
        }
        var link = "https://www.thgactivewear.com.br/#avaliacoes-editar=" +
          Number(eid) + "&" + token;
        var box = $("review-edit-link-box-" + eid);
        if (box) {
          box.innerHTML =
            '<label for="review-edit-link-input-' + eid + '">Link de edição (manda no privado da cliente)</label>' +
            '<div class="row"><input readonly id="review-edit-link-input-' + eid +
            '" value="' + esc(link) + '">' +
            '<button type="button" class="shrink" data-copy-edit-link="' + eid + '">Copiar link</button></div>' +
            '<p class="meta">Ela abre o link, edita a avaliação e salva. ' +
            "Se gerar outro link depois, este aqui para de funcionar.</p>";
          box.classList.remove("hidden");
        }
        toast("Link de edição gerado ✔");
      } else if (t.dataset.reviewApprove) {
        await act(function () { return client.approveReview(t.dataset.reviewApprove); }, "Avaliação no site ✔");
        reviews = await client.listReviews(reviewsApproved); renderReviews();
      } else if (t.dataset.reviewHide) {
        await act(function () { return client.hideReview(t.dataset.reviewHide); }, "Avaliação oculta do site");
        reviews = await client.listReviews(reviewsApproved); renderReviews();
      } else if (t.dataset.reviewReject) {
        if (!window.confirm("Apagar esta avaliação de vez? Continuar?")) return;
        await act(function () { return client.rejectReview(t.dataset.reviewReject); }, "Avaliação apagada");
        reviews = await client.listReviews(reviewsApproved); renderReviews();
      }
    });

    document.body.addEventListener("change", async function (ev) {
      var t = ev.target;
      if (t.dataset.active) {
        try {
          await act(function () { return client.setActive(t.dataset.active, t.checked); },
            t.checked ? "Peça visível na loja ✔" : "Peça oculta da loja");
          products = await client.listProducts(); renderProducts();
        } catch (e) { t.checked = !t.checked; }
      } else if (t.dataset.orderStatus) {
        if (!window.confirm("Mudar o status deste pedido para “" + STATUS_LABEL[t.value] + "”?")) {
          renderOrders(); return;
        }
        await act(function () { return client.setOrderStatus(t.dataset.orderStatus, t.value); }, "Status atualizado ✔");
        orders = await client.listOrders(); renderOrders();
      }
    });
  });
})();
