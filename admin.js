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
  function validEmail(v) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v || "").trim());
  }
  // Link de recuperação do Supabase volta no hash da URL
  // (#access_token=...&type=recovery). O token fica só na memória
  // da tela e é removido da barra de endereço ao abrir.
  function parseRecoveryHash(hash) {
    var raw = String(hash || "").replace(/^#/, "");
    if (!raw) return null;
    var params = new URLSearchParams(raw);
    if (params.get("error") || params.get("error_code")) {
      return {
        error: true,
        errorCode: params.get("error_code") || params.get("error") || "",
        errorDescription: params.get("error_description") || ""
      };
    }
    if (params.get("type") !== "recovery") return null;
    var accessToken = params.get("access_token") || "";
    if (!accessToken) return { error: true, errorCode: "missing_access_token" };
    return {
      accessToken: accessToken,
      // Refresh token só na memória: se o access token já tiver
      // vencido ao salvar, dá pra renovar uma vez e tentar de novo
      // sem pedir outro e-mail.
      refreshToken: params.get("refresh_token") || "",
      expiresIn: Number(params.get("expires_in") || 0) || null
    };
  }

  // Erro real do Supabase Auth vira recado claro. Antes, qualquer
  // recusa (senha igual à atual, senha fraca/vazada, etc.) caía no
  // genérico "o link pode ter expirado" — mesmo com link novinho.
  // O token de recuperação continua válido nesses casos: a pessoa
  // corrige a senha na mesma tela, sem pedir outro link.
  function friendlyAuthError(status, data) {
    data = data || {};
    var code = String(data.error_code || data.code || data.error || "");
    var msg = String(data.msg || data.message || data.error_description || "");
    var reasons = (data.weak_password && data.weak_password.reasons) || [];
    if (code === "same_password" || /different from the old password/i.test(msg)) {
      return new Error("Essa já é a sua senha atual — o Supabase não aceita repetir. " +
        "Escolhe uma senha diferente aqui mesmo (não precisa pedir outro link), " +
        "ou volta pro login e entra com essa senha.");
    }
    if (code === "weak_password" || /password should|weak|easy to guess|pwned|leaked/i.test(msg)) {
      var detalhe = "";
      if (reasons.indexOf("pwned") !== -1 || /known to be weak|leaked|pwned/i.test(msg)) {
        detalhe = " Ela aparece em vazamentos conhecidos, então o Supabase barra.";
      } else if (reasons.indexOf("characters") !== -1 || /at least one character of each/i.test(msg)) {
        detalhe = " Ela precisa misturar os tipos de caractere pedidos pelo Supabase" +
          (msg ? " (" + msg + ")" : "") + ".";
      } else if (reasons.indexOf("length") !== -1 || /at least \d+ characters/i.test(msg)) {
        detalhe = msg ? " " + msg : "";
      }
      return new Error("Senha recusada por ser fraca." + detalhe +
        " Tenta outra senha mais forte aqui mesmo, sem pedir outro link.");
    }
    if (code === "reauthentication_needed" || /reauthentication/i.test(msg)) {
      return new Error("O Supabase pediu uma confirmação extra pra trocar a senha " +
        "(proteção de troca de senha ligada no projeto). Pede um link novo na tela " +
        "de login e usa o e-mail mais recente.");
    }
    if (status === 429 || code === "over_request_rate_limit" ||
        code === "over_email_send_rate_limit") {
      return new Error("Muitas tentativas em pouco tempo. Espera um minuto e tenta de novo.");
    }
    if (status === 401 || status === 403 || code === "session_not_found" ||
        code === "bad_jwt" || code === "no_authorization" ||
        /jwt|session.*(not found|expired)|invalid.*token/i.test(msg)) {
      return new Error("Esse link de recuperação não vale mais (expirou ou já foi usado). " +
        "Volta pro login, pede um link novo e usa só o e-mail mais recente.");
    }
    var detail = [code, msg].filter(Boolean).join(": ");
    return new Error("Não consegui salvar a nova senha (HTTP " + status + ")" +
      (detail ? " — " + detail : "") +
      ". Se repetir, pede um link novo na tela de login.");
  }

  function validPrice(v) {
    var n = Number(String(v).replace(",", "."));
    return Number.isFinite(n) && n > 0 && n <= 10000 ? Math.round(n * 100) / 100 : null;
  }
  function validStock(v) {
    var n = Number(v);
    return Number.isInteger(n) && n >= 0 && n <= 9999 ? n : null;
  }
  // Categorias da loja hoje (o site normaliza as antigas na
  // leitura, mas cadastro/edição novos só usam estas duas).
  var CATEGORIES = ["Conjuntos", "Macacões e macaquinhos"];
  function normalizeCategory(categoria) {
    var c = String(categoria || "").trim().toLowerCase()
      .normalize("NFD").replace(/[\u0300-\u036f]/g, "");
    if (c === "conjuntos" || c.indexOf("conjuntos com") === 0) return "Conjuntos";
    if (c === "macacoes" || c === "macaquinhos" ||
        c === "macacoes e macaquinhos") return "Macacões e macaquinhos";
    return "";
  }
  // Bolinha de cor: mesmo mapa do site (index.html). Cor
  // conhecida pinta a bolinha dela; desconhecida fica blush
  // clarinha no site até ensinarmos a cor nova.
  var SWATCH_COLORS = {
    "preto": "#111111", "branco": "#ffffff", "off white": "#f5efe4",
    "vermelho": "#b3232a", "vinho": "#722f37", "marsala": "#722f37",
    "rosa": "#e88ca0", "rosa bailarina": "#e8a0b4", "pink": "#e0218a",
    "fucsia": "#c2187a", "lilas": "#b794c4", "roxo": "#7b5ea7",
    "roxo ametista": "#7b5ea7", "azul": "#3a6ea5", "azul sereno": "#7fb3d5",
    "azul tiffany": "#3eb8b0", "verde agua": "#3fae9c",
    "verde militar": "#556b2f", "verde": "#2e7d46", "amarelo": "#f2d24b",
    "laranja": "#e67e22", "telha": "#b85c38", "terracota": "#c1663e",
    "caramelo": "#c68e4e", "brownie": "#7b4b2a", "cacau": "#4e342e",
    "marrom": "#5d4037", "bege": "#d9c3a5", "nude": "#dcbfa8",
    "cinza": "#9e9e9e", "grafite": "#424242", "cosmic": "#6666a3", "elite": "#4a4a2f", "machiatto": "#9c6a52", "macchiato": "#9c6a52", "hydra": "#2f7fd0", "hibiscus": "#e02334", "hibisco": "#e02334"
  };
  function swatchPreviewFor(cor) {
    var key = String(cor || "").toLowerCase()
      .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
      .replace(/[^a-z0-9]+/g, " ").trim().replace(/\s+/g, " ");
    if (!key) return { hex: "#e3bcbf", known: false, empty: true };
    return SWATCH_COLORS[key]
      ? { hex: SWATCH_COLORS[key], known: true, empty: false }
      : { hex: "#e3bcbf", known: false, empty: false };
  }
  // Tamanhos: peça atual é tamanho único; a segunda leva tem
  // grade P/M/G (GG depois). A variante guarda o tamanho na
  // coluna `tamanho` (supabase-tamanhos.sql); sem a coluna, o
  // painel funciona como hoje e só a grade fica indisponível.
  var SIZES = ["P", "M", "G", "GG"];
  var SIZE_UNICO = "Único";
  function normalizeSize(v) {
    var t = String(v == null ? "" : v).trim().toUpperCase()
      .normalize("NFD").replace(/[\u0300-\u036f]/g, "");
    if (SIZES.indexOf(t) !== -1) return t;
    return SIZE_UNICO; // "Único", vazio ou desconhecido
  }
  // Tamanhos com grade presentes nas variantes da peça, na
  // ordem P/M/G/GG. Vazio = peça tamanho único.
  function productSizes(variantes) {
    var found = {};
    (Array.isArray(variantes) ? variantes : []).forEach(function (v) {
      var t = normalizeSize(v && v.tamanho);
      if (t !== SIZE_UNICO) found[t] = true;
    });
    return SIZES.filter(function (t) { return found[t]; });
  }
  function variantLabel(v) {
    var cor = String((v && v.cor) || "").trim();
    var t = normalizeSize(v && v.tamanho);
    return t === SIZE_UNICO ? cor : cor + " · " + t;
  }
  // Expande {tamanhos:{P:1,M:2,...}} em variantes por tamanho.
  // Tamanho em branco não cadastra (ex.: GG que ainda não
  // chegou); preenchido tem que ser estoque válido.
  function expandSizeStocks(cor, tamanhos) {
    var rows = [];
    SIZES.forEach(function (t) {
      var raw = tamanhos ? tamanhos[t] : null;
      if (raw == null || String(raw).trim() === "") return;
      var estoque = validStock(raw);
      if (estoque === null) {
        throw new Error("Estoque do tamanho " + t + " da cor " + cor +
          " inválido (0 a 9999, ou deixa em branco).");
      }
      rows.push({ cor: cor, tamanho: t, estoque: estoque });
    });
    if (!rows.length) {
      throw new Error("Preenche o estoque de pelo menos um tamanho da cor " + cor + ".");
    }
    return rows;
  }

  // Cadastro de produto novo (botão "Adicionar produto").
  // input.grade: "unico" (padrão) ou "grade" (P/M/G/GG).
  // Variante única: {cor, estoque}; com grade: {cor, tamanhos}.
  function validProductInput(input) {
    input = input || {};
    var nome = String(input.nome || "").trim();
    var categoria = normalizeCategory(input.categoria);
    var descricao = String(input.descricao || "").trim();
    var preco = validPrice(input.preco);
    if (nome.length < 2 || nome.length > 80) throw new Error("Nome da peça: de 2 a 80 letras.");
    if (!categoria) throw new Error("Escolhe a categoria da peça: Conjuntos ou Macacões e macaquinhos.");
    if (descricao.length > 140) throw new Error("Descrição muito longa (máx. 140 letras).");
    if (preco === null) throw new Error("Preço de venda inválido.");
    var grade = input.grade === "grade" ? "grade" : "unico";
    var seen = {}, variantes = [], cores = 0;
    (Array.isArray(input.variantes) ? input.variantes : []).forEach(function (v) {
      var cor = String((v && v.cor) || "").trim();
      if (!cor) return;
      if (cor.length > 40) throw new Error("Nome de cor muito longo (máx. 40 letras).");
      var key = cor.toLowerCase();
      if (seen[key]) throw new Error("Cor repetida: " + cor + ".");
      seen[key] = true;
      cores++;
      if (grade === "grade") {
        expandSizeStocks(cor, v.tamanhos).forEach(function (row) {
          variantes.push(row);
        });
      } else {
        var estoque = validStock(v.estoque);
        if (estoque === null) throw new Error("Estoque de " + cor + " inválido (0 a 9999).");
        variantes.push({ cor: cor, tamanho: SIZE_UNICO, estoque: estoque });
      }
    });
    if (!variantes.length) throw new Error("Coloca pelo menos uma cor com o estoque inicial.");
    if (cores > 12) throw new Error("Máximo de 12 cores por peça.");
    return {
      nome: nome, categoria: categoria, grade: grade,
      descricao: descricao || null, preco: preco, variantes: variantes
    };
  }
  // Cupom de desconto (aba Cupons). Código normalizado em
  // maiúsculo, sem espaço; % de 1 a 90 ou R$ fixo positivo.
  function validCouponInput(input) {
    input = input || {};
    var codigo = String(input.codigo || "").trim().toUpperCase();
    if (!/^[A-Z0-9][A-Z0-9-]{2,29}$/.test(codigo)) {
      throw new Error("Código inválido: de 3 a 30 letras/números, sem espaço (pode usar hífen).");
    }
    var tipo = input.tipo === "fixo" ? "fixo" : "percentual";
    var valor = Number(String(input.valor == null ? "" : input.valor).replace(",", "."));
    if (!Number.isFinite(valor) || valor <= 0) throw new Error("Desconto inválido.");
    valor = Math.round(valor * 100) / 100;
    if (tipo === "percentual" && (valor < 1 || valor > 90)) {
      throw new Error("Desconto percentual: de 1% a 90%.");
    }
    if (tipo === "fixo" && valor > 10000) throw new Error("Desconto em R$ muito alto.");
    var compraMinima = null;
    if (input.compra_minima != null && String(input.compra_minima).trim() !== "") {
      compraMinima = Number(String(input.compra_minima).replace(",", "."));
      if (!Number.isFinite(compraMinima) || compraMinima < 0 || compraMinima > 100000) {
        throw new Error("Compra mínima inválida.");
      }
      compraMinima = Math.round(compraMinima * 100) / 100;
    }
    function parseDate(v, endOfDay) {
      if (v == null || String(v).trim() === "") return null;
      var s = String(v).trim();
      // Campo date do painel: AAAA-MM-DD no fuso da loja.
      var d = /^\d{4}-\d{2}-\d{2}$/.test(s)
        ? new Date(s + (endOfDay ? "T23:59:59-03:00" : "T00:00:00-03:00"))
        : new Date(s);
      if (isNaN(d.getTime())) throw new Error("Data de validade inválida.");
      return d.toISOString();
    }
    var inicio = parseDate(input.validade_inicio, false);
    var fim = parseDate(input.validade_fim, true);
    if (inicio && fim && Date.parse(fim) <= Date.parse(inicio)) {
      throw new Error("A validade termina antes de começar — confere as datas.");
    }
    var limite = null;
    if (input.limite_usos != null && String(input.limite_usos).trim() !== "") {
      limite = Number(input.limite_usos);
      if (!Number.isInteger(limite) || limite < 1 || limite > 1000000) {
        throw new Error("Limite de usos inválido (número inteiro a partir de 1).");
      }
    }
    return {
      codigo: codigo, tipo: tipo, valor: valor,
      compra_minima: compraMinima,
      validade_inicio: inicio, validade_fim: fim,
      limite_usos: limite
    };
  }
  function friendlyCouponError(e) {
    var msg = String((e && e.message) || "");
    if (/23505|duplicate key|unique/i.test(msg)) {
      return new Error("Já existe um cupom com esse código.");
    }
    if (/42501|42P01|PGRST204|PGRST205|cupons|row-level security/i.test(msg)) {
      return new Error("Falta rodar o SQL dos cupons no Supabase " +
        "(supabase-cupons.sql). Depois disso a aba funciona.");
    }
    return e;
  }
  var PHOTO_TYPES = ["image/jpeg", "image/png", "image/webp"];
  var MAX_PHOTO_BYTES = 5 * 1024 * 1024;
  function validPhotoFile(file) {
    if (!file) throw new Error("Escolhe a foto da peça.");
    if (PHOTO_TYPES.indexOf(file.type) === -1) {
      throw new Error("Foto precisa ser JPG, PNG ou WebP.");
    }
    if (!file.size || file.size > MAX_PHOTO_BYTES) {
      throw new Error("Foto muito pesada (máx. 5 MB).");
    }
    return file;
  }
  // Editar peça existente (nome, categoria, descrição).
  // A foto de capa troca à parte, pelo upload de sempre.
  function validProductEditInput(input) {
    input = input || {};
    var nome = String(input.nome || "").trim();
    var categoria = normalizeCategory(input.categoria);
    var descricao = String(input.descricao || "").trim();
    if (nome.length < 2 || nome.length > 80) throw new Error("Nome da peça: de 2 a 80 letras.");
    if (!categoria) throw new Error("Escolhe a categoria da peça: Conjuntos ou Macacões e macaquinhos.");
    if (descricao.length > 140) throw new Error("Descrição muito longa (máx. 140 letras).");
    return { nome: nome, categoria: categoria, descricao: descricao || null };
  }
  // Cor nova em peça existente: respeita a grade da peça.
  // Peça com tamanhos pede estoque por tamanho ({tamanhos});
  // tamanho único continua {cor, estoque}, como sempre.
  function validVariantInput(input, existing) {
    input = input || {};
    var cor = String(input.cor || "").trim();
    if (!cor || cor.length > 40) throw new Error("Nome da cor: de 1 a 40 letras.");
    var list = Array.isArray(existing) ? existing : [];
    var seen = list.some(function (v) {
      return String((v && v.cor) || "").trim().toLowerCase() === cor.toLowerCase();
    });
    if (seen) throw new Error("Essa peça já tem a cor " + cor +
      ". Pra colocar tamanhos nela, usa o botão Adicionar tamanhos.");
    var distinctCores = {};
    list.forEach(function (v) {
      distinctCores[String((v && v.cor) || "").trim().toLowerCase()] = true;
    });
    if (Object.keys(distinctCores).length >= 12) {
      throw new Error("Máximo de 12 cores por peça.");
    }
    if (productSizes(list).length) {
      var rows = expandSizeStocks(cor, input.tamanhos);
      return {
        cor: cor, variantes: rows,
        estoque: rows.reduce(function (sum, r) { return sum + r.estoque; }, 0)
      };
    }
    var estoque = validStock(input.estoque);
    if (estoque === null) throw new Error("Estoque inicial inválido (0 a 9999).");
    return {
      cor: cor, estoque: estoque,
      variantes: [{ cor: cor, tamanho: SIZE_UNICO, estoque: estoque }]
    };
  }
  // Adicionar tamanhos a uma peça que já existe (ex.: Macacão
  // Satto, hoje tamanho único, volta flare P/M/G). A cor pode
  // ser uma que a peça já tem — cria só os tamanhos que faltam,
  // sem apagar a variante 'Único' — ou uma cor nova já com
  // grade. Tamanho em branco não cria; 0 cria esgotado.
  function validAddSizesInput(input, existing) {
    input = input || {};
    var corInput = String(input.cor || "").trim();
    if (!corInput || corInput.length > 40) {
      throw new Error("Escolhe a cor ou escreve a cor nova (de 1 a 40 letras).");
    }
    var list = Array.isArray(existing) ? existing : [];
    var corKey = corInput.toLowerCase();
    var existingCor = null;
    var distinctCores = {};
    list.forEach(function (v) {
      var c = String((v && v.cor) || "").trim();
      if (!c) return;
      distinctCores[c.toLowerCase()] = true;
      if (c.toLowerCase() === corKey && !existingCor) existingCor = c;
    });
    // Cor que já existe mantém a grafia do cadastro, pra não
    // nascer uma segunda bolinha por diferença de maiúscula.
    var cor = existingCor || corInput;
    if (!existingCor && Object.keys(distinctCores).length >= 12) {
      throw new Error("Máximo de 12 cores por peça.");
    }
    var rows = expandSizeStocks(cor, input.tamanhos);
    rows.forEach(function (row) {
      var dup = list.some(function (v) {
        return String((v && v.cor) || "").trim().toLowerCase() === corKey &&
          normalizeSize(v && v.tamanho) === row.tamanho;
      });
      if (dup) {
        throw new Error("Essa peça já tem " + cor + " · " + row.tamanho +
          ". Pra mudar o estoque dele, usa a lista de variantes acima.");
      }
    });
    return {
      cor: cor, novaCor: !existingCor, variantes: rows,
      estoque: rows.reduce(function (sum, r) { return sum + r.estoque; }, 0)
    };
  }
  // Erro de coluna `tamanho` ainda não criada vira recado claro.
  function friendlySizeError(e) {
    var msg = String((e && e.message) || "");
    if (/23505|duplicate key|variantes_produto_cor_tamanho/i.test(msg)) {
      return new Error("Essa cor já tem esse tamanho nessa peça. " +
        "Confere a lista de variantes e edita o estoque por lá.");
    }
    if (/tamanho|PGRST204/i.test(msg)) {
      return new Error("Falta rodar o SQL dos tamanhos no Supabase " +
        "(supabase-tamanhos.sql). Depois disso a grade P/M/G/GG funciona; " +
        "o resto do painel continua normal.");
    }
    return e;
  }
  // Galeria por peça: até 4 fotos + 1 vídeo curto.
  var MAX_MEDIA_PHOTOS = 4;
  var MAX_MEDIA_VIDEOS = 1;
  var VIDEO_TYPES = ["video/mp4", "video/webm"];
  var MAX_VIDEO_BYTES = 25 * 1024 * 1024;
  function validMediaFile(file) {
    if (!file) throw new Error("Escolhe uma foto ou um vídeo curto da peça.");
    if (PHOTO_TYPES.indexOf(file.type) !== -1) {
      validPhotoFile(file);
      return { tipo: "foto", file: file };
    }
    if (VIDEO_TYPES.indexOf(file.type) !== -1) {
      if (!file.size || file.size > MAX_VIDEO_BYTES) {
        throw new Error("Vídeo muito pesado (máx. 25 MB). " +
          "Grava um vídeo curto, de uns 10–15 segundos em pé, ou comprime antes de enviar.");
      }
      return { tipo: "video", file: file };
    }
    throw new Error("Mídia precisa ser foto JPG/PNG/WebP ou vídeo MP4/WebM.");
  }
  function mediaCounts(midias) {
    var fotos = 0, videos = 0;
    (Array.isArray(midias) ? midias : []).forEach(function (m) {
      if (m && m.tipo === "video") videos++;
      else if (m && m.tipo === "foto") fotos++;
    });
    return { fotos: fotos, videos: videos };
  }
  function assertMediaRoom(midias, tipo) {
    var c = mediaCounts(midias);
    if (tipo === "foto" && c.fotos >= MAX_MEDIA_PHOTOS) {
      throw new Error("Essa peça já tem 4 fotos na galeria. Remove uma pra colocar outra.");
    }
    if (tipo === "video" && c.videos >= MAX_MEDIA_VIDEOS) {
      throw new Error("Essa peça já tem um vídeo. Remove o atual pra colocar outro.");
    }
  }
  // Mídia só vale se for do bucket "produtos" da própria loja.
  function validProductMediaUrl(url, base) {
    var prefix = String(base || "").replace(/\/+$/, "") +
      "/storage/v1/object/public/produtos/midia-";
    if (typeof url !== "string" || url.length > 300 ||
        url.indexOf(prefix) !== 0) return null;
    return /\.(jpg|mp4|webm)$/.test(url) ? url : null;
  }
  function friendlyMediaError(e) {
    var msg = String((e && e.message) || "");
    if (/42501|42P01|PGRST204|PGRST205|produto_midias|row-level security/i.test(msg)) {
      return new Error("Falta rodar o SQL da galeria no Supabase " +
        "(supabase-midias-produtos.sql). Depois disso foto e vídeo por peça funcionam; " +
        "o resto do painel continua normal.");
    }
    return e;
  }
  // Resumo de estoque da aba Produtos, dos dados já carregados.
  function stockSummary(products) {
    var total = 0, esgotadas = 0, baixo = 0;
    (Array.isArray(products) ? products : []).forEach(function (p) {
      (p && Array.isArray(p.variantes) ? p.variantes : []).forEach(function (v) {
        var n = Number(v && v.estoque);
        if (!Number.isFinite(n) || n < 0) n = 0;
        total += n;
        if (n === 0) esgotadas++;
        else if (n <= 2) baixo++;
      });
    });
    return { total: total, esgotadas: esgotadas, baixo: baixo };
  }
  // Erro típico de SQL novo ainda não rodado vira recado claro.
  function friendlyDbError(e) {
    var msg = String((e && e.message) || "");
    if (/42501|42P01|PGRST204|PGRST205|foto_url|descricao|bucket|row-level security/i.test(msg)) {
      return new Error("Falta rodar o SQL novo no Supabase " +
        "(supabase-produtos-admin.sql). Depois disso o botão funciona.");
    }
    return e;
  }
  // Foto de avaliação só vale se for do bucket da própria loja.
  function validReviewPhotoUrl(url, base) {
    var prefix = String(base || "").replace(/\/+$/, "") +
      "/storage/v1/object/public/avaliacoes/";
    return typeof url === "string" && url.length <= 300 &&
      url.indexOf(prefix) === 0 ? url : null;
  }

  // ---------- Lucro (só dono; custo nunca vai pro site) ----------
  function normalizeName(v) {
    return String(v || "").trim().toLowerCase()
      .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
      .replace(/\s+/g, " ");
  }
  function parseMoneyInput(v) {
    var s = String(v == null ? "" : v).trim().replace(/\./g, "").replace(",", ".");
    if (!s) return null;
    var n = Number(s);
    return Number.isFinite(n) && n >= 0 && n <= 100000 ? Math.round(n * 100) / 100 : null;
  }
  function feePctFor(method, config) {
    var m = normalizeName(method);
    if (m.indexOf("pix") !== -1) return Number(config.taxa_pix_pct) || 0;
    if (m.indexOf("debito") !== -1) return Number(config.taxa_debito_pct) || 0;
    if (m.indexOf("credito") !== -1 || m.indexOf("cartao") !== -1) {
      return Number(config.taxa_cartao_pct) || 0;
    }
    return 0;
  }
  // Lucro dos pedidos PAGOS no período: receita (total, já com
  // desconto e entrega cobrada) menos custo das peças, taxa de
  // pagamento e custo de entrega dele. Peça vendida sem custo
  // cadastrado entra em semCusto e o lucro fica incompleto.
  function computeProfit(orders, products, costs, config, period, now) {
    config = config || {};
    var costById = {};
    (Array.isArray(costs) ? costs : []).forEach(function (c) {
      if (c && c.produto_id != null) costById[String(c.produto_id)] = c;
    });
    var idByName = {};
    (Array.isArray(products) ? products : []).forEach(function (p) {
      if (p && p.nome) idByName[normalizeName(p.nome)] = String(p.id);
    });
    var ref = now ? new Date(now) : new Date();
    var start = null;
    if (period === "mes") start = new Date(ref.getFullYear(), ref.getMonth(), 1);
    else if (period === "30d") start = new Date(ref.getTime() - 30 * 86400000);
    var r = { pedidos: 0, pecas: 0, receita: 0, custoPecas: 0,
      taxas: 0, entregas: 0, lucro: 0, margemPct: null, semCusto: [] };
    var missing = {};
    (Array.isArray(orders) ? orders : []).forEach(function (o) {
      if (!o || o.status !== "pago") return;
      if (start) {
        var when = o.criado_em ? new Date(o.criado_em) : null;
        if (!when || isNaN(when) || when < start) return;
      }
      var total = Number(o.total) || 0;
      r.pedidos++; r.receita += total;
      r.taxas += total * feePctFor(o.forma_pagamento, config) / 100;
      if (o.recebimento === "entrega") {
        r.entregas += Number(config.custo_entrega) || 0;
      }
      (Array.isArray(o.itens) ? o.itens : []).forEach(function (i) {
        var q = Number(i.quantidade) || 1;
        r.pecas += q;
        var pid = idByName[normalizeName(i.produto)];
        var c = pid ? costById[pid] : null;
        if (!c) { missing[String(i.produto || "Peça")] = true; return; }
        r.custoPecas += ((Number(c.custo_peca) || 0) +
          (Number(c.custo_extra) || 0)) * q;
      });
    });
    r.semCusto = Object.keys(missing);
    r.lucro = r.receita - r.custoPecas - r.taxas - r.entregas;
    r.margemPct = r.receita > 0 ? r.lucro / r.receita * 100 : null;
    ["receita", "custoPecas", "taxas", "entregas", "lucro"].forEach(function (k) {
      r[k] = Math.round(r[k] * 100) / 100;
    });
    if (r.margemPct != null) r.margemPct = Math.round(r.margemPct * 10) / 10;
    return r;
  }
  function friendlyProfitError(e) {
    var msg = String((e && e.message) || "");
    if (/42501|42P01|PGRST204|PGRST205|custos_pecas|config_lucro|row-level security/i.test(msg)) {
      return new Error("Falta rodar o SQL do lucro no Supabase " +
        "(supabase-lucro.sql). Depois disso a aba Lucro funciona; " +
        "o resto do painel continua normal.");
    }
    return e;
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

    // Equivalente REST do supabase-js
    // auth.resetPasswordForEmail(email, { redirectTo }).
    // O painel não carrega a biblioteca do Supabase, então chama
    // o mesmo endpoint do Supabase Auth usado por ela.
    async function resetPasswordForEmail(email, redirectTo) {
      if (!configured()) throw new Error("Painel sem configuração do banco (config.js).");
      var cleanEmail = String(email || "").trim();
      if (!validEmail(cleanEmail)) throw new Error("Digite um e-mail válido para resetar a senha.");
      var path = "/auth/v1/recover";
      if (redirectTo) path += "?redirect_to=" + encodeURIComponent(redirectTo);
      var resp;
      try {
        resp = await fetchFn(base + path, {
          method: "POST",
          headers: { apikey: anonKey, "Content-Type": "application/json" },
          body: JSON.stringify({ email: cleanEmail })
        });
      } catch (e) {
        throw new Error("Não consegui enviar o e-mail agora. Confere a internet e tenta de novo.");
      }
      if (!resp.ok) {
        var data = await resp.json().catch(function () { return null; });
        if (resp.status === 429) {
          throw new Error("Muitas tentativas. Espera um pouco e pede o link de novo.");
        }
        var detail = data && (data.error_code || data.code || data.msg || data.message)
          ? " (" + [data.error_code || data.code, data.msg || data.message]
              .filter(Boolean).join(": ") + ")" : "";
        throw new Error("Não consegui enviar o e-mail de recuperação agora (HTTP " +
          resp.status + ")" + detail + ". Tenta de novo em alguns minutos.");
      }
      return true;
    }

    async function putPassword(accessToken, password) {
      var resp;
      try {
        resp = await fetchFn(base + "/auth/v1/user", {
          method: "PUT",
          headers: {
            apikey: anonKey,
            Authorization: "Bearer " + accessToken,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({ password: String(password) })
        });
      } catch (e) {
        throw new Error("Não consegui salvar a nova senha agora. Confere a internet e tenta de novo.");
      }
      var data = await resp.json().catch(function () { return null; });
      return { resp: resp, data: data };
    }

    // refreshToken (opcional): se o access token do link já tiver
    // vencido, renova a sessão de recuperação uma vez e repete o
    // PUT. Recusa por senha igual/fraca NÃO gasta o link — o erro
    // volta explicado e dá pra tentar outra senha na mesma tela.
    async function updatePasswordWithRecoveryToken(accessToken, password, refreshToken) {
      if (!configured()) throw new Error("Painel sem configuração do banco (config.js).");
      if (!accessToken) throw new Error("Link de recuperação inválido. Pede um link novo na tela de login.");
      if (String(password || "").length < 8) {
        throw new Error("A nova senha precisa ter pelo menos 8 caracteres.");
      }
      if (String(password).length > 72) {
        throw new Error("A nova senha pode ter no máximo 72 caracteres.");
      }
      var currentAccess = accessToken;
      var currentRefresh = refreshToken || "";
      var result = await putPassword(currentAccess, password);
      if (!result.resp.ok && currentRefresh &&
          (result.resp.status === 401 || result.resp.status === 403)) {
        try {
          var refreshResp = await fetchFn(
            base + "/auth/v1/token?grant_type=refresh_token", {
              method: "POST",
              headers: { apikey: anonKey, "Content-Type": "application/json" },
              body: JSON.stringify({ refresh_token: currentRefresh })
            });
          var refreshData = await refreshResp.json().catch(function () { return null; });
          if (refreshResp.ok && refreshData && refreshData.access_token) {
            currentAccess = refreshData.access_token;
            currentRefresh = refreshData.refresh_token || currentRefresh;
            result = await putPassword(currentAccess, password);
          }
        } catch (e) { /* mantém o erro original do PUT */ }
      }
      if (!result.resp.ok) {
        var err = friendlyAuthError(result.resp.status, result.data);
        // Devolve os tokens vigentes pra tela guardar: se houve
        // renovação, a próxima tentativa usa o token novo.
        err.accessToken = currentAccess;
        err.refreshToken = currentRefresh;
        throw err;
      }
      return { accessToken: currentAccess, refreshToken: currentRefresh };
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
        var denied = data && (data.code || data.message)
          ? " " + [data.code, data.message].filter(Boolean).join(" ") : "";
        throw new Error("Acesso negado. Confira se o SQL do painel foi rodado e se este é o login do dono." + denied);
      }
      if (!resp.ok) {
        var detail = data && (data.code || data.message)
          ? " " + [data.code, data.message].filter(Boolean).join(" ") : "";
        throw new Error("O banco recusou a operação (HTTP " + resp.status + ")." + detail);
      }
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
      resetPasswordForEmail: resetPasswordForEmail,
      updatePasswordWithRecoveryToken: updatePasswordWithRecoveryToken,
      logout: function () { saveSession(null); },
      listProducts: async function () {
        // Do mais completo pro mais antigo: galeria (mídias),
        // tamanhos (coluna tamanho) e foto/descrição são SQLs
        // separados — faltando um, lista sem ele e avisa a tela
        // (mediaUnavailable / sizesUnavailable), sem quebrar.
        var attempts = [
          { q: "id,nome,categoria,preco,ativo,foto_url,descricao,variantes(id,cor,estoque,tamanho),produto_midias(id,tipo,url,ordem)" },
          { q: "id,nome,categoria,preco,ativo,foto_url,descricao,variantes(id,cor,estoque,tamanho)", media: true },
          { q: "id,nome,categoria,preco,ativo,foto_url,descricao,variantes(id,cor,estoque),produto_midias(id,tipo,url,ordem)", sizes: true },
          { q: "id,nome,categoria,preco,ativo,foto_url,descricao,variantes(id,cor,estoque)", media: true, sizes: true },
          { q: "id,nome,categoria,preco,ativo,variantes(id,cor,estoque)", media: true, sizes: true }
        ];
        var lastError = null;
        for (var i = 0; i < attempts.length; i++) {
          try {
            var data = await rest("/produtos?select=" + attempts[i].q + "&order=nome.asc");
            if (attempts[i].media) data.mediaUnavailable = true;
            if (attempts[i].sizes) data.sizesUnavailable = true;
            return data;
          } catch (e) { lastError = e; }
        }
        throw lastError;
      },
      // Editar nome/categoria/descrição (foto de capa à parte).
      updateProduct: function (id, input) {
        var data = validProductEditInput(input);
        return patchOne("produtos", id, data).catch(function (e) {
          throw friendlyDbError(e);
        });
      },
      updateProductCover: function (id, fotoUrl) {
        if (!validProductMediaUrl(fotoUrl, base) &&
            String(fotoUrl || "").indexOf(
              base + "/storage/v1/object/public/produtos/produto-") !== 0) {
          throw new Error("Foto de capa inválida.");
        }
        return patchOne("produtos", id, { foto_url: fotoUrl })
          .catch(function (e) { throw friendlyDbError(e); });
      },
      addVariant: async function (productId, input, existing) {
        if (!isId(productId)) throw new Error("Registro inválido.");
        var data = validVariantInput(input, existing);
        // Tamanho só vai no corpo quando há grade: peça tamanho
        // único cadastra igual a antes, mesmo sem a coluna
        // `tamanho` no banco (o padrão dela é 'Único').
        var rows = data.variantes.map(function (v) {
          var row = { produto_id: Number(productId), cor: v.cor, estoque: v.estoque };
          if (v.tamanho !== SIZE_UNICO) row.tamanho = v.tamanho;
          return row;
        });
        try {
          var created = await rest("/variantes", {
            method: "POST", body: JSON.stringify(rows)
          });
          if (!Array.isArray(created) || created.length !== rows.length) {
            throw new Error("A cor não foi cadastrada — este login não tem permissão de dono.");
          }
          return created;
        } catch (e) {
          throw friendlyDbError(friendlySizeError(e));
        }
      },
      // Adiciona tamanhos (P/M/G/GG) a uma cor existente ou
      // nova de uma peça que já existe, sem tocar nas variantes
      // atuais (a 'Único' continua lá até ele remover na mão).
      addSizes: async function (productId, input, existing) {
        if (!isId(productId)) throw new Error("Registro inválido.");
        var data = validAddSizesInput(input, existing);
        var rows = data.variantes.map(function (v) {
          return {
            produto_id: Number(productId), cor: v.cor,
            tamanho: v.tamanho, estoque: v.estoque
          };
        });
        try {
          var created = await rest("/variantes", {
            method: "POST", body: JSON.stringify(rows)
          });
          if (!Array.isArray(created) || created.length !== rows.length) {
            throw new Error("Os tamanhos não foram cadastrados — este login não tem permissão de dono.");
          }
          return created;
        } catch (e) {
          throw friendlyDbError(friendlySizeError(e));
        }
      },
      deleteVariant: async function (variantId) {
        if (!isId(variantId)) throw new Error("Registro inválido.");
        try {
          var data = await rest("/variantes?id=eq." + Number(variantId),
            { method: "DELETE" });
          if (!Array.isArray(data) || !data.length) {
            throw new Error("Nada foi removido — este login não tem permissão de dono.");
          }
          return true;
        } catch (e) {
          if (/23503|foreign key/i.test(String(e.message || ""))) {
            throw new Error("O banco não deixou remover (tem registro ligado). " +
              "Deixa o estoque em 0 pra pausar a venda.");
          }
          throw friendlyDbError(e);
        }
      },
      // Sobe foto (JPG já comprimido) ou vídeo curto da galeria
      // pro bucket "produtos" como midia-* e devolve {path,url,tipo}.
      uploadProductMedia: async function (file, tipo) {
        var checked = validMediaFile(file);
        if (tipo && tipo !== checked.tipo) {
          throw new Error("Tipo de mídia não confere com o arquivo.");
        }
        await ensureFresh();
        var ext = checked.tipo === "video"
          ? (file.type === "video/webm" ? ".webm" : ".mp4")
          : ".jpg";
        var name = "midia-" + Date.now() + "-" +
          Math.random().toString(36).slice(2, 10) + ext;
        var resp = await fetchFn(base + "/storage/v1/object/produtos/" + name, {
          method: "POST",
          headers: {
            apikey: anonKey,
            Authorization: "Bearer " + session.access_token,
            "Content-Type": checked.tipo === "video" ? file.type : "image/jpeg",
            "x-upsert": "false"
          },
          body: file
        });
        if (!resp.ok) {
          var data = await resp.json().catch(function () { return null; });
          throw friendlyMediaError(new Error("Upload da mídia recusado (HTTP " +
            resp.status + ") " + ((data && (data.message || data.error)) || "")));
        }
        return {
          path: name, tipo: checked.tipo,
          url: base + "/storage/v1/object/public/produtos/" + name
        };
      },
      createProductMedia: async function (productId, media, existing) {
        if (!isId(productId)) throw new Error("Registro inválido.");
        if (!media || !validProductMediaUrl(media.url, base) ||
            (media.tipo !== "foto" && media.tipo !== "video")) {
          throw new Error("Mídia inválida.");
        }
        assertMediaRoom(existing, media.tipo);
        var ordem = (Array.isArray(existing) ? existing : []).reduce(
          function (max, m) { return Math.max(max, Number(m && m.ordem) || 0); }, -1) + 1;
        try {
          var created = await rest("/produto_midias", {
            method: "POST",
            body: JSON.stringify({
              produto_id: Number(productId), tipo: media.tipo,
              url: media.url, ordem: ordem
            })
          });
          if (!Array.isArray(created) || !created.length) {
            throw new Error("A mídia não foi salva — este login não tem permissão de dono.");
          }
          return created[0];
        } catch (e) {
          throw friendlyMediaError(e);
        }
      },
      deleteProductMedia: async function (media) {
        if (!media || !isId(media.id)) throw new Error("Registro inválido.");
        try {
          var data = await rest("/produto_midias?id=eq." + Number(media.id),
            { method: "DELETE" });
          if (!Array.isArray(data) || !data.length) {
            throw new Error("Nada foi removido — este login não tem permissão de dono.");
          }
        } catch (e) {
          throw friendlyMediaError(e);
        }
        await this.removeProductPhoto(media.url);
        return true;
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
      // Sobe a foto (já comprimida em JPG pela tela) pro bucket
      // "produtos" e devolve {path, url} pública.
      uploadProductPhoto: async function (blob) {
        validPhotoFile(blob);
        await ensureFresh();
        var name = "produto-" + Date.now() + "-" +
          Math.random().toString(36).slice(2, 10) + ".jpg";
        var resp = await fetchFn(base + "/storage/v1/object/produtos/" + name, {
          method: "POST",
          headers: {
            apikey: anonKey,
            Authorization: "Bearer " + session.access_token,
            "Content-Type": "image/jpeg",
            "x-upsert": "false"
          },
          body: blob
        });
        if (!resp.ok) {
          var data = await resp.json().catch(function () { return null; });
          throw friendlyDbError(new Error("Upload da foto recusado (HTTP " +
            resp.status + ") " + ((data && (data.message || data.error)) || "")));
        }
        return {
          path: name,
          url: base + "/storage/v1/object/public/produtos/" + name
        };
      },
      removeProductPhoto: async function (fotoUrl) {
        var prefix = base + "/storage/v1/object/public/produtos/";
        if (!fotoUrl || String(fotoUrl).indexOf(prefix) !== 0) return;
        await ensureFresh();
        await fetchFn(base + "/storage/v1/object/produtos", {
          method: "DELETE",
          headers: {
            apikey: anonKey,
            Authorization: "Bearer " + session.access_token,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({ prefixes: [String(fotoUrl).slice(prefix.length)] })
        }).catch(function () { /* foto órfã não trava a remoção */ });
      },
      // Cadastra produto + variantes. Se algo falhar no meio,
      // desfaz o que já entrou (produto e foto) pra não deixar
      // peça pela metade no banco.
      createProduct: async function (input, photoBlob) {
        var data = validProductInput(input);
        var photo = await this.uploadProductPhoto(photoBlob);
        var product = null;
        try {
          var created = await rest("/produtos", {
            method: "POST",
            body: JSON.stringify({
              nome: data.nome, categoria: data.categoria,
              descricao: data.descricao, preco: data.preco,
              foto_url: photo.url, ativo: true
            })
          });
          if (!Array.isArray(created) || !created.length) {
            throw new Error("Nada foi cadastrado — este login não tem permissão de dono.");
          }
          product = created[0];
          var rows = data.variantes.map(function (v) {
            var row = { produto_id: product.id, cor: v.cor, estoque: v.estoque };
            if (v.tamanho !== SIZE_UNICO) row.tamanho = v.tamanho;
            return row;
          });
          var vars = await rest("/variantes", {
            method: "POST", body: JSON.stringify(rows)
          });
          if (!Array.isArray(vars) || vars.length !== rows.length) {
            throw new Error("As cores não foram cadastradas.");
          }
          product.variantes = vars;
          return product;
        } catch (e) {
          if (product && product.id) {
            await rest("/variantes?produto_id=eq." + Number(product.id),
              { method: "DELETE" }).catch(function () {});
            await rest("/produtos?id=eq." + Number(product.id),
              { method: "DELETE" }).catch(function () {});
          }
          await this.removeProductPhoto(photo.url);
          throw friendlyDbError(friendlySizeError(e));
        }
      },
      // Remove produto + variantes de vez (a foto do bucket sai
      // junto). Avaliação ligada à peça pode barrar no banco —
      // nesse caso o recado manda ocultar em vez de remover.
      deleteProduct: async function (id, fotoUrl, midias) {
        if (!isId(id)) throw new Error("Registro inválido.");
        try {
          await rest("/variantes?produto_id=eq." + Number(id), { method: "DELETE" });
          var data = await rest("/produtos?id=eq." + Number(id), { method: "DELETE" });
          if (!Array.isArray(data) || !data.length) {
            throw new Error("Nada foi removido — este login não tem permissão de dono.");
          }
        } catch (e) {
          if (/23503|foreign key/i.test(String(e.message || ""))) {
            throw new Error("Essa peça tem avaliação ligada e o banco não deixou apagar. " +
              "Usa o botão Ocultar pra tirar ela do site.");
          }
          throw friendlyDbError(e);
        }
        await this.removeProductPhoto(fotoUrl);
        // Arquivos da galeria saem junto (as linhas caem no
        // cascade do banco; arquivo órfão não trava a remoção).
        var self = this;
        await Promise.all((Array.isArray(midias) ? midias : []).map(
          function (m) { return self.removeProductPhoto(m && m.url); }));
        return true;
      },
      listCoupons: async function () {
        try {
          return await rest("/cupons?select=id,codigo,tipo,valor,compra_minima,validade_inicio,validade_fim,limite_usos,usos,ativo,criado_em&order=criado_em.desc");
        } catch (e) {
          throw friendlyCouponError(e);
        }
      },
      createCoupon: async function (input) {
        var data = validCouponInput(input);
        try {
          var created = await rest("/cupons", {
            method: "POST",
            body: JSON.stringify(Object.assign({}, data, { ativo: true }))
          });
          if (!Array.isArray(created) || !created.length) {
            throw new Error("Nada foi cadastrado — este login não tem permissão de dono.");
          }
          return created[0];
        } catch (e) {
          throw friendlyCouponError(e);
        }
      },
      setCouponActive: async function (id, ativo) {
        try {
          return await patchOne("cupons", id, { ativo: !!ativo });
        } catch (e) {
          throw friendlyCouponError(e);
        }
      },
      deleteCoupon: async function (id) {
        if (!isId(id)) throw new Error("Registro inválido.");
        try {
          var data = await rest("/cupons?id=eq." + Number(id), { method: "DELETE" });
          if (!Array.isArray(data) || !data.length) {
            throw new Error("Nada foi removido — este login não tem permissão de dono.");
          }
          return true;
        } catch (e) {
          throw friendlyCouponError(e);
        }
      },
      listOrders: async function () {
        try {
          // recebimento + cupom mostram a escolha e o desconto.
          return await rest("/pedidos?select=id,cliente_nome,cliente_whatsapp,itens,total,forma_pagamento,status,criado_em,recebimento,cupom_codigo,cupom_desconto&order=criado_em.desc&limit=50");
        } catch (e) {
          try {
            return await rest("/pedidos?select=id,cliente_nome,cliente_whatsapp,itens,total,forma_pagamento,status,criado_em,recebimento&order=criado_em.desc&limit=50");
          } catch (e2) {
            // Colunas novas ainda não existem (SQL não rodado):
            // lista como antes, sem quebrar o painel.
            return rest("/pedidos?select=id,cliente_nome,cliente_whatsapp,itens,total,forma_pagamento,status,criado_em&order=criado_em.desc&limit=50");
          }
        }
      },
      setOrderStatus: function (id, status) {
        if (STATUSES.indexOf(status) === -1) throw new Error("Status inválido.");
        return patchOne("pedidos", id, { status: status });
      },
      listCosts: async function () {
        try {
          return await rest("/custos_pecas?select=produto_id,custo_peca,custo_extra");
        } catch (e) { throw friendlyProfitError(e); }
      },
      saveCost: async function (produtoId, custoPeca, custoExtra) {
        if (!isId(produtoId)) throw new Error("Registro inválido.");
        try {
          var data = await rest("/custos_pecas?on_conflict=produto_id", {
            method: "POST",
            headers: { Prefer: "resolution=merge-duplicates,return=representation" },
            body: JSON.stringify({ produto_id: Number(produtoId),
              custo_peca: custoPeca, custo_extra: custoExtra,
              atualizado_em: new Date().toISOString() })
          });
          if (!Array.isArray(data) || !data.length) {
            throw new Error("Nada foi salvo — este login não tem permissão de dono.");
          }
          return data[0];
        } catch (e) { throw friendlyProfitError(e); }
      },
      getProfitConfig: async function () {
        try {
          var data = await rest("/config_lucro?select=id,taxa_pix_pct,taxa_debito_pct,taxa_cartao_pct,custo_entrega&id=eq.1");
          return (Array.isArray(data) && data[0]) || null;
        } catch (e) { throw friendlyProfitError(e); }
      },
      saveProfitConfig: async function (config) {
        try {
          var data = await rest("/config_lucro?on_conflict=id", {
            method: "POST",
            headers: { Prefer: "resolution=merge-duplicates,return=representation" },
            body: JSON.stringify(Object.assign({ id: 1 }, config,
              { atualizado_em: new Date().toISOString() }))
          });
          if (!Array.isArray(data) || !data.length) {
            throw new Error("Nada foi salvo — este login não tem permissão de dono.");
          }
          return data[0];
        } catch (e) { throw friendlyProfitError(e); }
      },
      // Pedidos pro cálculo de lucro: janela maior que a aba
      // Pedidos, só os campos da conta.
      listOrdersProfit: async function () {
        try {
          return await rest("/pedidos?select=id,itens,total,forma_pagamento,status,criado_em,recebimento&order=criado_em.desc&limit=500");
        } catch (e) {
          return rest("/pedidos?select=id,itens,total,forma_pagamento,status,criado_em&order=criado_em.desc&limit=500");
        }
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
    CATEGORIES: CATEGORIES, normalizeCategory: normalizeCategory,
    validReviewPhotoUrl: validReviewPhotoUrl,
    validProductInput: validProductInput, validPhotoFile: validPhotoFile,
    validProductEditInput: validProductEditInput,
    validVariantInput: validVariantInput,
    validAddSizesInput: validAddSizesInput,
    validMediaFile: validMediaFile, validProductMediaUrl: validProductMediaUrl,
    mediaCounts: mediaCounts, assertMediaRoom: assertMediaRoom,
    stockSummary: stockSummary, friendlyMediaError: friendlyMediaError,
    SIZES: SIZES, SIZE_UNICO: SIZE_UNICO, normalizeSize: normalizeSize,
    productSizes: productSizes, variantLabel: variantLabel,
    friendlySizeError: friendlySizeError,
    validCouponInput: validCouponInput, validEmail: validEmail,
    swatchPreviewFor: swatchPreviewFor,
    parseRecoveryHash: parseRecoveryHash,
    normalizeName: normalizeName, parseMoneyInput: parseMoneyInput,
    computeProfit: computeProfit, feePctFor: feePctFor,
    friendlyAuthError: friendlyAuthError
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
  var coupons = [], couponLoadError = "";
  var profitCosts = [], profitConfig = null, profitOrders = [], profitLoadError = "";
  var mediaUnavailable = false, sizesUnavailable = false;
  var newGrade = "unico"; // cadastro novo: "unico" ou "grade"
  function syncGradePicker() {
    if (sizesUnavailable) newGrade = "unico";
    var unico = $("grade-unico"), grade = $("grade-grade");
    if (unico) unico.setAttribute("aria-pressed", newGrade === "unico" ? "true" : "false");
    if (grade) {
      grade.setAttribute("aria-pressed", newGrade === "grade" ? "true" : "false");
      grade.disabled = sizesUnavailable;
      grade.title = sizesUnavailable
        ? "Libera depois de rodar o supabase-tamanhos.sql" : "";
    }
    var note = $("grade-note");
    if (note) {
      note.textContent = sizesUnavailable
        ? "Grade P/M/G/GG libera depois de rodar o supabase-tamanhos.sql no Supabase."
        : newGrade === "grade"
          ? "Estoque por tamanho em cada cor — deixa em branco o tamanho que ainda não chegou (ex.: GG)."
          : "Peça tamanho único, como as atuais.";
    }
  }
  var editingIds = {}, mediaOpenIds = {}, sizesOpenIds = {};
  var recoveryAccessToken = null, recoveryRefreshToken = null;
  var savingNewPassword = false;

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function money(v) {
    return Number(v || 0).toLocaleString("pt-BR", { style: "currency", currency: "BRL" });
  }
  // Prévia da bolinha ao digitar a cor (peça nova e cor nova
  // em peça existente): pinta ao vivo com o mapa do site.
  function colorPreviewHtml() {
    return '<span class="color-preview"><span class="color-preview-dot" aria-hidden="true"></span>' +
      '<span class="color-preview-note"></span></span>';
  }
  function paintColorPreview(input) {
    if (!input) return;
    var wrap = input.closest ? input.closest(".grow") : null;
    if (!wrap) return;
    var dot = wrap.querySelector(".color-preview-dot");
    var note = wrap.querySelector(".color-preview-note");
    if (!dot || !note) return;
    var preview = swatchPreviewFor(input.value);
    dot.style.background = preview.hex;
    note.textContent = preview.empty
      ? "Digite a cor pra ver a bolinha do site."
      : preview.known
        ? "Bolinha no site: assim, cor reconhecida."
        : "Cor nova: no site a bolinha fica blush clarinha até ensinarmos essa cor.";
  }
  function toast(msg, err) {
    var t = $("toast"); t.textContent = msg; t.className = "show" + (err ? " err" : "");
    setTimeout(function () { t.className = ""; }, 2600);
  }
  function showError(id, msg) {
    var el = $(id); el.textContent = msg || ""; el.classList.toggle("hidden", !msg);
  }
  function showInfo(id, msg) { showError(id, msg); }
  async function act(fn, okMsg) {
    try { var r = await fn(); if (okMsg) toast(okMsg); return r; }
    catch (e) { toast(e.message, true); throw e; }
  }

  // Confirmação de remover produto: janela do próprio painel
  // (window.confirm nativo cancela sozinho em alguns navegadores
  // e no celular é fácil tocar errado). Foco inicial no Cancelar.
  var pendingRemove = null, removeReturnFocus = null, removing = false;
  function openRemoveModal(prod, trigger) {
    pendingRemove = prod;
    removeReturnFocus = trigger || null;
    $("remove-modal-name").textContent = prod.nome;
    showError("remove-modal-error", "");
    $("remove-modal").classList.remove("hidden");
    $("remove-modal-cancel").focus();
  }
  function closeRemoveModal() {
    if (removing) return;
    pendingRemove = null;
    $("remove-modal").classList.add("hidden");
    if (removeReturnFocus && document.contains(removeReturnFocus)) {
      removeReturnFocus.focus();
    }
    removeReturnFocus = null;
  }
  async function confirmRemoveModal() {
    if (!pendingRemove || removing) return;
    var prod = pendingRemove;
    removing = true;
    $("remove-modal-cancel").disabled = true;
    $("remove-modal-confirm").disabled = true;
    $("remove-modal-confirm").textContent = "Removendo…";
    showError("remove-modal-error", "");
    try {
      await act(function () {
        return client.deleteProduct(prod.id, prod.foto_url, prod.produto_midias);
      }, "Produto removido");
    } catch (e) {
      // Ex.: avaliação ligada barra o delete — aviso dentro da
      // janela (o toast fica atrás dela) e nada é apagado.
      showError("remove-modal-error", e.message);
      removing = false;
      $("remove-modal-cancel").disabled = false;
      $("remove-modal-confirm").disabled = false;
      $("remove-modal-confirm").textContent = "Remover definitivamente";
      $("remove-modal-cancel").focus();
      return;
    }
    removing = false;
    $("remove-modal-cancel").disabled = false;
    $("remove-modal-confirm").disabled = false;
    $("remove-modal-confirm").textContent = "Remover definitivamente";
    pendingRemove = null;
    removeReturnFocus = null;
    $("remove-modal").classList.add("hidden");
    await refreshProducts();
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

  // Confirmação de remover cor: mesma janela do painel.
  var pendingRemoveVariant = null, removeVariantReturnFocus = null,
      removingVariant = false;
  function openRemoveVariantModal(product, variant, trigger) {
    pendingRemoveVariant = { product: product, variant: variant };
    removeVariantReturnFocus = trigger || null;
    $("remove-variant-name").textContent = variantLabel(variant) + " — " + product.nome;
    showError("remove-variant-error", "");
    $("remove-variant-modal").classList.remove("hidden");
    $("remove-variant-cancel").focus();
  }
  function closeRemoveVariantModal() {
    if (removingVariant) return;
    pendingRemoveVariant = null;
    $("remove-variant-modal").classList.add("hidden");
    if (removeVariantReturnFocus && document.contains(removeVariantReturnFocus)) {
      removeVariantReturnFocus.focus();
    }
    removeVariantReturnFocus = null;
  }
  async function confirmRemoveVariantModal() {
    if (!pendingRemoveVariant || removingVariant) return;
    var target = pendingRemoveVariant;
    removingVariant = true;
    $("remove-variant-cancel").disabled = true;
    $("remove-variant-confirm").disabled = true;
    $("remove-variant-confirm").textContent = "Removendo…";
    showError("remove-variant-error", "");
    try {
      await act(function () { return client.deleteVariant(target.variant.id); },
        normalizeSize(target.variant.tamanho) === SIZE_UNICO
          ? "Cor removida" : "Tamanho removido");
    } catch (e) {
      showError("remove-variant-error", e.message);
      removingVariant = false;
      $("remove-variant-cancel").disabled = false;
      $("remove-variant-confirm").disabled = false;
      $("remove-variant-confirm").textContent = "Remover";
      $("remove-variant-cancel").focus();
      return;
    }
    removingVariant = false;
    $("remove-variant-cancel").disabled = false;
    $("remove-variant-confirm").disabled = false;
    $("remove-variant-confirm").textContent = "Remover";
    pendingRemoveVariant = null;
    removeVariantReturnFocus = null;
    $("remove-variant-modal").classList.add("hidden");
    await refreshProducts();
  }

  function renderStockSummary() {
    var s = stockSummary(products);
    $("stock-summary").innerHTML =
      '<div class="stat"><strong>' + s.total + '</strong><span>peças em estoque</span></div>' +
      '<div class="stat' + (s.esgotadas ? " alert" : "") + '"><strong>' + s.esgotadas +
        '</strong><span>variantes esgotadas</span></div>' +
      '<div class="stat' + (s.baixo ? " warn" : "") + '"><strong>' + s.baixo +
        '</strong><span>estoque baixo (1–2)</span></div>';
    showError("media-warning", mediaUnavailable
      ? "Galeria de foto e vídeo ainda não ativada: falta rodar o SQL " +
        "supabase-midias-produtos.sql no Supabase. O resto do painel funciona normal."
      : "");
    showError("sizes-warning", sizesUnavailable
      ? "Tamanhos P/M/G/GG ainda não ativados: falta rodar o SQL " +
        "supabase-tamanhos.sql no Supabase. Até lá, cadastro novo é tamanho único " +
        "e o resto do painel funciona normal."
      : "");
  }

  function productMedia(p) {
    return (Array.isArray(p.produto_midias) ? p.produto_midias : [])
      .filter(function (m) {
        return m && (m.tipo === "foto" || m.tipo === "video") &&
          validProductMediaUrl(m.url, cfg.SUPABASE_URL);
      })
      .slice()
      .sort(function (a, b) {
        return (Number(a.ordem) || 0) - (Number(b.ordem) || 0) ||
          (Number(a.id) || 0) - (Number(b.id) || 0);
      });
  }

  function renderProducts() {
    renderStockSummary();
    var q = $("search").value.trim().toLowerCase();
    var html = "";
    products.forEach(function (p) {
      var vars = (p.variantes || []).slice().sort(function (a, b) {
        var byCor = String(a.cor).localeCompare(String(b.cor));
        if (byCor) return byCor;
        return SIZES.indexOf(normalizeSize(a.tamanho)) -
          SIZES.indexOf(normalizeSize(b.tamanho));
      });
      var sizes = productSizes(vars);
      var hay = (p.nome + " " + vars.map(function (v) {
        return v.cor + " " + normalizeSize(v.tamanho);
      }).join(" ")).toLowerCase();
      if (q && hay.indexOf(q) === -1) return;
      var fotoPrefix = String(cfg.SUPABASE_URL || "").replace(/\/+$/, "") +
        "/storage/v1/object/public/produtos/";
      var foto = p.foto_url && String(p.foto_url).indexOf(fotoPrefix) === 0
        ? p.foto_url : null;
      html += '<article class="card"><div class="row"><h3>' + esc(p.nome) + '</h3>' +
        '<span class="badge shrink' + (p.ativo ? "" : " off") + '">' + (p.ativo ? "Na loja" : "Oculta") + "</span></div>" +
        '<p class="meta">' + esc(normalizeCategory(p.categoria) || p.categoria || "") +
        (sizes.length
          ? ' · tamanhos ' + sizes.join(" · ")
          : ' · tamanho único') + "</p>" +
        (foto ? '<img class="product-photo" src="' + esc(foto) + '" alt="Foto de ' + esc(p.nome) + '" loading="lazy">' : "") +
        '<label>Preço de venda (R$)</label><div class="row">' +
        '<input inputmode="decimal" id="price-' + p.id + '" value="' + Number(p.preco).toFixed(2).replace(".", ",") + '">' +
        '<button type="button" class="shrink" data-price="' + p.id + '">Salvar preço</button></div>' +
        '<div class="product-actions">' +
        '<button type="button" class="secondary" data-edit-product="' + p.id + '">' +
          (editingIds[p.id] ? "Fechar edição" : "Editar peça") + "</button>" +
        '<button type="button" class="secondary" data-media-product="' + p.id + '">' +
          (mediaOpenIds[p.id] ? "Fechar galeria" : "Foto e vídeo") + "</button>" +
        (p.ativo
          ? '<button type="button" class="secondary" data-hide-product="' + p.id + '">Ocultar peça</button>'
          : '<button type="button" data-show-product="' + p.id + '">Mostrar peça</button>') +
        '<button type="button" class="danger" data-remove-product="' + p.id + '">Remover produto</button>' +
        "</div>";
      if (editingIds[p.id]) {
        var catAtual = normalizeCategory(p.categoria) || "Conjuntos";
        html += '<div class="edit-box">' +
          '<label for="edit-name-' + p.id + '">Nome da peça</label>' +
          '<input id="edit-name-' + p.id + '" maxlength="80" value="' + esc(p.nome) + '">' +
          '<label for="edit-category-' + p.id + '">Categoria</label>' +
          '<select id="edit-category-' + p.id + '">' +
          CATEGORIES.map(function (c) {
            return '<option' + (c === catAtual ? " selected" : "") + ">" + esc(c) + "</option>";
          }).join("") + "</select>" +
          '<label for="edit-detail-' + p.id + '">Descrição curta</label>' +
          '<input id="edit-detail-' + p.id + '" maxlength="140" value="' +
            esc(p.descricao || "") + '" placeholder="Ex.: Poliamida de compressão · veste 34–42">' +
          '<label for="edit-photo-' + p.id + '">Foto de capa (trocar, opcional)</label>' +
          '<div class="file-picker"><span class="file-picker-btn">📷 Escolher foto</span>' +
          '<span class="file-name">Nenhum arquivo escolhido</span>' +
          '<input id="edit-photo-' + p.id + '" type="file" accept="image/jpeg,image/png,image/webp"></div>' +
          '<p class="note">Sem escolher foto nova, a capa atual continua.</p>' +
          '<div class="row"><button type="button" data-edit-save="' + p.id + '">Salvar edição</button>' +
          '<button type="button" class="secondary" data-edit-cancel="' + p.id + '">Cancelar</button></div>' +
          "</div>";
      }
      if (mediaOpenIds[p.id]) {
        var midias = productMedia(p);
        var counts = mediaCounts(midias);
        html += '<div class="edit-box"><p class="meta"><strong>Galeria da peça</strong> — ' +
          counts.fotos + "/4 fotos · " + counts.videos + "/1 vídeo. " +
          "A foto de capa continua sendo a principal do card.</p>";
        if (mediaUnavailable) {
          html += '<p class="note">Galeria ainda não ativada no banco ' +
            "(falta o SQL supabase-midias-produtos.sql).</p>";
        } else {
          if (midias.length) {
            html += '<div class="media-grid">' + midias.map(function (m) {
              return '<div class="media-item">' +
                (m.tipo === "video"
                  ? '<video src="' + esc(m.url) + '" muted loop playsinline preload="metadata"' +
                    (foto ? ' poster="' + esc(foto) + '"' : "") + "></video>"
                  : '<img src="' + esc(m.url) + '" alt="Foto da galeria de ' +
                    esc(p.nome) + '" loading="lazy">') +
                '<div class="media-actions"><span class="badge">' +
                (m.tipo === "video" ? "Vídeo" : "Foto") + "</span>" +
                '<button type="button" class="danger" data-media-remove="' + m.id +
                '" data-media-product-id="' + p.id + '" aria-label="Remover mídia">✕</button>' +
                "</div></div>";
            }).join("") + "</div>";
          } else {
            html += '<p class="note">Nenhuma foto ou vídeo na galeria ainda.</p>';
          }
          html += '<label for="media-file-' + p.id + '">Adicionar foto ou vídeo curto</label>' +
            '<div class="file-picker"><span class="file-picker-btn">📷 Escolher foto ou vídeo</span>' +
            '<span class="file-name">Nenhum arquivo escolhido</span>' +
            '<input id="media-file-' + p.id + '" type="file" ' +
            'accept="image/jpeg,image/png,image/webp,video/mp4,video/webm"></div>' +
            '<p class="note">Foto JPG/PNG/WebP até 5 MB (o painel comprime). ' +
            "Vídeo MP4/WebM até 25 MB — curto, uns 10–15 segundos em pé.</p>" +
            '<p><button type="button" data-media-add="' + p.id + '">Enviar mídia</button></p>';
        }
        html += "</div>";
      }
      vars.forEach(function (v) {
        var label = variantLabel(v);
        var size = normalizeSize(v.tamanho);
        html += '<div class="variant"><span class="color-preview-dot" aria-hidden="true" style="background:' +
          swatchPreviewFor(v.cor).hex + '"></span><span class="cor">' + esc(v.cor) +
          (size !== SIZE_UNICO
            ? ' <span class="badge size-badge">' + esc(size) + "</span>" : "") +
          (Number(v.estoque) === 0 ? ' <span class="stock-zero">esgotado</span>' : "") + "</span>" +
          '<button type="button" class="secondary" data-stock-delta="' + v.id + '" data-delta="-1" aria-label="Diminuir estoque de ' + esc(label) + '">−</button>' +
          '<input inputmode="numeric" id="stock-' + v.id + '" value="' + Number(v.estoque) + '" aria-label="Estoque de ' + esc(label) + '">' +
          '<button type="button" class="secondary" data-stock-delta="' + v.id + '" data-delta="1" aria-label="Aumentar estoque de ' + esc(label) + '">+</button>' +
          '<button type="button" data-stock-save="' + v.id + '">OK</button>' +
          '<button type="button" class="danger remove-variant" data-remove-variant="' + v.id +
          '" data-variant-product-id="' + p.id + '" aria-label="Remover ' + esc(label) + '"' +
          (vars.length <= 1 ? ' disabled title="A peça precisa de pelo menos uma cor"' : "") +
          ">✕</button></div>";
      });
      // Adicionar tamanhos a esta peça: cor que já existe ganha
      // os tamanhos que faltam (ex.: Satto vermelho 'Único'
      // esgotado ganha P/M/G flare) ou cor nova já com grade.
      var distinctCores = [];
      vars.forEach(function (v) {
        var c = String(v.cor || "").trim();
        if (c && !distinctCores.some(function (x) {
          return x.toLowerCase() === c.toLowerCase();
        })) distinctCores.push(c);
      });
      var firstCorSizes = {};
      if (distinctCores.length) {
        vars.forEach(function (v) {
          if (String(v.cor || "").trim().toLowerCase() ===
              distinctCores[0].toLowerCase()) {
            firstCorSizes[normalizeSize(v.tamanho)] = true;
          }
        });
      }
      html += '<div class="add-sizes-row">' +
        '<button type="button" class="secondary" data-add-sizes-product="' + p.id + '"' +
        (sizesUnavailable
          ? ' disabled title="Libera depois de rodar o supabase-tamanhos.sql"' : "") +
        ">" + (sizesOpenIds[p.id]
          ? "Fechar tamanhos" : "＋ Adicionar tamanhos P/M/G/GG") + "</button>" +
        (sizesUnavailable
          ? '<p class="note size-note">Tamanhos liberam depois de rodar o ' +
            "supabase-tamanhos.sql no Supabase.</p>" : "") +
        "</div>";
      if (sizesOpenIds[p.id] && !sizesUnavailable) {
        html += '<div class="edit-box add-sizes-box">' +
          '<label for="add-sizes-cor-' + p.id + '">Cor</label>' +
          '<select id="add-sizes-cor-' + p.id + '" data-add-sizes-cor="' + p.id + '">' +
          distinctCores.map(function (c) {
            return '<option value="' + esc(c) + '">' + esc(c) + " (já existe)</option>";
          }).join("") +
          '<option value="__nova__">Cor nova…</option></select>' +
          '<div class="grow hidden" id="add-sizes-new-wrap-' + p.id + '">' +
          '<label for="add-sizes-new-cor-' + p.id + '">Nome da cor nova</label>' +
          '<input id="add-sizes-new-cor-' + p.id + '" maxlength="40" placeholder="Ex.: Cosmic">' +
          colorPreviewHtml() + "</div>" +
          '<div class="size-grid" role="group" aria-label="Estoque inicial por tamanho">' +
          SIZES.map(function (t) {
            var jaTem = !!firstCorSizes[t];
            return '<div class="size-cell"><label for="add-sizes-estoque-' + t + "-" + p.id + '">' +
              t + '</label><input id="add-sizes-estoque-' + t + "-" + p.id +
              '" inputmode="numeric" placeholder="' + (jaTem ? "já tem" : "—") + '"' +
              (jaTem ? " disabled" : "") + "></div>";
          }).join("") + "</div>" +
          '<p class="note size-note">Preenche o estoque de cada tamanho que chegou. ' +
          "Em branco não cadastra (ex.: GG que ainda não veio); 0 cadastra esgotado. " +
          "O tamanho único atual continua na lista até você remover.</p>" +
          '<div class="row"><button type="button" data-add-sizes-save="' + p.id +
          '">Salvar tamanhos</button>' +
          '<button type="button" class="secondary" data-add-sizes-product="' + p.id +
          '">Cancelar</button></div></div>';
      }
      if (sizes.length) {
        html += '<div class="add-variant-row grade">' +
          '<div class="grow"><label for="new-variant-cor-' + p.id + '">Cor nova</label>' +
          '<input id="new-variant-cor-' + p.id + '" maxlength="40" placeholder="Ex.: Cosmic">' +
          colorPreviewHtml() + '</div>' +
          '<div class="size-grid" role="group" aria-label="Estoque por tamanho">' +
          SIZES.map(function (t) {
            return '<div class="size-cell"><label for="new-variant-estoque-' + t + '-' + p.id + '">' +
              t + '</label><input id="new-variant-estoque-' + t + '-' + p.id +
              '" inputmode="numeric" placeholder="—" value="' +
              (t === "GG" ? "" : "1") + '"></div>';
          }).join("") + "</div>" +
          '<button type="button" class="secondary" data-add-variant="' + p.id + '">＋ Cor</button>' +
          '<p class="note size-note">Estoque por tamanho — deixa em branco o tamanho que ainda não chegou.</p>' +
          "</div>";
      } else {
        html += '<div class="add-variant-row">' +
          '<div class="grow"><label for="new-variant-cor-' + p.id + '">Cor nova</label>' +
          '<input id="new-variant-cor-' + p.id + '" maxlength="40" placeholder="Ex.: Lilás">' +
          colorPreviewHtml() + '</div>' +
          '<div class="stock"><label for="new-variant-estoque-' + p.id + '">Estoque</label>' +
          '<input id="new-variant-estoque-' + p.id + '" inputmode="numeric" value="1"></div>' +
          '<button type="button" class="secondary" data-add-variant="' + p.id + '">＋ Cor</button>' +
          "</div>";
      }
      html += "</article>";
    });
    $("products").innerHTML = html || '<p class="meta">Nenhuma peça encontrada.</p>';
    Array.prototype.forEach.call(
      document.querySelectorAll('[id^="new-variant-cor-"]'), paintColorPreview);
  }

  function couponDiscountLabel(c) {
    return c.tipo === "percentual"
      ? String(Number(c.valor)).replace(".", ",") + "% OFF nas peças"
      : money(c.valor) + " OFF nas peças";
  }
  function couponStatus(c) {
    var now = Date.now();
    if (!c.ativo) return { label: "Desativado", off: true };
    if (c.validade_inicio && now < Date.parse(c.validade_inicio)) {
      return { label: "Começa depois", off: true };
    }
    if (c.validade_fim && now > Date.parse(c.validade_fim)) {
      return { label: "Expirado", off: true };
    }
    if (c.limite_usos != null && Number(c.usos) >= Number(c.limite_usos)) {
      return { label: "Usos esgotados", off: true };
    }
    return { label: "Valendo", off: false };
  }
  function renderCoupons() {
    showError("coupon-error", couponLoadError);
    $("coupons").innerHTML = coupons.map(function (c) {
      var st = couponStatus(c);
      var validade = "";
      if (c.validade_inicio || c.validade_fim) {
        var fmt = function (v) {
          return v ? new Date(v).toLocaleDateString("pt-BR") : "…";
        };
        validade = " · validade " + fmt(c.validade_inicio) + " a " + fmt(c.validade_fim);
      }
      return '<article class="card"><div class="row"><h3>' + esc(c.codigo) + '</h3>' +
        '<span class="badge shrink' + (st.off ? " off" : "") + '">' + st.label + "</span></div>" +
        '<p class="meta">' + esc(couponDiscountLabel(c)) +
        (c.compra_minima != null ? " · compra mínima " + money(c.compra_minima) : "") +
        validade + "</p>" +
        '<p class="meta">Usos: ' + Number(c.usos || 0) +
        (c.limite_usos != null ? " de " + Number(c.limite_usos) : " (sem limite)") +
        " — conta quando o pedido é pago.</p>" +
        '<div class="product-actions">' +
        (c.ativo
          ? '<button type="button" class="secondary" data-coupon-off="' + c.id + '">Desativar</button>'
          : '<button type="button" data-coupon-on="' + c.id + '">Ativar</button>') +
        '<button type="button" class="danger" data-coupon-remove="' + c.id + '">Remover cupom</button>' +
        "</div></article>";
    }).join("") || (couponLoadError
      ? ""
      : '<p class="meta">Nenhum cupom ainda. Cria o primeiro no botão acima.</p>');
  }

  // Confirmação de remover cupom: janela do próprio painel,
  // mesmo desenho da de produto.
  var pendingRemoveCoupon = null, removeCouponReturnFocus = null, removingCoupon = false;
  function openRemoveCouponModal(coupon, trigger) {
    pendingRemoveCoupon = coupon;
    removeCouponReturnFocus = trigger || null;
    $("remove-coupon-name").textContent = coupon.codigo;
    showError("remove-coupon-error", "");
    $("remove-coupon-modal").classList.remove("hidden");
    $("remove-coupon-cancel").focus();
  }
  function closeRemoveCouponModal() {
    if (removingCoupon) return;
    pendingRemoveCoupon = null;
    $("remove-coupon-modal").classList.add("hidden");
    if (removeCouponReturnFocus && document.contains(removeCouponReturnFocus)) {
      removeCouponReturnFocus.focus();
    }
    removeCouponReturnFocus = null;
  }
  async function confirmRemoveCouponModal() {
    if (!pendingRemoveCoupon || removingCoupon) return;
    var coupon = pendingRemoveCoupon;
    removingCoupon = true;
    $("remove-coupon-cancel").disabled = true;
    $("remove-coupon-confirm").disabled = true;
    $("remove-coupon-confirm").textContent = "Removendo…";
    showError("remove-coupon-error", "");
    try {
      await act(function () { return client.deleteCoupon(coupon.id); },
        "Cupom removido");
    } catch (e) {
      showError("remove-coupon-error", e.message);
      removingCoupon = false;
      $("remove-coupon-cancel").disabled = false;
      $("remove-coupon-confirm").disabled = false;
      $("remove-coupon-confirm").textContent = "Remover definitivamente";
      $("remove-coupon-cancel").focus();
      return;
    }
    removingCoupon = false;
    $("remove-coupon-cancel").disabled = false;
    $("remove-coupon-confirm").disabled = false;
    $("remove-coupon-confirm").textContent = "Remover definitivamente";
    pendingRemoveCoupon = null;
    removeCouponReturnFocus = null;
    $("remove-coupon-modal").classList.add("hidden");
    coupons = await client.listCoupons(); renderCoupons();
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
          return "<li>" + Number(i.quantidade || 1) + "× " + esc(i.produto) + " (" + esc(i.cor) +
            (i.tamanho && normalizeSize(i.tamanho) !== SIZE_UNICO
              ? " · " + esc(normalizeSize(i.tamanho)) : "") + ") — " +
            money(Number(i.preco_unitario || 0) * Number(i.quantidade || 1)) + "</li>";
        }).join("") + "</ul>" +
        '<p><strong>' + money(o.total) + "</strong> · " + esc(o.forma_pagamento || "") +
        (o.recebimento === "retirada" ? " · Retirada sem taxa"
          : o.recebimento === "entrega" ? " · Entrega no DF" : "") +
        (o.cupom_codigo
          ? " · Cupom " + esc(o.cupom_codigo) +
            (o.cupom_desconto != null ? " (−" + money(o.cupom_desconto) + ")" : "")
          : "") + "</p>" +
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

  function profitConfigOrDefault() {
    return profitConfig || { taxa_pix_pct: 0.99, taxa_debito_pct: 1.99,
      taxa_cartao_pct: 4.98, custo_entrega: 0 };
  }
  function fmtInput(v) {
    return v == null ? "" : String(Number(v)).replace(".", ",");
  }
  function renderProfit() {
    var errEl = $("profit-error");
    if (profitLoadError) {
      errEl.textContent = profitLoadError;
      errEl.classList.remove("hidden");
    } else errEl.classList.add("hidden");
    var cfgp = profitConfigOrDefault();
    $("fee-pix").value = fmtInput(cfgp.taxa_pix_pct);
    $("fee-debito").value = fmtInput(cfgp.taxa_debito_pct);
    $("fee-cartao").value = fmtInput(cfgp.taxa_cartao_pct);
    $("fee-entrega").value = fmtInput(cfgp.custo_entrega);
    var period = $("profit-period").value;
    var r = computeProfit(profitOrders, products, profitCosts, cfgp, period);
    var margem = r.margemPct == null ? "—"
      : String(r.margemPct).replace(".", ",") + "%";
    $("profit-summary").innerHTML =
      '<div class="profit-summary">' +
      '<div class="stat main' + (r.lucro < 0 ? " neg" : "") + '"><strong>' +
        money(r.lucro) + '</strong><span>Lucro no período</span></div>' +
      '<div class="stat"><strong>' + margem + '</strong><span>Margem sobre a receita</span></div>' +
      '<div class="stat"><strong>' + money(r.receita) + '</strong><span>Receita · ' +
        r.pedidos + ' pedido(s) pago(s) · ' + r.pecas + ' peça(s)</span></div>' +
      '<div class="stat"><strong>' + money(r.custoPecas + r.taxas + r.entregas) +
        '</strong><span>Custos: peças ' + money(r.custoPecas) + ' · taxas ' +
        money(r.taxas) + ' · entrega ' + money(r.entregas) + '</span></div>' +
      "</div>";
    $("profit-warning").innerHTML = r.semCusto.length
      ? '<div class="error">Lucro incompleto: falta cadastrar o custo de ' +
        r.semCusto.map(esc).join(", ") + ".</div>"
      : "";
    var costById = {};
    profitCosts.forEach(function (c) { costById[String(c.produto_id)] = c; });
    $("profit-costs").innerHTML = products.map(function (p) {
      var c = costById[String(p.id)] || {};
      var preco = Number(p.preco) || 0;
      var custoTotal = (Number(c.custo_peca) || 0) + (Number(c.custo_extra) || 0);
      var margemPeca = c.custo_peca == null ? "custo não cadastrado"
        : "margem " + money(preco - custoTotal) +
          (preco > 0 ? " (" + String(Math.round((preco - custoTotal) / preco * 1000) / 10).replace(".", ",") + "%)" : "");
      return '<article class="card"><div class="row"><h3>' + esc(p.nome) + "</h3>" +
        '<span class="badge shrink">' + money(preco) + "</span></div>" +
        '<p class="meta">' + esc(margemPeca) + "</p>" +
        '<div class="cost-row">' +
        '<div><label for="cost-peca-' + p.id + '">Custo da peça (R$)</label>' +
        '<input id="cost-peca-' + p.id + '" inputmode="decimal" placeholder="Ex.: 60,00" value="' +
          esc(fmtInput(c.custo_peca)) + '"></div>' +
        '<div><label for="cost-extra-' + p.id + '">Extras/peça (R$)</label>' +
        '<input id="cost-extra-' + p.id + '" inputmode="decimal" placeholder="Ex.: 8,00" value="' +
          esc(fmtInput(c.custo_extra)) + '"></div>' +
        '<button type="button" data-cost-save="' + p.id + '">Salvar custo</button>' +
        "</div></article>";
    }).join("") || '<p class="meta">Nenhuma peça cadastrada ainda.</p>';
  }

  async function refreshProducts(render) {
    products = await client.listProducts();
    mediaUnavailable = !!products.mediaUnavailable;
    sizesUnavailable = !!products.sizesUnavailable;
    syncGradePicker();
    if (render !== false) renderProducts();
  }

  async function loadAll() {
    showError("panel-error", "");
    try {
      await refreshProducts(false);
      orders = await client.listOrders();
      reviews = await client.listReviews(reviewsApproved);
      renderProducts(); renderOrders(); renderReviews();
      // Cupons carregam à parte: sem o SQL rodado, a aba mostra o
      // recado e o resto do painel continua funcionando.
      try {
        coupons = await client.listCoupons();
        couponLoadError = "";
      } catch (e2) {
        coupons = [];
        couponLoadError = e2.message;
      }
      renderCoupons();
      // Lucro carrega à parte: sem o SQL rodado, a aba mostra o
      // recado e o resto do painel continua funcionando.
      try {
        profitCosts = await client.listCosts();
        profitConfig = await client.getProfitConfig();
        profitOrders = await client.listOrdersProfit();
        profitLoadError = "";
      } catch (e3) {
        profitCosts = []; profitConfig = null; profitOrders = [];
        profitLoadError = e3.message;
      }
      renderProfit();
    } catch (e) {
      showError("panel-error", e.message);
      if (!client.loggedIn()) showLogin();
    }
  }
  function showPanel() {
    $("login-view").classList.add("hidden");
    $("reset-password-view").classList.add("hidden");
    $("panel-view").classList.remove("hidden");
    $("logout").classList.remove("hidden");
    loadAll();
  }
  function showLogin() {
    $("login-view").classList.remove("hidden");
    $("reset-password-view").classList.add("hidden");
    $("panel-view").classList.add("hidden");
    $("logout").classList.add("hidden");
  }
  function showResetPassword() {
    $("login-view").classList.add("hidden");
    $("reset-password-view").classList.remove("hidden");
    $("panel-view").classList.add("hidden");
    $("logout").classList.add("hidden");
    $("new-password").focus();
  }

  document.addEventListener("DOMContentLoaded", function () {
    var recovery = parseRecoveryHash(window.location.hash);
    if (recovery) {
      // Tira o token da URL antes de qualquer outra coisa; ele
      // continua só nesta variável, nunca no armazenamento.
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, document.title,
          window.location.pathname + window.location.search);
      }
      if (recovery.accessToken) {
        recoveryAccessToken = recovery.accessToken;
        recoveryRefreshToken = recovery.refreshToken || null;
      }
    }
    if (!client.configured()) {
      showError("login-error", "Painel sem configuração do banco (config.js).");
    }
    if (recoveryAccessToken) showResetPassword();
    else {
      if (client.loggedIn()) showPanel(); else showLogin();
      if (recovery && recovery.error) {
        showError("login-error", "Link de recuperação inválido ou expirado. Pede um link novo abaixo.");
      }
    }

    $("login-form").addEventListener("submit", async function (ev) {
      ev.preventDefault(); showError("login-error", ""); showInfo("login-info", "");
      $("login-btn").disabled = true;
      try {
        await client.login($("email").value, $("password").value);
        $("password").value = "";
        showPanel();
      } catch (e) { showError("login-error", e.message); }
      $("login-btn").disabled = false;
    });
    $("forgot-password").addEventListener("click", async function () {
      showError("login-error", ""); showInfo("login-info", "");
      var email = $("email").value.trim();
      if (!validEmail(email)) {
        showError("login-error", "Digite seu e-mail acima para receber o link de recuperação.");
        $("email").focus();
        return;
      }
      var btn = $("forgot-password");
      var originalText = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Enviando e-mail…";
      try {
        await client.resetPasswordForEmail(email,
          window.location.origin + window.location.pathname);
        showInfo("login-info",
          "Se esse e-mail estiver cadastrado, enviamos o link para resetar a senha. " +
          "Confere a caixa de entrada e o spam.");
      } catch (e) {
        showError("login-error", e.message);
      } finally {
        btn.disabled = false;
        btn.textContent = originalText;
      }
    });
    $("reset-password-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      // Trava envio duplicado: mandar a mesma senha duas vezes faz
      // a segunda chamada voltar "senha igual à atual".
      if (savingNewPassword) return;
      showError("reset-password-error", "");
      var newPassword = $("new-password").value;
      if (newPassword !== $("confirm-password").value) {
        showError("reset-password-error", "As senhas não conferem. Digita a mesma senha nos dois campos.");
        $("confirm-password").focus();
        return;
      }
      var btn = $("reset-password-btn");
      savingNewPassword = true;
      btn.disabled = true;
      btn.textContent = "Salvando…";
      try {
        await client.updatePasswordWithRecoveryToken(
          recoveryAccessToken, newPassword, recoveryRefreshToken);
        recoveryAccessToken = null;
        recoveryRefreshToken = null;
        $("new-password").value = "";
        $("confirm-password").value = "";
        client.logout();
        showLogin();
        showInfo("login-info", "Senha alterada com sucesso. Agora entra com a nova senha.");
        $("password").focus();
      } catch (e) {
        // Senha igual/fraca não gasta o link: guarda os tokens
        // vigentes (podem ter sido renovados) pra tentar outra
        // senha na mesma tela.
        if (e.accessToken) recoveryAccessToken = e.accessToken;
        if (e.refreshToken) recoveryRefreshToken = e.refreshToken;
        showError("reset-password-error", e.message);
      } finally {
        savingNewPassword = false;
        btn.disabled = false;
        btn.textContent = "Salvar nova senha";
      }
    });
    $("reset-password-back").addEventListener("click", function () {
      recoveryAccessToken = null;
      recoveryRefreshToken = null;
      $("new-password").value = "";
      $("confirm-password").value = "";
      showError("reset-password-error", "");
      showLogin();
    });
    $("logout").addEventListener("click", function () { client.logout(); showLogin(); });
    $("search").addEventListener("input", renderProducts);

    // ---- Janela de confirmação do Remover produto ----
    $("remove-modal-cancel").addEventListener("click", closeRemoveModal);
    $("remove-modal-confirm").addEventListener("click", confirmRemoveModal);
    $("remove-modal").addEventListener("click", function (ev) {
      if (ev.target === $("remove-modal")) closeRemoveModal();
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape" && !$("remove-modal").classList.contains("hidden")) {
        closeRemoveModal();
      }
      if (ev.key === "Escape" && !$("remove-coupon-modal").classList.contains("hidden")) {
        closeRemoveCouponModal();
      }
      if (ev.key === "Escape" && !$("remove-variant-modal").classList.contains("hidden")) {
        closeRemoveVariantModal();
      }
    });
    $("remove-coupon-cancel").addEventListener("click", closeRemoveCouponModal);
    $("remove-coupon-confirm").addEventListener("click", confirmRemoveCouponModal);
    $("remove-coupon-modal").addEventListener("click", function (ev) {
      if (ev.target === $("remove-coupon-modal")) closeRemoveCouponModal();
    });
    $("remove-variant-cancel").addEventListener("click", closeRemoveVariantModal);
    $("remove-variant-confirm").addEventListener("click", confirmRemoveVariantModal);
    $("remove-variant-modal").addEventListener("click", function (ev) {
      if (ev.target === $("remove-variant-modal")) closeRemoveVariantModal();
    });

    // ---- Criar cupom ----
    $("add-coupon-toggle").addEventListener("click", function () {
      var form = $("add-coupon-form");
      var opening = form.classList.contains("hidden");
      form.classList.toggle("hidden", !opening);
      if (opening) $("coupon-code").focus();
    });
    $("add-coupon-cancel").addEventListener("click", function () {
      $("add-coupon-form").classList.add("hidden");
      $("add-coupon-form").reset();
      showError("add-coupon-error", "");
    });
    $("add-coupon-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      showError("add-coupon-error", "");
      var input = {
        codigo: $("coupon-code").value,
        tipo: $("coupon-type").value,
        valor: $("coupon-value").value,
        compra_minima: $("coupon-min").value,
        validade_inicio: $("coupon-start").value,
        validade_fim: $("coupon-end").value,
        limite_usos: $("coupon-limit").value
      };
      $("add-coupon-save").disabled = true;
      try {
        validCouponInput(input);
        await client.createCoupon(input);
        toast("Cupom criado ✔ Já vale na sacola.");
        $("add-coupon-form").classList.add("hidden");
        $("add-coupon-form").reset();
        couponLoadError = "";
        coupons = await client.listCoupons(); renderCoupons();
      } catch (e) {
        showError("add-coupon-error", e.message);
      }
      $("add-coupon-save").disabled = false;
    });

    // ---- Adicionar produto ----
    var photoPreviewUrl = null;
    function variantRow(cor, estoque) {
      var row = document.createElement("div");
      row.className = "variant-row" + (newGrade === "grade" ? " grade" : "");
      row.innerHTML =
        '<div class="grow"><label>Cor</label>' +
        '<input class="new-cor" maxlength="40" placeholder="Ex.: Marsala" value="' + esc(cor || "") + '">' +
        colorPreviewHtml() + '</div>' +
        (newGrade === "grade"
          ? '<div class="size-grid" role="group" aria-label="Estoque por tamanho">' +
            SIZES.map(function (t) {
              return '<div class="size-cell"><label>' + t + "</label>" +
                '<input class="new-estoque-tamanho" data-tamanho="' + t +
                '" inputmode="numeric" placeholder="—" value="' +
                (t === "GG" ? "" : "1") + '"></div>';
            }).join("") + "</div>"
          : '<div class="stock"><label>Estoque</label>' +
            '<input class="new-estoque" inputmode="numeric" value="' + esc(estoque == null ? "1" : estoque) + '"></div>') +
        '<button type="button" class="secondary" aria-label="Tirar esta cor">✕</button>';
      paintColorPreview(row.querySelector(".new-cor"));
      row.querySelector("button").addEventListener("click", function () {
        if ($("new-variants").children.length > 1) row.remove();
        else toast("A peça precisa de pelo menos uma cor.", true);
      });
      return row;
    }
    function resetAddForm() {
      newGrade = "unico";
      syncGradePicker();
      $("add-product-form").reset();
      $("new-variants").innerHTML = "";
      $("new-variants").appendChild(variantRow("", "1"));
      var img = $("new-photo-preview");
      img.classList.add("hidden"); img.removeAttribute("src");
      if (photoPreviewUrl) { URL.revokeObjectURL(photoPreviewUrl); photoPreviewUrl = null; }
      showError("add-product-error", "");
    }
    $("add-product-toggle").addEventListener("click", function () {
      var form = $("add-product-form");
      var opening = form.classList.contains("hidden");
      form.classList.toggle("hidden", !opening);
      if (opening && !$("new-variants").children.length) resetAddForm();
      if (opening) $("new-name").focus();
    });
    $("add-product-cancel").addEventListener("click", function () {
      $("add-product-form").classList.add("hidden");
      resetAddForm();
    });
    function setNewGrade(grade) {
      if (grade === "grade" && sizesUnavailable) {
        toast("Grade P/M/G/GG libera depois de rodar o supabase-tamanhos.sql.", true);
        return;
      }
      if (newGrade === grade) return;
      var cores = Array.prototype.map.call(
        $("new-variants").querySelectorAll(".variant-row"), function (row) {
          return row.querySelector(".new-cor").value;
        });
      newGrade = grade;
      syncGradePicker();
      $("new-variants").innerHTML = "";
      (cores.length ? cores : [""]).forEach(function (cor) {
        $("new-variants").appendChild(variantRow(cor, "1"));
      });
    }
    $("grade-unico").addEventListener("click", function () { setNewGrade("unico"); });
    $("grade-grade").addEventListener("click", function () { setNewGrade("grade"); });
    $("add-variant").addEventListener("click", function () {
      if ($("new-variants").children.length >= 12) {
        toast("Máximo de 12 cores por peça.", true); return;
      }
      $("new-variants").appendChild(variantRow("", "1"));
    });
    $("new-photo").addEventListener("change", function () {
      var file = $("new-photo").files[0];
      var img = $("new-photo-preview");
      if (photoPreviewUrl) { URL.revokeObjectURL(photoPreviewUrl); photoPreviewUrl = null; }
      if (!file) { img.classList.add("hidden"); return; }
      try { validPhotoFile(file); } catch (e) {
        showError("add-product-error", e.message);
        $("new-photo").value = ""; img.classList.add("hidden"); return;
      }
      showError("add-product-error", "");
      photoPreviewUrl = URL.createObjectURL(file);
      img.src = photoPreviewUrl;
      img.classList.remove("hidden");
    });
    // Comprime pra JPG no máximo 1200px (foto de celular não
    // precisa ir inteira pro site); se algo falhar, usa o arquivo
    // original quando ele já é JPG pequeno.
    function compressPhoto(file) {
      return new Promise(function (resolve, reject) {
        var url = URL.createObjectURL(file);
        var img = new Image();
        img.onload = function () {
          URL.revokeObjectURL(url);
          var scale = Math.min(1, 1200 / Math.max(img.naturalWidth, img.naturalHeight));
          var canvas = document.createElement("canvas");
          canvas.width = Math.max(1, Math.round(img.naturalWidth * scale));
          canvas.height = Math.max(1, Math.round(img.naturalHeight * scale));
          canvas.getContext("2d").drawImage(img, 0, 0, canvas.width, canvas.height);
          canvas.toBlob(function (blob) {
            if (blob && blob.size <= MAX_PHOTO_BYTES) resolve(blob);
            else if (file.type === "image/jpeg" && file.size <= 2 * 1024 * 1024) resolve(file);
            else reject(new Error("Não consegui preparar a foto. Tenta outra imagem."));
          }, "image/jpeg", 0.85);
        };
        img.onerror = function () {
          URL.revokeObjectURL(url);
          reject(new Error("Não consegui ler essa foto. Tenta outra imagem."));
        };
        img.src = url;
      });
    }
    $("add-product-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      showError("add-product-error", "");
      var variantes = Array.prototype.map.call(
        $("new-variants").querySelectorAll(".variant-row"), function (row) {
          if (newGrade === "grade") {
            var tamanhos = {};
            Array.prototype.forEach.call(
              row.querySelectorAll(".new-estoque-tamanho"), function (inp) {
                tamanhos[inp.dataset.tamanho] = inp.value;
              });
            return { cor: row.querySelector(".new-cor").value, tamanhos: tamanhos };
          }
          return {
            cor: row.querySelector(".new-cor").value,
            estoque: row.querySelector(".new-estoque").value
          };
        });
      var input = {
        nome: $("new-name").value,
        categoria: $("new-category").value,
        preco: $("new-price").value,
        descricao: $("new-detail").value,
        grade: newGrade,
        variantes: variantes
      };
      $("add-product-save").disabled = true;
      try {
        validProductInput(input);
        var file = validPhotoFile($("new-photo").files[0]);
        var blob = await compressPhoto(file);
        await client.createProduct(input, blob);
        toast("Produto cadastrado ✔ Já aparece no site.");
        $("add-product-form").classList.add("hidden");
        resetAddForm();
        await refreshProducts();
      } catch (e) {
        showError("add-product-error", e.message);
      }
      $("add-product-save").disabled = false;
    });

    document.querySelectorAll("[data-tab]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        document.querySelectorAll("[data-tab]").forEach(function (b) {
          b.setAttribute("aria-selected", b === btn ? "true" : "false");
        });
        ["produtos", "pedidos", "cupons", "avaliacoes", "lucro"].forEach(function (t) {
          $("tab-" + t).classList.toggle("hidden", t !== btn.dataset.tab);
        });
        loadAll();
      });
    });
    $("profit-period").addEventListener("change", renderProfit);
    $("fee-save").addEventListener("click", async function () {
      var cfgp = {
        taxa_pix_pct: parseMoneyInput($("fee-pix").value),
        taxa_debito_pct: parseMoneyInput($("fee-debito").value),
        taxa_cartao_pct: parseMoneyInput($("fee-cartao").value),
        custo_entrega: parseMoneyInput($("fee-entrega").value)
      };
      if (Object.keys(cfgp).some(function (k) { return cfgp[k] == null; })) {
        toast("Confere as taxas: usa número com vírgula, ex.: 0,99.", true);
        return;
      }
      try {
        profitConfig = await client.saveProfitConfig(cfgp);
        toast("Taxas salvas ✔");
        renderProfit();
      } catch (e) { toast(e.message, true); }
    });
    $("reviews-pending").addEventListener("click", async function () {
      reviewsApproved = false; reviews = await act(function () { return client.listReviews(false); }); renderReviews();
    });
    $("reviews-approved").addEventListener("click", async function () {
      reviewsApproved = true; reviews = await act(function () { return client.listReviews(true); }); renderReviews();
    });

    document.body.addEventListener("input", function (ev) {
      var t = ev.target;
      if (t.classList && t.classList.contains("new-cor")) paintColorPreview(t);
      else if (t.id && (t.id.indexOf("new-variant-cor-") === 0 ||
        t.id.indexOf("add-sizes-new-cor-") === 0)) paintColorPreview(t);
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
      var findProduct = function (id) {
        return products.filter(function (x) {
          return String(x.id) === String(id);
        })[0] || null;
      };
      if (t.dataset.costSave) {
        var cpid = t.dataset.costSave;
        var custoPeca = parseMoneyInput($("cost-peca-" + cpid).value);
        var custoExtra = parseMoneyInput($("cost-extra-" + cpid).value || "0");
        if (custoPeca == null || custoExtra == null) {
          toast("Confere o custo: usa número com vírgula, ex.: 60,00.", true);
          return;
        }
        t.disabled = true;
        try {
          await client.saveCost(cpid, custoPeca, custoExtra);
          profitCosts = await client.listCosts();
          toast("Custo salvo ✔");
          renderProfit();
        } catch (e) {
          toast(e.message, true);
          t.disabled = false;
        }
      } else if (t.dataset.editProduct) {
        var epid = t.dataset.editProduct;
        editingIds[epid] = !editingIds[epid];
        renderProducts();
      } else if (t.dataset.editCancel) {
        editingIds[t.dataset.editCancel] = false;
        renderProducts();
      } else if (t.dataset.editSave) {
        var esid = t.dataset.editSave;
        var eprod = findProduct(esid);
        if (!eprod) return;
        var editInput = {
          nome: $("edit-name-" + esid).value,
          categoria: $("edit-category-" + esid).value,
          descricao: $("edit-detail-" + esid).value
        };
        var coverFile = $("edit-photo-" + esid).files[0];
        t.disabled = true;
        try {
          validProductEditInput(editInput);
          if (coverFile) validPhotoFile(coverFile);
          await client.updateProduct(esid, editInput);
          if (coverFile) {
            var coverBlob = await compressPhoto(coverFile);
            var cover = await client.uploadProductPhoto(coverBlob);
            try {
              await client.updateProductCover(esid, cover.url);
            } catch (coverErr) {
              await client.removeProductPhoto(cover.url);
              throw coverErr;
            }
            if (eprod.foto_url && eprod.foto_url !== cover.url) {
              await client.removeProductPhoto(eprod.foto_url);
            }
          }
          editingIds[esid] = false;
          toast("Peça atualizada ✔");
          await refreshProducts();
        } catch (e) {
          toast(e.message, true);
          t.disabled = false;
        }
      } else if (t.dataset.mediaProduct) {
        var mpid = t.dataset.mediaProduct;
        mediaOpenIds[mpid] = !mediaOpenIds[mpid];
        renderProducts();
      } else if (t.dataset.mediaAdd) {
        var maid = t.dataset.mediaAdd;
        var mprod = findProduct(maid);
        if (!mprod) return;
        var mediaFile = $("media-file-" + maid).files[0];
        t.disabled = true;
        try {
          var checked = validMediaFile(mediaFile);
          assertMediaRoom(productMedia(mprod), checked.tipo);
          var uploadFile = checked.tipo === "foto"
            ? await compressPhoto(mediaFile)
            : mediaFile;
          var uploaded = await client.uploadProductMedia(uploadFile, checked.tipo);
          try {
            await client.createProductMedia(maid, uploaded, productMedia(mprod));
          } catch (mediaErr) {
            await client.removeProductPhoto(uploaded.url);
            throw mediaErr;
          }
          toast(checked.tipo === "video" ? "Vídeo enviado ✔" : "Foto enviada ✔");
          await refreshProducts();
        } catch (e) {
          toast(e.message, true);
          t.disabled = false;
        }
      } else if (t.dataset.mediaRemove) {
        var mrprod = findProduct(t.dataset.mediaProductId);
        if (!mrprod) return;
        var media = productMedia(mrprod).filter(function (m) {
          return String(m.id) === String(t.dataset.mediaRemove);
        })[0];
        if (!media) return;
        if (!window.confirm("Remover esta " +
          (media.tipo === "video" ? "mídia (vídeo)" : "foto") +
          " da galeria da peça?")) return;
        await act(function () { return client.deleteProductMedia(media); },
          "Mídia removida ✔");
        await refreshProducts();
      } else if (t.dataset.addSizesProduct) {
        if (sizesUnavailable) {
          toast("Tamanhos liberam depois de rodar o supabase-tamanhos.sql.", true);
          return;
        }
        var asid = t.dataset.addSizesProduct;
        sizesOpenIds[asid] = !sizesOpenIds[asid];
        renderProducts();
      } else if (t.dataset.addSizesSave) {
        var assid = t.dataset.addSizesSave;
        var asprod = findProduct(assid);
        if (!asprod) return;
        if (sizesUnavailable) {
          toast("Tamanhos liberam depois de rodar o supabase-tamanhos.sql.", true);
          return;
        }
        var corSelect = $("add-sizes-cor-" + assid);
        var sizesInput = {
          cor: corSelect && corSelect.value === "__nova__"
            ? $("add-sizes-new-cor-" + assid).value
            : (corSelect ? corSelect.value : ""),
          tamanhos: {}
        };
        SIZES.forEach(function (sz) {
          var inp = $("add-sizes-estoque-" + sz + "-" + assid);
          sizesInput.tamanhos[sz] = inp && !inp.disabled ? inp.value : "";
        });
        t.disabled = true;
        try {
          var checkedSizes = validAddSizesInput(sizesInput, asprod.variantes || []);
          await client.addSizes(assid, sizesInput, asprod.variantes || []);
          sizesOpenIds[assid] = false;
          toast("Tamanhos adicionados em " + checkedSizes.cor + " ✔");
          await refreshProducts();
        } catch (e) {
          toast(e.message, true);
          t.disabled = false;
        }
      } else if (t.dataset.addVariant) {
        var avid = t.dataset.addVariant;
        var aprod = findProduct(avid);
        if (!aprod) return;
        var variantInput = { cor: $("new-variant-cor-" + avid).value };
        if (productSizes(aprod.variantes || []).length) {
          variantInput.tamanhos = {};
          SIZES.forEach(function (t) {
            var inp = $("new-variant-estoque-" + t + "-" + avid);
            variantInput.tamanhos[t] = inp ? inp.value : "";
          });
        } else {
          variantInput.estoque = $("new-variant-estoque-" + avid).value;
        }
        t.disabled = true;
        try {
          validVariantInput(variantInput, aprod.variantes || []);
          await client.addVariant(avid, variantInput, aprod.variantes || []);
          toast("Cor adicionada ✔");
          await refreshProducts();
        } catch (e) {
          toast(e.message, true);
          t.disabled = false;
        }
      } else if (t.dataset.removeVariant) {
        var rvprod = findProduct(t.dataset.variantProductId);
        if (!rvprod) return;
        var rvariant = (rvprod.variantes || []).filter(function (v) {
          return String(v.id) === String(t.dataset.removeVariant);
        })[0];
        if (!rvariant) return;
        if ((rvprod.variantes || []).length <= 1) {
          toast("A peça precisa de pelo menos uma cor.", true);
          return;
        }
        openRemoveVariantModal(rvprod, rvariant, t);
      } else if (t.dataset.price) {
        var pid = t.dataset.price;
        await act(function () { return client.updatePrice(pid, $("price-" + pid).value); }, "Preço salvo ✔");
        await refreshProducts();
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
      } else if (t.dataset.hideProduct || t.dataset.showProduct) {
        var show = !!t.dataset.showProduct;
        var hid = show ? t.dataset.showProduct : t.dataset.hideProduct;
        await act(function () { return client.setActive(hid, show); },
          show ? "Peça visível no site ✔" : "Peça oculta do site");
        await refreshProducts();
      } else if (t.dataset.removeProduct) {
        var rid2 = t.dataset.removeProduct;
        var prod = products.filter(function (x) { return String(x.id) === String(rid2); })[0];
        if (!prod) return;
        openRemoveModal(prod, t);
      } else if (t.dataset.couponOff || t.dataset.couponOn) {
        var activate = !!t.dataset.couponOn;
        var cid = activate ? t.dataset.couponOn : t.dataset.couponOff;
        await act(function () { return client.setCouponActive(cid, activate); },
          activate ? "Cupom ativado ✔" : "Cupom desativado");
        coupons = await client.listCoupons(); renderCoupons();
      } else if (t.dataset.couponRemove) {
        var coupon = coupons.filter(function (x) {
          return String(x.id) === String(t.dataset.couponRemove);
        })[0];
        if (!coupon) return;
        openRemoveCouponModal(coupon, t);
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
      if (t.type === "file") {
        var picker = t.closest ? t.closest(".file-picker") : null;
        var nameEl = picker ? picker.querySelector(".file-name") : null;
        if (nameEl) {
          nameEl.textContent = t.files && t.files[0]
            ? t.files[0].name : "Nenhum arquivo escolhido";
        }
      }
      if (t.dataset.addSizesCor) {
        var ascid = t.dataset.addSizesCor;
        var ascprod = products.filter(function (x) {
          return String(x.id) === String(ascid);
        })[0];
        var newWrap = $("add-sizes-new-wrap-" + ascid);
        if (newWrap) newWrap.classList.toggle("hidden", t.value !== "__nova__");
        var existingSizes = {};
        if (ascprod && t.value !== "__nova__") {
          (ascprod.variantes || []).forEach(function (v) {
            if (String(v.cor || "").trim().toLowerCase() ===
                String(t.value).trim().toLowerCase()) {
              existingSizes[normalizeSize(v.tamanho)] = true;
            }
          });
        }
        SIZES.forEach(function (sz) {
          var inp = $("add-sizes-estoque-" + sz + "-" + ascid);
          if (!inp) return;
          var jaTem = !!existingSizes[sz];
          inp.disabled = jaTem;
          inp.placeholder = jaTem ? "já tem" : "—";
          if (jaTem) inp.value = "";
        });
      }
      if (t.dataset.orderStatus) {
        if (!window.confirm("Mudar o status deste pedido para “" + STATUS_LABEL[t.value] + "”?")) {
          renderOrders(); return;
        }
        await act(function () { return client.setOrderStatus(t.dataset.orderStatus, t.value); }, "Status atualizado ✔");
        orders = await client.listOrders(); renderOrders();
      }
    });
  });
})();
