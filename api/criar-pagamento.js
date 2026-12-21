// THG Activewear — cria o pedido no servidor e a preferência de
// pagamento no Mercado Pago (Checkout Pro: Pix, débito, crédito e
// parcelamento). Também registra, no servidor, o pedido fechado
// pelo WhatsApp (acao: "registrar_pedido_whatsapp"), sem vínculo
// com pagamento/estoque.
//
// Correção de segurança (auditoria 2026-12-17): o pedido NÃO é mais
// criado pelo navegador. Itens, preços, total e status são montados
// aqui a partir do catálogo do Supabase; preço/total/pedido_id
// enviados pelo cliente são ignorados. Sem banco ou sem a chave de
// servidor, o pagamento online FALHA FECHADO (aviso gentil para o
// WhatsApp) — nunca volta ao modelo de confiar no navegador.
//
// Função serverless da Vercel. Variáveis de ambiente necessárias:
//   MP_ACCESS_TOKEN            -> Access Token da aplicação
//                                 "THG Activewear" no Mercado Pago.
//   SUPABASE_URL               -> URL do projeto Supabase.
//   SUPABASE_SERVICE_ROLE_KEY  -> chave de servidor do Supabase:
//                                 service_role legacy (eyJ...) OU
//                                 Secret key nova (sb_secret_...);
//                                 o código aceita as duas. SÓ nas
//                                 variáveis da Vercel (nunca no site,
//                                 no config.js nem no repo). É ela que
//                                 permite gravar o pedido no servidor
//                                 depois de revogado o insert público
//                                 em `pedidos`. ATENÇÃO: service_role
//                                 pula RLS, mas NÃO pula GRANT — rodar
//                                 supabase-service-role.sql uma vez.
// (SUPABASE_ANON_KEY não é mais usada aqui.)
//
// O total é recalculado aqui no servidor: subtotal dos itens pelo
// preço do banco, Pix com 5% de desconto e recebimento validado:
// entrega no DF por R$ 10 (padrão) ou retirada sem taxa
// (recebimento: "entrega" | "retirada"; ausente = entrega, para
// compatibilidade; qualquer outro valor é recusado).
//
// Frete Brasil todo (Melhor Envio): MONTADO, MAS ESCONDIDO/DESLIGADO.
// Só entra em cena com FRETE_ATIVO === "true" (+ MELHOR_ENVIO_TOKEN e
// FRETE_CEP_ORIGEM, ver api/frete.js) E quando a cliente envia
// frete: { cep_destino, servico_id }. Nesse caso o servidor RE-COTA
// no Melhor Envio e usa o preço do serviço escolhido — preço de
// frete vindo do navegador é ignorado, igual ao preço das peças — e
// esse valor substitui os R$ 10 fixos. Cotação falhou ou serviço não
// existe mais: FAIL-CLOSED, erro gentil, nenhum pedido/preferência
// criado (nunca cobra R$ 10 escondido nem preço chutado). Com o
// frete desligado ou ausente, o comportamento é IDÊNTICO ao de hoje:
// entrega fixa de R$ 10 no DF, sem chamar o Melhor Envio e sem gravar
// as colunas de frete (que só nascem ao rodar supabase-frete.sql).

const crypto = require("crypto");
const freteInternals = require("./frete")._internals;

const DELIVERY_FEE = 10;
const PIX_DISCOUNT = 0.05;
const SITE_URL = "https://thgactivewear.com.br";
const MAX_LINES = 50;
const MAX_QTY_PER_ITEM = 20;

function round2(v) {
  return Math.round(v * 100) / 100;
}

function normalize(s) {
  return String(s || "")
    .normalize("NFD")
    .replace(/[̀-ͯ]/g, "")
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
}

// Nomes da sacola que diferem do cadastro no Supabase.
const PRODUCT_ALIASES = {
  "conjunto julia": "conjunto julia liso",
};
const COLOR_ALIASES = {
  "verde-agua com branco": "verde-agua",
};

function sendJson(res, status, obj) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(obj));
}

function parseBody(req) {
  if (!req.body) return {};
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch (e) { return null; }
  }
  return req.body;
}

function cleanName(raw) {
  return String(raw || "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120);
}

// Valida a forma dos itens e AGREGA linhas duplicadas do mesmo
// produto+cor antes de qualquer conferência de estoque (sem isso,
// repetir a peça em várias linhas furava o estoque). Preço enviado
// pelo cliente é ignorado de propósito: quem manda é o banco.
function validateAndAggregateItems(raw) {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_LINES) return null;
  const byKey = new Map();
  for (const it of raw) {
    if (!it || typeof it !== "object") return null;
    const produto = String(it.produto || "").trim().slice(0, 120);
    const cor = String(it.cor || "").trim().slice(0, 60);
    const quantidade = Number(it.quantidade);
    if (!produto || !cor) return null;
    if (!Number.isInteger(quantidade) || quantidade < 1 || quantidade > MAX_QTY_PER_ITEM) {
      return null;
    }
    let nameKey = normalize(produto);
    if (PRODUCT_ALIASES[nameKey]) nameKey = PRODUCT_ALIASES[nameKey];
    let colorKey = normalize(cor);
    if (COLOR_ALIASES[colorKey]) colorKey = COLOR_ALIASES[colorKey];
    const key = nameKey + "|" + colorKey;
    const existing = byKey.get(key);
    if (existing) {
      existing.quantidade += quantidade;
      if (existing.quantidade > MAX_QTY_PER_ITEM) return null;
    } else {
      byKey.set(key, { produto, cor, quantidade, nameKey, colorKey });
    }
  }
  return Array.from(byKey.values());
}

// Remove espaços/quebras/aspas que podem vir junto ao colar a
// variável na Vercel. Chave e URL nunca contêm espaço.
function cleanEnv(raw) {
  return String(raw || "").replace(/\s+/g, "").replace(/^["']|["']$/g, "");
}

// Token opaco para a cliente consultar SÓ o status do próprio
// pedido ao voltar do Mercado Pago (/api/status-pedido). É um HMAC
// do id com a chave de servidor: sem a chave não dá para forjar nem
// enumerar pedidos vizinhos, e nada precisa ser gravado no banco.
function statusToken(pedidoId, serviceKey) {
  return crypto.createHmac("sha256", serviceKey)
    .update("thg-status-pedido:v1:" + pedidoId)
    .digest("hex").slice(0, 32);
}

function supabaseConfig() {
  const url = cleanEnv(process.env.SUPABASE_URL).replace(/\/+$/, "");
  const serviceKey = cleanEnv(process.env.SUPABASE_SERVICE_ROLE_KEY);
  if (!url || !serviceKey) return null;
  return { url, serviceKey };
}

// Headers de autenticação do Supabase, nos dois formatos de chave:
// - legacy service_role (JWT eyJ...): apikey + Authorization Bearer;
// - nova Secret key (sb_secret_...): SÓ apikey. Ela não é JWT;
//   mandar em Authorization Bearer faz o gateway recusar (403).
function supabaseHeaders(key) {
  if (key.startsWith("sb_")) return { apikey: key };
  return { apikey: key, Authorization: "Bearer " + key };
}

// Resumo do erro do Supabase para o log (status + code/message/hint),
// sem nunca incluir a chave.
function supabaseErrorDetail(status, data) {
  let detail = "HTTP " + status;
  if (data && typeof data === "object") {
    const parts = [data.code, data.message, data.hint].filter(Boolean);
    if (parts.length) detail += " " + parts.join(" | ").slice(0, 300);
  }
  return detail;
}

async function supabaseFetch(cfg, path, options) {
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), 8000) : null;
  try {
    const init = Object.assign({}, options || {});
    init.headers = Object.assign(
      supabaseHeaders(cfg.serviceKey),
      init.headers || {}
    );
    if (ctrl) init.signal = ctrl.signal;
    const resp = await fetch(cfg.url + path, init);
    const data = await resp.json().catch(() => null);
    return { ok: resp.ok, status: resp.status, data };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Busca o catálogo e valida produto/cor/estoque, substituindo o
// preço pelo do banco e usando os nomes canônicos do cadastro.
// FAIL-CLOSED: qualquer falha do banco vira erro — nunca usa
// preço vindo do navegador.
async function validateAgainstCatalog(cfg, items) {
  let catalog;
  try {
    const r = await supabaseFetch(
      cfg,
      "/rest/v1/produtos?select=nome,preco,variantes(cor,estoque)&ativo=eq.true"
    );
    if (!r.ok) throw new Error("catalogo " + supabaseErrorDetail(r.status, r.data));
    catalog = r.data;
  } catch (e) {
    console.error("Falha ao ler catálogo no Supabase:", e.message);
    return {
      error: "Não foi possível confirmar preço e estoque agora. Tente de novo ou finalize pelo WhatsApp.",
      status: 503,
      codigo: "catalogo_indisponivel",
    };
  }
  if (!Array.isArray(catalog) || catalog.length === 0) {
    console.error("Catálogo do Supabase vazio ou inválido.");
    return {
      error: "Não foi possível confirmar preço e estoque agora. Tente de novo ou finalize pelo WhatsApp.",
      status: 503,
      codigo: "catalogo_indisponivel",
    };
  }

  const byName = new Map();
  for (const p of catalog) byName.set(normalize(p.nome), p);

  const validated = [];
  for (const item of items) {
    const product = byName.get(item.nameKey);
    if (!product) {
      return { error: "Peça não encontrada no catálogo: " + item.produto, status: 400 };
    }
    const variant = (product.variantes || []).find(
      (v) => normalize(v.cor) === item.colorKey
    );
    if (!variant) {
      return { error: "Cor não encontrada: " + item.produto + " (" + item.cor + ")", status: 400 };
    }
    const preco = Number(product.preco);
    if (!Number.isFinite(preco) || preco <= 0 || preco > 10000) {
      console.error("Preço inválido no cadastro:", product.nome, product.preco);
      return {
        error: "Não foi possível confirmar o preço agora. Finalize pelo WhatsApp.",
        status: 503,
        codigo: "preco_invalido",
      };
    }
    if (Number(variant.estoque) < item.quantidade) {
      return {
        error: "Estoque insuficiente de " + product.nome + " (" + variant.cor + ").",
        status: 409,
      };
    }
    validated.push({
      produto: product.nome,
      cor: variant.cor,
      quantidade: item.quantidade,
      preco_unitario: round2(preco),
    });
  }
  return { items: validated };
}

// Desconto do Pix é só sobre as peças, nunca sobre o frete/entrega.
function computeTotals(items, forma, deliveryFee) {
  const subtotal = round2(items.reduce((s, i) => s + i.preco_unitario * i.quantidade, 0));
  const discount = forma === "pix" ? round2(subtotal * PIX_DISCOUNT) : 0;
  const total = round2(subtotal - discount + deliveryFee);
  return { subtotal, discount, total };
}

// Extrai o pedido de frete do corpo: formato principal
// frete: { cep_destino, servico_id } (contrato com o front); os
// mesmos campos soltos no corpo também são aceitos. Qualquer preço
// enviado junto é ignorado de propósito. Devolve null se não veio
// frete nenhum, ou { cep_destino, servico_id } ainda sem validar.
function extractFreteRequest(body) {
  const src = body && typeof body.frete === "object" && body.frete !== null
    ? body.frete
    : body;
  if (!src || (src.cep_destino == null && src.servico_id == null)) return null;
  return { cep_destino: src.cep_destino, servico_id: src.servico_id };
}

// Grava o pedido no servidor (service_role). Itens/total/status são
// os montados aqui — nada disso vem do navegador. As colunas de
// frete só entram no insert quando o frete está ativo e cotado
// (supabase-frete.sql já rodado na ativação); com o frete desligado
// o insert é exatamente o de hoje, sem depender dessas colunas.
async function insertOrder(cfg, { clienteNome, items, total, forma, frete, recebimento }) {
  const payload = {
    cliente_nome: clienteNome || null,
    cliente_whatsapp: null,
    itens: items,
    total: total,
    forma_pagamento: forma,
    status: "novo",
    // Coluna criada por supabase-retirada.sql; se ainda não existir,
    // o insert abaixo tenta de novo sem ela (total já reflete a
    // escolha e a mensagem do WhatsApp/metadata levam o registro).
    recebimento: recebimento || "entrega",
  };
  if (frete) {
    payload.frete_valor = frete.preco;
    payload.frete_servico_id = frete.servico_id;
    payload.frete_servico_nome = frete.nome;
    payload.frete_empresa = frete.empresa;
    payload.frete_cep_destino = frete.cep_destino;
    payload.frete_prazo_dias = frete.prazo_dias;
  }
  let r = await supabaseFetch(cfg, "/rest/v1/pedidos", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Prefer: "return=representation",
    },
    body: JSON.stringify(payload),
  });
  if (!r.ok && payload.recebimento) {
    // Coluna recebimento ainda não criada no banco: regrava sem ela
    // para nunca travar a venda por causa do registro da escolha.
    const semColuna = Object.assign({}, payload);
    delete semColuna.recebimento;
    r = await supabaseFetch(cfg, "/rest/v1/pedidos", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Prefer: "return=representation",
      },
      body: JSON.stringify(semColuna),
    });
  }
  const row = Array.isArray(r.data) ? r.data[0] : null;
  if (!r.ok || !row || row.id == null) {
    console.error("Falha ao gravar pedido no Supabase:",
      supabaseErrorDetail(r.status, r.data));
    return null;
  }
  return row.id;
}

// Se o Mercado Pago recusar a preferência, marca o pedido recém-
// criado como cancelado (melhor esforço; nunca trava a resposta).
async function cancelOrder(cfg, pedidoId) {
  try {
    await supabaseFetch(cfg, "/rest/v1/pedidos?id=eq." + encodeURIComponent(pedidoId), {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Prefer: "return=minimal" },
      body: JSON.stringify({ status: "cancelado" }),
    });
  } catch (e) { /* só registro; a cliente já recebeu o aviso gentil */ }
}

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return sendJson(res, 405, { erro: "Método não permitido." });
  }

  const body = parseBody(req);
  if (!body) return sendJson(res, 400, { erro: "Pedido inválido." });

  const isWhatsAppRecord = body.acao === "registrar_pedido_whatsapp";
  const forma = ["pix", "debito", "credito"].includes(body.forma_pagamento)
    ? body.forma_pagamento
    : "pix";
  const clienteNome = cleanName(body.cliente_nome);
  // Recebimento: só "entrega" ou "retirada" (ausente = entrega,
  // como sempre foi). Valor fora disso é recusado — o navegador
  // nunca manda valor de taxa, só a escolha validada aqui.
  if (body.recebimento != null &&
      body.recebimento !== "entrega" && body.recebimento !== "retirada") {
    return sendJson(res, 400, { erro: "Opção de recebimento inválida." });
  }
  const recebimento = body.recebimento === "retirada" ? "retirada" : "entrega";

  const aggregated = validateAndAggregateItems(body.itens);
  if (!aggregated) return sendJson(res, 400, { erro: "Itens do pedido inválidos." });

  // Fail-closed: sem URL/chave de servidor não há pagamento online
  // nem registro — e nunca se volta a confiar no navegador.
  const cfg = supabaseConfig();
  if (!cfg) {
    console.error("SUPABASE_URL/SUPABASE_SERVICE_ROLE_KEY não configuradas na Vercel.");
    return sendJson(res, 503, {
      erro: "Pagamento online ainda não configurado. Finalize pelo WhatsApp.",
      codigo: "servidor_nao_configurado",
    });
  }

  const checked = await validateAgainstCatalog(cfg, aggregated);
  if (checked.error) {
    return sendJson(res, checked.status, { erro: checked.error, codigo: checked.codigo || null });
  }
  const items = checked.items;

  // Frete (escondido/desligado por padrão): só é considerado com
  // FRETE_ATIVO === "true" e quando a cliente escolheu um serviço.
  // Desligado ou ausente = entrega fixa de R$ 10 no DF, idêntico a
  // hoje, sem chamar o Melhor Envio. Ativo e presente = RE-COTA no
  // servidor e usa o preço de lá; qualquer falha é fail-closed
  // ANTES de gravar o pedido ou criar a preferência.
  let frete = null;
  let deliveryFee = recebimento === "retirada" ? 0 : DELIVERY_FEE;
  const freteRequest = freteInternals.freteAtivo() ? extractFreteRequest(body) : null;
  if (freteRequest) {
    const freteCfg = freteInternals.freteConfig();
    const cepDestino = freteInternals.validarCep(freteRequest.cep_destino);
    const servicoId = Number(freteRequest.servico_id);
    if (!freteCfg) {
      console.error("Frete ativo, mas MELHOR_ENVIO_TOKEN/FRETE_CEP_ORIGEM ausentes.");
      return sendJson(res, 503, {
        erro: "Não foi possível calcular o frete agora. Tente de novo ou finalize pelo WhatsApp.",
        codigo: "frete_indisponivel",
      });
    }
    if (!cepDestino || !Number.isInteger(servicoId) || servicoId < 1) {
      return sendJson(res, 400, {
        erro: "Confira o CEP e a opção de frete e tente de novo.",
        codigo: "frete_invalido",
      });
    }
    // Itens já validados contra o catálogo (preço do banco vira o
    // valor segurado). validarItens aplica os tetos do frete.
    const itensFrete = freteInternals.validarItens(
      items.map((i) => ({
        nome: i.produto,
        cor: i.cor,
        quantidade: i.quantidade,
        preco_unitario: i.preco_unitario,
      })),
      true
    );
    if (!itensFrete) {
      return sendJson(res, 400, {
        erro: "Não foi possível calcular o frete para esses itens. Finalize pelo WhatsApp.",
        codigo: "frete_invalido",
      });
    }
    const cotacao = await freteInternals.cotarFrete(freteCfg, cepDestino, itensFrete);
    if (cotacao.erro) {
      return sendJson(res, 503, {
        erro: "Não foi possível calcular o frete agora. Tente de novo ou finalize pelo WhatsApp.",
        codigo: "frete_indisponivel",
      });
    }
    const escolhida = cotacao.opcoes.find((o) => o.servico_id === servicoId);
    if (!escolhida) {
      return sendJson(res, 400, {
        erro: "Essa opção de frete não está mais disponível. Calcule o frete de novo.",
        codigo: "frete_servico_invalido",
      });
    }
    frete = Object.assign({}, escolhida, { cep_destino: cepDestino });
    deliveryFee = escolhida.preco;
  }

  const { subtotal, discount, total } = computeTotals(items, forma, deliveryFee);

  // Pedido criado no servidor, com itens/total/status daqui.
  const pedidoId = await insertOrder(cfg, { clienteNome, items, total, forma, frete, recebimento });
  if (pedidoId == null) {
    return sendJson(res, 503, {
      erro: "Não foi possível registrar o pedido agora. Tente de novo ou finalize pelo WhatsApp.",
      codigo: "pedido_nao_registrado",
    });
  }

  if (isWhatsAppRecord) {
    // Registro do fechamento pelo WhatsApp: sem preferência, sem
    // vínculo com pagamento/estoque (status continua "novo"). Com o
    // frete ativo e escolhido, total e colunas já vão com o frete
    // re-cotado no servidor, igual ao pagamento online.
    return sendJson(res, 200, {
      ok: true,
      pedido_id: pedidoId,
      total: total,
      entrega: deliveryFee,
      recebimento: recebimento,
      frete: frete,
    });
  }

  const token = process.env.MP_ACCESS_TOKEN || "";
  if (!token) {
    await cancelOrder(cfg, pedidoId);
    return sendJson(res, 503, {
      erro: "Pagamento online ainda não configurado. Finalize pelo WhatsApp.",
      codigo: "mp_nao_configurado",
    });
  }

  // Itens da preferência: preço já com desconto quando Pix; entrega
  // como item separado. Ajusta centavos no último item para o total
  // da preferência bater exatamente com o total do pedido.
  const mpItems = items.map((i) => ({
    title: (i.produto + " (" + i.cor + ")").slice(0, 256),
    quantity: i.quantidade,
    currency_id: "BRL",
    unit_price: forma === "pix" ? round2(i.preco_unitario * (1 - PIX_DISCOUNT)) : i.preco_unitario,
  }));
  // Frete grátis (preço 0 numa promoção) não vira item: o Mercado
  // Pago recusa item com unit_price zero.
  if (deliveryFee > 0) {
    mpItems.push({
      title: frete
        ? ("Frete — " + [frete.empresa, frete.nome].filter(Boolean).join(" ")).slice(0, 256)
        : "Entrega no DF",
      quantity: 1,
      currency_id: "BRL",
      unit_price: deliveryFee,
    });
  }
  const mpTotal = round2(mpItems.reduce((s, i) => s + i.unit_price * i.quantity, 0));
  const diff = round2(total - mpTotal);
  if (diff !== 0) {
    // Ajuste de centavos sempre num item de peça (nunca no frete).
    const last = mpItems[items.length - 1];
    last.unit_price = round2(last.unit_price + diff / last.quantity);
  }

  // Referência gerada no servidor, ligada ao pedido criado aqui.
  const externalReference = "thg-pedido-" + pedidoId;

  // A forma escolhida na sacola define o preço (Pix tem 5% OFF), então
  // o checkout é limitado a essa forma — senão a cliente escolheria
  // "Pix" pelo desconto e pagaria no crédito com o desconto aplicado.
  // No conjunto, o checkout aceita Pix, débito, crédito e parcelamento.
  const excludedTypes = {
    pix: [
      { id: "credit_card" },
      { id: "debit_card" },
      { id: "ticket" },
      { id: "atm" },
      { id: "prepaid_card" },
    ],
    debito: [
      { id: "credit_card" },
      { id: "bank_transfer" },
      { id: "ticket" },
      { id: "atm" },
    ],
    credito: [
      { id: "debit_card" },
      { id: "bank_transfer" },
      { id: "ticket" },
      { id: "atm" },
    ],
  }[forma];

  const preference = {
    items: mpItems,
    payer: clienteNome ? { name: clienteNome } : undefined,
    external_reference: externalReference,
    back_urls: {
      success: SITE_URL + "/?pagamento=sucesso",
      failure: SITE_URL + "/?pagamento=falha",
      pending: SITE_URL + "/?pagamento=pendente",
    },
    auto_return: "approved",
    notification_url: SITE_URL + "/api/webhook-mercadopago",
    payment_methods: {
      excluded_payment_types: excludedTypes,
      installments: 12,
      default_installments: 1,
    },
    statement_descriptor: "THG ACTIVEWEAR",
    metadata: {
      forma_pagamento: forma,
      pedido_id: pedidoId,
      subtotal: subtotal,
      desconto_pix: discount,
      entrega: deliveryFee,
      recebimento: recebimento,
      frete_servico_id: frete ? frete.servico_id : null,
      frete_cep_destino: frete ? frete.cep_destino : null,
      total: total,
    },
  };

  let mpResp;
  try {
    mpResp = await fetch("https://api.mercadopago.com/checkout/preferences", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + token,
      },
      body: JSON.stringify(preference),
    });
  } catch (e) {
    await cancelOrder(cfg, pedidoId);
    return sendJson(res, 502, {
      erro: "Não foi possível falar com o Mercado Pago agora. Tente de novo ou finalize pelo WhatsApp.",
    });
  }

  const data = await mpResp.json().catch(() => ({}));
  if (!mpResp.ok || !data.init_point) {
    console.error("Mercado Pago recusou a preferência:", mpResp.status, JSON.stringify(data).slice(0, 500));
    await cancelOrder(cfg, pedidoId);
    return sendJson(res, 502, {
      erro: "O Mercado Pago não aceitou o pedido agora. Tente de novo ou finalize pelo WhatsApp.",
    });
  }

  return sendJson(res, 200, {
    init_point: data.init_point,
    sandbox_init_point: data.sandbox_init_point || null,
    preference_id: data.id,
    external_reference: externalReference,
    pedido_id: pedidoId,
    status_token: statusToken(pedidoId, cfg.serviceKey),
    total: total,
    entrega: deliveryFee,
    recebimento: recebimento,
    frete: frete,
  });
};
