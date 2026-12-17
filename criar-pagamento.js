// THG Activewear — cria a preferência de pagamento no Mercado Pago
// (Checkout Pro: Pix, débito, crédito e parcelamento).
//
// Função serverless da Vercel. Variáveis de ambiente necessárias:
//   MP_ACCESS_TOKEN   -> Access Token da aplicação "THG Activewear"
//                        no Mercado Pago (credenciais de TESTE primeiro,
//                        depois as de produção). NUNCA colocar no código
//                        nem no config.js — só nas Environment Variables
//                        da Vercel.
//   SUPABASE_URL      -> URL do projeto Supabase (para validar preço
//   SUPABASE_ANON_KEY    e estoque no servidor; opcional, mas recomendado)
//
// O total é recalculado aqui no servidor: subtotal dos itens,
// Pix com 5% de desconto, entrega fixa de R$ 10 no DF.

const DELIVERY_FEE = 10;
const PIX_DISCOUNT = 0.05;
const SITE_URL = "https://thgactivewear.com.br";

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

function validateItems(raw) {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 50) return null;
  const items = [];
  for (const it of raw) {
    if (!it || typeof it !== "object") return null;
    const produto = String(it.produto || "").trim().slice(0, 120);
    const cor = String(it.cor || "").trim().slice(0, 60);
    const quantidade = Number(it.quantidade);
    const preco = Number(it.preco_unitario);
    if (!produto || !cor) return null;
    if (!Number.isInteger(quantidade) || quantidade < 1 || quantidade > 20) return null;
    if (!Number.isFinite(preco) || preco <= 0 || preco > 10000) return null;
    items.push({ produto, cor, quantidade, preco_unitario: round2(preco) });
  }
  return items;
}

// Valida preço e estoque contra o Supabase (quando as variáveis estão
// configuradas). Se o banco responder, o preço do banco manda — assim
// ninguém altera o preço pelo navegador. Se o banco não estiver
// configurado, usa os preços enviados pelo site (recalculando o total).
// Retorna { items } ou { error, status }.
async function validateAgainstCatalog(items) {
  const url = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
  const key = process.env.SUPABASE_ANON_KEY || "";
  if (!url || !key) return { items };

  let catalog;
  try {
    const resp = await fetch(
      url + "/rest/v1/produtos?select=nome,preco,variantes(cor,estoque)&ativo=eq.true",
      { headers: { apikey: key, Authorization: "Bearer " + key } }
    );
    if (!resp.ok) return { items }; // banco fora: não trava a venda
    catalog = await resp.json();
  } catch (e) {
    return { items };
  }
  if (!Array.isArray(catalog) || catalog.length === 0) return { items };

  const byName = new Map();
  for (const p of catalog) byName.set(normalize(p.nome), p);

  const validated = [];
  for (const item of items) {
    let nameKey = normalize(item.produto);
    if (PRODUCT_ALIASES[nameKey]) nameKey = PRODUCT_ALIASES[nameKey];
    const product = byName.get(nameKey);
    if (!product) {
      return { error: "Peça não encontrada no catálogo: " + item.produto, status: 400 };
    }
    let colorKey = normalize(item.cor);
    if (COLOR_ALIASES[colorKey]) colorKey = COLOR_ALIASES[colorKey];
    const variant = (product.variantes || []).find(
      (v) => normalize(v.cor) === colorKey
    );
    if (!variant) {
      return { error: "Cor não encontrada: " + item.produto + " (" + item.cor + ")", status: 400 };
    }
    if (Number(variant.estoque) < item.quantidade) {
      return {
        error: "Estoque insuficiente de " + item.produto + " (" + item.cor + ").",
        status: 409,
      };
    }
    validated.push({
      produto: item.produto,
      cor: item.cor,
      quantidade: item.quantidade,
      preco_unitario: round2(Number(product.preco)),
    });
  }
  return { items: validated };
}

module.exports = async (req, res) => {
  if (req.method !== "POST") {
    return sendJson(res, 405, { erro: "Método não permitido." });
  }

  const token = process.env.MP_ACCESS_TOKEN || "";
  if (!token) {
    return sendJson(res, 503, {
      erro: "Pagamento online ainda não configurado. Finalize pelo WhatsApp.",
      codigo: "mp_nao_configurado",
    });
  }

  const body = parseBody(req);
  if (!body) return sendJson(res, 400, { erro: "Pedido inválido." });

  const forma = ["pix", "debito", "credito"].includes(body.forma_pagamento)
    ? body.forma_pagamento
    : "pix";
  const clienteNome = String(body.cliente_nome || "").trim().slice(0, 120);
  const pedidoId = body.pedido_id != null ? String(body.pedido_id).trim().slice(0, 40) : "";

  let items = validateItems(body.itens);
  if (!items) return sendJson(res, 400, { erro: "Itens do pedido inválidos." });

  const checked = await validateAgainstCatalog(items);
  if (checked.error) return sendJson(res, checked.status, { erro: checked.error });
  items = checked.items;

  // Total recalculado no servidor.
  const subtotal = round2(items.reduce((s, i) => s + i.preco_unitario * i.quantidade, 0));
  const discount = forma === "pix" ? round2(subtotal * PIX_DISCOUNT) : 0;
  const total = round2(subtotal - discount + DELIVERY_FEE);

  // Itens da preferência: preço já com desconto quando Pix; entrega
  // como item separado. Ajusta centavos no último item para o total
  // da preferência bater exatamente com o total mostrado no site.
  const mpItems = items.map((i) => ({
    title: (i.produto + " (" + i.cor + ")").slice(0, 256),
    quantity: i.quantidade,
    currency_id: "BRL",
    unit_price: forma === "pix" ? round2(i.preco_unitario * (1 - PIX_DISCOUNT)) : i.preco_unitario,
  }));
  mpItems.push({
    title: "Entrega no DF",
    quantity: 1,
    currency_id: "BRL",
    unit_price: DELIVERY_FEE,
  });
  const mpTotal = round2(mpItems.reduce((s, i) => s + i.unit_price * i.quantity, 0));
  const diff = round2(total - mpTotal);
  if (diff !== 0) {
    const last = mpItems[mpItems.length - 2];
    last.unit_price = round2(last.unit_price + diff / last.quantity);
  }

  const externalReference = pedidoId
    ? "thg-pedido-" + pedidoId
    : "thg-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8);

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
      pedido_id: pedidoId || null,
      subtotal: subtotal,
      desconto_pix: discount,
      entrega: DELIVERY_FEE,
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
    return sendJson(res, 502, {
      erro: "Não foi possível falar com o Mercado Pago agora. Tente de novo ou finalize pelo WhatsApp.",
    });
  }

  const data = await mpResp.json().catch(() => ({}));
  if (!mpResp.ok || !data.init_point) {
    console.error("Mercado Pago recusou a preferência:", mpResp.status, JSON.stringify(data).slice(0, 500));
    return sendJson(res, 502, {
      erro: "O Mercado Pago não aceitou o pedido agora. Tente de novo ou finalize pelo WhatsApp.",
    });
  }

  return sendJson(res, 200, {
    init_point: data.init_point,
    sandbox_init_point: data.sandbox_init_point || null,
    preference_id: data.id,
    external_reference: externalReference,
    total: total,
  });
};
