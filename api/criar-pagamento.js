// THG Activewear — cria o pedido no servidor e a preferência de
// pagamento no Mercado Pago (Checkout Pro: Pix à vista, débito,
// crédito, parcelamento e Pix parcelado/Pix no crédito na forma
// "credito" — sem o desconto do Pix à vista). Também registra, no servidor, o pedido fechado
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
// frete no DF grátis a partir de R$ 250 em peças (subtotal
// antes dos descontos; abaixo, a combinar no WhatsApp, sem
// valor no total online) ou retirada sem taxa
// (recebimento: "entrega" | "retirada"; ausente = entrega, para
// compatibilidade; qualquer outro valor é recusado).
//
// Cupons de desconto (supabase-cupons.sql): a cliente manda só o
// código (cupom_codigo); quem valida (ativo, validade, limite de
// usos, compra mínima sobre o subtotal das peças) e calcula o
// desconto é o servidor, lendo a tabela cupons com a chave de
// servidor — o público nunca lista cupons. Regra da loja: cupom
// só vale no Pix ou no débito — no crédito (inclusive Pix
// parcelado) ele é recusado aqui no servidor, mesmo que o
// navegador mande o código. No Pix, cupom NÃO acumula com o
// −5%: vale o maior desconto dos dois, e o desconto é só sobre
// as peças, nunca sobre a entrega. A ação
// "validar_cupom" confere o código na sacola sem criar pedido.
// Código inválido no fechamento RECUSA o pedido com erro claro
// (nunca cobra sem o desconto que a sacola mostrou, nem concede
// desconto indevido). O contador de usos sobe no banco quando o
// pedido vira "pago" (trigger do SQL) — pedido não pago não
// consome cupom. Sem o SQL rodado, checkout sem cupom funciona
// igual e aplicar cupom mostra recado amigável.
//
// Tamanhos (supabase-tamanhos.sql, rodado em 2026-12-26): o item
// pode trazer tamanho ('Único' | 'P' | 'M' | 'G' | 'GG'; ausente
// ou nulo = 'Único', compatível com pedidos/sacolas antigos).
// Estoque é conferido por produto+cor+tamanho e o tamanho validado
// é gravado no item do pedido (jsonb pedidos.itens) para a baixa
// automática (confirmar_pagamento) acertar a variante. Tamanho
// fora da grade recusa o pedido; preço continua vindo do banco.
//
// Frete Brasil todo (Melhor Envio): MONTADO, MAS ESCONDIDO/DESLIGADO.
// Só entra em cena com FRETE_ATIVO === "true" (+ MELHOR_ENVIO_TOKEN e
// FRETE_CEP_ORIGEM, ver api/frete.js) E quando a cliente envia
// frete: { cep_destino, servico_id }. Nesse caso o servidor RE-COTA
// no Melhor Envio e usa o preço do serviço escolhido — preço de
// frete vindo do navegador é ignorado, igual ao preço das peças — e
// esse valor entra no total. Cotação falhou ou serviço não
// existe mais: FAIL-CLOSED, erro gentil, nenhum pedido/preferência
// criado (nunca cobra frete escondido nem preço chutado). Com o
// frete desligado ou ausente: frete do DF grátis a partir de
// R$ 250 em peças e a combinar abaixo disso, sem chamar o
// Melhor Envio e sem gravar
// as colunas de frete (que só nascem ao rodar supabase-frete.sql).

const crypto = require("crypto");
const log = require("./_log");
const freteInternals = require("./frete")._internals;

const FREE_DELIVERY_MIN = 250; // frete grátis no DF a partir de R$ 250 em peças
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

// Grade oficial da loja. Ausente/nulo/vazio = tamanho único
// (sacolas e pedidos antigos não mandam tamanho). Qualquer outro
// valor é inválido e recusa o pedido — nunca vira 'Único' em
// silêncio, senão a cliente compraria um tamanho e receberia outro.
const SIZES = ["Único", "P", "M", "G", "GG"];
function normalizeSize(raw) {
  if (raw == null) return "Único";
  const t = String(raw).trim();
  if (!t) return "Único";
  if (normalize(t) === "unico") return "Único";
  const up = t.toUpperCase();
  return SIZES.includes(up) ? up : null;
}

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
// produto+cor+tamanho antes de qualquer conferência de estoque (sem isso,
// repetir a peça em várias linhas furava o estoque). Preço enviado
// pelo cliente é ignorado de propósito: quem manda é o banco.
function validateAndAggregateItems(raw) {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_LINES) return null;
  const byKey = new Map();
  for (const it of raw) {
    if (!it || typeof it !== "object") return null;
    const produto = String(it.produto || "").trim().slice(0, 120);
    const cor = String(it.cor || "").trim().slice(0, 60);
    const tamanho = normalizeSize(it.tamanho);
    const quantidade = Number(it.quantidade);
    if (!produto || !cor || !tamanho) return null;
    if (!Number.isInteger(quantidade) || quantidade < 1 || quantidade > MAX_QTY_PER_ITEM) {
      return null;
    }
    let nameKey = normalize(produto);
    if (PRODUCT_ALIASES[nameKey]) nameKey = PRODUCT_ALIASES[nameKey];
    let colorKey = normalize(cor);
    if (COLOR_ALIASES[colorKey]) colorKey = COLOR_ALIASES[colorKey];
    const key = nameKey + "|" + colorKey + "|" + tamanho;
    const existing = byKey.get(key);
    if (existing) {
      existing.quantidade += quantidade;
      if (existing.quantidade > MAX_QTY_PER_ITEM) return null;
    } else {
      byKey.set(key, { produto, cor, tamanho, quantidade, nameKey, colorKey });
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
async function validateAgainstCatalog(cfg, items, options) {
  const checkStock = !options || options.checkStock !== false;
  let catalog;
  try {
    let r = await supabaseFetch(
      cfg,
      "/rest/v1/produtos?select=nome,preco,variantes(cor,estoque,tamanho)&ativo=eq.true"
    );
    if (!r.ok) {
      // Coluna tamanho ainda não criada (SQL não rodado): relê sem
      // ela e tudo é tratado como tamanho único, como antes.
      r = await supabaseFetch(
        cfg,
        "/rest/v1/produtos?select=nome,preco,variantes(cor,estoque)&ativo=eq.true"
      );
    }
    if (!r.ok) throw new Error("catalogo " + supabaseErrorDetail(r.status, r.data));
    catalog = r.data;
  } catch (e) {
    log.erro("falha_ler_catalogo", { erro: e.message });
    return {
      error: "Não foi possível confirmar preço e estoque agora. Tente de novo ou finalize pelo WhatsApp.",
      status: 503,
      codigo: "catalogo_indisponivel",
    };
  }
  if (!Array.isArray(catalog) || catalog.length === 0) {
    log.erro("catalogo_vazio_ou_invalido");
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
    const variantesCor = (product.variantes || []).filter(
      (v) => normalize(v.cor) === item.colorKey
    );
    if (variantesCor.length === 0) {
      return { error: "Cor não encontrada: " + item.produto + " (" + item.cor + ")", status: 400 };
    }
    const variant = variantesCor.find(
      (v) => normalizeSize(v.tamanho) === item.tamanho
    );
    if (!variant) {
      return {
        error: "Tamanho " + item.tamanho + " não disponível para " +
          product.nome + " (" + variantesCor[0].cor + "). Escolha outro tamanho ou finalize pelo WhatsApp.",
        status: 409,
        codigo: "tamanho_indisponivel",
      };
    }
    const preco = Number(product.preco);
    if (!Number.isFinite(preco) || preco <= 0 || preco > 10000) {
      log.erro("preco_invalido_cadastro", { produto: product.nome, preco: product.preco });
      return {
        error: "Não foi possível confirmar o preço agora. Finalize pelo WhatsApp.",
        status: 503,
        codigo: "preco_invalido",
      };
    }
    if (checkStock && Number(variant.estoque) < item.quantidade) {
      const rotulo = item.tamanho === "Único"
        ? variant.cor
        : variant.cor + ", tamanho " + item.tamanho;
      return {
        error: "Estoque insuficiente de " + product.nome + " (" + rotulo + ").",
        status: 409,
        codigo: "estoque_insuficiente",
      };
    }
    validated.push({
      produto: product.nome,
      cor: variant.cor,
      tamanho: item.tamanho,
      quantidade: item.quantidade,
      preco_unitario: round2(preco),
    });
  }
  return { items: validated };
}

// Descontos são só sobre as peças, nunca sobre o frete/entrega.
// Cupom só no Pix ou no débito: no Pix NÃO acumula com o −5%
// (vale o maior dos dois, empate fica com o cupom), no débito
// leva o cupom cheio e no crédito o cupom não entra de jeito
// nenhum (defesa em profundidade — o handler também recusa).
function computeTotals(items, forma, deliveryFee, coupon) {
  const subtotal = round2(items.reduce((s, i) => s + i.preco_unitario * i.quantidade, 0));
  const pixDiscount = round2(subtotal * PIX_DISCOUNT);
  const couponDiscount = coupon && forma !== "credito"
    ? couponDiscountFor(coupon, subtotal) : 0;
  const discount = forma === "pix"
    ? Math.max(pixDiscount, couponDiscount)
    : couponDiscount;
  // Cupom só "vale" (registra e consome uso) quando o desconto
  // dele é o que foi concedido; se o Pix −5% ganhou, o cupom
  // não é consumido. No crédito, nunca.
  const couponApplied = !!coupon && forma !== "credito" &&
    couponDiscount > 0 &&
    (forma !== "pix" || couponDiscount >= pixDiscount);
  const total = round2(subtotal - discount + deliveryFee);
  return {
    subtotal, discount, total, pixDiscount, couponDiscount, couponApplied,
  };
}

// ---------- Cupons ----------
// Código normalizado: maiúsculo, sem espaço nas pontas. Formato
// igual ao do banco (letras/números/hífen, 3 a 30 caracteres);
// fora disso nem consulta — resposta genérica de inválido.
function normalizeCouponCode(raw) {
  if (raw == null) return null;
  const code = String(raw).trim().toUpperCase();
  if (!code) return null;
  return /^[A-Z0-9][A-Z0-9-]{2,29}$/.test(code) ? code : "";
}

function couponDiscountFor(coupon, subtotal) {
  const valor = Number(coupon && coupon.valor);
  if (!Number.isFinite(valor) || valor <= 0 || !(subtotal > 0)) return 0;
  const raw = coupon.tipo === "percentual"
    ? subtotal * Math.min(valor, 90) / 100
    : valor;
  return Math.min(round2(raw), subtotal);
}

// Erro único e genérico para código que não vale: não revela se
// o código existe, expirou, esgotou ou ficou abaixo do mínimo
// (dificulta pescaria de códigos). A compra mínima é a única
// exceção? Não: também genérica aqui; a sacola mostra o recado
// e a cliente confere a sacola. Ver validarCupom abaixo.
const COUPON_INVALID = {
  error: "Esse cupom não vale para esta compra. Confira o código, a validade e o valor da sacola — ou remova o cupom para fechar sem ele.",
  status: 400,
  codigo: "cupom_invalido",
};

// Trava simples contra força bruta de código: muitas tentativas
// inválidas do mesmo IP em pouco tempo passam a receber 429.
// Memória da instância serverless (melhor esforço, sem banco):
// instância nova zera — o desenho principal continua sendo a
// resposta genérica e o código nunca ser listado publicamente.
const couponFailures = new Map();
function couponThrottled(ip) {
  const now = Date.now();
  const list = (couponFailures.get(ip) || []).filter((t) => now - t < 10 * 60 * 1000);
  couponFailures.set(ip, list);
  return list.length >= 30;
}
function couponFailure(ip) {
  const list = couponFailures.get(ip) || [];
  list.push(Date.now());
  couponFailures.set(ip, list);
  if (couponFailures.size > 5000) couponFailures.clear();
}
function clientIp(req) {
  const fwd = String((req.headers && req.headers["x-forwarded-for"]) || "");
  return fwd.split(",")[0].trim() || "sem-ip";
}

// Busca e valida o cupom no banco (chave de servidor). Devolve
// { coupon } válido para este subtotal, ou { error, status,
// codigo } pronto para responder. Tabela ausente (SQL não
// rodado) vira recado amigável, sem quebrar o resto.
async function validateCoupon(cfg, code, subtotal) {
  let r;
  try {
    r = await supabaseFetch(cfg,
      "/rest/v1/cupons?select=id,codigo,tipo,valor,compra_minima," +
      "validade_inicio,validade_fim,limite_usos,usos,ativo" +
      "&codigo=eq." + encodeURIComponent(code) + "&limit=1");
  } catch (e) {
    log.erro("falha_ler_cupom", { erro: e.message });
    return {
      error: "Não foi possível conferir o cupom agora. Tente de novo ou feche sem cupom.",
      status: 503, codigo: "cupom_indisponivel",
    };
  }
  if (!r.ok) {
    // 42P01/PGRST205: tabela cupons ainda não existe.
    const code2 = r.data && r.data.code;
    if (code2 === "42P01" || code2 === "PGRST205" || r.status === 404) {
      return {
        error: "Cupons ainda não estão ativos na loja. Feche sem cupom por enquanto.",
        status: 503, codigo: "cupom_indisponivel",
      };
    }
    log.erro("falha_ler_cupom", { detalhe: supabaseErrorDetail(r.status, r.data) });
    return {
      error: "Não foi possível conferir o cupom agora. Tente de novo ou feche sem cupom.",
      status: 503, codigo: "cupom_indisponivel",
    };
  }
  const coupon = Array.isArray(r.data) ? r.data[0] : null;
  const now = Date.now();
  const inicio = coupon && coupon.validade_inicio
    ? Date.parse(coupon.validade_inicio) : null;
  const fim = coupon && coupon.validade_fim
    ? Date.parse(coupon.validade_fim) : null;
  const valid = !!coupon &&
    coupon.ativo === true &&
    (coupon.tipo === "percentual" || coupon.tipo === "fixo") &&
    Number(coupon.valor) > 0 &&
    (inicio == null || now >= inicio) &&
    (fim == null || now <= fim) &&
    (coupon.limite_usos == null || Number(coupon.usos) < Number(coupon.limite_usos)) &&
    (coupon.compra_minima == null || subtotal >= Number(coupon.compra_minima));
  if (!valid) return Object.assign({}, COUPON_INVALID);
  return {
    coupon: {
      id: coupon.id,
      codigo: coupon.codigo,
      tipo: coupon.tipo,
      valor: Number(coupon.valor),
      compra_minima: coupon.compra_minima == null
        ? null : Number(coupon.compra_minima),
    },
  };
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
async function insertOrder(cfg, { clienteNome, items, total, forma, frete, recebimento, coupon, couponDiscount }) {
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
  if (coupon) {
    // Colunas de supabase-cupons.sql; sem elas, o insert tenta de
    // novo sem o registro do cupom (o total já leva o desconto).
    payload.cupom_id = coupon.id;
    payload.cupom_codigo = coupon.codigo;
    payload.cupom_desconto = couponDiscount;
  }
  if (frete) {
    payload.frete_valor = frete.preco;
    payload.frete_servico_id = frete.servico_id;
    payload.frete_servico_nome = frete.nome;
    payload.frete_empresa = frete.empresa;
    payload.frete_cep_destino = frete.cep_destino;
    payload.frete_prazo_dias = frete.prazo_dias;
  }
  const postOrder = (body) => supabaseFetch(cfg, "/rest/v1/pedidos", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Prefer: "return=representation",
    },
    body: JSON.stringify(body),
  });
  let r = await postOrder(payload);
  if (!r.ok && payload.cupom_codigo) {
    // Colunas de cupom ainda não criadas: regrava sem elas para
    // nunca travar a venda por causa do registro do desconto.
    const semCupom = Object.assign({}, payload);
    delete semCupom.cupom_id;
    delete semCupom.cupom_codigo;
    delete semCupom.cupom_desconto;
    r = await postOrder(semCupom);
    if (r.ok) payload.cupom_codigo = null;
  }
  if (!r.ok && payload.recebimento) {
    // Coluna recebimento ainda não criada no banco: regrava sem ela
    // para nunca travar a venda por causa do registro da escolha.
    const semColuna = Object.assign({}, payload);
    delete semColuna.recebimento;
    delete semColuna.cupom_id;
    delete semColuna.cupom_codigo;
    delete semColuna.cupom_desconto;
    r = await postOrder(semColuna);
  }
  const row = Array.isArray(r.data) ? r.data[0] : null;
  if (!r.ok || !row || row.id == null) {
    log.erro("falha_gravar_pedido", { detalhe: supabaseErrorDetail(r.status, r.data) });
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
    log.erro("supabase_nao_configurado");
    return sendJson(res, 503, {
      erro: "Pagamento online ainda não configurado. Finalize pelo WhatsApp.",
      codigo: "servidor_nao_configurado",
    });
  }

  // Cupom só no Pix ou no débito: código presente na forma
  // crédito recusa na hora (validar, WhatsApp e checkout) — nunca
  // cobra com desconto indevido nem ignora em silêncio.
  if (forma === "credito" && normalizeCouponCode(body.cupom_codigo) !== null) {
    return sendJson(res, 400, {
      erro: "Esse cupom vale só no Pix ou no débito, não no crédito. Remova o cupom ou troque a forma de pagamento.",
      codigo: "cupom_forma_pagamento",
    });
  }

  const isCouponCheck = body.acao === "validar_cupom";
  const checked = await validateAgainstCatalog(cfg, aggregated, {
    // Conferir cupom não reserva nem exige estoque: só preço do
    // banco para o subtotal e a compra mínima.
    checkStock: !isCouponCheck,
  });
  if (checked.error) {
    return sendJson(res, checked.status, { erro: checked.error, codigo: checked.codigo || null });
  }
  const items = checked.items;
  const subtotalPecas = round2(
    items.reduce((s, i) => s + i.preco_unitario * i.quantidade, 0));

  // Cupom: cliente manda só o código. Ausente/vazio = sem cupom,
  // como sempre foi. Presente = valida no banco; inválido recusa
  // (nunca cobra sem o desconto mostrado nem concede indevido).
  const couponCode = normalizeCouponCode(body.cupom_codigo);
  let coupon = null;
  if (couponCode !== null) {
    const ip = clientIp(req);
    if (couponThrottled(ip)) {
      return sendJson(res, 429, {
        erro: "Muitas tentativas de cupom. Espera um pouquinho e tenta de novo.",
        codigo: "cupom_muitas_tentativas",
      });
    }
    if (couponCode === "") {
      couponFailure(ip);
      return sendJson(res, COUPON_INVALID.status,
        { erro: COUPON_INVALID.error, codigo: COUPON_INVALID.codigo });
    }
    const checkedCoupon = await validateCoupon(cfg, couponCode, subtotalPecas);
    if (checkedCoupon.error) {
      if (checkedCoupon.codigo === "cupom_invalido") couponFailure(ip);
      return sendJson(res, checkedCoupon.status,
        { erro: checkedCoupon.error, codigo: checkedCoupon.codigo });
    }
    coupon = checkedCoupon.coupon;
  }

  if (isCouponCheck) {
    if (!coupon) {
      return sendJson(res, COUPON_INVALID.status,
        { erro: COUPON_INVALID.error, codigo: COUPON_INVALID.codigo });
    }
    // Só o necessário para a sacola recalcular ao mudar itens:
    // código, tipo, valor e compra mínima (nada de usos/validade).
    return sendJson(res, 200, {
      ok: true,
      cupom: {
        codigo: coupon.codigo,
        tipo: coupon.tipo,
        valor: coupon.valor,
        compra_minima: coupon.compra_minima,
        desconto: couponDiscountFor(coupon, subtotalPecas),
      },
      subtotal: subtotalPecas,
    });
  }

  // Frete (escondido/desligado por padrão): só é considerado com
  // FRETE_ATIVO === "true" e quando a cliente escolheu um serviço.
  // Desligado ou ausente = frete do DF grátis a partir de R$ 250
  // em peças e a combinar abaixo disso (sem valor no total),
  // sem chamar o Melhor Envio. Ativo e presente = RE-COTA no
  // servidor e usa o preço de lá; qualquer falha é fail-closed
  // ANTES de gravar o pedido ou criar a preferência.
  let frete = null;
  // Frete no DF: grátis a partir de R$ 250 em peças (subtotal
  // do banco, antes de Pix/cupom); abaixo, a combinar no
  // WhatsApp — nenhum valor entra no total online. Com o frete
  // Brasil ativo, quem manda é a cotação logo abaixo.
  let deliveryFee = 0;
  const freteRequest = freteInternals.freteAtivo() ? extractFreteRequest(body) : null;
  if (freteRequest) {
    const freteCfg = freteInternals.freteConfig();
    const cepDestino = freteInternals.validarCep(freteRequest.cep_destino);
    const servicoId = Number(freteRequest.servico_id);
    if (!freteCfg) {
      log.erro("frete_sem_configuracao");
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

  const totals = computeTotals(items, forma, deliveryFee, coupon);
  const { subtotal, discount, total } = totals;
  // Cupom só registra/consome quando o desconto dele foi o
  // concedido (Pix −5% maior não consome o cupom).
  const appliedCoupon = totals.couponApplied ? coupon : null;

  // Pedido criado no servidor, com itens/total/status daqui.
  const pedidoId = await insertOrder(cfg, {
    clienteNome, items, total, forma, frete, recebimento,
    coupon: appliedCoupon,
    couponDiscount: appliedCoupon ? totals.couponDiscount : null,
  });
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
      cupom: appliedCoupon ? {
        codigo: appliedCoupon.codigo,
        desconto: totals.couponDiscount,
      } : null,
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

  // Itens da preferência: preço das peças já com o desconto
  // concedido (Pix −5% ou cupom, o maior — nunca os dois),
  // distribuído proporcionalmente; entrega como item separado.
  // Ajusta centavos no último item para o total da preferência
  // bater exatamente com o total do pedido.
  const discountFactor = subtotal > 0 ? (subtotal - discount) / subtotal : 1;
  const mpItems = items.map((i) => ({
    title: (i.produto + " (" + i.cor +
      (i.tamanho && i.tamanho !== "Único" ? " · " + i.tamanho : "") + ")").slice(0, 256),
    quantity: i.quantidade,
    currency_id: "BRL",
    unit_price: round2(i.preco_unitario * discountFactor),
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

  // A forma escolhida na sacola define o preço (Pix à vista tem
  // 5% OFF), então o checkout é limitado a essa forma — senão a
  // cliente escolheria "Pix" pelo desconto e pagaria parcelado com
  // o desconto aplicado. "digital_currency" é a Linha de Crédito do
  // Mercado Pago (Pix parcelado/Pix no crédito, parcelado sem
  // cartão): ela fica FORA do Pix com desconto e do débito, e só
  // aparece na forma "credito", pelo total cheio, sem o desconto
  // do Pix à vista e sem cupom (cupom só Pix/débito; juros e
  // aprovação são do Mercado Pago). Saldo em conta
  // (account_money) não pode ser excluído no Checkout Pro.
  // No conjunto, o checkout aceita Pix à vista, débito, crédito,
  // parcelamento no cartão e Pix parcelado para quem tem limite.
  const excludedTypes = {
    pix: [
      { id: "credit_card" },
      { id: "debit_card" },
      { id: "ticket" },
      { id: "atm" },
      { id: "prepaid_card" },
      { id: "digital_currency" },
    ],
    debito: [
      { id: "credit_card" },
      { id: "bank_transfer" },
      { id: "ticket" },
      { id: "atm" },
      { id: "digital_currency" },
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
      desconto_pix: forma === "pix" && !appliedCoupon ? discount : 0,
      cupom_codigo: appliedCoupon ? appliedCoupon.codigo : null,
      desconto_cupom: appliedCoupon ? totals.couponDiscount : 0,
      desconto_total: discount,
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
    log.erro("mp_erro_rede_preferencia", { pedido_id: pedidoId, erro: e.message });
    await cancelOrder(cfg, pedidoId);
    return sendJson(res, 502, {
      erro: "Não foi possível falar com o Mercado Pago agora. Tente de novo ou finalize pelo WhatsApp.",
    });
  }

  const data = await mpResp.json().catch(() => ({}));
  if (!mpResp.ok || !data.init_point) {
    log.erro("mp_recusou_preferencia", { pedido_id: pedidoId, http_status: mpResp.status, detalhe: JSON.stringify(data).slice(0, 500) });
    await cancelOrder(cfg, pedidoId);
    return sendJson(res, 502, {
      erro: "O Mercado Pago não aceitou o pedido agora. Tente de novo ou finalize pelo WhatsApp.",
    });
  }

  log.info("pedido_criado", { pedido_id: pedidoId, preferencia_id: data.id, forma_pagamento: forma, total: total, recebimento: recebimento });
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
    cupom: appliedCoupon ? {
      codigo: appliedCoupon.codigo,
      desconto: totals.couponDiscount,
    } : null,
  });
};

// Exportado só para teste local (a Vercel usa o handler acima).
module.exports._internals = {
  computeTotals, couponDiscountFor, normalizeCouponCode, validateCoupon,
  normalizeSize, validateAndAggregateItems, validateAgainstCatalog,
};
