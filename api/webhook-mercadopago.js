// THG Activewear — webhook do Mercado Pago.
//
// O Mercado Pago chama esta URL quando um pagamento muda de status.
// Aqui a gente CONFIRMA o pagamento direto na API do Mercado Pago
// (nunca confia só no corpo da notificação) e, se aprovado, marca o
// pedido como pago no Supabase e baixa o estoque — tudo numa função
// RPC transacional e idempotente (ver supabase-pagamento.sql).
//
// Variáveis de ambiente na Vercel:
//   MP_ACCESS_TOKEN        -> Access Token da aplicação THG Activewear
//   MP_WEBHOOK_SECRET      -> (opcional, recomendado) chave secreta do
//                             webhook, gerada em "Configuração de
//                             webhooks" no painel do Mercado Pago;
//                             valida a assinatura x-signature
//   SUPABASE_URL           -> URL do projeto Supabase
//   SUPABASE_ANON_KEY      -> chave pública (anon) do Supabase
//   MP_WEBHOOK_RPC_SECRET  -> segredo longo inventado pelo Thiago,
//                             o mesmo gravado no SQL da RPC; impede que
//                             qualquer pessoa chame a RPC pela internet
//                             e marque pedido como pago sem pagar
//   SUPABASE_SERVICE_ROLE_KEY -> (alternativa) chave service_role, SÓ
//                             nas variáveis da Vercel, nunca no site;
//                             se presente, dispensa o segredo da RPC
//
// Por que RPC? Ninguém de fora altera pedido/estoque pelo navegador
// (insert público em pedidos revogado na auditoria de 2026-12-17;
// pedido só nasce no servidor, em /api/criar-pagamento). A RPC
// confirmar_pagamento roda com privilégio do banco (security definer),
// mas só executa com o segredo certo — ver supabase-pagamento.sql.

const crypto = require("crypto");
const log = require("./_log");

function sendJson(res, status, obj) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(obj));
}

function parseBody(req) {
  if (!req.body) return {};
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch (e) { return {}; }
  }
  return req.body;
}

// Valida a assinatura do Mercado Pago (x-signature: ts=...,v1=...).
// Manifesto oficial: id:{data.id};request-id:{x-request-id};ts:{ts};
function validSignature(req, dataId) {
  const secret = process.env.MP_WEBHOOK_SECRET || "";
  if (!secret) return true; // sem segredo configurado, segue (a confirmação é na API)
  const header = req.headers["x-signature"] || "";
  const parts = {};
  header.split(",").forEach((p) => {
    const idx = p.indexOf("=");
    if (idx > 0) parts[p.slice(0, idx).trim()] = p.slice(idx + 1).trim();
  });
  if (!parts.ts || !parts.v1) return false;
  const requestId = req.headers["x-request-id"] || "";
  const manifest = "id:" + String(dataId).toLowerCase() +
    ";request-id:" + requestId + ";ts:" + parts.ts + ";";
  const expected = crypto.createHmac("sha256", secret).update(manifest).digest("hex");
  try {
    return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(parts.v1));
  } catch (e) {
    return false;
  }
}

// Remove espaços/quebras/aspas que podem vir junto ao colar a
// variável na Vercel. Chave e URL nunca contêm espaço.
function cleanEnv(raw) {
  return String(raw || "").replace(/\s+/g, "").replace(/^["']|["']$/g, "");
}

// Headers de autenticação do Supabase, nos dois formatos de chave:
// - legacy (JWT eyJ...): apikey + Authorization Bearer;
// - nova (sb_secret_.../sb_publishable_...): SÓ apikey. Não é JWT;
//   mandar em Authorization Bearer faz o gateway recusar (403).
function supabaseHeaders(key) {
  if (key.startsWith("sb_")) return { apikey: key };
  return { apikey: key, Authorization: "Bearer " + key };
}

async function confirmInSupabase(pedidoId, payment) {
  const url = cleanEnv(process.env.SUPABASE_URL).replace(/\/+$/, "");
  const serviceKey = cleanEnv(process.env.SUPABASE_SERVICE_ROLE_KEY);
  const anonKey = cleanEnv(process.env.SUPABASE_ANON_KEY);
  const key = serviceKey || anonKey;
  if (!url || !key) {
    return { ok: false, erro: "Supabase não configurado nas variáveis da Vercel." };
  }

  const resp = await fetch(url + "/rest/v1/rpc/confirmar_pagamento", {
    method: "POST",
    headers: Object.assign(
      { "Content-Type": "application/json" },
      supabaseHeaders(key)
    ),
    body: JSON.stringify({
      p_pedido_id: Number(pedidoId),
      p_mp_payment_id: String(payment.id),
      p_status: payment.status,
      p_valor: Number(payment.transaction_amount),
      p_segredo: process.env.MP_WEBHOOK_RPC_SECRET || "",
    }),
  });
  const data = await resp.json().catch(() => null);
  if (!resp.ok) {
    return {
      ok: false,
      erro: "RPC confirmar_pagamento falhou (HTTP " + resp.status + "): " +
        JSON.stringify(data).slice(0, 300) +
        " — o SQL supabase-pagamento.sql já foi rodado?",
    };
  }
  return { ok: true, resultado: data };
}

module.exports = async (req, res) => {
  if (req.method !== "POST" && req.method !== "GET") {
    return sendJson(res, 405, { erro: "Método não permitido." });
  }

  const token = process.env.MP_ACCESS_TOKEN || "";
  if (!token) {
    log.erro("webhook_sem_token_mp");
    return sendJson(res, 503, { erro: "Mercado Pago não configurado." });
  }

  const body = parseBody(req);
  const query = req.query || {};
  // Formatos: { type: "payment", data: { id } } ou ?topic=payment&id=...
  const type = body.type || body.topic || query.type || query.topic || "";
  const dataId = (body.data && body.data.id) || query["data.id"] || query.id || "";

  if (type !== "payment" || !dataId) {
    // Outras notificações (merchant_order etc.): confirma o recebimento
    // e ignora — o status que importa é o do pagamento.
    return sendJson(res, 200, { ok: true, ignorado: true });
  }

  if (!validSignature(req, dataId)) {
    log.aviso("webhook_assinatura_invalida", { pagamento_id: String(dataId) });
    return sendJson(res, 401, { erro: "Assinatura inválida." });
  }

  // Confirma o pagamento direto na API do Mercado Pago.
  let payment;
  try {
    const resp = await fetch("https://api.mercadopago.com/v1/payments/" + encodeURIComponent(dataId), {
      headers: { Authorization: "Bearer " + token },
    });
    if (!resp.ok) {
      log.erro("webhook_falha_consulta_mp", { pagamento_id: String(dataId), http_status: resp.status });
      return sendJson(res, 502, { erro: "Não foi possível consultar o pagamento." });
    }
    payment = await resp.json();
  } catch (e) {
    log.erro("webhook_erro_rede_mp", { pagamento_id: String(dataId), erro: e.message });
    return sendJson(res, 502, { erro: "Não foi possível consultar o pagamento." });
  }

  const ref = String(payment.external_reference || "");
  const match = ref.match(/^thg-pedido-(\d+)$/);
  if (!match) {
    // Pagamento sem pedido vinculado (ex.: insert no Supabase falhou
    // no site). Registra para conferência manual e confirma o
    // recebimento para o Mercado Pago não ficar reenviando.
    log.aviso("pagamento_sem_pedido", { pagamento_id: String(payment.id), referencia: ref, status: payment.status });
    return sendJson(res, 200, { ok: true, sem_pedido: true });
  }
  const pedidoId = match[1];

  log.info("webhook_pagamento_recebido", { pedido_id: Number(pedidoId), pagamento_id: String(payment.id), status: payment.status, valor: Number(payment.transaction_amount) });

  if (payment.status !== "approved") {
    // Pendente/recusado/cancelado: atualiza o status sem baixar estoque.
    const r = await confirmInSupabase(pedidoId, payment);
    if (!r.ok) log.erro("webhook_falha_atualizar_status", { pedido_id: Number(pedidoId), pagamento_id: String(payment.id), status: payment.status, erro: r.erro });
    return sendJson(res, 200, { ok: true, status: payment.status });
  }

  const result = await confirmInSupabase(pedidoId, payment);
  if (!result.ok) {
    // 500 faz o Mercado Pago reenviar a notificação depois — melhor
    // do que perder a confirmação de um pagamento aprovado.
    log.erro("webhook_falha_confirmar_pagamento", { pedido_id: Number(pedidoId), pagamento_id: String(payment.id), erro: result.erro });
    return sendJson(res, 500, { erro: "Pagamento aprovado, mas falhou ao atualizar o pedido." });
  }

  log.info("pagamento_confirmado", { pedido_id: Number(pedidoId), pagamento_id: String(payment.id), status: payment.status, valor: Number(payment.transaction_amount) });
  return sendJson(res, 200, { ok: true, status: "approved", pedido_id: Number(pedidoId) });
};
