// THG Activewear — status do pagamento de UM pedido, para a volta
// do Mercado Pago.
//
// Por quê: a back_url ?pagamento=sucesso NÃO prova pagamento (dá
// para voltar sem pagar ou montar a URL na mão). Quem prova é o
// status gravado no banco pelo webhook, depois de confirmar na API
// do Mercado Pago. O front só diz "paguei" se daqui voltar "pago".
//
// Proteção contra enumeração: pedido_id é sequencial, então a
// consulta exige também o status_token opaco emitido por
// /api/criar-pagamento (HMAC do id com a chave de servidor,
// guardado no sessionStorage da cliente). Token errado, id
// inexistente e pedido não pago respondem de forma genérica, sem
// nenhum dado pessoal — só o status resumido.
//
// GET /api/status-pedido?pedido_id=N&token=...
//   -> { status: "pago" | "pendente" | "nao_confirmado" }
//
// Variáveis: SUPABASE_URL e SUPABASE_SERVICE_ROLE_KEY (as mesmas de
// /api/criar-pagamento; service_role legacy eyJ... ou sb_secret_...).

const crypto = require("crypto");

function sendJson(res, status, obj) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(obj));
}

function cleanEnv(raw) {
  return String(raw || "").replace(/\s+/g, "").replace(/^["']|["']$/g, "");
}

function supabaseHeaders(key) {
  if (key.startsWith("sb_")) return { apikey: key };
  return { apikey: key, Authorization: "Bearer " + key };
}

function expectedToken(pedidoId, serviceKey) {
  return crypto.createHmac("sha256", serviceKey)
    .update("thg-status-pedido:v1:" + pedidoId)
    .digest("hex").slice(0, 32);
}

function tokenOk(pedidoId, token, serviceKey) {
  if (!/^[a-f0-9]{32}$/.test(token)) return false;
  try {
    return crypto.timingSafeEqual(
      Buffer.from(expectedToken(pedidoId, serviceKey)),
      Buffer.from(token)
    );
  } catch (e) {
    return false;
  }
}

module.exports = async (req, res) => {
  if (req.method !== "GET") {
    return sendJson(res, 405, { status: "nao_confirmado" });
  }

  const url = cleanEnv(process.env.SUPABASE_URL).replace(/\/+$/, "");
  const serviceKey = cleanEnv(process.env.SUPABASE_SERVICE_ROLE_KEY);
  if (!url || !serviceKey) {
    console.error("status-pedido sem SUPABASE_URL/SUPABASE_SERVICE_ROLE_KEY.");
    return sendJson(res, 503, { status: "nao_confirmado" });
  }

  let pedidoId = "";
  let token = "";
  try {
    const parsed = new URL(req.url || "", "https://thgactivewear.com.br");
    pedidoId = parsed.searchParams.get("pedido_id") || "";
    token = parsed.searchParams.get("token") || "";
  } catch (e) { /* cai no genérico abaixo */ }
  if (req.query && typeof req.query === "object") {
    if (!pedidoId && req.query.pedido_id != null) pedidoId = String(req.query.pedido_id);
    if (!token && req.query.token != null) token = String(req.query.token);
  }

  // Id inválido ou token que não bate: mesma resposta genérica de
  // "não confirmado", sem revelar se o pedido existe.
  if (!/^\d{1,12}$/.test(pedidoId) || Number(pedidoId) < 1 ||
      !tokenOk(pedidoId, token, serviceKey)) {
    return sendJson(res, 200, { status: "nao_confirmado" });
  }

  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), 8000) : null;
  try {
    const init = { headers: supabaseHeaders(serviceKey) };
    if (ctrl) init.signal = ctrl.signal;
    const resp = await fetch(
      url + "/rest/v1/pedidos?select=status&id=eq." + encodeURIComponent(pedidoId),
      init
    );
    const data = await resp.json().catch(() => null);
    if (!resp.ok || !Array.isArray(data) || !data.length) {
      if (!resp.ok) console.error("status-pedido: Supabase HTTP", resp.status);
      return sendJson(res, 200, { status: "nao_confirmado" });
    }
    const raw = String(data[0].status || "");
    const status = raw === "pago"
      ? "pago"
      : (raw === "novo" || raw === "aguardando_pagamento")
        ? "pendente"
        : "nao_confirmado";
    return sendJson(res, 200, { status: status });
  } catch (e) {
    console.error("status-pedido: falha ao consultar o Supabase:", e.message);
    return sendJson(res, 503, { status: "nao_confirmado" });
  } finally {
    if (timer) clearTimeout(timer);
  }
};
