// THG Activewear — cotação de frete para o Brasil todo (Melhor Envio).
//
// ESTADO ATUAL: ESCONDIDO/DESLIGADO. Este endpoint só cota quando
// TODAS as condições abaixo forem verdadeiras ao mesmo tempo:
//   FRETE_ATIVO === "true"  (chave liga/desliga do servidor)
//   MELHOR_ENVIO_TOKEN      (token da conta Melhor Envio)
//   FRETE_CEP_ORIGEM        (CEP de onde os pedidos saem, 8 dígitos)
// Faltando qualquer uma, responde 503 { erro: "frete_indisponivel" }
// SEM chamar rede nenhuma — para a cliente, é como se não existisse.
// A loja continua com a entrega fixa de R$ 10 no DF até a ativação.
//
// POST /api/frete
//   corpo:    { cep_destino: "01310100",
//               itens: [{ nome, cor, quantidade }] }
//             ("produto" também é aceito no lugar de "nome", que é o
//             formato que a sacola já usa em /api/criar-pagamento)
//   resposta: { opcoes: [{ servico_id, nome, empresa, preco,
//                          prazo_dias }] }  (ordenado por preço)
//
// Segurança: preço/prazo vêm SÓ do Melhor Envio (custom_price /
// custom_delivery_time quando presentes, que são os valores com as
// condições da conta). Nada de preço vindo do navegador. Erros são
// genéricos: token e detalhe interno nunca vazam na resposta.
//
// Variáveis de ambiente na Vercel (Production):
//   FRETE_ATIVO         -> "true" liga; qualquer outra coisa desliga
//   MELHOR_ENVIO_TOKEN  -> token da conta Melhor Envio (só servidor,
//                          nunca no site/config.js/repo/chat)
//   FRETE_CEP_ORIGEM    -> CEP de postagem (8 dígitos, com ou sem hífen)
//   FRETE_USER_AGENT    -> (opcional, recomendado) identificação que o
//                          Melhor Envio exige: nome da aplicação +
//                          e-mail de contato, ex.:
//                          "THG Activewear (contato@thgactivewear.com.br)"
//   SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY (já existem) -> usados só
//                          para buscar o preço de venda da peça e usar
//                          como valor segurado (insurance_value); se o
//                          catálogo não responder, usa o valor padrão
//                          abaixo e a cotação segue normalmente.

const MELHOR_ENVIO_URL =
  "https://www.melhorenvio.com.br/api/v2/me/shipment/calculate";

// Pacote padrão por peça de roupa fitness dobrada na embalagem da loja.
// AJUSTÁVEL: conferir com a peça real na balança/régua antes de ativar
// (peso/dimensão errados fazem a etiqueta sair diferente da cotação).
const PACOTE_POR_PECA = {
  peso_kg: 0.3,        // 300 g por peça, já com embalagem
  comprimento_cm: 25,
  largura_cm: 20,
  altura_cm: 5,
};
// Valor segurado quando o preço da peça não é encontrado no catálogo.
const VALOR_SEGURADO_PADRAO = 150;

const MAX_LINHAS = 50;
const MAX_QTD_POR_ITEM = 20;
const MAX_PECAS_TOTAL = 100;
const TIMEOUT_MS = 10000;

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

// Nomes da sacola que diferem do cadastro no Supabase (mesmo mapa de
// /api/criar-pagamento).
const PRODUCT_ALIASES = {
  "conjunto julia": "conjunto julia liso",
};

function sendJson(res, status, obj) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.end(JSON.stringify(obj));
}

function parseBody(req) {
  if (!req.body) return {};
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch (e) { return null; }
  }
  return req.body;
}

// Remove espaços/quebras/aspas que podem vir junto ao colar a
// variável na Vercel. Token e CEP nunca contêm espaço.
function cleanEnv(raw) {
  return String(raw || "").replace(/\s+/g, "").replace(/^["']|["']$/g, "");
}

// CEP válido = exatamente 8 dígitos (aceita "01310-100" e "01310100").
// Devolve só os dígitos, ou null.
function validarCep(raw) {
  const digitos = String(raw == null ? "" : raw).replace(/\D/g, "");
  if (!/^\d{8}$/.test(digitos)) return null;
  if (/^(\d)\1{7}$/.test(digitos)) return null; // 00000000, 11111111...
  return digitos;
}

// Gate duplo do frete. Retorna a configuração só se estiver tudo
// ligado e preenchido; senão null (e ninguém chama rede).
function freteConfig() {
  if (process.env.FRETE_ATIVO !== "true") return null;
  const token = cleanEnv(process.env.MELHOR_ENVIO_TOKEN);
  const cepOrigem = validarCep(process.env.FRETE_CEP_ORIGEM);
  if (!token || !cepOrigem) return null;
  const userAgent = String(process.env.FRETE_USER_AGENT || "").trim() ||
    "THG Activewear (contato@exemplo.com.br)";
  return { token, cepOrigem, userAgent };
}

function freteAtivo() {
  return process.env.FRETE_ATIVO === "true";
}

// Valida a forma dos itens e agrega linhas duplicadas do mesmo
// produto+cor (mesmos tetos do checkout). Aceita { nome } ou
// { produto }. Preço enviado pelo cliente é ignorado de propósito;
// `preco_unitario` interno só é aceito quando quem chama é o próprio
// servidor (re-cotação em /api/criar-pagamento, preço já vindo do
// banco) — o endpoint público nunca repassa esse campo.
function validarItens(raw, aceitarPrecoInterno) {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > MAX_LINHAS) return null;
  const byKey = new Map();
  let totalPecas = 0;
  for (const it of raw) {
    if (!it || typeof it !== "object") return null;
    const nome = String(it.nome || it.produto || "").trim().slice(0, 120);
    const cor = String(it.cor || "").trim().slice(0, 60);
    const quantidade = Number(it.quantidade);
    if (!nome || !cor) return null;
    if (!Number.isInteger(quantidade) || quantidade < 1 || quantidade > MAX_QTD_POR_ITEM) {
      return null;
    }
    totalPecas += quantidade;
    if (totalPecas > MAX_PECAS_TOTAL) return null;

    let precoInterno = null;
    if (aceitarPrecoInterno) {
      const p = Number(it.preco_unitario);
      if (Number.isFinite(p) && p > 0 && p <= 10000) precoInterno = round2(p);
    }

    let nameKey = normalize(nome);
    if (PRODUCT_ALIASES[nameKey]) nameKey = PRODUCT_ALIASES[nameKey];
    const key = nameKey + "|" + normalize(cor);
    const existing = byKey.get(key);
    if (existing) {
      existing.quantidade += quantidade;
      if (existing.quantidade > MAX_QTD_POR_ITEM) return null;
      if (existing.preco_unitario == null) existing.preco_unitario = precoInterno;
    } else {
      byKey.set(key, { nome, cor, quantidade, nameKey, preco_unitario: precoInterno });
    }
  }
  return Array.from(byKey.values());
}

function supabaseHeaders(key) {
  if (key.startsWith("sb_")) return { apikey: key };
  return { apikey: key, Authorization: "Bearer " + key };
}

// Melhor esforço: preço de venda do catálogo para o valor segurado.
// Qualquer falha devolve mapa vazio e a cotação usa o valor padrão —
// frete não pode cair porque o catálogo piscou.
async function precosDoCatalogo(itens) {
  const precos = new Map();
  const url = cleanEnv(process.env.SUPABASE_URL).replace(/\/+$/, "");
  const serviceKey = cleanEnv(process.env.SUPABASE_SERVICE_ROLE_KEY);
  if (!url || !serviceKey) return precos;
  if (itens.every((i) => i.preco_unitario != null)) return precos;

  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), 5000) : null;
  try {
    const init = { headers: supabaseHeaders(serviceKey) };
    if (ctrl) init.signal = ctrl.signal;
    const resp = await fetch(
      url + "/rest/v1/produtos?select=nome,preco&ativo=eq.true",
      init
    );
    const data = await resp.json().catch(() => null);
    if (!resp.ok || !Array.isArray(data)) return precos;
    for (const p of data) {
      const preco = Number(p && p.preco);
      if (p && p.nome && Number.isFinite(preco) && preco > 0 && preco <= 10000) {
        precos.set(normalize(p.nome), round2(preco));
      }
    }
  } catch (e) {
    // silencioso de propósito: cai no valor segurado padrão
  } finally {
    if (timer) clearTimeout(timer);
  }
  return precos;
}

// Cota no Melhor Envio e devolve as opções limpas e ordenadas.
// Retorna { opcoes } ou { erro: "frete_indisponivel" } — nunca lança
// detalhe interno para fora.
async function cotarFrete(cfg, cepDestino, itens) {
  const precos = await precosDoCatalogo(itens);
  const products = itens.map((item, idx) => ({
    id: String(idx + 1),
    width: PACOTE_POR_PECA.largura_cm,
    height: PACOTE_POR_PECA.altura_cm,
    length: PACOTE_POR_PECA.comprimento_cm,
    weight: PACOTE_POR_PECA.peso_kg,
    insurance_value:
      item.preco_unitario != null
        ? item.preco_unitario
        : (precos.get(item.nameKey) || VALOR_SEGURADO_PADRAO),
    quantity: item.quantidade,
  }));

  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), TIMEOUT_MS) : null;
  let data;
  try {
    const init = {
      method: "POST",
      headers: {
        Authorization: "Bearer " + cfg.token,
        "Content-Type": "application/json",
        Accept: "application/json",
        "User-Agent": cfg.userAgent,
      },
      body: JSON.stringify({
        from: { postal_code: cfg.cepOrigem },
        to: { postal_code: cepDestino },
        products: products,
        options: { receipt: false, own_hand: false },
      }),
    };
    if (ctrl) init.signal = ctrl.signal;
    const resp = await fetch(MELHOR_ENVIO_URL, init);
    data = await resp.json().catch(() => null);
    if (!resp.ok) {
      console.error("Melhor Envio recusou a cotação: HTTP", resp.status);
      return { erro: "frete_indisponivel" };
    }
  } catch (e) {
    console.error("Falha ao cotar frete no Melhor Envio:", e && e.message);
    return { erro: "frete_indisponivel" };
  } finally {
    if (timer) clearTimeout(timer);
  }

  if (!Array.isArray(data)) return { erro: "frete_indisponivel" };

  const opcoes = [];
  for (const s of data) {
    if (!s || typeof s !== "object" || s.error) continue;
    const servicoId = Number(s.id);
    // custom_price/custom_delivery_time são os valores com as
    // condições da conta; sem eles, vale o preço/prazo de tabela.
    const preco = Number(s.custom_price != null ? s.custom_price : s.price);
    const prazo = Number(
      s.custom_delivery_time != null ? s.custom_delivery_time : s.delivery_time
    );
    if (!Number.isInteger(servicoId) || servicoId < 1) continue;
    if (!Number.isFinite(preco) || preco < 0 || preco > 10000) continue;
    if (!Number.isFinite(prazo) || prazo < 0 || prazo > 365) continue;
    opcoes.push({
      servico_id: servicoId,
      nome: String(s.name || "Frete").slice(0, 80),
      empresa: String((s.company && s.company.name) || "").slice(0, 80),
      preco: round2(preco),
      prazo_dias: Math.round(prazo),
    });
  }
  opcoes.sort((a, b) => a.preco - b.preco || a.prazo_dias - b.prazo_dias);
  if (!opcoes.length) return { erro: "frete_indisponivel" };
  return { opcoes };
}

async function handler(req, res) {
  if (req.method !== "POST") {
    return sendJson(res, 405, { erro: "Método não permitido." });
  }

  // Gate primeiro: desligado/sem token/sem CEP de origem, o endpoint
  // nem olha o corpo e não chama rede — feature escondida de verdade.
  const cfg = freteConfig();
  if (!cfg) {
    return sendJson(res, 503, { erro: "frete_indisponivel" });
  }

  const body = parseBody(req);
  if (!body) return sendJson(res, 400, { erro: "Pedido inválido." });

  const cepDestino = validarCep(body.cep_destino);
  if (!cepDestino) {
    return sendJson(res, 400, {
      erro: "cep_invalido",
      mensagem: "Confira o CEP e tente de novo.",
    });
  }

  // Endpoint público: preço interno NUNCA é aceito daqui.
  const itens = validarItens(body.itens, false);
  if (!itens) return sendJson(res, 400, { erro: "Itens do pedido inválidos." });

  const resultado = await cotarFrete(cfg, cepDestino, itens);
  if (resultado.erro) {
    return sendJson(res, 503, { erro: "frete_indisponivel" });
  }
  return sendJson(res, 200, { opcoes: resultado.opcoes });
}

module.exports = handler;
// Reuso interno por /api/criar-pagamento (re-cotação no servidor).
module.exports._internals = {
  freteAtivo,
  freteConfig,
  validarCep,
  validarItens,
  cotarFrete,
};
