// THG Activewear — avaliações de clientes com foto e edição.
//
// POST /api/avaliacoes
//   { cliente_nome, produto_id, nota, comentario, foto_url }
//   -> cria JÁ APROVADA (aprovado=true, sem moderação prévia,
//      a pedido do dono) e retorna { id, edit_token }.
//      O edit_token aparece UMA única vez (a cliente guarda o
//      link de edição); no banco fica só o hash SHA-256 dele.
// GET /api/avaliacoes?id=N&token=<edit_token>
//   -> dados da avaliação da cliente, só com o token certo
//      (inclui editada/pode_editar). Token errado ou id
//      inexistente: 404 genérico.
// PATCH /api/avaliacoes
//   { id, token, cliente_nome, produto_id, nota, comentario, foto_url }
//   -> atualiza mantendo aprovado=true (edição também é
//      automática; o dono pode ocultar depois no painel).
//
// Edição ÚNICA (thg-edicao-unica-v1, regra do dono): a cliente
// edita a própria avaliação no máximo uma vez, tudo automático.
// A marca é a coluna editada_em (supabase-avaliacoes-edicao-
// unica.sql). Vale pros dois caminhos: PATCH com token e
// reenvio pelo formulário com o mesmo nome (normalizado: sem
// acento, caixa e espaços extras) — nesse caso o POST atualiza
// a avaliação aprovada existente em vez de duplicar, já
// contando como a única edição. Quem já editou recebe 409
// { erro: "ja_editou" }. Sem a coluna editada_em no banco, o
// comportamento é o antigo (cria/edita sem limite) e a regra
// só passa a valer depois que o SQL for rodado.
//
// foto_url só é aceita do bucket "avaliacoes" do próprio
// Supabase — URL externa é recusada. A foto em si sobe direto
// do navegador para o Storage (bucket com limite de tamanho e
// tipo); aqui só entra o endereço dela.
//
// Anti-spam (avaliação é automática, sem moderação prévia):
// honeypot + tempo mínimo de preenchimento (robô recebe sucesso
// falso e nada grava), filtro de link/telefone/palavrão,
// comentário repetido recente, limite por IP (hash, coluna
// ip_hash — ver supabase-avaliacoes-rate-limit.sql) e conferência
// da foto (HEAD: 200, image/jpeg, até 2 MB). Captcha/Turnstile
// Cloudflare Turnstile: se TURNSTILE_SECRET_KEY existir nas
// variáveis da Vercel, o token do formulário é exigido e
// conferido no siteverify; sem a variável, a checagem é pulada
// (ativa depois só com as chaves, sem novo código).
//
// Variáveis: SUPABASE_URL e SUPABASE_SERVICE_ROLE_KEY (as mesmas
// dos outros api/; service_role legacy eyJ... ou sb_secret_...).
// Sem elas, 503 — nunca grava sem validar no servidor.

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

function hashToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

function tokenMatches(token, storedHash) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(String(token || ""))) return false;
  if (!/^[a-f0-9]{64}$/.test(String(storedHash || ""))) return false;
  try {
    return crypto.timingSafeEqual(
      Buffer.from(hashToken(token)),
      Buffer.from(storedHash)
    );
  } catch (e) {
    return false;
  }
}

// Valida os campos editáveis. Retorna { fields } ou { erro }.
function validateFields(body, supabaseUrl) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { erro: "dados_invalidos" };
  }

  let nome = null;
  if (body.cliente_nome != null && body.cliente_nome !== "") {
    if (typeof body.cliente_nome !== "string") return { erro: "nome_invalido" };
    nome = body.cliente_nome.trim();
    if (nome.length < 1 || nome.length > 60) return { erro: "nome_invalido" };
  }

  const nota = Number(body.nota);
  if (!Number.isInteger(nota) || nota < 1 || nota > 5) {
    return { erro: "nota_invalida" };
  }

  let comentario = null;
  if (body.comentario != null && body.comentario !== "") {
    if (typeof body.comentario !== "string") return { erro: "comentario_invalido" };
    comentario = body.comentario.trim();
    if (comentario.length > 500) return { erro: "comentario_invalido" };
    if (!comentario) comentario = null;
  }

  let produtoId = null;
  if (body.produto_id != null && body.produto_id !== "") {
    produtoId = Number(body.produto_id);
    if (!Number.isInteger(produtoId) || produtoId < 1) {
      return { erro: "produto_invalido" };
    }
  }

  let fotoUrl = null;
  if (body.foto_url != null && body.foto_url !== "") {
    if (typeof body.foto_url !== "string") return { erro: "foto_invalida" };
    const prefix = supabaseUrl + "/storage/v1/object/public/avaliacoes/";
    const rest = body.foto_url.slice(prefix.length);
    if (
      body.foto_url.length > 300 ||
      body.foto_url.indexOf(prefix) !== 0 ||
      !/^av-[A-Za-z0-9_-]+\.jpg$/.test(rest)
    ) {
      return { erro: "foto_invalida" };
    }
    fotoUrl = body.foto_url;
  }

  return {
    fields: {
      cliente_nome: nome,
      produto_id: produtoId,
      nota: nota,
      comentario: comentario,
      foto_url: fotoUrl
    }
  };
}

async function readBody(req) {
  if (req.body != null) {
    if (typeof req.body === "string") {
      try { return JSON.parse(req.body); } catch (e) { return null; }
    }
    return req.body;
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 16384) return null;
    chunks.push(chunk);
  }
  if (!chunks.length) return null;
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch (e) {
    return null;
  }
}

async function supabaseFetch(url, key, path, init) {
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), 8000) : null;
  try {
    const opts = Object.assign({}, init || {});
    opts.headers = Object.assign(
      supabaseHeaders(key),
      { "Content-Type": "application/json" },
      (init && init.headers) || {}
    );
    if (ctrl) opts.signal = ctrl.signal;
    const resp = await fetch(url + path, opts);
    const data = await resp.json().catch(() => null);
    return { ok: resp.ok, status: resp.status, data: data };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function productExists(url, key, produtoId) {
  const r = await supabaseFetch(
    url, key,
    "/rest/v1/produtos?select=id&id=eq." + encodeURIComponent(produtoId)
  );
  if (!r.ok) return null; // banco fora: quem chama responde 503
  return Array.isArray(r.data) && r.data.length > 0;
}

// true quando o erro do Supabase é "coluna editada_em não
// existe" (SQL da edição única ainda não rodado).
function missingEditadaColumn(data) {
  return JSON.stringify(data || "").indexOf("editada_em") !== -1;
}

async function fetchReview(url, key, id) {
  const base = "id,cliente_nome,produto_id,nota,comentario,foto_url,aprovado,edit_token_hash";
  let r = await supabaseFetch(
    url, key,
    "/rest/v1/avaliacoes?select=" + base + ",editada_em&id=eq." +
      encodeURIComponent(id)
  );
  let editadaSuportada = true;
  if (!r.ok && missingEditadaColumn(r.data)) {
    // Sem a coluna: lê como antes; a regra da edição única
    // só vale depois do SQL.
    editadaSuportada = false;
    r = await supabaseFetch(
      url, key,
      "/rest/v1/avaliacoes?select=" + base + "&id=eq." +
        encodeURIComponent(id)
    );
  }
  if (!r.ok) return { erro: true };
  return {
    row: Array.isArray(r.data) && r.data.length ? r.data[0] : null,
    editadaSuportada: editadaSuportada
  };
}

function publicReview(row) {
  const editada = !!(row && row.editada_em);
  return {
    id: row.id,
    cliente_nome: row.cliente_nome,
    produto_id: row.produto_id,
    nota: row.nota,
    comentario: row.comentario,
    foto_url: row.foto_url,
    aprovado: !!row.aprovado,
    editada: editada,
    pode_editar: !editada
  };
}


// ---------- Anti-spam ----------
const MIN_FILL_MS = 3000;
const RATE_MAX_PER_HOUR = 3;
const RATE_MIN_GAP_MS = 60000;

function isBotSubmission(body) {
  if (!body || typeof body !== "object") return true;
  if (body.website != null && String(body.website).trim() !== "") return true;
  const ts = Number(body.form_ts);
  if (!Number.isFinite(ts) || ts <= 0) return true;
  const elapsed = Date.now() - ts;
  return elapsed < MIN_FILL_MS;
}

function fakeSuccess(res) {
  // Robô acha que deu certo; nada é gravado.
  return sendJson(res, 201, {
    id: 0,
    edit_token: crypto.randomBytes(32).toString("base64url")
  });
}

function normalizeText(s) {
  return String(s || "")
    .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .toLowerCase();
}

// Nome comparável pra substituição automática: sem acento,
// sem caixa, espaços das pontas e repetidos fora.
// "  Ana   Carolina " e "ana carolina" são a mesma pessoa aqui.
function normalizeName(s) {
  return normalizeText(s).trim().replace(/\s+/g, " ");
}

// Decide o que o POST faz com as avaliações aprovadas de mesmo
// nome (já filtradas, mais recente primeiro):
//   nenhuma    -> cria avaliação nova
//   substituir -> atualiza a existente (é a única edição dela)
//   ja_editou  -> recusa gentil, sem duplicar
function chooseNameMatch(rows) {
  if (!Array.isArray(rows) || !rows.length) return { tipo: "nenhuma", row: null };
  const row = rows[0];
  if (row.editada_em) return { tipo: "ja_editou", row: row };
  return { tipo: "substituir", row: row };
}

// Avaliações aprovadas com o mesmo nome normalizado, mais
// recente primeiro. Sem a coluna editada_em, devolve
// suportado=false e o POST segue como antes (cria nova).
async function findApprovedByName(url, key, nome) {
  const nomeNorm = normalizeName(nome);
  if (!nomeNorm) return { suportado: true, rows: [] };
  const r = await supabaseFetch(
    url, key,
    "/rest/v1/avaliacoes?select=id,cliente_nome,produto_id,foto_url,editada_em,criado_em" +
      "&aprovado=eq.true&order=criado_em.desc&limit=200"
  );
  if (!r.ok) {
    if (missingEditadaColumn(r.data)) return { suportado: false, rows: [] };
    return { erro: true, rows: [] };
  }
  const rows = (Array.isArray(r.data) ? r.data : []).filter(function (row) {
    return normalizeName(row.cliente_nome) === nomeNorm;
  });
  return { suportado: true, rows: rows };
}

const PROFANITY = [
  "porra", "caralho", "puta", "fodase", "foda-se", "merda",
  "buceta", "piroca", "arrombado", "viado", "cuzao"
];

function hasBlockedContent(fields) {
  const text = normalizeText(
    (fields.cliente_nome || "") + " " + (fields.comentario || "")
  );
  if (!text.trim()) return false;
  // Link / divulgação
  if (/(https?:\/\/|www\.|wa\.me|bit\.ly|t\.me|instagram\.com)/.test(text)) return true;
  if (/\b[a-z0-9-]+\.(com\.br|com|net|org|io|me|link|site|online|store|shop)\b/.test(text)) return true;
  // Telefone / WhatsApp óbvio
  if (/\bwhats(app)?\b/.test(text)) return true;
  if (/(\+?55[\s-]?)?\(?\d{2}\)?[\s-]?9\d{4}[\s-]?\d{4}\b/.test(text)) return true;
  if (/\b\d{4,5}[\s-]\d{4}\b/.test(text)) return true;
  // Palavrões (lista curta)
  for (const word of PROFANITY) {
    if (new RegExp("\\b" + word.replace("-", "\\-") + "\\b").test(text)) return true;
  }
  return false;
}

function clientIp(req) {
  const h = req.headers || {};
  const fwd = h["x-forwarded-for"] || h["X-Forwarded-For"] || "";
  const first = String(fwd).split(",")[0].trim();
  return first || String(h["x-real-ip"] || "").trim() || "desconhecido";
}

function ipHash(req, serviceKey) {
  return crypto.createHmac("sha256", serviceKey)
    .update("thg-avaliacao-ip:v1:" + clientIp(req))
    .digest("hex");
}

async function checkPhoto(fotoUrl) {
  if (!fotoUrl) return true;
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), 8000) : null;
  try {
    const init = { method: "HEAD" };
    if (ctrl) init.signal = ctrl.signal;
    const resp = await fetch(fotoUrl, init);
    if (!resp.ok) return false;
    const type = String(
      (resp.headers && resp.headers.get && resp.headers.get("content-type")) || ""
    ).toLowerCase();
    if (type.indexOf("image/jpeg") !== 0) return false;
    const len = Number(
      (resp.headers && resp.headers.get && resp.headers.get("content-length")) || 0
    );
    if (len && len > 2097152) return false;
    return true;
  } catch (e) {
    return false;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function isRepeatedComment(url, key, comentario) {
  if (!comentario) return false;
  const since = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const r = await supabaseFetch(
    url, key,
    "/rest/v1/avaliacoes?select=id&comentario=eq." +
      encodeURIComponent(comentario) +
      "&criado_em=gte." + encodeURIComponent(since) + "&limit=1"
  );
  if (!r.ok) return false; // banco fora não vira recusa indevida aqui
  return Array.isArray(r.data) && r.data.length > 0;
}

// true = estourou o limite. Se a coluna ip_hash ainda não existe
// (delta SQL não rodado), não bloqueia: o limite liga sozinho
// quando a coluna entrar.
async function rateLimited(url, key, hash) {
  const since = new Date(Date.now() - 3600 * 1000).toISOString();
  const r = await supabaseFetch(
    url, key,
    "/rest/v1/avaliacoes?select=criado_em&ip_hash=eq." +
      encodeURIComponent(hash) +
      "&criado_em=gte." + encodeURIComponent(since) +
      "&order=criado_em.desc&limit=10"
  );
  if (!r.ok || !Array.isArray(r.data)) return false;
  if (r.data.length >= RATE_MAX_PER_HOUR) return true;
  if (r.data.length) {
    const last = Date.parse(r.data[0].criado_em);
    if (Number.isFinite(last) && Date.now() - last < RATE_MIN_GAP_MS) return true;
  }
  return false;
}


// true = pode seguir. Sem secret configurado, pula a checagem.
// Nunca loga secret nem token.
async function turnstileOk(req, body) {
  const secret = cleanEnv(process.env.TURNSTILE_SECRET_KEY);
  if (!secret) return true;
  const token = body && typeof body.turnstile_token === "string"
    ? body.turnstile_token : "";
  if (!token) return false;
  const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(), 8000) : null;
  try {
    const form = new URLSearchParams();
    form.set("secret", secret);
    form.set("response", token);
    form.set("remoteip", clientIp(req));
    const init = {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form.toString()
    };
    if (ctrl) init.signal = ctrl.signal;
    const resp = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify", init
    );
    const data = await resp.json().catch(() => null);
    return !!(resp.ok && data && data.success === true);
  } catch (e) {
    return false;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function handler(req, res) {
  const url = cleanEnv(process.env.SUPABASE_URL).replace(/\/+$/, "");
  const serviceKey = cleanEnv(process.env.SUPABASE_SERVICE_ROLE_KEY);
  if (!url || !serviceKey) {
    console.error("avaliacoes sem SUPABASE_URL/SUPABASE_SERVICE_ROLE_KEY.");
    return sendJson(res, 503, { erro: "servidor_nao_configurado" });
  }

  try {
    if (req.method === "POST") {
      const body = await readBody(req);
      if (isBotSubmission(body)) return fakeSuccess(res);
      if (!(await turnstileOk(req, body))) {
        return sendJson(res, 403, { erro: "verificacao_falhou" });
      }
      const v = validateFields(body, url);
      if (v.erro) return sendJson(res, 400, { erro: v.erro });
      if (hasBlockedContent(v.fields)) {
        return sendJson(res, 400, { erro: "conteudo_nao_permitido" });
      }
      if (!(await checkPhoto(v.fields.foto_url))) {
        return sendJson(res, 400, { erro: "foto_invalida" });
      }
      const hash = ipHash(req, serviceKey);
      if (await rateLimited(url, serviceKey, hash)) {
        return sendJson(res, 429, { erro: "muitas_avaliacoes" });
      }

      if (v.fields.produto_id != null) {
        const exists = await productExists(url, serviceKey, v.fields.produto_id);
        if (exists === null) return sendJson(res, 503, { erro: "banco_indisponivel" });
        if (!exists) return sendJson(res, 400, { erro: "produto_invalido" });
      }

      // Edição única por reenvio (thg-edicao-unica-v1): já
      // existe avaliação aprovada com o mesmo nome? Atualiza
      // ela (conta como a única edição) em vez de duplicar;
      // se ela já foi editada, recusa sem criar outra. Todos
      // os filtros acima já valeram; só o comentário repetido
      // é pulado na substituição legítima (ela pode reenviar
      // o mesmo texto com foto/nota novas).
      const byName = await findApprovedByName(url, serviceKey, v.fields.cliente_nome);
      if (byName.erro) return sendJson(res, 503, { erro: "banco_indisponivel" });
      const match = byName.suportado
        ? chooseNameMatch(byName.rows)
        : { tipo: "nenhuma", row: null };
      if (match.tipo === "ja_editou") {
        return sendJson(res, 409, { erro: "ja_editou" });
      }
      if (match.tipo === "substituir") {
        const editToken = crypto.randomBytes(32).toString("base64url");
        // editada_em=is.null no filtro: se outra edição entrar
        // no meio, esta não passa (a única edição é atômica).
        const r = await supabaseFetch(
          url, serviceKey,
          "/rest/v1/avaliacoes?id=eq." + encodeURIComponent(match.row.id) +
            "&editada_em=is.null",
          {
            method: "PATCH",
            headers: { Prefer: "return=representation" },
            // Reenvio sem foto/peça novas mantém as que já
            // estavam na avaliação (remover foto continua
            // possível pelo link de edição).
            body: JSON.stringify(Object.assign({}, v.fields, {
              produto_id: v.fields.produto_id != null
                ? v.fields.produto_id : (match.row.produto_id || null),
              foto_url: v.fields.foto_url || match.row.foto_url || null,
              aprovado: true,
              edit_token_hash: hashToken(editToken),
              editada_em: new Date().toISOString()
            }))
          }
        );
        if (!r.ok) {
          console.error("avaliacoes POST substituicao: Supabase HTTP", r.status);
          return sendJson(res, 503, { erro: "banco_indisponivel" });
        }
        if (!Array.isArray(r.data) || !r.data.length) {
          return sendJson(res, 409, { erro: "ja_editou" });
        }
        return sendJson(res, 200, {
          id: match.row.id,
          edit_token: editToken,
          editada: true,
          substituida: true
        });
      }
      if (await isRepeatedComment(url, serviceKey, v.fields.comentario)) {
        return sendJson(res, 400, { erro: "conteudo_nao_permitido" });
      }

      const editToken = crypto.randomBytes(32).toString("base64url");
      const insertBody = Object.assign({}, v.fields, {
        aprovado: true,
        edit_token_hash: hashToken(editToken),
        ip_hash: hash
      });
      let r = await supabaseFetch(url, serviceKey, "/rest/v1/avaliacoes", {
        method: "POST",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify(insertBody)
      });
      if (!r.ok && JSON.stringify(r.data || "").indexOf("ip_hash") !== -1) {
        // Coluna ip_hash ainda não criada: grava sem ela (o rate
        // limit passa a valer quando o delta SQL for rodado).
        delete insertBody.ip_hash;
        r = await supabaseFetch(url, serviceKey, "/rest/v1/avaliacoes", {
          method: "POST",
          headers: { Prefer: "return=representation" },
          body: JSON.stringify(insertBody)
        });
      }
      if (!r.ok || !Array.isArray(r.data) || !r.data.length) {
        console.error("avaliacoes POST: Supabase HTTP", r.status);
        return sendJson(res, 503, { erro: "banco_indisponivel" });
      }
      return sendJson(res, 201, {
        id: r.data[0].id, edit_token: editToken, editada: false
      });
    }

    if (req.method === "GET") {
      let id = "";
      let token = "";
      try {
        const parsed = new URL(req.url || "", "https://thgactivewear.com.br");
        id = parsed.searchParams.get("id") || "";
        token = parsed.searchParams.get("token") || "";
      } catch (e) { /* cai no 404 genérico */ }
      if (req.query && typeof req.query === "object") {
        if (!id && req.query.id != null) id = String(req.query.id);
        if (!token && req.query.token != null) token = String(req.query.token);
      }
      if (!/^\d{1,12}$/.test(id) || Number(id) < 1) {
        return sendJson(res, 404, { erro: "nao_encontrada" });
      }
      const found = await fetchReview(url, serviceKey, id);
      if (found.erro) return sendJson(res, 503, { erro: "banco_indisponivel" });
      if (!found.row || !tokenMatches(token, found.row.edit_token_hash)) {
        return sendJson(res, 404, { erro: "nao_encontrada" });
      }
      return sendJson(res, 200, publicReview(found.row));
    }

    if (req.method === "PATCH") {
      const body = await readBody(req);
      if (!body || typeof body !== "object") {
        return sendJson(res, 400, { erro: "dados_invalidos" });
      }
      const id = Number(body.id);
      if (!Number.isInteger(id) || id < 1) {
        return sendJson(res, 404, { erro: "nao_encontrada" });
      }
      if (body.website != null && String(body.website).trim() !== "") {
        return sendJson(res, 200, { id: id, aprovado: true });
      }
      if (!(await turnstileOk(req, body))) {
        return sendJson(res, 403, { erro: "verificacao_falhou" });
      }
      const v = validateFields(body, url);
      if (v.erro) return sendJson(res, 400, { erro: v.erro });
      if (hasBlockedContent(v.fields)) {
        return sendJson(res, 400, { erro: "conteudo_nao_permitido" });
      }
      if (!(await checkPhoto(v.fields.foto_url))) {
        return sendJson(res, 400, { erro: "foto_invalida" });
      }

      const found = await fetchReview(url, serviceKey, id);
      if (found.erro) return sendJson(res, 503, { erro: "banco_indisponivel" });
      if (!found.row || !tokenMatches(body.token, found.row.edit_token_hash)) {
        return sendJson(res, 404, { erro: "nao_encontrada" });
      }
      // Edição única (thg-edicao-unica-v1): já editou, não
      // edita de novo — nem com o link certo.
      if (found.editadaSuportada && found.row.editada_em) {
        return sendJson(res, 409, { erro: "ja_editou" });
      }

      if (v.fields.produto_id != null) {
        const exists = await productExists(url, serviceKey, v.fields.produto_id);
        if (exists === null) return sendJson(res, 503, { erro: "banco_indisponivel" });
        if (!exists) return sendJson(res, 400, { erro: "produto_invalido" });
      }

      // Edição automática: continua aprovada (sem moderação
      // prévia) e marca editada_em — é a única edição. O
      // filtro editada_em=is.null torna a trava atômica.
      const patchBody = Object.assign({}, v.fields, { aprovado: true });
      let patchPath = "/rest/v1/avaliacoes?id=eq." + encodeURIComponent(id);
      if (found.editadaSuportada) {
        patchBody.editada_em = new Date().toISOString();
        patchPath += "&editada_em=is.null";
      }
      const r = await supabaseFetch(url, serviceKey, patchPath, {
        method: "PATCH",
        headers: { Prefer: "return=representation" },
        body: JSON.stringify(patchBody)
      });
      if (!r.ok) {
        console.error("avaliacoes PATCH: Supabase HTTP", r.status);
        return sendJson(res, 503, { erro: "banco_indisponivel" });
      }
      if (!Array.isArray(r.data) || !r.data.length) {
        // Com a coluna, vazio = outra edição ganhou a corrida.
        if (found.editadaSuportada) {
          return sendJson(res, 409, { erro: "ja_editou" });
        }
        console.error("avaliacoes PATCH: Supabase HTTP", r.status);
        return sendJson(res, 503, { erro: "banco_indisponivel" });
      }
      return sendJson(res, 200, {
        id: id, aprovado: true, editada: !!found.editadaSuportada
      });
    }

    return sendJson(res, 405, { erro: "metodo_nao_permitido" });
  } catch (e) {
    console.error("avaliacoes: falha inesperada:", e.message);
    return sendJson(res, 503, { erro: "banco_indisponivel" });
  }
}

module.exports = handler;
module.exports._test = {
  validateFields, hashToken, tokenMatches, isBotSubmission,
  hasBlockedContent, turnstileOk, normalizeName, chooseNameMatch
};
