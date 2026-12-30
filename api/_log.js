// THG Activewear — log estruturado das funções serverless.
//
// Cada evento vira UMA linha JSON no log da Vercel, fácil de buscar
// e filtrar por "evento", "pedido_id" ou "pagamento_id":
//   {"ts":"2026-12-29T22:50:00.000Z","nivel":"info",
//    "evento":"pagamento_confirmado","pedido_id":123,
//    "pagamento_id":"456","status":"approved","valor":170}
//
// Regras:
// - NUNCA logar segredo, token, chave, senha ou dado pessoal da
//   cliente (nome, telefone, endereço, CPF). Só ids, status,
//   valores e mensagens de erro técnicas.
// - Arquivo com "_" na frente: a Vercel trata como módulo interno,
//   não como rota pública.

function registrar(nivel, evento, campos) {
  const linha = Object.assign(
    { ts: new Date().toISOString(), nivel: nivel, evento: evento },
    campos || {}
  );
  const texto = JSON.stringify(linha);
  if (nivel === "erro") console.error(texto);
  else if (nivel === "aviso") console.warn(texto);
  else console.log(texto);
}

module.exports = {
  info: (evento, campos) => registrar("info", evento, campos),
  aviso: (evento, campos) => registrar("aviso", evento, campos),
  erro: (evento, campos) => registrar("erro", evento, campos),
};
