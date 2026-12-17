// Configuração do banco de dados (Supabase) da THG Activewear.
//
// Para ligar o site ao banco:
// 1. Abra o Supabase > Settings > API.
// 2. Copie a "Publishable key" (a chave pública, começa com sb_publishable_).
// 3. Cole a chave no lugar de COLAR_AQUI_A_CHAVE_PUBLICA, mantendo as aspas.
// 4. Salve (Commit changes). A Vercel publica sozinha.
//
// NUNCA cole aqui a "Secret key" — ela é a chave-mestra do banco.
// Enquanto a chave for o texto COLAR_AQUI_A_CHAVE_PUBLICA, o site
// funciona com os dados embutidos, sem chamar o banco.
window.THG_CONFIG = {
  SUPABASE_URL: "https://ctzvzzbfvkszdgtiatiz.supabase.co",
  SUPABASE_ANON_KEY: "sb_publishable_0u0hwVK8cIjIp2WHosBAUA_wkxt3LB3"
};
