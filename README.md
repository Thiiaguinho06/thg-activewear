<div align="center">

<img width="100%" src="./banner.svg" alt="THG Activewear — e-commerce em produção, www.thgactivewear.com.br" />

</div>

# ⚡ THG Activewear — E-commerce em produção

Loja virtual real, no ar e vendendo, da **THG Activewear**, marca de moda fitness feminina de Brasília/DF. Projeto full stack desenvolvido e mantido por mim, do front-end ao banco de dados e aos pagamentos.

🔗 **Site ao vivo:** https://www.thgactivewear.com.br  
📸 **Instagram:** [@thg_activewear](https://instagram.com/thg_activewear)

---

## 🎯 O problema

A loja vendia só pelo Instagram e por um catálogo em PDF: sem carrinho, sem preço atualizado, sem controle de estoque visível para a cliente e com muito atendimento manual para fechar cada pedido.

## 💡 A solução

Um e-commerce responsivo, pensado primeiro para o celular, onde a cliente monta o pedido sozinha, paga online e acompanha a compra — e a loja gerencia produtos, estoque e pedidos em um painel próprio.

---

## ✨ Funcionalidades

- **Catálogo por modelo e cor** — um card por modelo, com seletor de cor que troca foto, estoque e disponibilidade
- **Cor esgotada** aparece riscada: pode ser vista, mas não pode ser comprada
- **Sacola de compras** com quantidades limitadas ao estoque de cada cor
- **Checkout online com Mercado Pago** (Pix e cartão), além do fechamento assistido pelo WhatsApp
- **Área da cliente** com conta e acompanhamento de pedidos
- **Painel administrativo** para gerenciar produtos, estoque e pedidos
- **Preço aberto** em toda peça: valor cheio, valor no Pix e faixa de tamanho que veste
- **Fotos reais** das peças vestidas, com frente/costas no mesmo card
- **Seção de embalagem** mostrando como o pedido chega na casa da cliente
- Identidade visual a partir da logo da marca (rosa blush `#E3BCBF` + preto), logo centralizada e navegação por categorias

---

## 🧠 Decisões interessantes do projeto

- **Foto pintada digitalmente:** algumas cores não tinham foto vestida. Em vez de usar foto de fornecedor com cor errada, a foto real de outra cor foi recolorida digitalmente no tom exato da peça (amostrado de foto da peça real), com aviso discreto de "cor ilustrativa" no card.
- **Do WhatsApp ao checkout próprio:** a loja começou fechando pedidos pelo WhatsApp — que para entrega local no mesmo dia converte muito e já vira relacionamento — e evoluiu para checkout online com Mercado Pago, mantendo o atendimento humano como opção.
- **Última peça como gatilho:** estoque de 1 unidade vira selo de urgência no card, sem inventar escassez falsa.

---

## 🛠️ Tecnologias

<div align="center">

![HTML5](https://img.shields.io/badge/HTML5-0d1026?style=for-the-badge&logo=html5&logoColor=00F5FF)
![CSS3](https://img.shields.io/badge/CSS3-0d1026?style=for-the-badge&logo=css3&logoColor=B388FF)
![JavaScript](https://img.shields.io/badge/JavaScript-0d1026?style=for-the-badge&logo=javascript&logoColor=00F5FF)
![Node.js](https://img.shields.io/badge/Node.js-0d1026?style=for-the-badge&logo=nodedotjs&logoColor=00F5FF)
![Supabase](https://img.shields.io/badge/Supabase-0d1026?style=for-the-badge&logo=supabase&logoColor=B388FF)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-0d1026?style=for-the-badge&logo=postgresql&logoColor=00F5FF)
![Mercado Pago](https://img.shields.io/badge/Mercado%20Pago-0d1026?style=for-the-badge&logo=mercadopago&logoColor=FF2EA6)
![Vercel](https://img.shields.io/badge/Vercel-0d1026?style=for-the-badge&logo=vercel&logoColor=FFFFFF)

</div>

- **Front-end:** HTML, CSS e JavaScript (sem framework), layout responsivo mobile-first
- **Back-end:** Node.js em funções serverless (pasta `api/`)
- **Banco de dados:** Supabase (PostgreSQL)
- **Pagamentos:** Mercado Pago
- **Hospedagem:** Vercel, com domínio próprio

---

## 📸 Screenshots

| Lançamento nos Stories | Embalagem | Peça recolorida digitalmente |
|---|---|---|
| ![Story de lançamento](screenshots/story-lancamento.png) | ![Embalagem](screenshots/embalagem.jpg) | ![Macaquinho Ana lilás](screenshots/macaquinho-ana-lilas.jpg) |

---

Projeto real da minha loja, construído com assistência de IA e refinado iterativamente a partir do uso real das clientes.

