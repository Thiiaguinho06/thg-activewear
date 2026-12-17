# THG Activewear — Loja virtual

Loja virtual real, no ar, da **THG Activewear**, marca de moda fitness feminina de Brasília/DF.

🔗 **Site:** https://thgactivewear.com.br
📸 **Instagram:** [@thg_activewear](https://instagram.com/thg_activewear)

## O problema

A loja vendia só pelo Instagram e por um catálogo em PDF: sem carrinho, sem preço atualizado, sem controle de cor esgotada e com a cliente precisando perguntar tudo no WhatsApp antes de comprar.

## A solução

Um site-catálogo responsivo, pensado primeiro para o celular, onde a cliente monta o pedido sozinha e fecha pelo WhatsApp:

- **14 modelos agrupados por cor** — um card por modelo, com seletor de cor que troca foto, estoque e botões
- **Cor esgotada** aparece riscada, pode ser vista, mas não pode ser comprada
- **Sacola de compras** com quantidades limitadas ao estoque de cada cor, desconto de 5% no Pix, taxa de entrega fixa e total calculado
- **Fechamento pelo WhatsApp** com o pedido completo já preenchido (peças, cores, forma de pagamento e total)
- **Preço aberto** em toda peça: valor cheio, valor no Pix e faixa de tamanho que veste
- **Fotos reais** das peças vestidas, com frente/costas no mesmo card
- **Seção de embalagem** mostrando como o pedido chega na casa da cliente
- Identidade visual a partir da logo da marca (rosa blush `#E3BCBF` + preto), logo centralizada e navegação por categorias

## Decisões interessantes do projeto

- **Foto pintada digitalmente:** algumas cores não tinham foto vestida. Em vez de usar foto de fornecedor com cor errada, a foto real de outra cor foi recolorida digitalmente no tom exato da peça (amostrado de foto da peça real), com aviso discreto de "cor ilustrativa" no card.
- **WhatsApp como checkout:** para uma loja local que entrega no mesmo dia, fechar no WhatsApp converte mais que um checkout frio — e a conversa já vira relacionamento. Pagamento online (Mercado Pago) é a próxima etapa.
- **Última peça como gatilho:** estoque de 1 unidade vira selo de urgência no card, sem inventar escassez falsa.

## Tecnologias

- HTML, CSS e JavaScript (página única, sem framework)
- Layout responsivo mobile-first
- Domínio próprio com redirecionamento para a hospedagem

## Próximos passos

- [ ] Banco de dados com painel de estoque e pedidos
- [ ] Checkout com Pix/cartão direto no site (Mercado Pago)
- [ ] Baixa automática de estoque após pagamento aprovado

## Screenshots

| Lançamento nos Stories | Embalagem | Peça recolorida digitalmente |
|---|---|---|
| ![Story de lançamento](screenshots/story-lancamento.png) | ![Embalagem](screenshots/embalagem.jpg) | ![Macaquinho Ana lilás](screenshots/macaquinho-ana-lilas.jpg) |

---

Projeto real da minha loja, construído com assistência de IA e refinado iterativamente a partir do uso real: cada foto, preço, cor esgotada e ajuste de contraste veio de feedback de venda de verdade.
