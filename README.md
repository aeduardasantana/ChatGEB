# ChatGEB — Atendimento do Grupo Eduarda Bispo

Aplicação de atendimento multicanal do GEB, independente do AgenZap.

**Produção planejada:** https://chatgeb.compassrosesystems.com.br/
**Repositório:** https://github.com/aeduardasantana/ChatGEB
**Hospedagem Locaweb:** `public_html/chatgeb/` (pasta indicada no painel).

## Regras de separação

- O **AgenZap** continua no endereço e diretório existentes; este repositório **não publica** no local dele.
- O ChatGEB publica somente os arquivos próprios na pasta `public_html/chatgeb/`.
- Histórico, contas e notificações do ChatGEB permanecem em um diretório privado da conta, fora de `public_html`. A transição pressupõe a *mesma conta física de hospedagem* e usa o diretório `.chatgeb-private` existente; não recria banco voluntariamente.
- Sessões HTTP e permissões de notificação são vinculadas ao domínio. Após a mudança de domínio, visitantes anônimos podem precisar abrir uma nova sessão, e notificações devem ser autorizadas novamente; mensagens antigas permanecem registradas para a administração.
- Google Sign-In exige cadastrar `https://chatgeb.compassrosesystems.com.br` entre as **Origens JavaScript autorizadas** do cliente OAuth já existente. Não adicionar segredo do cliente nem criar novo Client ID.
- A publicação usa *GitHub Actions* e os secrets **HOST**, **USER** e **PASS** já cadastrados neste repositório. Não inserir valores FTP em código.
- Após a implantação, homologar HTTPS, acesso Google, envio e resposta por área, Caixa de atendimento, pedido/aceite Google Meet, notificações e instalação PWA antes de substituir links de clientes.
- A versão do ChatGEB na pasta antiga `/agenzap/chatgeb/` fica preservada como transição; não apague dados ou arquivos antigos até homologação.

## Estrutura

`index.html` — interface pública e administrativa por canal
`equipe/index.html` — autenticação da administração
`api.php`, `chat-functions.php`, `meet.php`, `push.php` — backend PHP/SQLite
`manifest.webmanifest`, `sw.js`, `icon-geb.svg` — instalação e notificações

Os módulos do Google Apps Script são um laboratório separado, **não** fazem parte do deploy deste repositório.

## Registro da primeira implantação independente

- Commit do código migrado: `a220b0a18153c6e7c5cf231b0599a9b34b40680b`.
- [GitHub Actions — publicação FTP concluída](https://github.com/aeduardasantana/ChatGEB/actions/runs/50901808958).
- O código publicado é servido diretamente da raiz do novo subdomínio, não de `/chatgeb/`:
  - `https://chatgeb.compassrosesystems.com.br/`
  - `https://chatgeb.compassrosesystems.com.br/equipe/`
  - `https://chatgeb.compassrosesystems.com.br/?canal=educacao`, `?canal=saude` etc.
- Os caminhos de cookies foram alterados de `/chatgeb/` para `/`.
- O caminho físico do banco privado foi alterado de `dirname(__DIR__,3)` para `dirname(__DIR__,2)`. Se o novo diretório indicado no painel Locaweb for `public_html/chatgeb/` da mesma conta, ambos apontam para `.chatgeb-private/` **fora de public_html**, preservando os dados. Confirmar antes de encerrar a versão legada.
- O service worker deixou de procurar a rota `/chatgeb/` e agora reconhece seu próprio escopo.
- **Ainda não homologado via navegador:** resolução do DNS e HTTPS do subdomínio, PHP/SQLite em produção, login Google, acesso aos históricos de visitantes anônimos e notificações.
- **Ação administrativa necessária:** concluir a associação do subdomínio na Locaweb e incluir `https://chatgeb.compassrosesystems.com.br` nas origens JavaScript autorizadas do Client ID já cadastrado no Google Cloud.
- Não alterar o AgenZap nem retirar a cópia antiga antes dessas verificações.


## Google Meet automático

Na caixa da equipe, abra **Conexão Google Meet**. A geração usa a conta Google do administrador autorizado, com consentimento OAuth específico para criar espaços de reunião.

1. No projeto Google Cloud do cliente OAuth Web usado no login, habilite a Google Meet API.
2. Adicione `https://chatgeb.compassrosesystems.com.br/api.php` aos URIs de redirecionamento autorizados do mesmo cliente.
3. Na seção Conexão Google Meet, informe o segredo desse cliente e salve. O segredo e os tokens são criptografados no SQLite privado da hospedagem.
4. Clique em Autorizar Google Meet e selecione a mesma conta Google usada no ChatGEB.
5. Na conversa, aceite a solicitação ou gere o convite. O link exclusivo é enviado ao histórico.

Configure a tela de consentimento OAuth para os usuários autorizados. Aplicativos externos em modo de teste podem ter tokens de atualização de curta duração. Nunca publique o segredo no GitHub.
