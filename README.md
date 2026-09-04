# PrivacyBrain 🛡️🧠

Bem-vindo ao repositório do **PrivacyBrain**, um protótipo acadêmico (Trabalho de Conclusão de Curso) projetado para explorar a integração de Inteligências Artificiais com foco estrito em **Privacidade e Proteção de Dados (Privacy by Design e LGPD)**.

O PrivacyBrain atua como um **Proxy Ativo de Privacidade**, posicionando-se entre o usuário e as Inteligências Artificiais de nuvem (ex: ChatGPT). Ele intercepta, alerta e anonimiza dados sensíveis e críticos antes que eles saiam do controle do usuário, garantindo 100% de compliance com o Art. 18 da LGPD.

---

## 🌟 Principais Funcionalidades

1. **Escudo de Privacidade (Privacy Shield)**
   - Varredura em tempo real do texto digitado no chat buscando padrões de vulnerabilidade (CPFs, Cartões de Crédito, E-mails, Telefones).
   - Bloqueio automático determinístico caso informações críticas tentem ser enviadas para a Nuvem sem tratamento.

2. **Anonimizador de Arquivos (Docs Proxy)**
   - O usuário pode fazer upload de documentos (`.txt`, `.csv`, `.docx`, `.xlsx`).
   - Todo o processamento é feito **100% localmente no navegador (client-side)** usando bibliotecas como Mammoth.js e SheetJS. O arquivo não é enviado para nenhum servidor.
   - O sistema detecta dados de risco e oferece um pop-up de sanitização automática. 
   - Ao aceitar, o PrivacyBrain **mascara** irreversivelmente os dados e envia apenas o texto higienizado para a Inteligência Artificial na nuvem.

3. **Arquitetura Híbrida (IA Local + IA Externa)**
   - **IA Local (Ollama - Opcional):** Pode ser conectada na porta `11434` para rodar modelos locais sem depender de internet, servindo como motor de varredura ou consultor de privacidade.
   - **Backend Seguro (Proxy):** As chaves de API da OpenAI não ficam expostas no Frontend. Todas as requisições passam pelo backend Node.js.

---

## ⚙️ Como Executar o Projeto Localmente

### 1. Pré-requisitos
- [Node.js](https://nodejs.org/en/) instalado na máquina.
- Extensão *Live Server* instalada no VSCode (para rodar a interface).
- *(Opcional)* [Ollama](https://ollama.com/) instalado com o modelo `llama3.2` ou `phi3` para uso da IA estritamente local.

### 2. Configurando o Backend (Segurança)
Clone o repositório, instale as dependências e rode o servidor proxy:
```bash
git clone https://github.com/NathanD3V1/TCC_PRIVACYBRAIN.git
cd TCC_PRIVACYBRAIN
npm install
node server.js
```
*O backend vai ficar rodando em `http://localhost:3000`.*

### 3. Configurando a Chave da OpenAI
- Abra a interface do PrivacyBrain acessando o `index.html` via Live Server.
- Clique no ícone de engrenagem ⚙️.
- Insira sua chave da OpenAI. Ela será salva automaticamente de forma segura no arquivo `.env` do backend.

### 4. Usando a Interface
- Abra o `index.html` com a extensão **Live Server** (Porta `5500`).
- Use a aba **Analisar** para fazer upload de arquivos Word, Excel ou textos e testar o Escudo de Privacidade!

---

## 📚 Contexto Acadêmico
Este projeto foi desenvolvido como prova de conceito para um **Trabalho de Conclusão de Curso (TCC)** focado no desafio de alinhar IA Generativa com a Lei Geral de Proteção de Dados (LGPD). 

A premissa fundamental provada pelo código é que a adoção de IA por empresas e usuários não precisa significar a renúncia da privacidade se utilizarmos camadas intermediárias (Proxies) guiadas pelos princípios de Privacy by Design.






ideias : Diferencial 1: IA Educacional

Em vez de apenas dizer:

"CPF detectado"

Seu sistema pode explicar:

"Um CPF pode ser utilizado para validação de identidade em cadastros. Recomenda-se anonimizar os três primeiros e os dois últimos dígitos antes de enviar para ferramentas de IA."

Ou:

"Foi detectada uma chave de API AWS. Caso seja exposta, um invasor poderá consumir recursos pagos, gerar custos financeiros e acessar serviços vinculados."

Isso transforma o projeto de um simples DLP para um Assistente Educacional de Segurança para IA.

Diferencial 2: Classificação de Impacto

Você pode criar uma matriz de risco:

Dado	RiscoNome	Baixo
Email	Médio
CPF	Alto
Token JWT	Crítico
Chave AWS	Crítico

Depois a IA explica o motivo da classificação.

Isso raramente aparece em projetos open source.

Diferencial 3: LGPD Automatizada

Quando detectar um dado:

Identificar qual categoria da LGPD ele pertence.
Explicar possíveis impactos.
Informar necessidade de anonimização.

Exemplo:

Categoria: Dado pessoal.
 Base legal necessária para tratamento.
 Recomenda-se anonimização antes do compartilhamento.

Isso aproxima o projeto de compliance.

Diferencial 4: Dashboard Executivo

A maioria dos projetos é técnica.

Você pode criar um dashboard com:

% de prompts com risco.
Dados mais vazados.
Departamentos com maior incidência.
Histórico mensal.
Score de maturidade em IA.

Isso costuma impressionar bancas.

Diferencial 5: Explicação Baseada em Cenários Reais

Exemplo:

Usuário envia:

Plain Text
1
CPF: 123.456.789-00
Mostrar mais linhas

Seu sistema responde:

Plain Text
1
Risco identificado: Alto
2
 
3
Possíveis usos indevidos:
4
- Fraude cadastral
5
- Engenharia social
6
- Criação de contas falsas
7
- Enriquecimento de bases de dados vazadas
8
 
9
Recomendação:
10
Utilizar CPF mascarado:
11
123.***.***-00
Mostrar mais linhas

O diferencial não é encontrar o CPF.

O diferencial é explicar o contexto de risco.

Diferencial 6: Score de Consciência do Usuário

Algo que eu não vejo com frequência:

Plain Text
1
Usuário: João
2
 
3
Últimos 30 dias:
4
- 12 prompts enviados
5
- 4 continham dados pessoais
6
- 1 continha credencial
7
 
8
Score de segurança: 72/100
Mostrar mais linhas

Assim você mede o comportamento do usuário.

Se eu fosse seu orientador...

Eu venderia o TCC assim:

"Sistema Inteligente de Prevenção e Conscientização sobre Vazamento de Dados em Plataformas de Inteligência Artificial Generativa."

Não foque em:

"Interceptar prompts"

porque isso já existe.

Foque em:

"Explicar riscos, educar usuários e apoiar conformidade com LGPD por meio de IA local."

Esse já é um diferencial muito mais forte para uma banca acadêmica.
