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
