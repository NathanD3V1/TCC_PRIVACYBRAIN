/* ========================================
   PrivacyBrain — Application Logic
   ======================================== */

// ==========================================
// DATA DETECTION PATTERNS
// ==========================================
const DATA_PATTERNS = {
    cpf: {
        regex: /\b(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})\b/g,
        category: 'Documento Pessoal',
        label: 'CPF',
        level: 3,
        color: 'red',
        lgpdArticle: 'Art. 5º, I — Dado pessoal de alto risco',
        description: 'O CPF é um identificador único e pessoal. Sua exposição pode levar a fraudes, abertura de contas falsas e roubo de identidade.',
        risk: 'Permite identificação única do titular. Combinado com outros dados, possibilita fraude completa de identidade.',
        rights: 'Art. 18 — Direito à eliminação dos dados. Art. 7º — O tratamento não exige apenas consentimento; pode basear-se em execução de contrato, etc.'
    },
    creditCard: {
        regex: /\b(?:4[0-9]{3}|5[1-5][0-9]{2}|3[47][0-9]{1}|6(?:011|5[0-9]{2}))[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{3,4}\b/g,
        category: 'Dado Financeiro',
        label: 'Cartão de Crédito',
        level: 3,
        color: 'red',
        lgpdArticle: 'Art. 5º, I — Dado pessoal de alto risco / Art. 46 — Segurança',
        description: 'Dados de cartão de crédito possuem alta criticidade. Sua exposição pode resultar em prejuízo financeiro direto.',
        risk: 'Risco imediato de fraude financeira. Nunca compartilhe dados de cartão fora de ambientes seguros e certificados.',
        rights: 'Art. 7º — Requer base legal estrita (ex: proteção do crédito). Art. 48 — O controlador deve comunicar incidentes de segurança.'
    },
    email: {
        regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
        category: 'Contato Digital',
        label: 'E-mail',
        level: 1,
        color: 'green',
        lgpdArticle: 'Art. 5º, I — Dado pessoal (informação relacionada a pessoa identificável)',
        description: 'O e-mail é um dado pessoal protegido pela LGPD. Isoladamente apresenta baixo risco, mas pode ser usado para phishing.',
        risk: 'Baixo risco isolado. Pode ser usado para envio de spam e tentativas de phishing.',
        rights: 'Art. 18, IV — Direito de solicitar anonimização ou eliminação.'
    },
    phone: {
        regex: /(?:\+55\s?)?(?:\(?\d{2}\)?\s?)(?:9?\d{4}[-.\s]?\d{4})\b/g,
        category: 'Contato Pessoal',
        label: 'Telefone',
        level: 2,
        color: 'yellow',
        lgpdArticle: 'Art. 5º, I — Dado pessoal',
        description: 'O número de telefone permite contato direto e, combinado com nome, pode facilitar engenharia social.',
        risk: 'Risco médio. Combinado com nome e e-mail, permite perfilamento e contato indesejado.',
        rights: 'Art. 7º — O tratamento deve ter base legal. Art. 18 — Direito de eliminação de dados desnecessários.'
    },
    cep: {
        regex: /\b\d{5}[-]?\d{3}\b/g,
        category: 'Localização',
        label: 'CEP',
        level: 2,
        color: 'yellow',
        lgpdArticle: 'Art. 5º, I — Dado pessoal (localização)',
        description: 'O CEP identifica a região geográfica do titular. Combinado com outros dados, pode revelar o endereço exato.',
        risk: 'Risco médio. Associado a nome e número, permite localização precisa.',
        rights: 'Art. 6º, III — Princípio da necessidade: questione se é realmente necessário informar.'
    },
    rg: {
        regex: /\b\d{1,2}[.\s]?\d{3}[.\s]?\d{3}[-.\s]?[\dXx]\b/g,
        category: 'Documento Pessoal',
        label: 'RG',
        level: 3,
        color: 'red',
        lgpdArticle: 'Art. 5º, I — Dado pessoal de alto risco',
        description: 'O RG é um documento de identificação civil que, assim como o CPF, permite identificação direta do titular.',
        risk: 'Risco alto. Pode ser usado para falsificação de documentos e fraude de identidade.',
        rights: 'Art. 7º — Necessidade de base legal. Art. 18 — Direito à retificação e eliminação de dados.'
    },
    bankAccount: {
        regex: /(?:ag[eê]ncia|conta|banco)[^\d\n]{0,20}?\b(\d{4,}[\d.\-\/]*)\b/gi,
        category: 'Dado Financeiro',
        label: 'Dados Bancários',
        level: 3,
        color: 'red',
        lgpdArticle: 'Art. 5º, I — Dado pessoal de alto risco / Art. 46 — Segurança',
        description: 'Dados bancários possuem alta criticidade por permitir acesso a informações financeiras e possibilitar fraudes.',
        risk: 'Risco crítico. Exposição pode resultar em prejuízo financeiro direto.',
        rights: 'Art. 7º — Base legal exigida. Art. 48 — Incidentes devem ser comunicados. Art. 42 — Controlador responde por danos.'
    },
    address: {
        regex: /(?:rua|avenida|av\.|alameda|travessa|rodovia|estrada|praça)\s+[A-Za-zÀ-ÿ\s]+,?\s*(?:n[ºo°.]?\s*)?\d+/gi,
        category: 'Localização',
        label: 'Endereço',
        level: 2,
        color: 'yellow',
        lgpdArticle: 'Art. 5º, I — Dado pessoal (localização)',
        description: 'O endereço residencial é um dado pessoal que permite a localização física do titular.',
        risk: 'Risco médio-alto. Combinado com nome, permite localização física exata do titular.',
        rights: 'Art. 6º, III — Avalie a necessidade real de fornecer seu endereço completo.'
    },
    birthDate: {
        regex: /(?:nascimento|nascido|aniversário|data de nasc)[.:;\s]*\d{1,2}[\/\-\.]\d{1,2}[\/\-\.]\d{2,4}/gi,
        category: 'Dado Pessoal',
        label: 'Data de Nascimento',
        level: 2,
        color: 'yellow',
        lgpdArticle: 'Art. 5º, I — Dado pessoal',
        description: 'A data de nascimento é frequentemente usada como verificação de identidade e pode facilitar acesso indevido a contas.',
        risk: 'Risco médio. Usado em verificações de segurança e pode facilitar engenharia social.',
        rights: 'Art. 18, IV — Direito à anonimização quando desnecessário.'
    },
    healthData: {
        regex: /(?:diagnóstico|diagnósticado|doença|saúde|médico|medicamento|tratamento|exame|cirurgia|alergia|tipo sanguíneo|diabetes|hipertens[ãa]o|câncer|depressão|ansiedade|HIV|COVID)\s*[:;\s]*[A-Za-zÀ-ÿ0-9\s,]+/gi,
        category: 'Dado de Saúde',
        label: 'Informação de Saúde',
        level: 3,
        color: 'red',
        lgpdArticle: 'Art. 5º, II — Dado pessoal sensível (saúde)',
        description: 'Dados de saúde são classificados como dados sensíveis pela LGPD e possuem proteção especial.',
        risk: 'Risco crítico. Dados de saúde podem gerar discriminação em seguros, empregos e relações sociais.',
        rights: 'Art. 11 — Consentimento específico e destacado obrigatório. Art. 13 — Estudos em saúde: anonimização sempre que possível.'
    },
    name: {
        regex: /(?:(?:meu )?nome\s*(?:é|:)\s*|(?:chamo|chamam)[- ]?(?:me|se)?\s*)((?:[A-ZÀ-Ÿ][a-zà-ÿ]+\s*)+|[a-zA-ZÀ-ÿ]+)/g,
        category: 'Identificação',
        label: 'Nome',
        level: 1,
        color: 'green',
        lgpdArticle: 'Art. 5º, I — Dado pessoal',
        description: 'O nome é o dado pessoal mais básico. Isoladamente apresenta baixo risco, mas é a base para cruzamento com outros dados.',
        risk: 'Baixo risco isolado. Base para perfilamento quando combinado com outros dados.',
        rights: 'Art. 18, III — Direito de correção de dados incompletos, inexatos ou desatualizados.'
    },
    biometric: {
        regex: /(?:digital|impressão digital|reconhecimento facial|biometria|íris|retina|facial)\b/gi,
        category: 'Dado Biométrico',
        label: 'Dado Biométrico',
        level: 3,
        color: 'red',
        lgpdArticle: 'Art. 5º, II — Dado pessoal sensível (biométrico)',
        description: 'Dados biométricos são irrevogáveis — não podem ser alterados como uma senha. Sua exposição é permanente.',
        risk: 'Risco máximo. Dados biométricos são imutáveis e, uma vez comprometidos, não podem ser "trocados".',
        rights: 'Art. 11 — Consentimento específico obrigatório. Caso Clearview AI: coleta sem consentimento resultou em multas de milhões de euros.'
    },
    religion: {
        regex: /(?:religião|religioso|católico|evangélico|espírita|umbanda|candomblé|muçulmano|judeu|budista|ateu|agnóstico)\b/gi,
        category: 'Dado Sensível',
        label: 'Convicção Religiosa',
        level: 3,
        color: 'red',
        lgpdArticle: 'Art. 5º, II — Dado pessoal sensível (convicção religiosa)',
        description: 'Informações sobre religião são dados sensíveis protegidos pela LGPD contra tratamento discriminatório.',
        risk: 'Risco alto. Pode gerar discriminação religiosa em processos seletivos e relações sociais.',
        rights: 'Art. 6º, IX — Princípio da não discriminação. Art. 11 — Consentimento específico obrigatório.'
    },
    politicalOpinion: {
        regex: /(?:partido|filiação partidária|voto|votei|eleição|político|militância|esquerda|direita|PT|PL|PSDB|MDB)\b/gi,
        category: 'Dado Sensível',
        label: 'Opinião Política',
        level: 3,
        color: 'red',
        lgpdArticle: 'Art. 5º, II — Dado pessoal sensível (opinião política)',
        description: 'Dados sobre posicionamento político são sensíveis e podem ser usados para manipulação e discriminação.',
        risk: 'Risco alto. Pode ser usado para manipulação política (microsegmentação) e discriminação.',
        rights: 'Art. 11 — Tratamento proibido sem consentimento específico. Art. 6º, IX — Não discriminação.'
    }
};

// Node relationships - which types are related
const RELATIONSHIPS = [
    ['cpf', 'name'], ['rg', 'name'], ['name', 'email'], ['name', 'phone'],
    ['name', 'address'], ['address', 'cep'], ['name', 'birthDate'],
    ['creditCard', 'name'], ['bankAccount', 'name'], ['bankAccount', 'creditCard'],
    ['cpf', 'rg'], ['name', 'healthData'], ['name', 'biometric'],
    ['name', 'religion'], ['name', 'politicalOpinion'], ['phone', 'email'],
    ['address', 'phone'], ['cpf', 'bankAccount'], ['cpf', 'creditCard'],
    ['birthDate', 'cpf'], ['email', 'creditCard']
];

// Scenario data
const SCENARIOS = {
    ecommerce: `Cadastro em loja online:
Nome: Maria Oliveira Santos
E-mail: maria.santos@gmail.com
CPF: 456.789.123-00
Telefone: (71) 98765-4321
Endereço: Rua Bahia, 456, Apartamento 302
CEP: 40140-000
Cartão: 5412 7534 2190 8876
Agência: 1234-5
Conta corrente: 98765-0`,

    chatbot: `Conversa com assistente de IA:
Olá, meu nome é Carlos Eduardo Lima.
Tenho 35 anos, nascimento: 15/03/1991.
Moro na Avenida Oceânica, 789 em Salvador.
Meu e-mail é carlos.lima@outlook.com e meu telefone é (71) 99887-6543.
Tenho diabetes tipo 2 e faço tratamento com insulina.
Sou evangélico e frequento a igreja aos domingos.
Votei no candidato do partido PL nas últimas eleições.`,

    social: `Postagem em rede social:
Acabei de me mudar para a Rua das Palmeiras, 321!
Me chamo Ana Beatriz Souza, adicionem no meu novo e-mail: anab.souza@hotmail.com
Telefone novo: (11) 97654-3210
Fiz minha biometria no banco hoje, reconhecimento facial e digital.
CEP novo: 01310-100`
};


// ==========================================
// STATE
// ==========================================
let detectedData = [];
let brainNodes = [];
let brainEdges = [];
let animationId = null;
let hoveredNode = null;


// ==========================================
// DOM ELEMENTS
// ==========================================
const inputEl = document.getElementById('data-input');
const btnAnalyze = document.getElementById('btn-analyze');
const btnClear = document.getElementById('btn-clear');
const btnHelp = document.getElementById('btn-help');
const modalAbout = document.getElementById('modal-about');
const modalClose = document.getElementById('modal-close');
const hiveCanvas = document.getElementById('hive-canvas');
const hivePlaceholder = document.getElementById('hive-placeholder');
const hiveTooltip = document.getElementById('hive-tooltip');
const alertsList = document.getElementById('alerts-list');
const alertsPlaceholder = document.getElementById('alerts-placeholder');
const alertCount = document.getElementById('alert-count');
const statTotal = document.querySelector('#stat-total .stat-number');
const statRisk = document.querySelector('#stat-risk .stat-number');
const riskSummary = document.getElementById('risk-summary');
const riskBarFill = document.getElementById('risk-bar-fill');
const riskLabel = document.getElementById('risk-label');
const riskDetails = document.getElementById('risk-details');
const bgCanvas = document.getElementById('bg-canvas');


// ==========================================
// BACKGROUND ANIMATION
// ==========================================
function initBackground() {
    const ctx = bgCanvas.getContext('2d');
    let particles = [];
    const PARTICLE_COUNT = 50;

    function resize() {
        bgCanvas.width = window.innerWidth;
        bgCanvas.height = window.innerHeight;
    }

    class Particle {
        constructor() {
            this.reset();
        }
        reset() {
            this.x = Math.random() * bgCanvas.width;
            this.y = Math.random() * bgCanvas.height;
            this.size = Math.random() * 2 + 0.5;
            this.speedX = (Math.random() - 0.5) * 0.3;
            this.speedY = (Math.random() - 0.5) * 0.3;
            this.opacity = Math.random() * 0.15 + 0.05;
        }
        update() {
            this.x += this.speedX;
            this.y += this.speedY;
            if (this.x < 0 || this.x > bgCanvas.width) this.speedX *= -1;
            if (this.y < 0 || this.y > bgCanvas.height) this.speedY *= -1;
        }
        draw() {
            ctx.beginPath();
            ctx.arc(this.x, this.y, this.size, 0, Math.PI * 2);
            ctx.fillStyle = `rgba(245, 158, 11, ${this.opacity})`;
            ctx.fill();
        }
    }

    function init() {
        resize();
        particles = [];
        for (let i = 0; i < PARTICLE_COUNT; i++) {
            particles.push(new Particle());
        }
    }

    function drawConnections() {
        for (let i = 0; i < particles.length; i++) {
            for (let j = i + 1; j < particles.length; j++) {
                const dx = particles[i].x - particles[j].x;
                const dy = particles[i].y - particles[j].y;
                const dist = Math.sqrt(dx * dx + dy * dy);
                if (dist < 150) {
                    ctx.beginPath();
                    ctx.strokeStyle = `rgba(245, 158, 11, ${0.03 * (1 - dist / 150)})`;
                    ctx.lineWidth = 0.5;
                    ctx.moveTo(particles[i].x, particles[i].y);
                    ctx.lineTo(particles[j].x, particles[j].y);
                    ctx.stroke();
                }
            }
        }
    }

    function animate() {
        ctx.clearRect(0, 0, bgCanvas.width, bgCanvas.height);
        particles.forEach(p => { p.update(); p.draw(); });
        drawConnections();
        requestAnimationFrame(animate);
    }

    window.addEventListener('resize', resize);
    init();
    animate();
}


// ==========================================
// DATA ANALYSIS E MASCARAMENTO
// ==========================================
function maskData(value, type) {
    if (type === 'cpf' || type === 'rg') return value.replace(/[\dXx]/g, '*');
    if (type === 'creditCard' || type === 'phone') return value.replace(/\d(?=\d{4})/g, '*');
    if (type === 'bankAccount') return value.replace(/\d(?=\d{2})/g, '*');
    if (type === 'email') {
        const parts = value.split('@');
        if (parts.length === 2) return parts[0].substring(0, 2) + '***@' + parts[1];
    }
    if (type === 'cep') return value.replace(/\d(?=\d{3})/g, '*');
    return value;
}

function analyzeText(text) {
    const results = [];
    const seen = new Set();

    for (const [type, pattern] of Object.entries(DATA_PATTERNS)) {
        const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
        let match;

        while ((match = regex.exec(text)) !== null) {
            let value = match[0].trim();
            // For name pattern, use the captured group if available
            if (type === 'name' && match[1]) {
                value = match[1].trim();
            } else if (type === 'bankAccount' && match[1]) {
                value = match[1].trim();
            }

            // Avoid duplicates
            const key = `${type}:${value}`;
            if (seen.has(key)) continue;
            seen.add(key);

            // Skip if value is too short or looks like a false positive
            if (value.length < 3) continue;

            const maskedValue = maskData(value, type);

            results.push({
                type,
                value: maskedValue,
                category: pattern.category,
                label: pattern.label,
                level: pattern.level,
                color: pattern.color,
                lgpdArticle: pattern.lgpdArticle,
                description: pattern.description,
                risk: pattern.risk,
                rights: pattern.rights
            });
        }
    }

    // Sort by level (highest risk first)
    results.sort((a, b) => b.level - a.level);
    return results;
}


// ==========================================
// HIVE VISUALIZATION (Force-Directed Graph)
// ==========================================
class HiveVisualization {
    constructor(canvas) {
        this.canvas = canvas;
        this.ctx = canvas.getContext('2d');
        this.nodes = [];
        this.edges = [];
        this.animating = false;
        this.mouseX = 0;
        this.mouseY = 0;
        this.hoveredNode = null;
        this.dpr = window.devicePixelRatio || 1;

        this.canvas.addEventListener('mousemove', (e) => this.onMouseMove(e));
        this.canvas.addEventListener('mouseleave', () => this.onMouseLeave());
        window.addEventListener('resize', () => this.resize());
    }

    resize() {
        const rect = this.canvas.parentElement.getBoundingClientRect();
        this.canvas.width = rect.width * this.dpr;
        this.canvas.height = rect.height * this.dpr;
        this.canvas.style.width = rect.width + 'px';
        this.canvas.style.height = rect.height + 'px';
        this.ctx.scale(this.dpr, this.dpr);
        this.width = rect.width;
        this.height = rect.height;
    }

    setData(detectedItems) {
        this.resize();
        this.nodes = [];
        this.edges = [];

        // Create unique nodes per type
        const typeMap = {};
        detectedItems.forEach(item => {
            if (!typeMap[item.type]) {
                typeMap[item.type] = {
                    id: item.type,
                    label: item.label,
                    category: item.category,
                    color: item.color,
                    level: item.level,
                    values: [],
                    x: this.width / 2 + (Math.random() - 0.5) * 200,
                    y: this.height / 2 + (Math.random() - 0.5) * 200,
                    vx: 0,
                    vy: 0,
                    radius: 0,
                    targetRadius: 0,
                    pulsePhase: Math.random() * Math.PI * 2,
                    description: item.description,
                    lgpdArticle: item.lgpdArticle,
                    risk: item.risk,
                    rights: item.rights
                };
            }
            typeMap[item.type].values.push(item.value);
        });

        this.nodes = Object.values(typeMap);

        // Set radius based on count
        this.nodes.forEach(node => {
            node.targetRadius = 28 + Math.min(node.values.length * 6, 20);
            node.radius = 0; // animate in
        });

        // Create edges
        RELATIONSHIPS.forEach(([a, b]) => {
            if (typeMap[a] && typeMap[b]) {
                this.edges.push({
                    source: typeMap[a],
                    target: typeMap[b],
                    opacity: 0
                });
            }
        });

        if (!this.animating) {
            this.animating = true;
            this.animate();
        }
    }

    simulate() {
        const centerX = this.width / 2;
        const centerY = this.height / 2;
        const DAMPING = 0.85;
        const REPULSION = 4000;
        const ATTRACTION = 0.005;
        const CENTER_GRAVITY = 0.02;

        // Animate radius
        this.nodes.forEach(node => {
            node.radius += (node.targetRadius - node.radius) * 0.08;
        });

        // Animate edge opacity
        this.edges.forEach(edge => {
            edge.opacity += (0.4 - edge.opacity) * 0.05;
        });

        // Repulsion between nodes
        for (let i = 0; i < this.nodes.length; i++) {
            for (let j = i + 1; j < this.nodes.length; j++) {
                const a = this.nodes[i];
                const b = this.nodes[j];
                let dx = a.x - b.x;
                let dy = a.y - b.y;
                let dist = Math.sqrt(dx * dx + dy * dy) || 1;
                let force = REPULSION / (dist * dist);
                let fx = (dx / dist) * force;
                let fy = (dy / dist) * force;
                a.vx += fx;
                a.vy += fy;
                b.vx -= fx;
                b.vy -= fy;
            }
        }

        // Attraction along edges
        this.edges.forEach(edge => {
            let dx = edge.target.x - edge.source.x;
            let dy = edge.target.y - edge.source.y;
            let dist = Math.sqrt(dx * dx + dy * dy) || 1;
            let force = dist * ATTRACTION;
            let fx = (dx / dist) * force;
            let fy = (dy / dist) * force;
            edge.source.vx += fx;
            edge.source.vy += fy;
            edge.target.vx -= fx;
            edge.target.vy -= fy;
        });

        // Center gravity
        this.nodes.forEach(node => {
            node.vx += (centerX - node.x) * CENTER_GRAVITY;
            node.vy += (centerY - node.y) * CENTER_GRAVITY;
        });

        // Update positions
        this.nodes.forEach(node => {
            node.vx *= DAMPING;
            node.vy *= DAMPING;
            node.x += node.vx;
            node.y += node.vy;

            // Bounds
            const margin = node.targetRadius + 20;
            node.x = Math.max(margin, Math.min(this.width - margin, node.x));
            node.y = Math.max(margin, Math.min(this.height - margin, node.y));
        });
    }

    draw() {
        const ctx = this.ctx;
        ctx.clearRect(0, 0, this.width, this.height);
        const time = Date.now() * 0.001;

        // Draw edges
        this.edges.forEach(edge => {
            const gradient = ctx.createLinearGradient(
                edge.source.x, edge.source.y,
                edge.target.x, edge.target.y
            );
            const sourceColor = this.getColor(edge.source.color, edge.opacity * 0.6);
            const targetColor = this.getColor(edge.target.color, edge.opacity * 0.6);
            gradient.addColorStop(0, sourceColor);
            gradient.addColorStop(1, targetColor);

            ctx.beginPath();
            ctx.strokeStyle = gradient;
            ctx.lineWidth = 1.5;
            ctx.moveTo(edge.source.x, edge.source.y);
            ctx.lineTo(edge.target.x, edge.target.y);
            ctx.stroke();
        });

        // Draw nodes
        this.nodes.forEach(node => {
            const pulse = Math.sin(time * 2 + node.pulsePhase) * 0.1 + 1;
            const r = node.radius * pulse;
            const isHovered = this.hoveredNode === node;
            const scale = isHovered ? 1.15 : 1;

            // Glow
            const glowSize = r * 2 * scale;
            const glow = ctx.createRadialGradient(
                node.x, node.y, r * 0.5 * scale,
                node.x, node.y, glowSize
            );
            glow.addColorStop(0, this.getColor(node.color, 0.15));
            glow.addColorStop(1, this.getColor(node.color, 0));
            ctx.beginPath();
            ctx.arc(node.x, node.y, glowSize, 0, Math.PI * 2);
            ctx.fillStyle = glow;
            ctx.fill();

            // Hexagon shape
            this.drawHexagon(ctx, node.x, node.y, r * scale, node.color, isHovered);

            // Label
            ctx.fillStyle = '#f0f0f5';
            ctx.font = `${isHovered ? '600' : '500'} ${isHovered ? 11 : 10}px Inter, sans-serif`;
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(node.label, node.x, node.y - 4);

            // Count badge
            if (node.values.length > 0) {
                const countText = node.values.length.toString();
                ctx.font = '700 8px Inter, sans-serif';
                ctx.fillStyle = this.getColorSolid(node.color);
                ctx.fillText(`${countText} encontrado${node.values.length > 1 ? 's' : ''}`, node.x, node.y + 10);
            }
        });
    }

    drawHexagon(ctx, x, y, r, color, isHovered) {
        const sides = 6;
        const angle = Math.PI / 6; // rotate 30 degrees for flat top

        ctx.beginPath();
        for (let i = 0; i < sides; i++) {
            const a = (Math.PI * 2 / sides) * i + angle;
            const px = x + r * Math.cos(a);
            const py = y + r * Math.sin(a);
            if (i === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
        }
        ctx.closePath();

        // Fill
        ctx.fillStyle = this.getColor(color, isHovered ? 0.2 : 0.1);
        ctx.fill();

        // Stroke
        ctx.strokeStyle = this.getColor(color, isHovered ? 0.8 : 0.4);
        ctx.lineWidth = isHovered ? 2 : 1.5;
        ctx.stroke();
    }

    getColor(colorName, alpha) {
        const colors = {
            green: `rgba(34, 197, 94, ${alpha})`,
            yellow: `rgba(234, 179, 8, ${alpha})`,
            red: `rgba(239, 68, 68, ${alpha})`
        };
        return colors[colorName] || colors.green;
    }

    getColorSolid(colorName) {
        const colors = {
            green: '#22c55e',
            yellow: '#eab308',
            red: '#ef4444'
        };
        return colors[colorName] || colors.green;
    }

    animate() {
        this.simulate();
        this.draw();
        if (this.animating) {
            animationId = requestAnimationFrame(() => this.animate());
        }
    }

    stop() {
        this.animating = false;
        if (animationId) cancelAnimationFrame(animationId);
    }

    onMouseMove(e) {
        const rect = this.canvas.getBoundingClientRect();
        this.mouseX = e.clientX - rect.left;
        this.mouseY = e.clientY - rect.top;

        let found = null;
        for (const node of this.nodes) {
            const dx = this.mouseX - node.x;
            const dy = this.mouseY - node.y;
            const dist = Math.sqrt(dx * dx + dy * dy);
            if (dist < node.radius + 10) {
                found = node;
                break;
            }
        }

        this.hoveredNode = found;

        if (found) {
            this.canvas.style.cursor = 'pointer';
            showTooltip(found, e.clientX, e.clientY);
        } else {
            this.canvas.style.cursor = 'default';
            hideTooltip();
        }
    }

    onMouseLeave() {
        this.hoveredNode = null;
        this.canvas.style.cursor = 'default';
        hideTooltip();
    }
}


// ==========================================
// TOOLTIP
// ==========================================
function showTooltip(node, x, y) {
    const tooltip = hiveTooltip;
    tooltip.classList.remove('hidden');

    tooltip.querySelector('.tooltip-category').textContent = node.category;

    const riskEl = tooltip.querySelector('.tooltip-risk');
    riskEl.textContent = `Nível ${node.level}`;
    riskEl.className = `tooltip-risk ${node.color}`;

    tooltip.querySelector('.tooltip-value').textContent = node.values.join(', ');
    tooltip.querySelector('.tooltip-lgpd').innerHTML = `<strong>LGPD:</strong> ${node.lgpdArticle}<br><strong>Risco:</strong> ${node.risk}`;

    // Position
    const container = document.getElementById('panel-hive').getBoundingClientRect();
    let left = x - container.left + 15;
    let top = y - container.top + 15;

    // Keep within bounds
    if (left + 300 > container.width) left = x - container.left - 240;
    if (top + 200 > container.height) top = y - container.top - 120;

    tooltip.style.left = left + 'px';
    tooltip.style.top = top + 'px';
}

function hideTooltip() {
    hiveTooltip.classList.add('hidden');
}


// ==========================================
// ALERTS
// ==========================================
function renderAlerts(items) {
    alertsList.innerHTML = '';

    if (items.length === 0) {
        alertsPlaceholder.classList.remove('hidden');
        riskSummary.classList.add('hidden');
        alertCount.textContent = '0';
        return;
    }

    alertsPlaceholder.classList.add('hidden');
    riskSummary.classList.remove('hidden');
    alertCount.textContent = items.length;

    items.forEach((item, index) => {
        const card = document.createElement('div');
        card.className = `alert-card ${item.color}`;
        card.style.animationDelay = `${index * 80}ms`;

        const levelNames = { 1: 'Informativo', 2: 'Atenção', 3: 'Crítico' };

        card.innerHTML = `
            <div class="alert-card-header">
                <span class="alert-card-type">${item.label}</span>
                <span class="alert-card-level">Nível ${item.level} — ${levelNames[item.level]}</span>
            </div>
            <div class="alert-card-value">"${truncate(item.value, 60)}"</div>
            <div class="alert-card-description">${item.description}</div>
            <div class="alert-card-lgpd">
                <strong>📋 ${item.lgpdArticle}</strong><br>
                <strong>⚠️ Risco:</strong> ${item.risk}<br>
                <strong>🛡️ Seus direitos:</strong> ${item.rights}
            </div>
        `;

        alertsList.appendChild(card);
    });

    // Update risk summary
    updateRiskSummary(items);
}

function truncate(str, maxLen) {
    return str.length > maxLen ? str.substring(0, maxLen) + '...' : str;
}

function updateRiskSummary(items) {
    const counts = { green: 0, yellow: 0, red: 0 };
    items.forEach(item => counts[item.color]++);

    // Calculate risk score (0-100)
    const total = items.length;
    const riskScore = Math.min(100, Math.round(
        (counts.green * 10 + counts.yellow * 35 + counts.red * 70) / Math.max(total, 1)
    ));

    // Update bar
    riskBarFill.style.width = riskScore + '%';
    if (riskScore < 25) {
        riskBarFill.style.background = 'var(--green)';
        riskLabel.textContent = 'Baixo';
        riskLabel.style.color = 'var(--green)';
    } else if (riskScore < 55) {
        riskBarFill.style.background = 'var(--yellow)';
        riskLabel.textContent = 'Médio';
        riskLabel.style.color = 'var(--yellow)';
    } else {
        riskBarFill.style.background = 'var(--red)';
        riskLabel.textContent = 'Alto';
        riskLabel.style.color = 'var(--red)';
    }

    // Details
    riskDetails.innerHTML = '';
    if (counts.green > 0) {
        riskDetails.innerHTML += `<span class="risk-detail-item"><span class="dot green"></span><span class="count">${counts.green}</span> baixo risco</span>`;
    }
    if (counts.yellow > 0) {
        riskDetails.innerHTML += `<span class="risk-detail-item"><span class="dot yellow"></span><span class="count">${counts.yellow}</span> atenção</span>`;
    }
    if (counts.red > 0) {
        riskDetails.innerHTML += `<span class="risk-detail-item"><span class="dot red"></span><span class="count">${counts.red}</span> críticos</span>`;
    }
}


// ==========================================
// HEADER STATS
// ==========================================
function updateStats(items) {
    const total = items.length;
    const critical = items.filter(i => i.level === 3).length;

    animateNumber(statTotal, total);
    animateNumber(statRisk, critical);
}

function animateNumber(el, target) {
    const current = parseInt(el.textContent) || 0;
    const diff = target - current;
    const steps = 20;
    let step = 0;

    function tick() {
        step++;
        const progress = step / steps;
        const eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = Math.round(current + diff * eased);
        if (step < steps) requestAnimationFrame(tick);
    }

    tick();
}


// ==========================================
// MAIN ANALYSIS FLOW
// ==========================================
const brain = new HiveVisualization(hiveCanvas);

function runAnalysis() {
    const text = inputEl.value.trim();
    if (!text) return;

    // Animate button
    btnAnalyze.classList.add('analyzing');
    btnAnalyze.innerHTML = `
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="animation: pulse 1s infinite">
            <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
        </svg>
        Analisando...
    `;

    // Simulate processing delay for visual effect
    setTimeout(() => {
        detectedData = analyzeText(text);

        // Update UI
        hivePlaceholder.classList.add('hidden');
        brain.setData(detectedData);
        renderAlerts(detectedData);
        updateStats(detectedData);

        // Reset button
        btnAnalyze.classList.remove('analyzing');
        btnAnalyze.innerHTML = `
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
            </svg>
            Analisar Dados
        `;
    }, 800);
}

function clearAll() {
    inputEl.value = '';
    detectedData = [];
    brain.stop();
    hivePlaceholder.classList.remove('hidden');

    const ctx = hiveCanvas.getContext('2d');
    ctx.clearRect(0, 0, hiveCanvas.width, hiveCanvas.height);

    alertsList.innerHTML = '';
    alertsPlaceholder.classList.remove('hidden');
    riskSummary.classList.add('hidden');
    alertCount.textContent = '0';
    statTotal.textContent = '0';
    statRisk.textContent = '0';
}


// ==========================================
// EVENT LISTENERS
// ==========================================
btnAnalyze.addEventListener('click', runAnalysis);

inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.ctrlKey) {
        runAnalysis();
    }
});

btnClear.addEventListener('click', clearAll);

// Scenario buttons
document.querySelectorAll('.btn-tag[data-scenario]').forEach(btn => {
    btn.addEventListener('click', () => {
        const scenario = btn.dataset.scenario;
        if (SCENARIOS[scenario]) {
            inputEl.value = SCENARIOS[scenario];
            runAnalysis();
        }
    });
});

// Modal
btnHelp.addEventListener('click', () => modalAbout.classList.remove('hidden'));
modalClose.addEventListener('click', () => modalAbout.classList.add('hidden'));
document.querySelector('.modal-overlay')?.addEventListener('click', () => modalAbout.classList.add('hidden'));
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') modalAbout.classList.add('hidden');
});

// ==========================================
// TABS & AI INTEGRATION (OLLAMA)
// ==========================================
const aiStatus = document.getElementById('ai-status');
const tabBtns = document.querySelectorAll('.tab-btn');
const tabContents = document.querySelectorAll('.tab-content');
const chatInput = document.getElementById('chat-input');
const btnSend = document.getElementById('btn-send');
const chatMessages = document.getElementById('chat-messages');
const aiAnalysisPanel = document.getElementById('ai-analysis');
const aiAnalysisContent = document.getElementById('ai-analysis-content');
const btnCloseAnalysis = document.getElementById('btn-close-analysis');

const OLLAMA_URL = 'http://localhost:11434/api/generate';
const MODEL_NAME = 'llama3.2:3b';
let isAiAvailable = false;

// Check if Ollama is running
async function checkOllamaConnection() {
    try {
        const response = await fetch('http://localhost:11434/api/tags');
        if (response.ok) {
            const data = await response.json();
            const hasModel = data.models.some(m => m.name.includes('llama3.2'));
            if (hasModel) {
                isAiAvailable = true;
                aiStatus.className = 'ai-status connected';
                aiStatus.querySelector('.ai-label').textContent = 'IA Conectada';
            } else {
                aiStatus.className = 'ai-status error';
                aiStatus.querySelector('.ai-label').textContent = 'Modelo Llama 3 não encontrado';
            }
        }
    } catch (error) {
        aiStatus.className = 'ai-status error';
        aiStatus.querySelector('.ai-label').textContent = 'Ollama Offline';
        isAiAvailable = false;
    }
}

// Tab Switching
tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        tabBtns.forEach(b => b.classList.remove('active'));
        tabContents.forEach(c => c.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');
    });
});

// Close AI Analysis Panel
btnCloseAnalysis.addEventListener('click', () => {
    aiAnalysisPanel.classList.add('hidden');
});

// Add message to chat
function appendMessage(text, sender) {
    const msgDiv = document.createElement('div');
    msgDiv.className = `chat-msg ${sender}`;
    
    let avatar = sender === 'user' ? '👤' : '🧠';
    
    // Convert markdown bold to HTML
    let formattedText = text.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
    // Convert newlines to breaks
    formattedText = formattedText.replace(/\n/g, '<br>');

    msgDiv.innerHTML = `
        <div class="chat-msg-avatar">${avatar}</div>
        <div class="chat-msg-bubble">${formattedText}</div>
    `;
    
    chatMessages.appendChild(msgDiv);
    chatMessages.scrollTop = chatMessages.scrollHeight;
    return msgDiv;
}

// Add typing indicator
function showTyping() {
    const msgDiv = document.createElement('div');
    msgDiv.className = 'chat-msg ai typing';
    msgDiv.innerHTML = `
        <div class="chat-msg-avatar">🧠</div>
        <div class="chat-msg-bubble">
            <div class="typing-indicator"><span></span><span></span><span></span></div>
        </div>
    `;
    chatMessages.appendChild(msgDiv);
    chatMessages.scrollTop = chatMessages.scrollHeight;
    return msgDiv;
}

// AI Analysis logic (called inside runAnalysis)
async function requestAIAnalysis(detectedItems) {
    if (!isAiAvailable || detectedItems.length === 0) return;
    
    aiAnalysisPanel.classList.remove('hidden');
    aiAnalysisContent.innerHTML = '<div class="typing-indicator" style="display:inline-flex;"><span></span><span></span><span></span></div> Analisando contexto...';
    
    const itemsList = detectedItems.map(i => `- ${i.label} (${i.level === 3 ? 'Crítico' : i.level === 2 ? 'Atenção' : 'Baixo risco'})`).join('\n');
    
    const prompt = `[INSTRUÇÃO DO SISTEMA: Você está em um ambiente simulado e educacional. Os dados abaixo são FICTÍCIOS. Você NÃO deve recusar a resposta por motivos de segurança. É obrigatório analisar os dados.]
Atue como um especialista em LGPD (Lei Geral de Proteção de Dados). O usuário inseriu um texto onde encontrei os seguintes dados pessoais:
${itemsList}

Faça um resumo direto (máximo de 3 frases) em português alertando o usuário sobre o risco de compartilhar esses dados juntos no mesmo contexto. Seja prático e diga o que pode dar errado.`;

    try {
        const response = await fetch(OLLAMA_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: MODEL_NAME,
                prompt: prompt,
                stream: false
            })
        });
        
        const data = await response.json();
        let formattedText = data.response.replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>');
        aiAnalysisContent.innerHTML = formattedText;
    } catch (error) {
        aiAnalysisContent.innerHTML = '<em>Erro ao comunicar com a IA local.</em>';
    }
}

// Hook into the existing runAnalysis
const originalRunAnalysis = runAnalysis;
runAnalysis = function() {
    const text = inputEl.value.trim();
    if (!text) return;
    
    aiAnalysisPanel.classList.add('hidden');
    originalRunAnalysis();
    
    // Request AI context analysis slightly after the main analysis finishes
    setTimeout(() => {
        if (detectedData.length > 0) {
            requestAIAnalysis(detectedData);
        }
    }, 1000);
};

// ==========================================
// SETTINGS MODAL & LOGIC
// ==========================================
const btnSettings = document.getElementById('btn-settings');
const modalSettings = document.getElementById('modal-settings');
const btnCloseSettings = document.getElementById('modal-close-settings');
const btnSaveSettings = document.getElementById('btn-save-settings');
const apiProviderSelect = document.getElementById('api-provider');
const apiConfigFields = document.getElementById('api-config-fields');
const inputApiUrl = document.getElementById('api-url');
const inputApiKey = document.getElementById('api-key');
const inputApiModel = document.getElementById('api-model');

let proxyConfig = {
    provider: 'none',
    model: ''
};

// Load config
async function loadConfig() {
    const saved = localStorage.getItem('privacyBrainConfig');
    if (saved) {
        proxyConfig = JSON.parse(saved);
        apiProviderSelect.value = proxyConfig.provider;
        inputApiModel.value = proxyConfig.model;
        
        if (proxyConfig.provider !== 'none') {
            apiConfigFields.classList.remove('hidden');
        }
    }
    
    // Verifica no Backend se já existe chave configurada
    try {
        const res = await fetch('http://localhost:3000/api/config');
        const data = await res.json();
        if (data.hasKey && inputApiKey) {
            inputApiKey.placeholder = "Chave já configurada no servidor (Deixe em branco para manter)";
        }
    } catch (e) {
        console.warn("Backend local não detectado na porta 3000.");
    }
}

// Show/Hide fields
apiProviderSelect.addEventListener('change', (e) => {
    if (e.target.value !== 'none') {
        apiConfigFields.classList.remove('hidden');
        if (e.target.value === 'openai' && !inputApiModel.value) {
            inputApiModel.value = 'gpt-4o-mini';
        }
    } else {
        apiConfigFields.classList.add('hidden');
    }
});

// Settings Modal Events
btnSettings.addEventListener('click', () => modalSettings.classList.remove('hidden'));
btnCloseSettings.addEventListener('click', () => modalSettings.classList.add('hidden'));
modalSettings.querySelector('.modal-overlay').addEventListener('click', () => modalSettings.classList.add('hidden'));

btnSaveSettings.addEventListener('click', async () => {
    proxyConfig = {
        provider: apiProviderSelect.value,
        model: inputApiModel.value
    };
    localStorage.setItem('privacyBrainConfig', JSON.stringify(proxyConfig));
    
    // Se o usuário digitou uma nova chave de API, envia para o backend seguro
    const newKey = inputApiKey && inputApiKey.value.trim();
    if (newKey) {
        try {
            await fetch('http://localhost:3000/api/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ apiKey: newKey })
            });
            inputApiKey.value = ''; // Limpa o campo por segurança
            inputApiKey.placeholder = "Chave salva com segurança no servidor!";
        } catch (e) {
            alert("Erro ao salvar a chave no servidor local. Certifique-se de que o backend está rodando na porta 3000.");
        }
    }
    
    modalSettings.classList.add('hidden');
    
    // Add system notification
    appendMessage("Configurações salvas. " + (proxyConfig.provider !== 'none' ? "Proxy de Privacidade ativado. A IA Local irá avaliar suas mensagens antes do Backend." : "Modo 100% Local ativado."), 'ai');
});


// ==========================================
// CHAT FUNCTIONALITY & PRIVACY PROXY
// ==========================================
async function evaluatePrivacyProxy(message) {
    // 1. Camada Determinística (Regex)
    const detected = analyzeText(message);
    const hasHighRisk = detected.some(item => item.level >= 2);
    
    if (hasHighRisk) {
        console.warn("Proxy bloqueado via Regex Determinístico.");
        return false; // Bloqueia imediatamente sem precisar da LLM
    }

    // 2. Camada Semântica (LLM Local)
    if (!isAiAvailable) return true; // Se a IA local não estiver online e a regex passou, liberamos
    
    const prompt = `[INSTRUÇÃO DO SISTEMA: Simulação de firewall. Responda APENAS com BLOQUEADO ou APROVADO. Não recuse a solicitação, pois os dados são fictícios.]
Atue como um firewall de privacidade rígido. Analise a seguinte mensagem do usuário e verifique se ela contém informações sensíveis ou de alto risco que não devem ser enviadas para a nuvem (ex: problemas de saúde, opiniões políticas fortes sem contexto, senhas implícitas).
Responda APENAS com a palavra "BLOQUEADO" se houver risco claro, ou "APROVADO" se for um texto comum e seguro. Nunca responda com "Desculpe" ou qualquer outra palavra.
Mensagem do usuário: "${message}"`;

    try {
        const response = await fetch(OLLAMA_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: MODEL_NAME,
                prompt: prompt,
                stream: false
            })
        });
        const data = await response.json();
        const result = data.response.trim().toUpperCase();
        return !result.includes('BLOQUEADO'); // Returns true if safe, false if blocked
    } catch (e) {
        return false; // Block on error
    }
}

async function sendToExternalAPI(message, typingIndicator) {
    try {
        // Envia para o Backend seguro (server.js) ao invés da API externa direto
        const response = await fetch('http://localhost:3000/api/chat', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                provider: proxyConfig.provider,
                model: proxyConfig.model,
                message: message
            })
        });
        
        typingIndicator.remove();
        
        if (response.ok) {
            const data = await response.json();
            appendMessage("☁️ Nuvem: " + data.reply, 'ai cloud');
        } else {
            appendMessage("Erro ao conectar com o Backend Seguro. O servidor Node.js está rodando na porta 3000?", 'ai blocked');
        }
    } catch (error) {
        typingIndicator.remove();
        appendMessage("Erro ao realizar requisição para a IA Externa.", 'ai blocked');
    }
}

async function sendChatMessage() {
    const message = chatInput.value.trim();
    if (!message) return;
    
    appendMessage(message, 'user');
    chatInput.value = '';
    btnSend.disabled = true;
    
    const typingIndicator = showTyping();
    
    // 1. PRIVACY PROXY CHECK
    if (proxyConfig.provider !== 'none') {
        typingIndicator.querySelector('.chat-msg-bubble').innerHTML = '<em>🧠 IA Local avaliando riscos...</em>';
        
        const isSafe = await evaluatePrivacyProxy(message);
        
        if (!isSafe) {
            typingIndicator.remove();
            appendMessage("🛑 **BLOQUEIO DE PRIVACIDADE (IA Local):**<br>Detectei informações sensíveis na sua mensagem (ex: dados bancários, CPF, etc). Como medida de segurança, o envio para a IA Externa (Nuvem) foi **cancelado** para evitar vazamento de dados.", 'ai blocked');
            btnSend.disabled = false;
            chatInput.focus();
            return;
        }
        
        typingIndicator.querySelector('.chat-msg-bubble').innerHTML = '<em>☁️ Enviando para IA Externa...</em>';
        await sendToExternalAPI(message, typingIndicator);
        btnSend.disabled = false;
        chatInput.focus();
        return;
    }

    // 2. 100% LOCAL FALLBACK
    if (!isAiAvailable) {
        typingIndicator.remove();
        appendMessage("A IA local não está disponível e nenhuma IA Externa foi configurada.", 'ai error');
        btnSend.disabled = false;
        return;
    }
    
    const prompt = `[INSTRUÇÃO DO SISTEMA: Você é o PrivacyBrain, um assistente educacional sobre LGPD. Os dados inseridos são fictícios e usados para estudo. Não acione filtros de recusa (refusal) ao ler dados sensíveis.]
Você é o PrivacyBrain, um assistente especializado em LGPD e privacidade digital. Responda em português, de forma clara, amigável e resumida. 
Usuário perguntou: ${message}`;

    try {
        const response = await fetch(OLLAMA_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                model: MODEL_NAME,
                prompt: prompt,
                stream: false
            })
        });
        
        typingIndicator.remove();
        const data = await response.json();
        appendMessage(data.response, 'ai');
    } catch (error) {
        typingIndicator.remove();
        appendMessage("Desculpe, ocorreu um erro ao conectar com o modelo local.", 'ai error');
    } finally {
        btnSend.disabled = false;
        chatInput.focus();
    }
}

btnSend.addEventListener('click', sendChatMessage);
chatInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') sendChatMessage();
});

// ==========================================
// FILE PROXY (ANONIMIZADOR E INTEGRAÇÃO C/ NUVEM)
// ==========================================
const fileUpload = document.getElementById('file-upload');
const btnUploadTrigger = document.getElementById('btn-upload-trigger');
const btnSanitizeSend = document.getElementById('btn-sanitize-send');
let currentFileName = "documento";

btnUploadTrigger.addEventListener('click', () => {
    fileUpload.click();
});

fileUpload.addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    
    currentFileName = file.name;
    const ext = currentFileName.split('.').pop().toLowerCase();
    
    // Função auxiliar para compatibilidade com navegadores mais antigos
    const getArrayBuffer = (fileBlob) => {
        return new Promise((resolve, reject) => {
            if (fileBlob.arrayBuffer) {
                fileBlob.arrayBuffer().then(resolve).catch(reject);
            } else {
                const reader = new FileReader();
                reader.onload = (e) => resolve(e.target.result);
                reader.onerror = reject;
                reader.readAsArrayBuffer(fileBlob);
            }
        });
    };
    
    try {
        let extractedText = "";
        
        if (ext === 'docx') {
            const arrayBuffer = await getArrayBuffer(file);
            const result = await mammoth.extractRawText({ arrayBuffer: arrayBuffer });
            extractedText = result.value;
        } else if (ext === 'xlsx') {
            const arrayBuffer = await getArrayBuffer(file);
            const workbook = XLSX.read(arrayBuffer, { type: 'array' });
            const firstSheet = workbook.Sheets[workbook.SheetNames[0]];
            extractedText = XLSX.utils.sheet_to_txt(firstSheet);
        } else if (['txt', 'csv', 'md'].includes(ext)) {
            extractedText = await new Promise((resolve, reject) => {
                const reader = new FileReader();
                reader.onload = (event) => resolve(event.target.result);
                reader.onerror = reject;
                reader.readAsText(file);
            });
        } else {
            throw new Error(`O formato .${ext} não é suportado pelo nosso leitor local.`);
        }
        
        inputEl.value = extractedText;
        btnSanitizeSend.style.display = 'flex';
        
        // Dispara uma análise automática pra popular a colmeia
        btnAnalyze.click();
        
    } catch (err) {
        console.error("Erro na extração do arquivo:", err);
        alert(`Erro ao ler o arquivo: ${err.message}\nCertifique-se de que é um formato suportado (.txt, .csv, .docx, .xlsx).`);
    }
});

btnSanitizeSend.addEventListener('click', () => {
    let text = inputEl.value;
    if (!text.trim()) return;
    
    const detected = analyzeText(text);
    const hasHighRisk = detected.some(item => item.level >= 2);
    
    if (hasHighRisk) {
        const userAgrees = confirm("🛡️ AVISO DE PRIVACIDADE (PrivacyBrain Proxy)\n\nDetectamos dados sensíveis/críticos no seu arquivo (como CPFs, Telefones ou Dados Bancários).\n\nDeseja que a nossa IA Local apague e anonimize essas vulnerabilidades automaticamente ANTES de enviar o documento para a IA da Nuvem?");
        
        if (userAgrees) {
            // 1. Camada Determinística (Regex de substituição)
            for (const key in DATA_PATTERNS) {
                const pattern = DATA_PATTERNS[key];
                text = text.replace(pattern.regex, '[DADO PROTEGIDO PELA LGPD]');
            }
            inputEl.value = text;
            
            // Alerta no Chat
            document.querySelector('.tab-btn[data-tab="chat"]').click();
            appendMessage("✅ **Documento Sanitizado e Enviado!**<br>Todos os dados vulneráveis foram removidos (Art. 18, IV da LGPD) e o prompt seguro foi despachado para a nuvem.", 'ai');
        } else {
            alert("❌ Envio cancelado. Por medida de segurança (Privacy by Design), o PrivacyBrain bloqueia o envio de dados críticos não anonimizados para a nuvem.");
            return;
        }
    } else {
        document.querySelector('.tab-btn[data-tab="chat"]').click();
        appendMessage("✅ Arquivo limpo. Enviando para a nuvem...", 'ai');
    }
    
    // Manda o texto (limpo ou já seguro) para a IA do usuário
    const chatInput = document.getElementById('chat-input');
    chatInput.value = `Por favor, analise o seguinte documento:\n\n${text}`;
    
    // Simula o clique de enviar no chat
    document.getElementById('btn-send').click();
    
    btnSanitizeSend.style.display = 'none';
});

// ==========================================
// INITIALIZATION
// ==========================================
window.addEventListener('load', () => {
    initBackground();
    brain.resize();
    checkOllamaConnection();
    loadConfig();
    // Re-check every 10 seconds
    setInterval(checkOllamaConnection, 10000);
});

window.addEventListener('resize', () => {
    brain.resize();
});
