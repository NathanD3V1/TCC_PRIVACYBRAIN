require('dotenv').config();
const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const app = express();
const port = 3000;

app.use(cors());
app.use(express.json());

// In-memory key to avoid reading .env constantly
let currentApiKey = process.env.OPENAI_API_KEY || '';

// Checar se existe chave configurada sem expor seu valor
app.get('/api/config', (req, res) => {
    res.json({ hasKey: !!currentApiKey });
});

// Rota para salvar a chave enviada pela interface gráfica
app.post('/api/config', (req, res) => {
    const { apiKey } = req.body;
    
    if (apiKey) {
        currentApiKey = apiKey;
        
        // Persistir no .env
        const envPath = path.join(__dirname, '.env');
        let envContent = '';
        if (fs.existsSync(envPath)) {
            envContent = fs.readFileSync(envPath, 'utf8');
            if (envContent.includes('OPENAI_API_KEY=')) {
                envContent = envContent.replace(/OPENAI_API_KEY=.*/, `OPENAI_API_KEY=${apiKey}`);
            } else {
                envContent += `\nOPENAI_API_KEY=${apiKey}`;
            }
        } else {
            envContent = `OPENAI_API_KEY=${apiKey}`;
        }
        fs.writeFileSync(envPath, envContent.trim() + '\n');
        
        return res.json({ success: true, message: 'Chave salva com segurança no backend!' });
    }
    
    return res.status(400).json({ error: 'Nenhuma chave fornecida.' });
});

app.post('/api/chat', async (req, res) => {
    const { provider, model, message } = req.body;

    if (!message) {
        return res.status(400).json({ error: 'Message is required' });
    }

    if (provider === 'openai') {
        const apiKey = currentApiKey || process.env.OPENAI_API_KEY;
        if (!apiKey) {
            return res.status(500).json({ error: 'OPENAI_API_KEY not configured on the server.' });
        }

        try {
            const fetch = globalThis.fetch || (await import('node-fetch')).default;
            
            const response = await fetch('https://api.openai.com/v1/chat/completions', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${apiKey}`
                },
                body: JSON.stringify({
                    model: model || 'gpt-4o-mini',
                    messages: [
                        { role: 'system', content: 'Você é um assistente prestativo. Responda de forma clara e objetiva.' },
                        { role: 'user', content: message }
                    ]
                })
            });

            if (!response.ok) {
                const errText = await response.text();
                console.error("OpenAI Error:", errText);
                return res.status(response.status).json({ error: 'Erro ao comunicar com a OpenAI' });
            }

            const data = await response.json();
            res.json({ reply: data.choices[0].message.content });

        } catch (err) {
            console.error(err);
            res.status(500).json({ error: 'Internal server error' });
        }
    } else {
        res.status(400).json({ error: 'Unsupported provider' });
    }
});

app.listen(port, () => {
    console.log(`PrivacyBrain Backend Proxy running on http://localhost:${port}`);
});
