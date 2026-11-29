from flask import Flask, render_template, jsonify, request, make_response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import os
import json

app = Flask(__name__)

# ==========================================
# CONFIGURAÇÃO DE SEGURANÇA: RATE LIMITER
# ==========================================
# Controla o fluxo de requisições por IP para evitar spam de bots e scraping
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"], # Limite global padrão
    storage_uri="memory://" # Armazenamento em memória RAM para controle de IPs
)

# Caminho dos arquivos de dados
TERMINAIS_FILE = os.path.join('data', 'terminais.json')

def carregar_terminais_json():
    if not os.path.exists(TERMINAIS_FILE):
        return []
    with open(TERMINAIS_FILE, 'r', encoding='utf-8') as f:
        return json.load(f)

# ==========================================
# HEADERS DE SEGURANÇA HTTP (ANTI-BOT / MISC)
# ==========================================
@app.after_request
def adicionar_cabecalhos_seguranca(response):
    # Evita que o site seja aberto dentro de iframes maliciosos (Clickjacking)
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    # Força o navegador a respeitar os tipos MIME declarados
    response.headers['X-Content-Type-Options'] = 'nosniff'
    # Política básica de controle de fontes e scripts
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response

# ==========================================
# ROTAS DO SITE
# ==========================================

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/terminais', methods=['GET'])
@limiter.limit("30 per minute") # Limita listagem de terminais para evitar varredura rápida
def api_terminais():
    terminais = carregar_terminais_json()
    lista_resumida = [{"id": t["id"], "nome": t["nome"], "regiao": t["regiao"]} for t in terminais]
    return jsonify(lista_resumida)

@app.route('/api/terminal/<string:terminal_id>', methods=['GET'])
@limiter.limit("30 per minute")
def api_detalhe_terminal(terminal_id):
    # Proteção simples contra path traversal (bloqueia caracteres suspeitos no ID)
    if not terminal_id or ".." in terminal_id or "/" in terminal_id:
        return jsonify({"erro": "ID de terminal inválido."}), 400

    terminais = carregar_terminais_json()
    for t in terminais:
        if t["id"] == terminal_id:
            return jsonify(t)
    return jsonify({"erro": "Terminal não encontrado."}), 404

@app.route('/api/tempo-real/<string:codigo_linha>', methods=['GET'])
@limiter.limit("15 per minute") # Limite mais restrito para rotas que consomem dados externos / API de tráfego
def api_tempo_real(codigo_linha):
    # Sanitização básica do código da linha (ex: apenas letras, números e hífen)
    codigo_linha = codigo_linha.strip().upper()
    if not all(c.isalnum() or c == '-' for c in codigo_linha) or len(codigo_linha) > 15:
        return jsonify({"erro": "Código de linha inválido."}), 400

    # Exemplo simulado de retorno (quando a API oficial for integrada, entra aqui)
    return jsonify({
        "linha": codigo_linha,
        "total_onibus": 0,
        "veiculos": [],
        "mensagem": "Aguardando chave de acesso da API Olho Vivo da SPTrans."
    })

@app.route('/api/itinerario/<string:codigo_linha>', methods=['GET'])
@limiter.limit("20 per minute")
def api_itinerario(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not all(c.isalnum() or c == '-' for c in codigo_linha) or len(codigo_linha) > 15:
        return jsonify({"erro": "Código inválido."}), 400

    return jsonify({
        "erro": True,
        "mensagem": "Itinerário detalhado em estruturação."
    })

@app.route('/api/chat', methods=['POST'])
@limiter.limit("10 per minute") # Proteção rigorosa contra spam no endpoint do Chat/IA
def api_chat():
    data = request.get_json()
    if not data or 'mensagem' not in data:
        return jsonify({"resposta": "Requisição inválida."}), 400

    mensagem_usuario = data.get('mensagem', '').strip()
    
    # Validação de tamanho para evitar ataques de estouro de payload
    if len(mensagem_usuario) > 500:
        return jsonify({"resposta": "A mensagem é muito longa. Por favor, envie um texto mais curto."}), 400

    if not mensagem_usuario:
        return jsonify({"resposta": "Digite uma mensagem válida."}), 400

    # Lógica de resposta do assistente (ou integração com a IA)
    resposta_ia = f"Recebi sua dúvida sobre mobilidade: '{mensagem_usuario[:50]}...'. Como posso ajudar mais?"

    return jsonify({"resposta": resposta_ia})

if __name__ == '__main__':
    # Em produção, desative o debug=True
    app.run(debug=True, host='0.0.0.0', port=5000)