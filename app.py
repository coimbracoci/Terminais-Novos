from flask import Flask, render_template, jsonify, request, make_response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import os
import json

app = Flask(__name__)

# ==========================================
# CONFIGURAÇÃO DE SEGURANÇA: RATE LIMITER
# ==========================================
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# Caminho do arquivo de dados corrigido (aponta para a raiz do projeto)
TERMINAIS_FILE = 'terminais.json'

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
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response

# ==========================================
# ROTAS DO SITE
# ==========================================

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/terminais', methods=['GET'])
@limiter.limit("30 per minute")
def api_terminais():
    terminais = carregar_terminais_json()
    lista_resumida = [{"id": t.get("id"), "nome": t.get("nome"), "regiao": t.get("regiao")} for t in terminais]
    return jsonify(lista_resumida)

@app.route('/api/terminal/<string:terminal_id>', methods=['GET'])
@limiter.limit("30 per minute")
def api_detalhe_terminal(terminal_id):
    if not terminal_id or ".." in terminal_id or "/" in terminal_id:
        return jsonify({"erro": "ID de terminal inválido."}), 400

    terminais = carregar_terminais_json()
    for t in terminais:
        if str(t.get("id")) == str(terminal_id):
            # Normaliza o histórico aceitando diferentes variações de chaves
            historico = (
                t.get("historico") 
                or t.get("historia") 
                or t.get("descricao") 
                or t.get("sobre") 
                or ""
            )

            # Normaliza a lista de linhas
            linhas_brutas = t.get("linhas") or t.get("lines") or []
            linhas_formatadas = []

            for l in linhas_brutas:
                if isinstance(l, dict):
                    codigo = l.get("code") or l.get("codigo") or l.get("numero") or ""
                    rota = l.get("route") or l.get("rota") or l.get("nome") or l.get("destino") or ""
                    destaque = l.get("highlight") or l.get("destaque") or False
                    linhas_formatadas.append({
                        "code": codigo,
                        "route": rota,
                        "highlight": destaque
                    })

            return jsonify({
                "id": t.get("id"),
                "nome": t.get("nome"),
                "regiao": t.get("regiao"),
                "historico": historico,
                "linhas": linhas_formatadas
            })

    return jsonify({"erro": "Terminal não encontrado."}), 404

@app.route('/api/tempo-real/<string:codigo_linha>', methods=['GET'])
@limiter.limit("15 per minute")
def api_tempo_real(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not all(c.isalnum() or c == '-' for c in codigo_linha) or len(codigo_linha) > 15:
        return jsonify({"erro": "Código de linha inválido."}), 400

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
@limiter.limit("10 per minute")
def api_chat():
    data = request.get_json()
    if not data or 'mensagem' not in data:
        return jsonify({"resposta": "Requisição inválida."}), 400

    mensagem_usuario = data.get('mensagem', '').strip()
    
    if len(mensagem_usuario) > 500:
        return jsonify({"resposta": "A mensagem é muito longa. Por favor, envie um texto mais curto."}), 400

    if not mensagem_usuario:
        return jsonify({"resposta": "Digite uma mensagem válida."}), 400

    resposta_ia = f"Recebi sua dúvida sobre mobilidade: '{mensagem_usuario[:50]}...'. Como posso ajudar mais?"

    return jsonify({"resposta": resposta_ia})

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=True, host='0.0.0.0', port=port)