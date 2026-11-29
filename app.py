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

# ==========================================
# LEITURA AUTOMÁTICA DOS JSONs (PASTA data/linhas)
# ==========================================
def carregar_terminais_json():
    terminais = []
    pastas_para_buscar = [
        os.path.join('data', 'linhas'),
        'data',
        '.'
    ]
    
    diretorio_alvo = None
    for pasta in pastas_para_buscar:
        if os.path.exists(pasta) and os.path.isdir(pasta):
            arquivos_json = [f for f in os.listdir(pasta) if f.endswith('.json')]
            if arquivos_json:
                diretorio_alvo = pasta
                break

    if not diretorio_alvo:
        return []

    for arquivo in os.listdir(diretorio_alvo):
        if arquivo.endswith('.json'):
            caminho_completo = os.path.join(diretorio_alvo, arquivo)
            try:
                with open(caminho_completo, 'r', encoding='utf-8') as f:
                    dado = json.load(f)
                    if isinstance(dado, dict):
                        terminais.append(dado)
                    elif isinstance(dado, list):
                        terminais.extend(dado)
            except Exception as e:
                print(f"Erro ao ler {arquivo}: {e}")

    return terminais

# ==========================================
# HEADERS DE SEGURANÇA HTTP (ANTI-BOT)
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
    lista_resumida = []
    for t in terminais:
        if isinstance(t, dict):
            t_id = t.get("id") or t.get("codigo") or t.get("terminal_id")
            t_nome = t.get("nome") or t.get("name") or "Terminal"
            t_regiao = (
                t.get("regiao") or t.get("região") 
                or t.get("Regiao") or t.get("Região") 
                or t.get("zona") or t.get("Zona") or ""
            )
            if t_id is not None:
                lista_resumida.append({"id": t_id, "nome": t_nome, "regiao": t_regiao})
    return jsonify(lista_resumida)

@app.route('/api/terminal/<string:terminal_id>', methods=['GET'])
@limiter.limit("30 per minute")
def api_detalhe_terminal(terminal_id):
    if not terminal_id or ".." in terminal_id or "/" in terminal_id:
        return jsonify({"erro": "ID de terminal inválido."}), 400

    terminais = carregar_terminais_json()
    for t in terminais:
        if isinstance(t, dict):
            t_id = str(t.get("id") or t.get("codigo") or t.get("terminal_id"))
            if t_id == str(terminal_id):
                historico = (
                    t.get("historico") 
                    or t.get("historia") 
                    or t.get("descricao") 
                    or t.get("sobre") 
                    or "Informações do terminal."
                )

                t_regiao = (
                    t.get("regiao") or t.get("região") 
                    or t.get("Regiao") or t.get("Região") 
                    or t.get("zona") or t.get("Zona") or ""
                )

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
                    "id": t_id,
                    "nome": t.get("nome") or t.get("name") or "Terminal",
                    "regiao": t_regiao,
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

# ==========================================
# CHATBOT INTELIGENTE COM DADOS DOS TERMINAIS
# ==========================================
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

    terminais = carregar_terminais_json()
    msg_lower = mensagem_usuario.lower()
    resposta_ia = ""

    # Caso o usuário pergunte sobre terminais
    if "terminal" in msg_lower or "terminais" in msg_lower:
        nomes = [t.get("nome", "Terminal") for t in terminais if isinstance(t, dict)]
        resposta_ia = f"Temos vários terminais cadastrados na rede municipal, entre eles: <strong>{', '.join(nomes[:6])}</strong>... Selecione um terminal na aba 'Terminais' para ver todas as suas linhas!"
    else:
        # Tenta procurar código de linha ou destino nos arquivos carregados
        encontrou = False
        for t in terminais:
            if not isinstance(t, dict):
                continue
            for l in t.get("linhas", []) or t.get("lines", []):
                codigo = str(l.get("code", "") or l.get("codigo", "")).lower()
                rota = str(l.get("route", "") or l.get("rota", "")).lower()
                
                if codigo in msg_lower or any(p in rota for p in msg_lower.split() if len(p) > 3):
                    nome_term = t.get("nome", "Terminal")
                    resposta_ia = f"A linha <strong>{l.get('code') or l.get('codigo')}</strong> ({l.get('route') or l.get('rota')}) opera no <strong>{nome_term}</strong>!"
                    encontrou = True
                    break
            if encontrou:
                break

        if not encontrou:
            resposta_ia = f"Entendi sua dúvida sobre '{mensagem_usuario}'. Posso ajudar informando sobre os terminais urbanos de São Paulo, linhas de Ida e Volta e o rastreamento Olho Vivo. Tente perguntar o nome de um terminal ou o código de uma linha!"

    return jsonify({"resposta": resposta_ia})

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=True, host='0.0.0.0', port=port)