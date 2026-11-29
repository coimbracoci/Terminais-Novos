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
# CHATBOT INTELIGENTE COM ACESSO DINÂMICO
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

    # 1. Pergunta sobre terminais em geral
    if "terminal" in msg_lower and ("quais" in msg_lower or "lista" in msg_lower or "tem" in msg_lower):
        nomes = [t.get("nome", "Terminal") for t in terminais if isinstance(t, dict)]
        resposta_ia = f"Temos vários terminais cadastrados, entre eles: <strong>{', '.join(nomes[:6])}</strong>... Selecione um terminal na aba 'Terminais' para ver todas as linhas!"
    
    else:
        # 2. Busca rigorosa por código de linha exato (ex: 3766-10, 5106-21)
        linha_encontrada = None
        terminal_associado = ""

        for t in terminais:
            if not isinstance(t, dict):
                continue
            nome_term = t.get("nome", "Terminal")
            for l in t.get("linhas", []) or t.get("lines", []):
                codigo = str(l.get("code", "") or l.get("codigo", "")).strip()
                
                if codigo and codigo.lower() in msg_lower:
                    linha_encontrada = l
                    terminal_associado = nome_term
                    break
            if linha_encontrada:
                break

        if linha_encontrada:
            cod = linha_encontrada.get('code') or linha_encontrada.get('codigo')
            rota = linha_encontrada.get('route') or linha_encontrada.get('rota')
            # Detalhe dinâmico adicionado apontando para o itinerário da linha
            resposta_ia = (
                f"A linha <strong>{cod}</strong> ({rota}) opera no <strong>{terminal_associado}</strong>. "
                f"💡 <em>Você pode consultar o itinerário completo rua a rua (Ida e Volta) desta linha selecionando o terminal correspondente na aba 'Terminais' e clicando no botão 'Itinerário'.</em>"
            )
        else:
            # 3. Busca por nome de terminal específico
            terminal_encontrado = None
            for t in terminais:
                if isinstance(t, dict) and t.get("nome", "").lower() in msg_lower:
                    terminal_encontrado = t
                    break

            if terminal_encontrado:
                nome = terminal_encontrado.get("nome")
                regiao = terminal_encontrado.get("regiao") or terminal_encontrado.get("zona") or ""
                total_linhas = len(terminal_encontrado.get("linhas", []) or terminal_encontrado.get("lines", []))
                resposta_ia = f"O <strong>{nome}</strong> ({regiao}) possui {total_linhas} linhas cadastradas. Você pode explorá-las na aba 'Terminais'."
            else:
                resposta_ia = f"Não encontrei nenhuma linha ou terminal correspondente a '{mensagem_usuario}'. Tente digitar o código exato de uma linha (ex: 3766-10) ou o nome de um terminal!"

    return jsonify({"resposta": resposta_ia})

import random
from datetime import datetime

@app.route('/api/tempo-real/<string:codigo_linha>', methods=['GET'])
@limiter.limit("15 per minute")
def api_tempo_real(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not all(c.isalnum() or c == '-' for c in codigo_linha) or len(codigo_linha) > 15:
        return jsonify({"erro": "Código de linha inválido."}), 400

    # Coordenadas base de exemplo em São Paulo (Itaquera / Centro)
    # Se quiser personalizar, gera alguns ônibus ao redor de um ponto central
    lat_base = -23.5431  # Ex: Região de Itaquera / Zona Leste
    lon_base = -46.4475

    veiculos_simulados = []
    # Gera de 3 a 5 ônibus simulados para a linha
    total_carros = random.randint(3, 5)
    
    for i in range(1, total_carros + 1):
        # Pequena variação aleatória para os ônibus se espalharem no mapa
        lat_var = lat_base + random.uniform(-0.015, 0.015)
        lon_var = lon_base + random.uniform(-0.015, 0.015)
        
        prefixo = f"{random.randint(10000, 49999)}"
        sentido = "Ida (Terminal -> Principal)" if i % 2 != 0 else "Volta (Principal -> Terminal)"
        
        veiculos_simulados.append({
            "prefixo": prefixo,
            "latitude": lat_var,
            "longitude": lon_var,
            "sentido": sentido
        })

    hora_atual = datetime.now().strftime("%H:%M:%S")

    return jsonify({
        "linha": codigo_linha,
        "total_onibus": len(veiculos_simulados),
        "veiculos": veiculos_simulados,
        "hora_sptrans": hora_atual,
        "mensagem": "Simulação de GPS ativa para testes na web."
    })

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=True, host='0.0.0.0', port=port)