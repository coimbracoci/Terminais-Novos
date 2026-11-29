from flask import Flask, render_template, jsonify, request
import requests
import json
import os
import glob
import unicodedata
from dotenv import load_dotenv

app = Flask(__name__)

# Token da API Olho Vivo (substitua pelo seu token real da SPTrans quando for usar em produção)
SPTRANS_TOKEN = os.getenv("SPTRANS_TOKEN")
AUTH_URL = f"http://api.sptrans.com.br/v2.1/Login/Autenticar?token={SPTRANS_TOKEN}"
BASE_API_URL = f"http://api.sptrans.com.br/v2.1"

# Sessão HTTP para manter o cookie de autenticação ativo
session = requests.Session()
is_authenticated = False

def authenticate_sptrans():
    global is_authenticated
    try:
        response = session.post(AUTH_URL, timeout=5)
        if response.status_code == 200 and response.text.lower() == "true":
            is_authenticated = True
            print("[SPTrans] Autenticado com sucesso!")
        else:
            is_authenticated = False
            print("[SPTrans] Falha na autenticação (Token inválido ou recusado).")
    except Exception as e:
        is_authenticated = False
        print(f"[SPTrans] Aviso: Sem conexão com a API externa da SPTrans. (O site continuará rodando normalmente offline).")

def remover_acentos(texto):
    return ''.join(
        c for c in unicodedata.normalize('NFD', texto)
        if unicodedata.category(c) != 'Mn'
    ).lower()

# Rota principal: entrega o front-end dinâmico
@app.route('/')
def index():
    return render_template('index.html')

# Rota de API para listar todos os terminais cadastrados
@app.route('/api/terminais', methods=['GET'])
def get_terminais():
    path = os.path.join('data', 'terminais.json')
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            return jsonify(json.load(f))
    return jsonify({"erro": "Base de terminais em construção."}), 404

# Rota de API para carregar as linhas de um terminal específico
@app.route('/api/terminal/<string:terminal_id>', methods=['GET'])
def get_terminal_data(terminal_id):
    filename = f"{terminal_id.replace('-', '_')}.json"
    path = os.path.join('data', 'linhas', filename)
    if os.path.exists(path):
        with open(path, 'r', encoding='utf-8') as f:
            return jsonify(json.load(f))
    return jsonify({"erro": "Terminal não encontrado."}), 404

# Rota de Chatbot Inteligente (varre todos os JSONs)
@app.route('/api/chat', methods=['POST'])
def chat_bot():
    dados_req = request.get_json()
    pergunta = dados_req.get('mensagem', '').strip()
    terminal_ativo = dados_req.get('terminal_ativo', '')

    if not pergunta:
        return jsonify({"resposta": "Digite o número de uma linha, um destino ou o nome de um terminal para eu pesquisar."})

    query = remover_acentos(pergunta)
    
    arquivos = glob.glob(os.path.join('data', 'linhas', '*.json'))
    todos_terminais = []
    for arq in arquivos:
        with open(arq, 'r', encoding='utf-8') as f:
            todos_terminais.append(json.load(f))

    # 1. Total de linhas
    if any(p in query for p in ['quantas linhas', 'total de linhas', 'quantidade']):
        total_geral = sum(len(t.get('linhas', [])) for t in todos_terminais)
        term_atual = next((t for t in todos_terminais if t['id'] == terminal_ativo), None)
        if term_atual:
            return jsonify({
                "resposta": f"O <strong>{term_atual['nome']}</strong> possui <strong>{len(term_atual['linhas'])} linhas</strong> cadastradas. No sistema Mobilidade SP inteiro, já temos <strong>{total_geral} linhas</strong> mapeadas!"
            })

    # 2. Linhas noturnas
    if any(p in query for p in ['noturna', 'noturnas', 'madrugada', 'corujao']):
        term_atual = next((t for t in todos_terminais if t['id'] == terminal_ativo), None)
        if term_atual:
            noturnas = [l for l in term_atual['linhas'] if l['code'].startswith('N')]
            if noturnas:
                lista = "<br>".join([f"• <strong>{l['code']}</strong>: {l['route']}" for l in noturnas])
                return jsonify({
                    "resposta": f"No <strong>{term_atual['nome']}</strong>, encontrei {len(noturnas)} linhas noturnas:<br>{lista}"
                })

    # 3. Busca global por linha ou destino
    palavras_chave = [p for p in query.split() if len(p) > 2 and p not in ['qual', 'quais', 'linha', 'linhas', 'onibus', 'vai', 'para', 'pro', 'pra', 'terminal', 'term', 'tem', 'onde']]
    if not palavras_chave:
        palavras_chave = [query]

    resultados = []
    for term in todos_terminais:
        for linha in term.get('linhas', []):
            texto_busca = remover_acentos(f"{linha['code']} {linha['route']}")
            if all(palavra in texto_busca for palavra in palavras_chave):
                resultados.append({
                    "terminal": term['nome'],
                    "code": linha['code'],
                    "route": linha['route'],
                    "highlight": linha.get('highlight', False)
                })

    if resultados:
        exibidos = resultados[:8]
        lista_html = "<br>".join([
            f"• <strong>{r['code']}</strong> ({r['route']}) — <em>{r['terminal']}</em>"
            for r in exibidos
        ])
        extra = f"<br><br><em>Mostrando 8 de {len(resultados)} linhas encontradas.</em>" if len(resultados) > 8 else ""
        return jsonify({
            "resposta": f"Encontrei as seguintes opções na base do Mobilidade SP:<br><br>{lista_html}{extra}"
        })

    return jsonify({
        "resposta": "Não encontrei nenhuma linha com esses termos nos terminais cadastrados. Tente pesquisar pelo código (ex: <em>4210-10</em>) ou por um destino (ex: <em>Itaquera, Pinheiros</em>)."
    })

# Rota de Tempo Real (Integração com API Olho Vivo)
@app.route('/api/tempo-real/<string:codigo_linha>', methods=['GET'])
def get_tempo_real(codigo_linha):
    global is_authenticated
    if not is_authenticated:
        authenticate_sptrans()

    try:
        busca_url = f"{BASE_API_URL}/Linha/Buscar?termosBusca={codigo_linha}"
        resp_busca = session.get(busca_url)

        if resp_busca.status_code == 401:
            authenticate_sptrans()
            resp_busca = session.get(busca_url)

        linhas_encontradas = resp_busca.json()
        if not linhas_encontradas:
            return jsonify({"erro": "Linha não localizada na base em tempo real da SPTrans."}), 404

        veiculos_totais = []
        hora_consulta = ""

        for item in linhas_encontradas:
            cl = item['cl']
            sentido = "Ida" if item['sl'] == 1 else "Volta"
            destino = item['tp'] if item['sl'] == 1 else item['ts']

            pos_url = f"{BASE_API_URL}/Posicao/Linha?codigoLinha={cl}"
            resp_pos = session.get(pos_url).json()

            hora_consulta = resp_pos.get('hr', hora_consulta)
            for v in resp_pos.get('vs', []):
                veiculos_totais.append({
                    "prefixo": v['p'],
                    "acessivel": v['a'],
                    "latitude": v['py'],
                    "longitude": v['px'],
                    "sentido": sentido,
                    "destino": destino,
                    "atualizado_em": v['ta']
                })

        return jsonify({
            "linha": codigo_linha,
            "hora_sptrans": hora_consulta,
            "total_onibus": len(veiculos_totais),
            "veiculos": veiculos_totais
        })

    except Exception as e:
        return jsonify({"erro": f"Falha na comunicação com a SPTrans: {str(e)}"}), 500

if __name__ == '__main__':
    authenticate_sptrans()
    app.run(debug=True, port=5000)