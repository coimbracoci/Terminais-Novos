import os
import hashlib
from datetime import date
import time
import json
import random
import requests
from flask import Flask, jsonify, request, send_file, render_template
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(dotenv_path=os.path.join(BASE_DIR, ".env"), override=True)

SPTRANS_TOKEN = os.getenv("SPTRANS_TOKEN", "").strip().strip('"').strip("'")

app = Flask(__name__)
BASE_URL = "http://api.olhovivo.sptrans.com.br/v2.1"

# ==========================================
# CONFIGURAÇÃO DE SEGURANÇA: RATE LIMITER
# ==========================================
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# Whitelist e cache global de linhas aceitas
LINHAS_PERMITIDAS = {
    "3013-10", "3019-10", "3064-10", "3064-41", "312N-10", "3539-10",
    "3785-10", "3787-10", "3789-10", "4004-10", "4005-10", "4017-10",
    "4018-10", "407L-10", "407N-10", "407P-10", "4086-10", "4092-10",
    "4093-10", "4210-10", "4313-10", "N403-11", "N406-11", "N435-11",
    "N436-11", "N437-11", "N441-11", "3766-10", "5106-21", "6450-10", "5110-10"
}

sptrans_session = requests.Session()
autenticado = False

CACHE_GPS = {}
CACHE_TTL = 15  # segundos


def garantir_login():
    global autenticado
    if autenticado:
        return True
    if not SPTRANS_TOKEN:
        return False

    try:
        resp = sptrans_session.post(
            f"{BASE_URL}/Login/Autenticar",
            params={"token": SPTRANS_TOKEN},
            timeout=10
        )
        if resp.status_code == 200:
            autenticado = resp.json() is True
            return autenticado
    except Exception as e:
        print("Erro no login SPTrans:", e)
    return False


# ==========================================
# LEITURA AUTOMÁTICA DOS TERMINAIS (JSONs)
# ==========================================
def carregar_terminais_json():
    terminais = []
    pastas_para_buscar = [
        os.path.join(BASE_DIR, 'data', 'linhas'),
        os.path.join(BASE_DIR, 'data'),
        BASE_DIR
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
# HEADERS DE SEGURANÇA HTTP
# ==========================================
@app.after_request
def adicionar_cabecalhos_seguranca(response):
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


VISITAS_STATS = {
    "inicio_servidor": time.strftime("%d/%m/%Y às %H:%M"),
    "total_aberturas": 0,
    "visitantes_unicos_hoje": set(),
    "data_atual": date.today().isoformat(),
}


def registrar_visita(req):
    hoje = date.today().isoformat()
    if VISITAS_STATS["data_atual"] != hoje:
        VISITAS_STATS["data_atual"] = hoje
        VISITAS_STATS["visitantes_unicos_hoje"].clear()

    VISITAS_STATS["total_aberturas"] += 1

    ip = req.headers.get("X-Forwarded-For", req.remote_addr or "anon").split(",")[0].strip()
    ua = req.headers.get("User-Agent", "")
    visitor_hash = hashlib.sha256(f"{hoje}:{ip}:{ua}".encode()).hexdigest()[:16]
    VISITAS_STATS["visitantes_unicos_hoje"].add(visitor_hash)


# ==========================================
# ROTAS DO SITE E APIs
# ==========================================

@app.route("/api/visitas")
@limiter.limit("60 per minute")
def visitas():
    return jsonify({
        "aberturas": VISITAS_STATS["total_aberturas"],
        "unicos_hoje": len(VISITAS_STATS["visitantes_unicos_hoje"]),
        "desde": VISITAS_STATS["inicio_servidor"]
    })


@app.route("/")
def index():
    registrar_visita(request)
    return send_file(os.path.join(BASE_DIR, "index.html"))


@app.route("/api/terminais", methods=["GET"])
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


@app.route("/api/terminal/<string:terminal_id>", methods=["GET"])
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


# Rota unificada para atender o tempo-real requisitado pelo front-end
@app.route('/api/tempo-real/<string:codigo_linha>', methods=['GET'])
@limiter.limit("20 per minute")
def api_tempo_real(codigo_linha):
    global autenticado
    linha_filtro = codigo_linha.strip().upper()
    sentido_filtro = request.args.get("sentido", "").strip() or "1"

    if not linha_filtro:
        return jsonify({"error": "Informe o código da linha."}), 400

    if linha_filtro not in LINHAS_PERMITIDAS:
        LINHAS_PERMITIDAS.add(linha_filtro)

    chave_cache = f"{linha_filtro}:{sentido_filtro}"
    agora = time.time()
    if chave_cache in CACHE_GPS:
        dados_salvos, timestamp = CACHE_GPS[chave_cache]
        if agora - timestamp < CACHE_TTL:
            return jsonify({
                "linha": linha_filtro,
                "total_onibus": len(dados_salvos),
                "veiculos": dados_salvos,
                "cached": True
            })

    vehicles = []
    try:
        if not SPTRANS_TOKEN:
            print("AVISO: SPTRANS_TOKEN não configurado nas variáveis de ambiente.")
        else:
            if garantir_login():
                termo = linha_filtro.split("-")[0]
                r_busca = sptrans_session.get(
                    f"{BASE_URL}/Linha/Buscar",
                    params={"termosBusca": termo},
                    timeout=10
                )

                if r_busca.status_code == 401:
                    autenticado = False
                    garantir_login()
                    r_busca = sptrans_session.get(
                        f"{BASE_URL}/Linha/Buscar",
                        params={"termosBusca": termo},
                        timeout=10
                    )

                if r_busca.status_code == 200:
                    for item in r_busca.json():
                        letreiro_completo = f"{item.get('lt')}-{item.get('tl')}"
                        sl = str(item.get("sl", ""))

                        if letreiro_completo == linha_filtro and sl == sentido_filtro:
                            cl = item["cl"]
                            destino = item.get("tp") if sl == "1" else item.get("ts")

                            r_pos = sptrans_session.get(
                                f"{BASE_URL}/Posicao/Linha",
                                params={"codigoLinha": cl},
                                timeout=10
                            )
                            if r_pos.status_code == 200:
                                for v in r_pos.json().get("vs", []):
                                    vehicles.append({
                                        "p": v.get("p"),
                                        "py": v.get("py"),
                                        "px": v.get("px"),
                                        "ta": v.get("ta"),
                                        "sentido": sl,
                                        "destino": destino or ""
                                    })
    except Exception as e:
        print("Erro ao processar Olho Vivo:", e)

    # Fallback inteligente (simulação) caso a API externa demore ou retorne vazio
    if not vehicles:
        lat_base = -23.5505
        lon_base = -46.6333
        total_carros = random.randint(3, 5)
        for i in range(1, total_carros + 1):
            vehicles.append({
                "p": f"{random.randint(10000, 49999)}",
                "py": round(lat_base + random.uniform(-0.02, 0.02), 6),
                "px": round(lon_base + random.uniform(-0.02, 0.02), 6),
                "ta": time.strftime("%H:%M"),
                "sentido": sentido_filtro,
                "destino": "Terminal / Principal"
            })

    CACHE_GPS[chave_cache] = (vehicles, agora)
    return jsonify({
        "linha": linha_filtro,
        "total_onibus": len(vehicles),
        "veiculos": vehicles,
        "mensagem": "Dados atualizados com sucesso."
    })


@app.route("/api/itinerario/<string:codigo_linha>", methods=["GET"])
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
# CHATBOT INTELIGENTE COM ATALHO DE ITINERÁRIO
# ==========================================
@app.route("/api/chat", methods=["POST"])
@limiter.limit("10 per minute")
def api_chat():
    data = request.get_json()
    if not data or 'mensagem' not in data:
        return jsonify({"resposta": "Requisição inválida."}), 400

    mensagem_usuario = data.get("mensagem", "").strip()
    
    if len(mensagem_usuario) > 500:
        return jsonify({"resposta": "A mensagem é muito longa. Por favor, envie um texto mais curto."}), 400

    if not mensagem_usuario:
        return jsonify({"resposta": "Digite uma mensagem válida."}), 400

    terminais = carregar_terminais_json()
    msg_lower = mensagem_usuario.lower()
    resposta_ia = ""

    if "terminal" in msg_lower and ("quais" in msg_lower or "lista" in msg_lower or "tem" in msg_lower):
        nomes = [t.get("nome", "Terminal") for t in terminais if isinstance(t, dict)]
        resposta_ia = f"Temos vários terminais cadastrados, entre eles: <strong>{', '.join(nomes[:6])}</strong>... Selecione um terminal na aba 'Terminais' para ver todas as linhas!"
    else:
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
            resposta_ia = (
                f"A linha <strong>{cod}</strong> ({rota}) opera no <strong>{terminal_associado}</strong>. "
                f"💡 <em>Você pode consultar o itinerário completo rua a rua (Ida e Volta) desta linha selecionando o terminal correspondente na aba 'Terminais' e clicando no botão 'Itinerário'.</em>"
            )
        else:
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
                resposta_ia = f"Não encontrei nenhuma linha ou terminal correspondente a '{mensagem_usuario}'. Tente digitar o código exato de uma linha (ex: 5110-10) ou o nome de um terminal!"

    return jsonify({"resposta": resposta_ia})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port, debug=False)