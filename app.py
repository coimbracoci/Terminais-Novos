import os
import json
import time
import html
import hashlib
from datetime import date

import requests
from flask import Flask, jsonify, request, render_template
from flask_limiter import Limiter
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# override=False: no Render, a variável de ambiente do painel tem prioridade sobre o .env
load_dotenv(dotenv_path=os.path.join(BASE_DIR, ".env"), override=False)

SPTRANS_TOKEN = os.getenv("SPTRANS_TOKEN", "").strip().strip('"').strip("'")
BASE_URL = "http://api.olhovivo.sptrans.com.br/v2.1"

app = Flask(__name__)


# ==========================================================
# RATE LIMITER (usa o IP real do visitante atrás do proxy do Render)
# ==========================================================
def ip_real():
    xff = request.headers.get("X-Forwarded-For", "")
    return xff.split(",")[0].strip() or request.remote_addr or "anon"


limiter = Limiter(
    key_func=ip_real,
    app=app,
    default_limits=["2000 per day", "300 per hour"],
    storage_uri="memory://",
)


@limiter.request_filter
def isentar_estaticos():
    # arquivos estáticos e health check não entram na contagem
    return request.path.startswith("/static") or request.path == "/health"


# ==========================================================
# HEADERS DE SEGURANÇA
# ==========================================================
@app.after_request
def adicionar_cabecalhos_seguranca(response):
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    return response


# ==========================================================
# TERMINAIS (terminais.json + data/linhas/*.json mesclados pelo id)
# ==========================================================
def _extrair_id(d, fallback=""):
    return str(d.get("id") or d.get("codigo") or d.get("terminal_id") or fallback)


def carregar_terminais_json():
    terminais_map = {}

    caminho_geral = os.path.join(BASE_DIR, "data", "terminais.json")
    if os.path.exists(caminho_geral):
        try:
            with open(caminho_geral, "r", encoding="utf-8") as f:
                dados = json.load(f)
            if isinstance(dados, dict):
                dados = [dados]
            for t in dados:
                if isinstance(t, dict):
                    terminais_map[_extrair_id(t)] = t
        except Exception as e:
            print(f"Erro ao ler terminais.json: {e}")

    pasta_linhas = os.path.join(BASE_DIR, "data", "linhas")
    if os.path.isdir(pasta_linhas):
        for arquivo in sorted(os.listdir(pasta_linhas)):
            if not arquivo.endswith(".json"):
                continue
            try:
                with open(os.path.join(pasta_linhas, arquivo), "r", encoding="utf-8") as f:
                    dado = json.load(f)
            except Exception as e:
                print(f"Erro ao ler {arquivo}: {e}")
                continue

            itens = dado if isinstance(dado, list) else [dado]
            for item in itens:
                if not isinstance(item, dict):
                    continue
                t_id = _extrair_id(item, fallback=arquivo[:-5])
                if t_id in terminais_map:
                    terminais_map[t_id].update(item)
                else:
                    print(f"[AVISO] {arquivo}: id '{t_id}' não existe em terminais.json")
                    terminais_map[t_id] = item

    return list(terminais_map.values())


def _regiao(t):
    return (
        t.get("regiao") or t.get("região") or t.get("Regiao")
        or t.get("Região") or t.get("zona") or t.get("Zona") or ""
    )


# ==========================================================
# ESTATÍSTICAS DE VISITA
# ==========================================================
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


# ==========================================================
# OLHO VIVO (SPTrans) — sem simulação: se falhar, o erro aparece
# ==========================================================
sptrans_session = requests.Session()
autenticado = False

CACHE_GPS = {}
CACHE_TTL = 15  # segundos


def garantir_login():
    global autenticado
    if autenticado:
        return True
    if not SPTRANS_TOKEN:
        raise RuntimeError("SPTRANS_TOKEN não configurado no servidor.")

    resp = sptrans_session.post(
        f"{BASE_URL}/Login/Autenticar",
        params={"token": SPTRANS_TOKEN},
        timeout=10,
    )
    resp.raise_for_status()
    autenticado = resp.json() is True
    if not autenticado:
        raise RuntimeError("SPTrans recusou o token (login retornou false).")
    return True


def sptrans_get(caminho, params):
    """GET autenticado; refaz o login uma vez se a sessão expirou (401)."""
    global autenticado
    for _ in range(2):
        garantir_login()
        r = sptrans_session.get(f"{BASE_URL}{caminho}", params=params, timeout=10)
        if r.status_code == 401:
            autenticado = False
            continue
        r.raise_for_status()
        return r.json()
    raise RuntimeError("SPTrans retornou 401 mesmo após novo login.")


def buscar_veiculos_core(linha_filtro, sentido_filtro=""):
    """
    linha_filtro: ex. '5105-10'
    sentido_filtro: '1' (ida), '2' (volta) ou '' (ambos)
    """
    linha_filtro = linha_filtro.strip().upper()
    sentido_filtro = str(sentido_filtro or "").strip()

    chave = f"{linha_filtro}:{sentido_filtro or 'ambos'}"
    agora = time.time()
    if chave in CACHE_GPS and agora - CACHE_GPS[chave][1] < CACHE_TTL:
        return CACHE_GPS[chave][0]

    veiculos, hora = [], ""
    termo = linha_filtro.split("-")[0]

    for item in sptrans_get("/Linha/Buscar", {"termosBusca": termo}):
        if f"{item.get('lt')}-{item.get('tl')}" != linha_filtro:
            continue

        sl = str(item.get("sl", ""))
        if sentido_filtro and sl != sentido_filtro:
            continue

        # sl=1: Terminal Principal -> Secundário | sl=2: Secundário -> Principal
        destino = item.get("ts") if sl == "1" else item.get("tp")

        pos = sptrans_get("/Posicao/Linha", {"codigoLinha": item["cl"]})
        hora = pos.get("hr", hora)

        for v in pos.get("vs") or []:
            if v.get("py") is None or v.get("px") is None:
                continue
            veiculos.append({
                "prefixo": v.get("p"),
                "latitude": v.get("py"),
                "longitude": v.get("px"),
                "atualizado_em": v.get("ta"),
                "acessivel": v.get("a"),
                "sentido": "Ida" if sl == "1" else "Volta",
                "destino": destino or "",
            })

    resultado = {"veiculos": veiculos, "hora": hora}
    CACHE_GPS[chave] = (resultado, agora)
    return resultado


def _linha_valida(codigo):
    return bool(codigo) and len(codigo) <= 15 and all(c.isalnum() or c == "-" for c in codigo)


# ==========================================================
# ROTAS
# ==========================================================
@app.route("/health")
def health():
    return "ok", 200


@app.route("/")
def index():
    registrar_visita(request)
    return render_template("index.html")


@app.route("/api/visitas")
@limiter.limit("60 per minute")
def visitas():
    return jsonify({
        "aberturas": VISITAS_STATS["total_aberturas"],
        "unicos_hoje": len(VISITAS_STATS["visitantes_unicos_hoje"]),
        "desde": VISITAS_STATS["inicio_servidor"],
    })


@app.route("/api/terminais", methods=["GET"])
@limiter.limit("60 per minute")
def api_terminais():
    lista = []
    for t in carregar_terminais_json():
        if not isinstance(t, dict):
            continue
        t_id = t.get("id") or t.get("codigo") or t.get("terminal_id")
        if t_id is None:
            continue
        lista.append({
            "id": t_id,
            "nome": t.get("nome") or t.get("name") or "Terminal",
            "regiao": _regiao(t),
        })
    return jsonify(lista)


@app.route("/api/terminal/<string:terminal_id>", methods=["GET"])
@limiter.limit("60 per minute")
def api_detalhe_terminal(terminal_id):
    if not terminal_id or ".." in terminal_id or "/" in terminal_id:
        return jsonify({"erro": "ID de terminal inválido."}), 400

    for t in carregar_terminais_json():
        if not isinstance(t, dict) or _extrair_id(t) != str(terminal_id):
            continue

        historico = (
            t.get("historico") or t.get("historia")
            or t.get("descricao") or t.get("sobre") or "Informações do terminal."
        )

        linhas = []
        for l in (t.get("linhas") or t.get("lines") or []):
            if isinstance(l, dict):
                linhas.append({
                    "code": l.get("code") or l.get("codigo") or l.get("numero") or "",
                    "route": l.get("route") or l.get("rota") or l.get("nome") or l.get("destino") or "",
                    "highlight": l.get("highlight") or l.get("destaque") or False,
                })

        return jsonify({
            "id": _extrair_id(t),
            "nome": t.get("nome") or t.get("name") or "Terminal",
            "regiao": _regiao(t),
            "historico": historico,
            "linhas": linhas,
        })

    return jsonify({"erro": "Terminal não encontrado."}), 404


@app.route("/api/tempo-real/<string:codigo_linha>", methods=["GET"])
@limiter.limit("30 per minute")
def api_tempo_real(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not _linha_valida(codigo_linha):
        return jsonify({"erro": "Código de linha inválido."}), 400

    try:
        res = buscar_veiculos_core(codigo_linha, request.args.get("sentido", ""))
    except Exception as e:
        app.logger.exception("Olho Vivo falhou")
        return jsonify({"erro": f"Olho Vivo indisponível: {e}"}), 502

    return jsonify({
        "linha": codigo_linha,
        "total_onibus": len(res["veiculos"]),
        "veiculos": res["veiculos"],
        "hora_sptrans": res["hora"],
    })


@app.route("/api/olhovivo", methods=["GET"])
@limiter.limit("30 per minute")
def olhovivo():
    # Mantida por compatibilidade: devolve o mesmo formato de /api/tempo-real
    linha = request.args.get("linha", "").strip().upper()
    if not _linha_valida(linha):
        return jsonify({"erro": "Informe um código de linha válido."}), 400
    try:
        res = buscar_veiculos_core(linha, request.args.get("sentido", ""))
    except Exception as e:
        app.logger.exception("Olho Vivo falhou")
        return jsonify({"erro": f"Olho Vivo indisponível: {e}"}), 502
    return jsonify({
        "linha": linha,
        "total_onibus": len(res["veiculos"]),
        "veiculos": res["veiculos"],
        "hora_sptrans": res["hora"],
    })


@app.route("/api/debug/olhovivo")
@limiter.limit("5 per minute")
def debug_olhovivo():
    """Diagnóstico: remova depois de resolver."""
    info = {"token_configurado": bool(SPTRANS_TOKEN)}
    try:
        r = requests.post(
            f"{BASE_URL}/Login/Autenticar",
            params={"token": SPTRANS_TOKEN},
            timeout=10,
        )
        info.update(status=r.status_code, corpo=r.text[:200])
    except Exception as e:
        info["excecao"] = repr(e)
    return jsonify(info)


@app.route("/api/itinerario/<string:codigo_linha>", methods=["GET"])
@limiter.limit("30 per minute")
def api_itinerario(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not _linha_valida(codigo_linha):
        return jsonify({"erro": "Código inválido."}), 400
    # A API Olho Vivo não fornece ruas; isso exigiria o GTFS da SPTrans (shapes/stops).
    return jsonify({"erro": True, "mensagem": "Itinerário detalhado em estruturação."})


# ==========================================================
# CHATBOT (respostas por regras, sem IA externa)
# ==========================================================
@app.route("/api/chat", methods=["POST"])
@limiter.limit("20 per minute")
def api_chat():
    data = request.get_json(silent=True)
    if not data or "mensagem" not in data:
        return jsonify({"resposta": "Requisição inválida."}), 400

    mensagem = str(data.get("mensagem", "")).strip()
    if not mensagem:
        return jsonify({"resposta": "Digite uma mensagem válida."}), 400
    if len(mensagem) > 500:
        return jsonify({"resposta": "A mensagem é muito longa. Por favor, envie um texto mais curto."}), 400

    terminais = [t for t in carregar_terminais_json() if isinstance(t, dict)]
    msg_lower = mensagem.lower()

    # 1) Lista de terminais
    if "terminal" in msg_lower and any(p in msg_lower for p in ("quais", "lista", "tem")):
        nomes = [html.escape(t.get("nome", "Terminal")) for t in terminais]
        resposta = (
            f"Temos vários terminais cadastrados, entre eles: <strong>{', '.join(nomes[:6])}</strong>... "
            "Selecione um terminal na aba 'Terminais' para ver todas as linhas!"
        )
        return jsonify({"resposta": resposta})

    # 2) Código de linha
    for t in terminais:
        for l in (t.get("linhas") or t.get("lines") or []):
            codigo = str(l.get("code", "") or l.get("codigo", "")).strip()
            if codigo and codigo.lower() in msg_lower:
                rota = l.get("route") or l.get("rota") or ""
                resposta = (
                    f"A linha <strong>{html.escape(codigo)}</strong> ({html.escape(rota)}) opera no "
                    f"<strong>{html.escape(t.get('nome', 'Terminal'))}</strong>. "
                    "💡 <em>Para ver a posição dos ônibus, use o botão 'Ao Vivo' do cartão da linha "
                    "ou a aba 'Olho Vivo'.</em>"
                )
                return jsonify({"resposta": resposta})

    # 3) Nome de terminal
    for t in terminais:
        nome = t.get("nome", "")
        if nome and nome.lower() in msg_lower:
            total = len(t.get("linhas") or t.get("lines") or [])
            resposta = (
                f"O <strong>{html.escape(nome)}</strong> ({html.escape(_regiao(t))}) possui {total} linhas "
                "cadastradas. Você pode explorá-las na aba 'Terminais'."
            )
            return jsonify({"resposta": resposta})

    resposta = (
        f"Não encontrei nenhuma linha ou terminal correspondente a '{html.escape(mensagem)}'. "
        "Tente digitar o código exato de uma linha (ex: 5020-10) ou o nome de um terminal!"
    )
    return jsonify({"resposta": resposta})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port, debug=False)