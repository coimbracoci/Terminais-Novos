import os
import re
import hmac
import json
import time
import math
import html
import secrets
import hashlib
import threading
import unicodedata
from collections import deque
from urllib.parse import urlparse
from datetime import date, datetime, timezone, timedelta

import requests
from flask import Flask, jsonify, request, render_template, make_response
from flask_limiter import Limiter
from werkzeug.middleware.proxy_fix import ProxyFix
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# override=False: no Render, a variável de ambiente do painel tem prioridade sobre o .env
load_dotenv(dotenv_path=os.path.join(BASE_DIR, ".env"), override=False)

SPTRANS_TOKEN = os.getenv("SPTRANS_TOKEN", "").strip().strip('"').strip("'")
BASE_URL = "http://api.olhovivo.sptrans.com.br/v2.1"
APP_SECRET = os.getenv("APP_SECRET", "").encode("utf-8") or secrets.token_bytes(32)

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # 16 KB máx. por requisição (anti-DoS)


# ==========================================================
# RATE LIMITER E PROTEÇÃO ANTI-DoS / DDoS / PROBES
# ==========================================================
def ip_real():
    # ProxyFix resolve 1 salto de proxy confiável; não confia em XFF arbitrário do cliente
    return request.remote_addr or "anon"


limiter = Limiter(
    key_func=ip_real,
    app=app,
    default_limits=["4000 per day", "600 per hour"],
    storage_uri="memory://",
)


@limiter.request_filter
def isentar_estaticos():
    return request.path.startswith("/static") or request.path == "/health"


_ABUSE_LOCK = threading.Lock()
_ABUSE_STATE = {}  # ip -> {"hits": deque, "strikes": int, "blocked_until": float}
_MAX_TRACKED_IPS = 10000
_BURST_WINDOW_S = 5.0
_BURST_MAX_REQS = 40
_BLOCK_SECONDS = 300

_ID_SEGURO_RE = re.compile(r"^[A-Za-z0-9_\-ÁÉÍÓÚÂÊÔÃÕÇáéíóúâêôãõç]{1,50}$")
_LINHA_SEGURO_RE = re.compile(r"^[A-Za-z0-9-]{2,12}$")
_PROBE_PADROES = (
    "\\admin", "/admin", "/administrator", "/wp-admin", "/wp-login",
    "/phpmyadmin", "/.env", "/.git", "/actuator", "/server-status",
    "../", "..\\", "%5c", "%2e%2e", "\x00", "<script", "javascript:",
    "onerror=", "onload=", "union select", "' or '1'='1",
)
_EXEMPT_CSRF_PATHS = {"/", "/health"}


def _tem_payload_suspeito(texto):
    if not texto:
        return False
    low = texto.lower()
    return any(p in low for p in _PROBE_PADROES)


def _registrar_e_checar_abuso(ip, strike=False):
    agora = time.time()
    with _ABUSE_LOCK:
        if len(_ABUSE_STATE) > _MAX_TRACKED_IPS:
            exp = [k for k, v in _ABUSE_STATE.items() if v["blocked_until"] < agora and (not v["hits"] or agora - v["hits"][-1] > 60)]
            for k in exp[:2000]:
                del _ABUSE_STATE[k]
            if len(_ABUSE_STATE) > _MAX_TRACKED_IPS:
                _ABUSE_STATE.clear()

        st = _ABUSE_STATE.setdefault(ip, {"hits": deque(), "strikes": 0, "blocked_until": 0.0})
        if st["blocked_until"] > agora:
            return int(st["blocked_until"] - agora) + 1

        if strike:
            st["strikes"] += 1
            if st["strikes"] >= 3:
                st["blocked_until"] = agora + _BLOCK_SECONDS
                st["strikes"] = 0
                return _BLOCK_SECONDS
            return 0

        hits = st["hits"]
        while hits and agora - hits[0] > _BURST_WINDOW_S:
            hits.popleft()
        hits.append(agora)
        if len(hits) > _BURST_MAX_REQS:
            st["blocked_until"] = agora + 60
            return 60
        return 0


def _gerar_sid():
    return secrets.token_urlsafe(24)


def _assinar_token_sessao(sid):
    return hmac.new(APP_SECRET, sid.encode("utf-8"), hashlib.sha256).hexdigest()


def _validar_requisicao_api():
    # Valida Origin/Referer quando presente (anti-CSRF)
    host_esperado = request.host.split(":")[0].lower()
    for hdr in ("Origin", "Referer"):
        val = request.headers.get(hdr, "").strip()
        if val:
            parsed = urlparse(val)
            if parsed.hostname and parsed.hostname.lower() != host_esperado:
                return False

    # Valida token HMAC vinculado ao cookie HttpOnly emitido na página principal
    sid = request.cookies.get("mobilidade_sid", "")
    token = request.headers.get("X-App-Token", "")
    if not sid or not token:
        return False
    esperado = _assinar_token_sessao(sid)
    return hmac.compare_digest(token, esperado)


@app.before_request
def protecao_entrada_global():
    if request.path.startswith("/static") or request.path == "/health":
        return None

    ip = ip_real()

    espera = _registrar_e_checar_abuso(ip, strike=False)
    if espera > 0:
        resp = jsonify({"erro": "Muitas requisições em sequência. Aguarde alguns instantes."})
        resp.status_code = 429
        resp.headers["Retry-After"] = str(espera)
        return resp

    # Limites de tamanho contra flood de URI/query
    if len(request.path) > 256 or len(request.query_string) > 512:
        _registrar_e_checar_abuso(ip, strike=True)
        return jsonify({"erro": "Requisição excede o tamanho permitido."}), 400

    raw_uri = request.environ.get("RAW_URI") or request.full_path or ""
    if _tem_payload_suspeito(request.path) or _tem_payload_suspeito(raw_uri) or _tem_payload_suspeito(request.query_string.decode("utf-8", "ignore")):
        _registrar_e_checar_abuso(ip, strike=True)
        return jsonify({"erro": "Requisição bloqueada por política de segurança."}), 403

    if request.method == "POST":
        corpo_txt = request.get_data(cache=True, as_text=True) or ""
        if _tem_payload_suspeito(corpo_txt):
            _registrar_e_checar_abuso(ip, strike=True)
            return jsonify({"erro": "Conteúdo bloqueado por política de segurança."}), 403

    if request.path.startswith("/api/") and request.path not in _EXEMPT_CSRF_PATHS:
        if not _validar_requisicao_api():
            return jsonify({"erro": "Acesso não autorizado."}), 403

    return None


# ==========================================================
# HEADERS DE SEGURANÇA E TRATAMENTO SEGURO DE ERROS
# ==========================================================
@app.after_request
def adicionar_cabecalhos_seguranca(response):
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(self), payment=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://unpkg.com https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com data:; "
        "img-src 'self' data: https://*.tile.openstreetmap.org https://unpkg.com; "
        "connect-src 'self'; "
        "frame-ancestors 'self';"
    )
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(429)
@app.errorhandler(500)
def erro_json_seguro(err):
    code = getattr(err, "code", 500) or 500
    mensagens = {
        400: "Requisição inválida.",
        403: "Acesso negado.",
        404: "Recurso não encontrado.",
        405: "Método não permitido.",
        413: "Tamanho da requisição excedido.",
        429: "Limite de requisições atingido. Aguarde um instante.",
        500: "Erro interno ao processar a solicitação.",
    }
    return jsonify({"erro": mensagens.get(code, "Erro na requisição.")}), code


# ==========================================================
# TERMINAIS (terminais.json + data/linhas/*.json mesclados pelo NOME DO ARQUIVO)
# ==========================================================
def _extrair_id(d, fallback=""):
    return str(d.get("id") or d.get("codigo") or d.get("terminal_id") or fallback)


def _norm(s):
    """'Pínheiros', 'pinheiros', 'cidade-tiradentes' -> chave comparável."""
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode()
    return s.strip().lower().replace("-", "_")


_TERMINAIS_CACHE = {"assinatura": None, "dados": []}


_TRILHOS_CACHE = {"assinatura": None, "dados": []}


def _carregar_conjunto_terminais(arquivo_indice, pasta_detalhes, cache_dict, tipo_padrao):
    caminho_geral = os.path.join(BASE_DIR, "data", arquivo_indice)
    pasta = os.path.join(BASE_DIR, "data", pasta_detalhes)
    caminhos = [caminho_geral]
    if os.path.isdir(pasta):
        caminhos += [
            os.path.join(pasta, f)
            for f in sorted(os.listdir(pasta))
            if f.endswith(".json")
        ]
    assinatura = tuple((c, os.path.getmtime(c)) for c in caminhos if os.path.exists(c))
    if cache_dict["assinatura"] == assinatura:
        return cache_dict["dados"]

    terminais_map = {}
    if os.path.exists(caminho_geral):
        try:
            with open(caminho_geral, "r", encoding="utf-8") as f:
                dados = json.load(f)
            if isinstance(dados, dict):
                dados = [dados]
            for t in dados:
                if isinstance(t, dict):
                    t_copia = dict(t)
                    t_copia["tipo"] = tipo_padrao
                    terminais_map[_extrair_id(t_copia)] = t_copia
        except Exception as e:
            print(f"Erro ao ler {arquivo_indice}: {e}")

    por_norm = {_norm(k): k for k in terminais_map}

    if os.path.isdir(pasta):
        for arquivo in sorted(os.listdir(pasta)):
            if not arquivo.endswith(".json"):
                continue
            try:
                with open(os.path.join(pasta, arquivo), "r", encoding="utf-8") as f:
                    dado = json.load(f)
            except Exception as e:
                print(f"Erro ao ler {arquivo}: {e}")
                continue

            stem = arquivo[:-5]
            for item in (dado if isinstance(dado, list) else [dado]):
                if not isinstance(item, dict):
                    continue
                chave = por_norm.get(_norm(stem)) or por_norm.get(_norm(item.get("id", "")))
                if chave:
                    terminais_map[chave].update(item)
                    terminais_map[chave]["id"] = chave
                    terminais_map[chave]["tipo"] = tipo_padrao
                else:
                    item_copia = dict(item)
                    item_copia["tipo"] = tipo_padrao
                    terminais_map[_extrair_id(item_copia, fallback=stem)] = item_copia

    resultado = list(terminais_map.values())
    cache_dict["assinatura"] = assinatura
    cache_dict["dados"] = resultado
    return resultado


def carregar_terminais_json():
    return _carregar_conjunto_terminais("terminais.json", "linhas", _TERMINAIS_CACHE, "SPTrans")


def carregar_trilhos_json():
    return _carregar_conjunto_terminais("terminais_metro_cptm.json", "linhas_metrocptm", _TRILHOS_CACHE, "Metrô/CPTM")


def carregar_todos_terminais():
    return carregar_terminais_json() + carregar_trilhos_json()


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
_MAX_VISITANTES_SET = 50000


def registrar_visita(req):
    hoje = date.today().isoformat()
    if VISITAS_STATS["data_atual"] != hoje:
        VISITAS_STATS["data_atual"] = hoje
        VISITAS_STATS["visitantes_unicos_hoje"].clear()

    VISITAS_STATS["total_aberturas"] += 1

    if len(VISITAS_STATS["visitantes_unicos_hoje"]) < _MAX_VISITANTES_SET:
        ip = ip_real()
        ua = req.headers.get("User-Agent", "")[:120]
        visitor_hash = hashlib.sha256(f"{hoje}:{ip}:{ua}".encode()).hexdigest()[:16]
        VISITAS_STATS["visitantes_unicos_hoje"].add(visitor_hash)


# ==========================================================
# OLHO VIVO (SPTrans) — sem simulação: dados fiéis à API oficial
# ==========================================================
sptrans_session = requests.Session()
autenticado = False
_sptrans_lock = threading.Lock()
_cache_lock = threading.Lock()
_upstream_sem = threading.BoundedSemaphore(8)
_upstream_circuit = {"falhas": 0, "aberto_ate": 0.0}

CACHE_GPS = {}
CACHE_TTL = 4  # segundos (janela mínima anti-rajada mantendo GPS em tempo real)
CACHE_LINHAS_META = {}
CACHE_META_TTL = 300  # segundos para metadados estáticos da linha e paradas
CACHE_TRACADO = {}
CACHE_TRACADO_TTL = 600  # segundos para traçado viário entre paradas oficiais
HIST_GPS = {}  # rastro real observado por (linha, sl, prefixo)
HIST_GPS_TTL = 1800  # 30 minutos
_MAX_CACHE_ENTRIES = 400
TZ_SP = timezone(timedelta(hours=-3))


def _podar_cache(cache_dict):
    if len(cache_dict) > _MAX_CACHE_ENTRIES:
        excesso = len(cache_dict) - _MAX_CACHE_ENTRIES
        for k in list(cache_dict.keys())[:excesso]:
            del cache_dict[k]


def garantir_login():
    global autenticado
    if autenticado:
        return True
    if not SPTRANS_TOKEN:
        raise RuntimeError("Token externo ausente.")

    resp = sptrans_session.post(
        f"{BASE_URL}/Login/Autenticar",
        params={"token": SPTRANS_TOKEN},
        timeout=8,
    )
    resp.raise_for_status()
    autenticado = resp.json() is True
    if not autenticado:
        raise RuntimeError("Falha na autenticação externa.")
    return True


def sptrans_get(caminho, params):
    """GET autenticado com lock, semáforo de concorrência e circuit breaker."""
    global autenticado
    agora = time.time()
    if _upstream_circuit["aberto_ate"] > agora:
        raise RuntimeError("Serviço externo em resfriamento temporário.")
    if not _upstream_sem.acquire(timeout=3):
        raise RuntimeError("Muitas consultas simultâneas.")
    try:
        with _sptrans_lock:
            for _ in range(2):
                garantir_login()
                r = sptrans_session.get(f"{BASE_URL}{caminho}", params=params, timeout=8)
                if r.status_code == 401:
                    autenticado = False
                    continue
                r.raise_for_status()
                _upstream_circuit["falhas"] = 0
                return r.json()
        raise RuntimeError("Sessão externa recusada.")
    except Exception:
        _upstream_circuit["falhas"] += 1
        if _upstream_circuit["falhas"] >= 6:
            _upstream_circuit["aberto_ate"] = time.time() + 15
            _upstream_circuit["falhas"] = 0
        raise
    finally:
        _upstream_sem.release()


def _coordenada_valida_sp(lat, lon):
    """Filtra pacotes GPS nulos, (0, 0) ou fora da Região Metropolitana de São Paulo."""
    try:
        lat_f = float(lat)
        lon_f = float(lon)
    except (TypeError, ValueError):
        return None
    if not (math.isfinite(lat_f) and math.isfinite(lon_f)):
        return None
    if lat_f == 0.0 or lon_f == 0.0:
        return None
    if not (-24.3 <= lat_f <= -23.1 and -47.4 <= lon_f <= -45.9):
        return None
    return lat_f, lon_f


def _parse_ta(ta_str):
    """Converte timestamp UTC da SPTrans ('ta') para horário de Brasília e idade em segundos."""
    if not ta_str:
        return "", None, ""
    texto = str(ta_str).strip()
    try:
        iso = texto[:-1] + "+00:00" if texto.endswith("Z") else texto
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        dt_sp = dt_utc.astimezone(TZ_SP)
        idade = max(0, int((datetime.now(timezone.utc) - dt_utc).total_seconds()))
        return dt_sp.strftime("%H:%M:%S"), idade, dt_utc.isoformat()
    except Exception:
        return "", None, texto


def _formatar_letreiro(item):
    lt = str(item.get("lt") or "").strip().upper()
    tl = str(item.get("tl") or "").strip().upper()
    return f"{lt}-{tl}" if tl else lt


def _distancia_metros(lat1, lon1, lat2, lon2):
    """Distância aproximada em metros via Haversine."""
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def _ordenar_paradas_para_rota(paradas, previsoes_por_cp=None):
    """Ordena paradas oficiais ao longo do eixo principal e orienta por horários previstos quando houver."""
    unicas = []
    for p in paradas:
        if all(_distancia_metros(p["latitude"], p["longitude"], u["latitude"], u["longitude"]) >= 25 for u in unicas):
            unicas.append(p)
    if len(unicas) < 2:
        return unicas, False

    # Encontra o par mais distante para definir o eixo geométrico principal
    max_d = -1.0
    p_a, p_b = unicas[0], unicas[-1]
    for i in range(len(unicas)):
        for j in range(i + 1, len(unicas)):
            d = _distancia_metros(unicas[i]["latitude"], unicas[i]["longitude"], unicas[j]["latitude"], unicas[j]["longitude"])
            if d > max_d:
                max_d = d
                p_a, p_b = unicas[i], unicas[j]

    dx = p_b["longitude"] - p_a["longitude"]
    dy = p_b["latitude"] - p_a["latitude"]
    denom = dx * dx + dy * dy or 1e-12
    ordenadas = sorted(
        unicas,
        key=lambda p: ((p["longitude"] - p_a["longitude"]) * dx + (p["latitude"] - p_a["latitude"]) * dy) / denom,
    )

    # Verifica se algum carro possui previsão crescente entre paradas para travar a orientação
    orientada = False
    if previsoes_por_cp:
        idx_por_cp = {p["codigo"]: idx for idx, p in enumerate(ordenadas)}
        tempos_por_carro = {}
        for cp, prevs in previsoes_por_cp.items():
            if cp not in idx_por_cp:
                continue
            for pv in prevs:
                tempos_por_carro.setdefault(pv["prefixo"], []).append((pv["horario"], idx_por_cp[cp]))
        votos = 0
        for pts in tempos_por_carro.values():
            if len(pts) < 2:
                continue
            pts.sort()
            delta = pts[-1][1] - pts[0][1]
            if delta > 0:
                votos += 1
            elif delta < 0:
                votos -= 1
        if votos < 0:
            ordenadas.reverse()
            orientada = True
        elif votos > 0:
            orientada = True

    return ordenadas, orientada


def _consultar_osrm_rota(paradas_lista):
    if len(paradas_lista) < 2:
        return None, float("inf")
    coords_str = ";".join(f"{p['longitude']},{p['latitude']}" for p in paradas_lista)
    resp = requests.get(
        f"https://router.project-osrm.org/route/v1/driving/{coords_str}",
        params={"overview": "full", "geometries": "geojson"},
        timeout=4,
    )
    if not resp.ok:
        return None, float("inf")
    dados = resp.json()
    rotas = dados.get("routes") or []
    if not rotas:
        return None, float("inf")
    geom = rotas[0].get("geometry", {}).get("coordinates") or []
    pontos = [[round(pt[1], 6), round(pt[0], 6)] for pt in geom if len(pt) >= 2]
    return pontos, float(rotas[0].get("distance") or float("inf"))


def _obter_tracado_por_paradas(linha_filtro, sl, paradas, previsoes_por_cp=None):
    """Gera o traçado viário real passando exclusivamente pelas paradas oficiais da Olho Vivo."""
    if len(paradas) < 2:
        return []
    chave = (linha_filtro, sl)
    agora = time.time()
    with _cache_lock:
        cached = CACHE_TRACADO.get(chave)
        if cached and agora - cached[1] < CACHE_TRACADO_TTL:
            return cached[0]

    ordenadas, orientada = _ordenar_paradas_para_rota(paradas, previsoes_por_cp)
    if len(ordenadas) < 2:
        return []

    pontos = []
    try:
        pts_fwd, dist_fwd = _consultar_osrm_rota(ordenadas)
        if orientada or not pts_fwd:
            pontos = pts_fwd or []
        else:
            pts_rev, dist_rev = _consultar_osrm_rota(list(reversed(ordenadas)))
            pontos = pts_rev if (pts_rev and dist_rev < dist_fwd) else (pts_fwd or [])
    except Exception:
        pontos = []

    if pontos:
        with _cache_lock:
            expiradas = [k for k, (_, ts_c) in CACHE_TRACADO.items() if agora - ts_c >= CACHE_TRACADO_TTL]
            for k in expiradas:
                del CACHE_TRACADO[k]
            CACHE_TRACADO[chave] = (pontos, agora)
    return pontos


def _registrar_e_obter_trilha_gps(linha_filtro, sl, prefixo, lat, lon, ta_iso, agora):
    """Armazena e devolve o rastro GPS real observado para cada veículo (sem simulação)."""
    chave = (linha_filtro, sl, prefixo)
    with _cache_lock:
        expiradas = [k for k, d in HIST_GPS.items() if agora - d["ultimo_acesso"] >= HIST_GPS_TTL]
        for k in expiradas:
            del HIST_GPS[k]

        reg = HIST_GPS.setdefault(chave, {"pontos": [], "ultimo_ta": "", "ultimo_acesso": agora})
        reg["ultimo_acesso"] = agora
        pontos = reg["pontos"]
        if not pontos:
            pontos.append([lat, lon])
            reg["ultimo_ta"] = ta_iso
        elif ta_iso != reg["ultimo_ta"] or not ta_iso:
            dist = _distancia_metros(pontos[-1][0], pontos[-1][1], lat, lon)
            if 12 <= dist <= 2500:
                pontos.append([lat, lon])
                if len(pontos) > 40:
                    del pontos[0]
            reg["ultimo_ta"] = ta_iso
        return [list(pt) for pt in pontos]


def _buscar_variantes_linha(linha_filtro):
    """Retorna metadados oficiais das variantes (Ida/Volta) e paradas registradas na SPTrans."""
    linha_filtro = linha_filtro.strip().upper()
    agora = time.time()
    with _cache_lock:
        cached = CACHE_LINHAS_META.get(linha_filtro)
        if cached and agora - cached[1] < CACHE_META_TTL:
            return cached[0]

    termo = linha_filtro.split("-")[0].strip()
    itens = sptrans_get("/Linha/Buscar", {"termosBusca": termo}) or []
    variantes = []
    for item in itens:
        if _formatar_letreiro(item) != linha_filtro:
            continue
        sl = str(item.get("sl") or "").strip()
        tp = (item.get("tp") or "").strip()
        ts = (item.get("ts") or "").strip()
        # Na API Olho Vivo:
        # sl=1: sentido 1 (Secundário/Bairro -> Principal/Centro), letreiro/destino exibido = tp
        # sl=2: sentido 2 (Principal/Centro -> Secundário/Bairro), letreiro/destino exibido = ts
        origem = ts if sl == "1" else tp
        destino = (tp if sl == "1" else ts) or tp or ts

        paradas_raw = sptrans_get("/Parada/BuscarParadasPorLinha", {"codigoLinha": item["cl"]}) or []
        paradas = []
        for p in paradas_raw:
            coords = _coordenada_valida_sp(p.get("py"), p.get("px"))
            if not coords:
                continue
            paradas.append({
                "codigo": p.get("cp"),
                "nome": (p.get("np") or "").strip(),
                "endereco": (p.get("ed") or "").strip(),
                "latitude": coords[0],
                "longitude": coords[1],
                "sentido": "Ida" if sl == "1" else "Volta",
                "sl": sl,
            })

        variantes.append({
            "cl": item["cl"],
            "sl": sl,
            "sentido": "Ida" if sl == "1" else "Volta",
            "circular": bool(item.get("lc")),
            "tp": tp,
            "ts": ts,
            "origem": origem,
            "destino": destino,
            "paradas": paradas,
        })

    with _cache_lock:
        # Limpa entradas antigas para evitar crescimento indefinido
        expiradas = [k for k, (_, ts_c) in CACHE_LINHAS_META.items() if agora - ts_c >= CACHE_META_TTL]
        for k in expiradas:
            del CACHE_LINHAS_META[k]
        CACHE_LINHAS_META[linha_filtro] = (variantes, agora)
    return variantes


def buscar_veiculos_core(linha_filtro, sentido_filtro="", forcar=False):
    """
    linha_filtro: ex. '5105-10'
    sentido_filtro: '1' (ida), '2' (volta) ou '' (ambos)
    """
    linha_filtro = linha_filtro.strip().upper()
    sentido_filtro = str(sentido_filtro or "").strip()

    chave = f"{linha_filtro}:{sentido_filtro or 'ambos'}"
    agora = time.time()
    if not forcar:
        with _cache_lock:
            cached = CACHE_GPS.get(chave)
            if cached and agora - cached[1] < CACHE_TTL:
                return cached[0]

    variantes = _buscar_variantes_linha(linha_filtro)
    linha_encontrada = len(variantes) > 0

    veiculos_por_chave = {}
    paradas_por_chave = {}
    variantes_filtradas = []
    hora = ""

    for var in variantes:
        sl = var["sl"]
        if sentido_filtro and sl != sentido_filtro:
            continue
        variantes_filtradas.append({
            "cl": var["cl"],
            "sl": sl,
            "sentido": var["sentido"],
            "circular": var["circular"],
            "tp": var["tp"],
            "ts": var["ts"],
            "origem": var["origem"],
            "destino": var["destino"],
        })

        for p in var["paradas"]:
            paradas_por_chave[(sl, p["codigo"])] = {
                **p,
                "previsoes": [],
            }

        pos = sptrans_get("/Posicao/Linha", {"codigoLinha": var["cl"]}) or {}
        if pos.get("hr"):
            hora = pos.get("hr")

        for v in pos.get("vs") or []:
            coords = _coordenada_valida_sp(v.get("py"), v.get("px"))
            if not coords:
                continue
            prefixo = str(v.get("p") or "").strip()
            if not prefixo:
                continue
            hora_gps, idade_segundos, ta_iso = _parse_ta(v.get("ta"))
            trilha = _registrar_e_obter_trilha_gps(
                linha_filtro, sl, prefixo, coords[0], coords[1], ta_iso, agora
            )
            reg = {
                "prefixo": prefixo,
                "latitude": coords[0],
                "longitude": coords[1],
                "atualizado_em": v.get("ta") or "",
                "atualizado_iso": ta_iso,
                "hora_gps": hora_gps,
                "idade_segundos": idade_segundos,
                "sinal_antigo": idade_segundos is not None and idade_segundos > 180,
                "acessivel": bool(v.get("a")),
                "sentido": var["sentido"],
                "sl": sl,
                "destino": var["destino"],
                "trilha": trilha,
            }
            chave_v = (sl, prefixo)
            anterior = veiculos_por_chave.get(chave_v)
            if anterior is None or (
                idade_segundos is not None
                and (anterior["idade_segundos"] is None or idade_segundos < anterior["idade_segundos"])
            ):
                veiculos_por_chave[chave_v] = reg

        # Enriquece paradas oficiais e previsões de chegada em tempo real via /Previsao/Linha
        try:
            prev = sptrans_get("/Previsao/Linha", {"codigoLinha": var["cl"]}) or {}
            if not hora and prev.get("hr"):
                hora = prev.get("hr")
            for ps in prev.get("ps") or []:
                cp = ps.get("cp")
                coords = _coordenada_valida_sp(ps.get("py"), ps.get("px"))
                if not coords or cp is None:
                    continue
                chave_p = (sl, cp)
                if chave_p not in paradas_por_chave:
                    paradas_por_chave[chave_p] = {
                        "codigo": cp,
                        "nome": (ps.get("np") or "").strip(),
                        "endereco": "",
                        "latitude": coords[0],
                        "longitude": coords[1],
                        "sentido": var["sentido"],
                        "sl": sl,
                        "previsoes": [],
                    }
                previsoes = []
                for pv in (ps.get("vs") or [])[:4]:
                    if pv.get("p") and pv.get("t"):
                        previsoes.append({
                            "prefixo": str(pv.get("p")),
                            "horario": str(pv.get("t")),
                            "acessivel": bool(pv.get("a")),
                        })
                paradas_por_chave[chave_p]["previsoes"] = previsoes
        except Exception:
            # Se Previsao/Linha falhar momentaneamente, preserva os dados reais de Posicao/Linha
            pass

    tracados = []
    for var_f in variantes_filtradas:
        sl_v = var_f["sl"]
        paradas_var = [p for (s_k, _), p in paradas_por_chave.items() if s_k == sl_v]
        prev_por_cp = {p["codigo"]: p.get("previsoes") or [] for p in paradas_var}
        pts_tracado = _obter_tracado_por_paradas(linha_filtro, sl_v, paradas_var, prev_por_cp)
        if pts_tracado:
            tracados.append({
                "sl": sl_v,
                "sentido": var_f["sentido"],
                "origem": var_f["origem"],
                "destino": var_f["destino"],
                "pontos": pts_tracado,
            })

    veiculos = sorted(
        veiculos_por_chave.values(),
        key=lambda x: (
            x["sl"],
            x["idade_segundos"] if x["idade_segundos"] is not None else 999999,
            x["prefixo"],
        ),
    )

    resultado = {
        "linha_encontrada": linha_encontrada,
        "variantes": variantes_filtradas,
        "veiculos": veiculos,
        "paradas": list(paradas_por_chave.values()),
        "tracados": tracados,
        "total_ida": sum(1 for v in veiculos if v["sl"] == "1"),
        "total_volta": sum(1 for v in veiculos if v["sl"] == "2"),
        "hora": hora,
    }
    with _cache_lock:
        expiradas = [k for k, (_, ts_c) in CACHE_GPS.items() if agora - ts_c >= CACHE_TTL]
        for k in expiradas:
            del CACHE_GPS[k]
        CACHE_GPS[chave] = (resultado, agora)
        _podar_cache(CACHE_GPS)
    return resultado


def _linha_valida(codigo):
    return bool(codigo) and bool(_LINHA_SEGURO_RE.match(codigo))


def _id_terminal_valido(terminal_id):
    return bool(terminal_id) and bool(_ID_SEGURO_RE.match(terminal_id)) and ".." not in terminal_id


# ==========================================================
# ROTAS
# ==========================================================
@app.route("/health")
def health():
    return "ok", 200


@app.route("/")
def index():
    registrar_visita(request)
    sid = request.cookies.get("mobilidade_sid", "")
    if not sid or len(sid) < 16:
        sid = _gerar_sid()
    app_token = _assinar_token_sessao(sid)

    terminais_boot = [
        {
            "id": t.get("id"),
            "nome": t.get("nome") or t.get("name") or "Terminal",
            "regiao": _regiao(t),
            "endereco": t.get("endereco") or "",
        }
        for t in carregar_terminais_json()
        if isinstance(t, dict) and t.get("id") is not None
    ]
    trilhos_boot = [
        {
            "id": t.get("id"),
            "nome": t.get("nome") or t.get("name") or "Estação",
            "regiao": _regiao(t),
            "endereco": t.get("endereco") or "",
        }
        for t in carregar_trilhos_json()
        if isinstance(t, dict) and t.get("id") is not None
    ]

    resp = make_response(
        render_template(
            "index.html",
            app_token=app_token,
            terminais_boot=terminais_boot,
            trilhos_boot=trilhos_boot,
        )
    )
    resp.set_cookie(
        "mobilidade_sid",
        sid,
        httponly=True,
        samesite="Lax",
        secure=request.is_secure,
    )
    return resp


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
            "endereco": t.get("endereco") or "",
        })
    return jsonify(lista)


@app.route("/api/terminal/<string:terminal_id>", methods=["GET"])
@limiter.limit("60 per minute")
def api_detalhe_terminal(terminal_id):
    if not _id_terminal_valido(terminal_id):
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
            "endereco": t.get("endereco") or "",
            "historico": historico,
            "linhas": linhas,
        })

    return jsonify({"erro": "Terminal não encontrado."}), 404


@app.route("/api/tempo-real/<string:codigo_linha>", methods=["GET"])
@limiter.limit("60 per minute")
def api_tempo_real(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not _linha_valida(codigo_linha):
        return jsonify({"erro": "Código de linha inválido."}), 400

    sentido = request.args.get("sentido", "").strip()
    if sentido not in ("", "1", "2"):
        return jsonify({"erro": "Sentido inválido."}), 400

    forcar = request.args.get("atualizar", "") in ("1", "true", "sim")
    try:
        res = buscar_veiculos_core(codigo_linha, sentido, forcar=forcar)
    except Exception:
        app.logger.exception("Falha na consulta de rastreamento")
        return jsonify({"erro": "Serviço de rastreamento em tempo real temporariamente indisponível."}), 502

    return jsonify({
        "linha": codigo_linha,
        "linha_encontrada": res["linha_encontrada"],
        "variantes": res["variantes"],
        "total_onibus": len(res["veiculos"]),
        "total_ida": res["total_ida"],
        "total_volta": res["total_volta"],
        "veiculos": res["veiculos"],
        "paradas": res["paradas"],
        "tracados": res["tracados"],
        "hora_sptrans": res["hora"],
    })


@app.route("/api/olhovivo", methods=["GET"])
@limiter.limit("60 per minute")
def olhovivo():
    linha = request.args.get("linha", "").strip().upper()
    if not _linha_valida(linha):
        return jsonify({"erro": "Informe um código de linha válido."}), 400

    sentido = request.args.get("sentido", "").strip()
    if sentido not in ("", "1", "2"):
        return jsonify({"erro": "Sentido inválido."}), 400

    forcar = request.args.get("atualizar", "") in ("1", "true", "sim")
    try:
        res = buscar_veiculos_core(linha, sentido, forcar=forcar)
    except Exception:
        app.logger.exception("Falha na consulta de rastreamento")
        return jsonify({"erro": "Serviço de rastreamento em tempo real temporariamente indisponível."}), 502

    return jsonify({
        "linha": linha,
        "linha_encontrada": res["linha_encontrada"],
        "variantes": res["variantes"],
        "total_onibus": len(res["veiculos"]),
        "total_ida": res["total_ida"],
        "total_volta": res["total_volta"],
        "veiculos": res["veiculos"],
        "paradas": res["paradas"],
        "tracados": res["tracados"],
        "hora_sptrans": res["hora"],
    })


@app.route("/api/trilhos", methods=["GET"])
@limiter.limit("60 per minute")
def api_trilhos():
    lista = []
    for t in carregar_trilhos_json():
        if not isinstance(t, dict):
            continue
        t_id = t.get("id")
        if t_id is None:
            continue
        lista.append({
            "id": t_id,
            "nome": t.get("nome") or "Estação",
            "regiao": _regiao(t),
            "endereco": t.get("endereco") or "",
        })
    return jsonify(lista)


@app.route("/api/trilhos/<string:terminal_id>", methods=["GET"])
@limiter.limit("60 per minute")
def api_trilho_detalhe(terminal_id):
    if not _id_terminal_valido(terminal_id):
        return jsonify({"erro": "ID de terminal inválido."}), 400

    base_trilhos = os.path.realpath(os.path.join(app.root_path, "data", "linhas_metrocptm"))
    alvo = os.path.realpath(os.path.join(base_trilhos, f"{terminal_id}.json"))
    if not alvo.startswith(base_trilhos + os.sep) or not os.path.exists(alvo):
        return jsonify({"erro": "Terminal não encontrado."}), 404

    with open(alvo, "r", encoding="utf-8") as f:
        return jsonify(json.load(f))


@app.route("/api/itinerario/<string:codigo_linha>", methods=["GET"])
@limiter.limit("30 per minute")
def api_itinerario(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not _linha_valida(codigo_linha):
        return jsonify({"erro": True, "mensagem": "Código inválido."}), 400
    try:
        variantes = _buscar_variantes_linha(codigo_linha)
    except Exception:
        app.logger.exception("Falha ao buscar itinerário")
        return jsonify({"erro": True, "mensagem": "Serviço de itinerário temporariamente indisponível."}), 502

    if not variantes:
        return jsonify({
            "erro": True,
            "mensagem": "Linha não encontrada na base oficial de operação.",
        }), 404

    def _nomes_paradas(paradas):
        nomes = []
        for p in paradas:
            label = p.get("endereco") or p.get("nome") or (f"Parada {p.get('codigo')}" if p.get("codigo") else "")
            if label and label not in nomes:
                nomes.append(label)
        return nomes

    ida_var = next((v for v in variantes if v["sl"] == "1"), None)
    volta_var = next((v for v in variantes if v["sl"] == "2"), None)
    return jsonify({
        "erro": False,
        "linha": codigo_linha,
        "ida": {
            "origem": ida_var["origem"] if ida_var else "",
            "destino": ida_var["destino"] if ida_var else "",
            "paradas": _nomes_paradas(ida_var["paradas"]) if ida_var else [],
        },
        "volta": {
            "origem": volta_var["origem"] if volta_var else "",
            "destino": volta_var["destino"] if volta_var else "",
            "paradas": _nomes_paradas(volta_var["paradas"]) if volta_var else [],
        },
        "ruas_ida": _nomes_paradas(ida_var["paradas"]) if ida_var else [],
        "ruas_volta": _nomes_paradas(volta_var["paradas"]) if volta_var else [],
    })


# ==========================================================
# CHATBOT (Keywords Matching + Scoring Ponderado + Termos Compostos)
# ==========================================================
_STOPWORDS_CHAT = {
    "a", "o", "os", "as", "de", "do", "da", "dos", "das", "e", "em", "no", "na",
    "nos", "nas", "para", "pro", "pra", "por", "com", "que", "qual", "quais",
    "como", "onde", "fica", "tem", "sobre", "me", "fale", "diga", "saber",
    "quero", "ver", "gostaria", "um", "uma", "terminal", "estacao", "metro", "cptm",
    "linha", "linhas", "onibus", "itinerario", "trajeto", "endereco", "rota", "paradas",
}


def _norm_chat(texto):
    s = unicodedata.normalize("NFKD", str(texto or "")).encode("ascii", "ignore").decode()
    s = re.sub(r"[^a-zA-Z0-9\-\s]", " ", s.lower())
    return re.sub(r"\s+", " ", s).strip()


def _tokens_significativos(texto_norm):
    return [p for p in texto_norm.split() if len(p) >= 2 and p not in _STOPWORDS_CHAT]


def _aliases_terminal(t):
    nome_norm = _norm_chat(t.get("nome", ""))
    id_norm = _norm_chat(str(t.get("id", "")).replace("_", " "))
    limpo = re.sub(r"\b(terminal|metropolitano|metro|cptm|estacao)\b", " ", nome_norm)
    limpo = re.sub(r"\s+", " ", limpo).strip()
    aliases = {a for a in (nome_norm, limpo, id_norm) if a}
    # Trata variações comuns
    if "dom pedro" in nome_norm:
        aliases.add("dom pedro")
        aliases.add("parque dom pedro")
    if "bresser" in nome_norm or "mooca" in id_norm:
        aliases.add("bresser mooca")
        aliases.add("bresser")
        aliases.add("mooca")
    if "penhametro" in id_norm or "metro penha" in nome_norm:
        aliases.add("metro penha")
    if "estacao varginha" in nome_norm:
        aliases.add("estacao varginha")
    if "antigo" in nome_norm:
        aliases.add("varginha antigo")
    if "cachoeirinha" in nome_norm:
        aliases.add("cachoeirinha")
        aliases.add("vila nova cachoeirinha")
    if "ae carvalho" in nome_norm or "a e carvalho" in nome_norm:
        aliases.add("ae carvalho")
        aliases.add("a e carvalho")
    return sorted(aliases, key=len, reverse=True)


def _pontuar_intencoes(msg_norm):
    """Calcula pontuação ponderada por palavras-chave e termos compostos (PDF A3)."""
    regras = {
        "endereco": (
            ("onde fica", 30), ("qual o endereco", 35), ("qual endereco", 35),
            ("como chegar", 25), ("localizacao", 20), ("endereco", 22),
            ("fica onde", 25), ("rua", 10), ("avenida", 10), ("cep", 12), ("localizado", 15),
        ),
        "itinerario": (
            ("por onde passa", 30), ("qual o itinerario", 35), ("itinerario", 25),
            ("trajeto", 22), ("paradas", 20), ("rota", 18), ("ruas", 16),
            ("para onde vai", 25), ("sentido", 15), ("ida e volta", 22), ("destino", 15),
        ),
        "linhas": (
            ("quais linhas", 30), ("linhas de onibus", 32), ("onibus que passam", 30),
            ("quantas linhas", 28), ("linhas do", 20), ("linhas da", 20), ("linhas", 12),
        ),
        "lista_geral": (
            ("quais terminais", 32), ("quais estacoes", 32), ("lista de terminais", 35),
            ("todos os terminais", 35), ("todas as estacoes", 35),
            ("terminais cadastrados", 32), ("estacoes cadastradas", 32),
        ),
        "historia": (
            ("sobre o terminal", 25), ("sobre a estacao", 25), ("historia", 20),
            ("inaugurado", 18), ("inauguracao", 18), ("integracao", 14), ("informacoes", 14),
        ),
    }
    scores = {}
    for intencao, termos in regras.items():
        pts = 0
        for termo, peso in termos:
            if termo in msg_norm:
                pts += peso
        scores[intencao] = pts
    return scores


def _formatar_itinerario_chat(codigo_linha, ocorrencias):
    partes = []
    for t, rota in ocorrencias[:4]:
        end_txt = f" ({html.escape(t.get('endereco'))})" if t.get("endereco") else ""
        partes.append(f"&bull; <strong>{html.escape(t.get('nome', 'Terminal'))}</strong>{end_txt}: {html.escape(rota)}")

    bloco_ov = ""
    if _LINHA_SEGURO_RE.match(codigo_linha):
        try:
            variantes = _buscar_variantes_linha(codigo_linha)
            if variantes:
                linhas_ov = []
                for vr in variantes:
                    paradas_txt = " &rarr; ".join(
                        html.escape(p.get("endereco") or p.get("nome") or "")
                        for p in (vr.get("paradas") or [])[:6]
                        if (p.get("endereco") or p.get("nome"))
                    )
                    base_ov = f"<strong>{html.escape(vr['sentido'])}:</strong> {html.escape(vr.get('origem') or '?')} &rarr; {html.escape(vr.get('destino') or '?')}"
                    if paradas_txt:
                        base_ov += f"<br><span style='font-size:0.82em; opacity:0.9;'>Paradas principais: {paradas_txt}</span>"
                    linhas_ov.append(base_ov)
                bloco_ov = "<br><br><strong>Itinerário oficial (Tempo Real):</strong><br>" + "<br>".join(linhas_ov)
        except Exception:
            pass

    rota_principal = ocorrencias[0][1] if ocorrencias else ""
    return (
        f"A linha <strong>{html.escape(codigo_linha)}</strong> ({html.escape(rota_principal)}) atende:<br>"
        + "<br>".join(partes)
        + bloco_ov
        + "<br><br><em>Dica: clique em 'Ao Vivo' ou pesquise na aba 'Olho Vivo' para ver os ônibus no mapa.</em>"
    )


def _responder_chatbot(mensagem, terminal_ativo=""):
    todos = [t for t in carregar_todos_terminais() if isinstance(t, dict)]
    msg_norm = _norm_chat(mensagem)
    scores_intencao = _pontuar_intencoes(msg_norm)
    tokens_msg = _tokens_significativos(msg_norm)

    # 1) Busca exata por código de linha (peso máximo = 100)
    codigos_encontrados = {}
    for t in todos:
        for l in (t.get("linhas") or t.get("lines") or []):
            cod = str(l.get("code") or l.get("codigo") or "").strip().upper()
            if not cod:
                continue
            cod_norm = _norm_chat(cod)
            rota = str(l.get("route") or l.get("rota") or "").strip()
            if re.search(rf"(?<![a-z0-9]){re.escape(cod_norm)}(?![a-z0-9])", msg_norm):
                codigos_encontrados.setdefault(cod, []).append((t, rota))

    if codigos_encontrados:
        melhor_cod = next(iter(codigos_encontrados))
        return _formatar_itinerario_chat(melhor_cod, codigos_encontrados[melhor_cod])

    # Também aceita código consultado direto na API mesmo que não esteja no JSON local
    m_cod = re.search(r"\b([0-9]{3,4}[a-z]?-[0-9]{2})\b", msg_norm)
    if m_cod:
        cod_dir = m_cod.group(1).upper()
        try:
            variantes = _buscar_variantes_linha(cod_dir)
            if variantes:
                linhas_ov = [
                    f"<strong>{html.escape(vr['sentido'])}:</strong> {html.escape(vr.get('origem') or '?')} &rarr; {html.escape(vr.get('destino') or '?')}"
                    for vr in variantes
                ]
                return (
                    f"Encontrei a linha <strong>{html.escape(cod_dir)}</strong>:<br>"
                    + "<br>".join(linhas_ov)
                    + "<br><br><em>Use a aba 'Olho Vivo' para rastrear a frota ao vivo.</em>"
                )
        except Exception:
            pass

    # 2) Lista geral de terminais e estações (quando não citou nenhum específico)
    melhor_terminal = None
    melhor_score_t = 0
    for t in todos:
        aliases = _aliases_terminal(t)
        score_t = 0
        for al in aliases:
            if al in msg_norm:
                palavras_al = len(al.split())
                bonus = 50 + palavras_al * 20
                if t.get("tipo") == "Metrô/CPTM" and ("metro" in msg_norm or "cptm" in msg_norm or "estacao" in msg_norm):
                    bonus += 15
                if t.get("tipo") == "SPTrans" and "terminal" in msg_norm and "metro" not in msg_norm:
                    bonus += 10
                # Evita confundir "Shopping Aricanduva" com "Terminal Aricanduva" se "terminal" não foi citado
                if palavras_al == 1 and "shopping" in msg_norm and "terminal" not in msg_norm and "estacao" not in msg_norm:
                    bonus = 10
                score_t = max(score_t, bonus)
        if score_t == 0 and tokens_msg:
            nome_tokens = set(_tokens_significativos(_norm_chat(t.get("nome", ""))))
            comuns = set(tokens_msg) & nome_tokens
            if comuns:
                score_t = len(comuns) * 18
        if score_t > melhor_score_t:
            melhor_score_t = score_t
            melhor_terminal = t

    if scores_intencao["lista_geral"] >= 28 and melhor_score_t < 40:
        sp = [html.escape(t.get("nome", "")) for t in todos if t.get("tipo") == "SPTrans"]
        mt = [html.escape(t.get("nome", "")) for t in todos if t.get("tipo") == "Metrô/CPTM"]
        return (
            f"Temos <strong>{len(sp)} terminais SPTrans</strong> e <strong>{len(mt)} estações Metrô/CPTM</strong> cadastrados:<br>"
            f"<strong>SPTrans:</strong> {', '.join(sp[:8])}...<br>"
            f"<strong>Metrô/CPTM:</strong> {', '.join(mt[:8])}...<br>"
            "<em>Pergunte o endereço, história ou linhas de qualquer um deles!</em>"
        )

    # 3) Resposta para estação/terminal encontrado (ou terminal ativo se perguntou só endereço/linhas)
    if not melhor_terminal and terminal_ativo and (scores_intencao["endereco"] >= 20 or scores_intencao["linhas"] >= 20):
        melhor_terminal = next((t for t in todos if str(t.get("id")) == str(terminal_ativo)), None)
        if melhor_terminal:
            melhor_score_t = 30

    if melhor_terminal and melhor_score_t >= 18:
        nome = html.escape(melhor_terminal.get("nome", "Terminal"))
        regiao = html.escape(_regiao(melhor_terminal))
        endereco = html.escape(melhor_terminal.get("endereco") or "Endereço não informado.")
        historico = html.escape(melhor_terminal.get("historico") or "")
        linhas = melhor_terminal.get("linhas") or []

        if scores_intencao["endereco"] >= max(scores_intencao["linhas"], scores_intencao["itinerario"], scores_intencao["historia"]) and scores_intencao["endereco"] >= 15:
            return (
                f"📍 <strong>{nome}</strong> ({regiao})<br>"
                f"<strong>Endereço:</strong> {endereco}<br>"
                f"Possui <strong>{len(linhas)}</strong> linhas de ônibus cadastradas."
            )

        if scores_intencao["linhas"] >= 15 or scores_intencao["itinerario"] >= 18:
            exemplos = [
                f"<strong>{html.escape(str(l.get('code', '')))}</strong> ({html.escape(str(l.get('route', '')))})"
                for l in linhas[:8]
            ]
            mais = f"<br><em>+ {len(linhas) - 8} outras linhas disponíveis na aba correspondente.</em>" if len(linhas) > 8 else ""
            return (
                f"🚌 <strong>{nome}</strong> — {len(linhas)} linhas cadastradas:<br>"
                + "<br>".join(f"&bull; {e}" for e in exemplos)
                + mais
                + f"<br><br>📍 <strong>Endereço:</strong> {endereco}"
            )

        resumo_hist = (historico[:240] + "...") if len(historico) > 240 else historico
        return (
            f"<strong>{nome}</strong> ({regiao})<br>"
            f"📍 <strong>Endereço:</strong> {endereco}<br>"
            f"🚌 <strong>Linhas cadastradas:</strong> {len(linhas)}<br>"
            + (f"<span style='font-size:0.88em;'>{resumo_hist}</span>" if resumo_hist else "")
        )

    # 4) Busca ponderada por destino / itinerário / bairro nas rotas das linhas
    if tokens_msg:
        candidatos = []
        for t in todos:
            for l in (t.get("linhas") or []):
                cod = str(l.get("code") or "").strip()
                rota = str(l.get("route") or "").strip()
                rota_norm = _norm_chat(rota)
                pts = 0
                for tok in tokens_msg:
                    if tok in rota_norm:
                        pts += 15 + (5 if len(tok) >= 5 else 0)
                if len(tokens_msg) >= 2 and " ".join(tokens_msg) in rota_norm:
                    pts += 30
                if pts >= 15:
                    candidatos.append((pts, cod, rota, t.get("nome", "")))
        if candidatos:
            candidatos.sort(key=lambda x: x[0], reverse=True)
            vistos = set()
            top = []
            for _, cod, rota, tnome in candidatos:
                chave_c = (cod, tnome)
                if chave_c in vistos:
                    continue
                vistos.add(chave_c)
                top.append(f"&bull; <strong>{html.escape(cod)}</strong> — {html.escape(rota)} (<em>{html.escape(tnome)}</em>)")
                if len(top) >= 6:
                    break
            return (
                "Encontrei estas linhas compatíveis com o seu trajeto:<br>"
                + "<br>".join(top)
                + "<br><br><em>Digite o código de qualquer linha acima para ver o itinerário detalhado!</em>"
            )

    # 5) Fallback inteligente
    return (
        f"Não encontrei correspondência exata para '<strong>{html.escape(mensagem)}</strong>'.<br>"
        "Você pode perguntar sobre:<br>"
        "&bull; <strong>Endereços:</strong> <em>'Onde fica o Terminal Barra Funda?'</em> ou <em>'Endereço da estação Artur Alvim'</em><br>"
        "&bull; <strong>Linhas e itinerários:</strong> <em>'Itinerário da 273L-10'</em> ou <em>'5105-10'</em><br>"
        "&bull; <strong>Destinos e estações:</strong> <em>'Linhas para Cidade Tiradentes'</em> ou <em>'Quais estações existem?'</em>"
    )


@app.route("/api/chat", methods=["POST"])
@limiter.limit("30 per minute")
def api_chat():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or "mensagem" not in data:
        return jsonify({"resposta": "Requisição inválida."}), 400

    mensagem = str(data.get("mensagem", "")).strip()
    if not mensagem:
        return jsonify({"resposta": "Digite uma mensagem válida."}), 400
    if len(mensagem) > 400:
        return jsonify({"resposta": "A mensagem é muito longa. Por favor, envie um texto mais curto."}), 400
    if _tem_payload_suspeito(mensagem):
        _registrar_e_checar_abuso(ip_real(), strike=True)
        return jsonify({"resposta": "Entrada bloqueada por política de segurança."}), 403

    terminal_ativo = str(data.get("terminal_ativo", "") or "").strip()
    if terminal_ativo and not _id_terminal_valido(terminal_ativo):
        terminal_ativo = ""

    return jsonify({"resposta": _responder_chatbot(mensagem, terminal_ativo)})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    app.run(host="0.0.0.0", port=port, debug=False)