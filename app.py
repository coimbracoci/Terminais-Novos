import os
import json
import time
import math
import html
import hashlib
import threading
import unicodedata
from datetime import date, datetime, timezone, timedelta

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
    default_limits=["5000 per day", "1000 per hour"],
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
# TERMINAIS (terminais.json + data/linhas/*.json mesclados pelo NOME DO ARQUIVO)
# ==========================================================
def _extrair_id(d, fallback=""):
    return str(d.get("id") or d.get("codigo") or d.get("terminal_id") or fallback)


def _norm(s):
    """'Pínheiros', 'pinheiros', 'cidade-tiradentes' -> chave comparável."""
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode()
    return s.strip().lower().replace("-", "_")


_TERMINAIS_CACHE = {"assinatura": None, "dados": []}


def _assinatura_dados():
    caminhos = [os.path.join(BASE_DIR, "data", "terminais.json")]
    pasta = os.path.join(BASE_DIR, "data", "linhas")
    if os.path.isdir(pasta):
        caminhos += [
            os.path.join(pasta, f)
            for f in sorted(os.listdir(pasta))
            if f.endswith(".json")
        ]
    return tuple((c, os.path.getmtime(c)) for c in caminhos if os.path.exists(c))


def carregar_terminais_json():
    assinatura = _assinatura_dados()
    if _TERMINAIS_CACHE["assinatura"] == assinatura:
        return _TERMINAIS_CACHE["dados"]

    terminais_map = {}

    # 1) índice geral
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

    por_norm = {_norm(k): k for k in terminais_map}

    # 2) arquivos individuais: a chave é o NOME DO ARQUIVO, não o "id" interno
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

            stem = arquivo[:-5]
            for item in (dado if isinstance(dado, list) else [dado]):
                if not isinstance(item, dict):
                    continue
                chave = por_norm.get(_norm(stem)) or por_norm.get(_norm(item.get("id", "")))
                if chave:
                    terminais_map[chave].update(item)
                    terminais_map[chave]["id"] = chave  # o id do índice sempre vence
                else:
                    print(f"[AVISO] {arquivo}: sem correspondência em terminais.json")
                    terminais_map[_extrair_id(item, fallback=stem)] = item

    resultado = list(terminais_map.values())
    _TERMINAIS_CACHE["assinatura"] = assinatura
    _TERMINAIS_CACHE["dados"] = resultado
    return resultado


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
# OLHO VIVO (SPTrans) — sem simulação: dados fiéis à API oficial
# ==========================================================
sptrans_session = requests.Session()
autenticado = False
_sptrans_lock = threading.Lock()
_cache_lock = threading.Lock()

CACHE_GPS = {}
CACHE_TTL = 4  # segundos (janela mínima anti-rajada mantendo GPS em tempo real)
CACHE_LINHAS_META = {}
CACHE_META_TTL = 300  # segundos para metadados estáticos da linha e paradas
CACHE_TRACADO = {}
CACHE_TRACADO_TTL = 600  # segundos para traçado viário entre paradas oficiais
HIST_GPS = {}  # rastro real observado por (linha, sl, prefixo)
HIST_GPS_TTL = 1800  # 30 minutos
TZ_SP = timezone(timedelta(hours=-3))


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
    """GET autenticado com lock de sessão; refaz o login uma vez se a sessão expirou (401)."""
    global autenticado
    with _sptrans_lock:
        for _ in range(2):
            garantir_login()
            r = sptrans_session.get(f"{BASE_URL}{caminho}", params=params, timeout=10)
            if r.status_code == 401:
                autenticado = False
                continue
            r.raise_for_status()
            return r.json()
    raise RuntimeError("SPTrans retornou 401 mesmo após novo login.")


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
@limiter.limit("60 per minute")
def api_tempo_real(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not _linha_valida(codigo_linha):
        return jsonify({"erro": "Código de linha inválido."}), 400

    forcar = request.args.get("atualizar", "") in ("1", "true", "sim")
    try:
        res = buscar_veiculos_core(codigo_linha, request.args.get("sentido", ""), forcar=forcar)
    except Exception as e:
        app.logger.exception("Olho Vivo falhou")
        return jsonify({"erro": f"Olho Vivo indisponível: {e}"}), 502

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
    # Mantida por compatibilidade: devolve o mesmo formato de /api/tempo-real
    linha = request.args.get("linha", "").strip().upper()
    if not _linha_valida(linha):
        return jsonify({"erro": "Informe um código de linha válido."}), 400
    forcar = request.args.get("atualizar", "") in ("1", "true", "sim")
    try:
        res = buscar_veiculos_core(linha, request.args.get("sentido", ""), forcar=forcar)
    except Exception as e:
        app.logger.exception("Olho Vivo falhou")
        return jsonify({"erro": f"Olho Vivo indisponível: {e}"}), 502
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


@app.route("/api/debug/linha/<string:codigo_linha>")
@limiter.limit("10 per minute")
def debug_linha(codigo_linha):
    """Diagnóstico: mostra o que a SPTrans devolve para uma linha. Remova depois."""
    codigo_linha = codigo_linha.strip().upper()
    if not _linha_valida(codigo_linha):
        return jsonify({"erro": "Código inválido."}), 400
    termo = codigo_linha.split("-")[0]
    out = {"termo_buscado": termo}
    try:
        itens = sptrans_get("/Linha/Buscar", {"termosBusca": termo})
        out["total_retornado"] = len(itens)
        out["linhas_retornadas"] = [
            {
                "letreiro": f"{i.get('lt')}-{i.get('tl')}",
                "sl": i.get("sl"),
                "cl": i.get("cl"),
                "tp": i.get("tp"),
                "ts": i.get("ts"),
            }
            for i in itens[:15]
        ]
        casadas = [i for i in itens if f"{i.get('lt')}-{i.get('tl')}" == codigo_linha]
        out["casam_com_o_codigo"] = len(casadas)
        out["posicoes"] = []
        for i in casadas:
            pos = sptrans_get("/Posicao/Linha", {"codigoLinha": i["cl"]})
            out["posicoes"].append({
                "cl": i["cl"],
                "sl": i.get("sl"),
                "hr": pos.get("hr"),
                "veiculos": len(pos.get("vs") or []),
            })
    except Exception as e:
        out["excecao"] = repr(e)
    return jsonify(out)

@app.route("/api/trilhos", methods=["GET"])
def api_trilhos():
    caminho = os.path.join(app.root_path, "data", "terminais_metro_cptm.json")
    if not os.path.exists(caminho):
        return jsonify([])
    with open(caminho, "r", encoding="utf-8") as f:
        return jsonify(json.load(f))

@app.route("/api/trilhos/<terminal_id>", methods=["GET"])
def api_trilho_detalhe(terminal_id):
    # Evita path traversal limpando o nome do arquivo
    safe_id = os.path.basename(terminal_id)
    if not safe_id or ".." in safe_id or "\\" in safe_id:
        return jsonify({"erro": "ID de terminal inválido."}), 400
    caminho = os.path.join(app.root_path, "data", "linhas_metrocptm", f"{safe_id}.json")
    if not os.path.exists(caminho):
        return jsonify({"erro": "Terminal não encontrado."}), 404
    with open(caminho, "r", encoding="utf-8") as f:
        return jsonify(json.load(f))

@app.route("/api/itinerario/<string:codigo_linha>", methods=["GET"])
@limiter.limit("30 per minute")
def api_itinerario(codigo_linha):
    codigo_linha = codigo_linha.strip().upper()
    if not _linha_valida(codigo_linha):
        return jsonify({"erro": True, "mensagem": "Código inválido."}), 400
    try:
        variantes = _buscar_variantes_linha(codigo_linha)
    except Exception as e:
        app.logger.exception("Falha ao buscar itinerário na Olho Vivo")
        return jsonify({"erro": True, "mensagem": f"Olho Vivo indisponível: {e}"}), 502

    if not variantes:
        return jsonify({
            "erro": True,
            "mensagem": "Linha não encontrada na API Olho Vivo da SPTrans.",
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
        "fonte": "SPTrans Olho Vivo",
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