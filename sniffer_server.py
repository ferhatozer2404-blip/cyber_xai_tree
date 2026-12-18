"""
cyber_xai_tree - Yerel Ağ Paket Başlığı Dinleyici Servisi (FastAPI + Scapy)
Güvenlik ve Gizlilik Sınırı:
- Yalnızca bu bilgisayarın kendi yerel IP adresine gelen/giden paketlerin başlık (header) bilgilerini okur.
- Paket içeriğine (payload) kesinlikle bakmaz; ağdaki diğer cihazların trafiğini dinlemez.
- Yakalanan paketleri 2 saniyelik zaman pencerelerinde gruplayarak özet JSON olarak sunar.
"""

from contextlib import asynccontextmanager
import ipaddress
import socket
import threading
import time
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

try:
    from scapy.all import IP, TCP, UDP, sniff
    SCAPY_AVAILABLE = True
    SCAPY_IMPORT_ERROR = None
except Exception as exc:
    SCAPY_AVAILABLE = False
    SCAPY_IMPORT_ERROR = str(exc)


WINDOW_SECONDS = 2.0
STANDARD_PORTS = {
    20, 21, 22, 23, 25, 53, 80, 110, 143, 443,
    465, 587, 993, 995, 3306, 3389, 5432, 8080, 8443
}


def get_local_ip() -> str:
    """Bu bilgisayarın aktif yerel IPv4 adresini tespit eder."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


def get_ip_scope(ip_str: str) -> str:
    """IP adresinin İç Ağ (RFC 1918 / Loopback) veya Dış Ağ olduğunu döndürür."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_private or ip_obj.is_loopback:
            return "İç Ağ"
        return "Dış Ağ"
    except ValueError:
        return "Dış Ağ"


LOCAL_IP = get_local_ip()

_buffer_lock = threading.Lock()
_current_window_buckets: Dict[str, dict] = {}
_latest_window_flows: List[dict] = []
_latest_window_id: int = 0
_sniffer_state = {
    "running": False,
    "error": None if SCAPY_AVAILABLE else f"Scapy yüklenemedi: {SCAPY_IMPORT_ERROR}"
}


def _packet_callback(pkt) -> None:
    """
    Yalnızca IP ve TCP/UDP başlık alanlarını okur.
    Paket içeriği (payload / Raw katmanı) kesinlikle okunmaz.
    """
    if not pkt.haslayer(IP):
        return

    ip_layer = pkt[IP]
    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)

    # Gizlilik Sınırı: Yalnızca kendi yerel IP adresimize gelen/giden paketler
    if src_ip != LOCAL_IP and dst_ip != LOCAL_IP:
        return

    # IPv4 total length is part of the IP header; do not inspect packet payload.
    pkt_len = int(getattr(ip_layer, "len", 0) or 0)
    port_type = "Bilinmeyen"

    if pkt.haslayer(TCP):
        tcp_layer = pkt[TCP]
        if int(tcp_layer.dport) in STANDARD_PORTS or int(tcp_layer.sport) in STANDARD_PORTS:
            port_type = "Standart"
    elif pkt.haslayer(UDP):
        udp_layer = pkt[UDP]
        if int(udp_layer.dport) in STANDARD_PORTS or int(udp_layer.sport) in STANDARD_PORTS:
            port_type = "Standart"

    now = time.time()
    bucket_key = f"{src_ip}|{port_type}"

    with _buffer_lock:
        if bucket_key not in _current_window_buckets:
            _current_window_buckets[bucket_key] = {
                "kaynak_ip": src_ip,
                "port_turu": port_type,
                "total_size": 0,
                "first_ts": now,
                "last_ts": now,
                "count": 0
            }
        bucket = _current_window_buckets[bucket_key]
        bucket["total_size"] += pkt_len
        bucket["last_ts"] = now
        bucket["count"] += 1


def _window_aggregator_loop() -> None:
    """Her 2 saniyede bir yakalanan paket başlıklarını özet JSON listesine dönüştürür."""
    global _current_window_buckets, _latest_window_flows, _latest_window_id

    while True:
        time.sleep(WINDOW_SECONDS)
        with _buffer_lock:
            snapshot = _current_window_buckets
            _current_window_buckets = {}

        summaries = []
        for bucket in snapshot.values():
            count = bucket["count"]
            if count <= 0:
                continue
            avg_size = round(bucket["total_size"] / count)
            duration = round(max(0.05, bucket["last_ts"] - bucket["first_ts"]), 2)
            req_rate = round(count / WINDOW_SECONDS, 1)

            summaries.append({
                "kaynak_ip": bucket["kaynak_ip"],
                "ag_kapsami": get_ip_scope(bucket["kaynak_ip"]),
                "paket_boyutu": avg_size,
                "sure": duration,
                "port_turu": bucket["port_turu"],
                "istek_hizi": req_rate,
                "hatali_giris": 0
            })

        summaries.sort(key=lambda x: x["istek_hizi"], reverse=True)
        with _buffer_lock:
            _latest_window_id += 1
            _latest_window_flows = summaries[:25]


def _sniffer_loop() -> None:
    """Scapy ile yalnızca yerel IP adresine ait paket başlıklarını dinler."""
    if not SCAPY_AVAILABLE:
        return

    bpf_filter = f"ip and host {LOCAL_IP}"
    _sniffer_state["running"] = True
    _sniffer_state["error"] = None

    try:
        sniff(
            filter=bpf_filter,
            prn=_packet_callback,
            store=False
        )
    except Exception as exc:
        _sniffer_state["running"] = False
        _sniffer_state["error"] = (
            f"Paket dinleme başlatılamadı (Npcap kurulumu veya Yönetici izni gerekebilir): {exc}"
        )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    agg_thread = threading.Thread(target=_window_aggregator_loop, daemon=True)
    agg_thread.start()

    sniff_thread = threading.Thread(target=_sniffer_loop, daemon=True)
    sniff_thread.start()
    yield


app = FastAPI(
    title="cyber_xai_tree Gerçek Ağ Dinleyici Servisi",
    version="1.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["GET", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/api/gercek-trafik")
def get_real_traffic():
    """Son 2 saniyelik zaman penceresine ait yerel ağ başlık özetlerini döndürür."""
    with _buffer_lock:
        flows = list(_latest_window_flows)
        window_id = _latest_window_id

    return {
        "status": "error" if _sniffer_state["error"] else ("active" if _sniffer_state["running"] else "starting"),
        "error": _sniffer_state["error"],
        "local_ip": LOCAL_IP,
        "window_seconds": WINDOW_SECONDS,
        "window_id": window_id,
        "privacy_note": "Yalnızca yerel arayüz paket başlıkları izlenmektedir (İçerik/Payload okunmaz).",
        "flows": flows
    }


@app.get("/api/ml-durum")
def get_ml_status(
    paket_boyutu: Optional[float] = None,
    sure: Optional[float] = None,
    istek_hizi: Optional[float] = None,
    hatali_giris: Optional[float] = None,
    port_turu: Optional[str] = None,
):
    """CART karşılaştırma metriklerini ve isteğe bağlı sınıf tahminlerini döndürür."""
    try:
        from ml_engine import ensure_models, get_model_metrics, predict

        models = ensure_models()
        metrics = get_model_metrics(models)
        best_depth = max(
            models,
            key=lambda depth: models[depth].ml_metrics_["weighted_f1"],
        )
        response = {
            "models": metrics,
            "prediction": None,
            "cart_model_d4": None,
            "cart_model_d6": None,
            "en_iyi_model": f"CART (d{best_depth})",
            "en_iyi_tahmin": None,
            "en_iyi_guven": None,
        }
        values = {
            "paket_boyutu": paket_boyutu,
            "sure": sure,
            "istek_hizi": istek_hizi,
            "hatali_giris": hatali_giris,
            "port_turu": port_turu,
        }
        provided = [value is not None for value in values.values()]
        if any(provided) and not all(provided):
            raise HTTPException(
                status_code=422,
                detail="Tahmin için beş özniteliğin tamamı gönderilmelidir.",
            )
        if all(provided):
            try:
                predictions = predict(models, values)
                metrics_by_depth = {item["max_depth"]: item for item in metrics}
                for depth in models:
                    name = f"cart_model_d{depth}"
                    predictions[name]["weighted_f1"] = metrics_by_depth[depth]["weighted_f1"]
                    response[name] = predictions[name]
                best_prediction = predictions[f"cart_model_d{best_depth}"]
                response["prediction"] = predictions
                response["en_iyi_tahmin"] = best_prediction["class"]
                response["en_iyi_guven"] = best_prediction["confidence"]
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        return response
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"ML modelleri yüklenemedi: {exc}") from exc


if __name__ == "__main__":
    print(f"Yerel IP: {LOCAL_IP} | Gerçek Ağ Dinleyici: http://127.0.0.1:8000/api/gercek-trafik")
    uvicorn.run(app, host="127.0.0.1", port=8000)
