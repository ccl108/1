from __future__ import annotations

import csv
import io
import json
import os
import random
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import (Flask, Response, jsonify, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# 创建 Flask 应用，并通过内嵌 HTML 提供登录页和监控页面。
app = Flask(__name__)

# 系统默认配置；运行时可通过页面的“应用建议阈值”修改。
CONFIG = {
    'port': 5000,
    'refresh_interval': 2000,
    'ddos_threshold': 500,
    'port_scan_threshold': 50,
    'syn_flood_threshold': 100,
    'udp_flood_threshold': 200,
}
CONFIG_FILE = Path("nids_config.json")

# 启动时读取上次保存的配置。单个配置项读取失败时仍使用默认值。
if CONFIG_FILE.exists():
    try:
        saved_config = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        for key in CONFIG:
            if key in saved_config:
                CONFIG[key] = int(saved_config[key])
    except (OSError, ValueError, TypeError):
        pass

# 账号保存在独立文件中，避免和数值配置混在一起。
USERS_FILE = Path("nids_users.json")
SECRET_FILE = Path(".nids_secret")
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "123456"
ROLE_ADMIN = "admin"
ROLE_USER = "user"
VALID_ROLES = (ROLE_ADMIN, ROLE_USER)
# 账号文件会被多个 Flask 请求线程同时读写，统一用该锁保护。
USERS_LOCK = threading.RLock()
# 登录失败限流：同一(用户名, IP)连续失败 MAX_LOGIN_FAILURES 次后锁定 LOGIN_LOCK_SECONDS 秒。
MAX_LOGIN_FAILURES = 5
LOGIN_LOCK_SECONDS = 60
LOGIN_FAILURES = {}
LOGIN_FAILURES_LOCK = threading.Lock()


def _normalize_user(item):
    """补齐旧账号文件缺少的 role 字段；默认管理员账号保留管理员权限。"""
    role = item.get("role")
    if role not in VALID_ROLES:
        role = ROLE_ADMIN if item.get("username") == DEFAULT_USERNAME else ROLE_USER
    return {
        "username": item["username"],
        "password_hash": item["password_hash"],
        "role": role,
    }


def _public_users():
    """对外只暴露用户名和角色，不返回密码哈希。"""
    with USERS_LOCK:
        return [{"username": item["username"], "role": item["role"]} for item in USERS]


def _write_json_atomic(path, payload):
    """先写临时文件再原子替换，避免进程中断把 JSON 文件截断。"""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


MIN_PASSWORD_LENGTH = 6
USERNAME_PATTERN = re.compile(r'[A-Za-z0-9_.@-]{1,32}')


def _validate_credentials(username, password):
    """校验用户名和密码强度，合法时返回 None，否则返回错误说明。"""
    if not username or not USERNAME_PATTERN.fullmatch(username):
        return '用户名只能是 1-32 位字母、数字、下划线、点、@ 或 -'
    if len(password) < MIN_PASSWORD_LENGTH:
        return f'密码至少需要 {MIN_PASSWORD_LENGTH} 个字符'
    if password.lower() == username.lower():
        return '密码不能与用户名相同'
    return None


def _save_users(users):
    with USERS_LOCK:
        _write_json_atomic(USERS_FILE, {"users": list(users)})


def _load_users():
    """读取账号文件；首次运行或文件损坏时创建默认管理员账号。"""
    damaged = False
    if USERS_FILE.exists():
        try:
            payload = json.loads(USERS_FILE.read_text(encoding="utf-8"))
            users = payload.get("users")
            if (isinstance(users, list) and users
                    and all(isinstance(item.get("username"), str)
                            and isinstance(item.get("password_hash"), str)
                            for item in users)):
                normalized = [_normalize_user(item) for item in users]
                # 至少保留一个管理员，避免账号文件被改坏后无人可管理系统。
                if not any(item["role"] == ROLE_ADMIN for item in normalized):
                    normalized[0]["role"] = ROLE_ADMIN
                _save_users(normalized)
                return normalized
            damaged = True
        except (OSError, ValueError, TypeError):
            damaged = True
    if damaged:
        # 保留损坏文件的现场，便于排查，而不是直接覆盖掉。
        backup = USERS_FILE.with_name(f"{USERS_FILE.name}.broken-{int(time.time())}")
        try:
            os.replace(USERS_FILE, backup)
            print(f"[AI-NIDS] 账号文件格式异常，已备份为 {backup.name}，并重建默认账号")
        except OSError:
            print("[AI-NIDS] 账号文件格式异常且无法备份，将重建默认账号")
    users = [{
        "username": DEFAULT_USERNAME,
        "password_hash": generate_password_hash(DEFAULT_PASSWORD),
        "role": ROLE_ADMIN,
    }]
    _save_users(users)
    print(f"[AI-NIDS] 已创建默认账号: {DEFAULT_USERNAME} / {DEFAULT_PASSWORD}")
    print("[AI-NIDS] 请登录后立即修改默认密码（页面右上角“改密”）")
    return users


USERS = _load_users()


def current_user():
    """返回当前会话对应的账号记录；账号被删除后返回 None。"""
    name = session.get("username")
    with USERS_LOCK:
        return next((item for item in USERS if item["username"] == name), None)


def current_is_admin():
    user = current_user()
    return bool(user and user["role"] == ROLE_ADMIN)


def _load_secret_key():
    """持久化 Flask 会话密钥，重启后已登录的会话仍然有效。"""
    try:
        if SECRET_FILE.exists():
            value = SECRET_FILE.read_text(encoding="utf-8").strip()
            if value:
                return value
        value = secrets.token_hex(32)
        SECRET_FILE.write_text(value, encoding="utf-8")
        return value
    except OSError:
        return secrets.token_hex(32)


app.secret_key = _load_secret_key()
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def _login_key(username):
    """登录限流按“用户名 + 来源 IP”计数，避免他人误锁整个账号。"""
    return (username.lower(), request.remote_addr or 'unknown')


def _login_blocked(key):
    """返回剩余锁定秒数，0 表示当前可以尝试登录。"""
    now = time.monotonic()
    with LOGIN_FAILURES_LOCK:
        state = LOGIN_FAILURES.get(key)
        if not state:
            return 0
        locked_until = state.get('locked_until', 0)
        if locked_until > now:
            return int(locked_until - now) + 1
        return 0


def _record_login_failure(key):
    """累计失败次数，超过阈值后锁定一段时间。"""
    now = time.monotonic()
    with LOGIN_FAILURES_LOCK:
        state = LOGIN_FAILURES.setdefault(key, {'count': 0, 'locked_until': 0})
        state['count'] += 1
        if state['count'] >= MAX_LOGIN_FAILURES:
            state['locked_until'] = now + LOGIN_LOCK_SECONDS
            state['count'] = 0
        # 顺手清理过期条目，避免字典无限增长。
        if len(LOGIN_FAILURES) > 2000:
            for old_key, old in list(LOGIN_FAILURES.items()):
                if old.get('locked_until', 0) < now and not old.get('count'):
                    LOGIN_FAILURES.pop(old_key, None)


def _clear_login_failures(key):
    with LOGIN_FAILURES_LOCK:
        LOGIN_FAILURES.pop(key, None)

traffic_data = {
    # traffic_data 保存当前页面需要展示的实时统计信息。
    'qps': 200,
    'connections': 80,
    'alert': None,
    'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    'packet_count': 0,
    'unique_ports': set(),
    # 来源 IP 只保留 src_ip_counts（有上限），不再单独维护无界集合，避免长时间抓包内存持续增长。
    'src_ip_counts': {},
    'syn_packets': 0,
    'udp_packets': 0,
    'dns_packets': 0,
}

alert_history = []
traffic_history = []

# 保存最近一段时间的统计数据，供 CSV 导出使用。
OUTPUT_CSV = Path("traffic_data.csv")
# 抓包线程和 Flask 请求线程会同时访问共享状态，统一使用该锁保护。
STATE_LOCK = threading.Lock()
# 各类内存结构的上限，保证长时间运行也不会无限增长。
SRC_IP_LIMIT = 300
TRAFFIC_HISTORY_LIMIT = 600
ALERT_HISTORY_LIMIT = 200
SYN_LOG_LIMIT = 20000
CAPTURE_STATE = {
    'mode': 'idle',
    'running': False,
    'interface': None,
    'error': None,
}
CAPTURE_THREAD = None
CAPTURE_SNIFFER = None
CAPTURE_STOP_EVENT = threading.Event()
CAPTURE_TIMES = deque()
CAPTURE_SYN_TIMES = deque()
CAPTURE_UDP_TIMES = deque()
CAPTURE_DNS_TIMES = deque()
# 记录窗口内的 SYN 明细（时间、来源 IP、目的端口），用于按来源 IP 判断端口扫描。
CAPTURE_SYN_LOG = deque(maxlen=SYN_LOG_LIMIT)
# 检测规则的执行节流：最多每 0.5 秒重算一次，避免高 PPS 时把 CPU 打满。
CHECK_INTERVAL_SECONDS = 0.5
LAST_CHECK_AT = [0.0]
# 端口扫描、SYN 洪水和 UDP 洪水均在最近 10 秒内进行统计。
PORT_SCAN_WINDOW_SECONDS = 10

# 建议阈值基于最近的指标采样点计算，因此需要先积累一定样本。
METRIC_SAMPLES = deque(maxlen=90)
SUGGESTION_MIN_SAMPLES = 10


def _record_src_ip(ip, count=1):
    """累计每个来源 IP 的包数，并限制条目数量，避免字典无限增长。

    调用方必须已经持有 STATE_LOCK。
    """
    counts = traffic_data['src_ip_counts']
    counts[ip] = counts.get(ip, 0) + count
    overflow = len(counts) - SRC_IP_LIMIT
    if overflow > 0:
        for old_ip, _ in sorted(counts.items(), key=lambda item: item[1])[:overflow]:
            counts.pop(old_ip, None)


def _percentile(values, ratio):
    """返回给定分位的数值，用于估算建议阈值。"""
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1,
                       int(round((len(ordered) - 1) * ratio))))
    return ordered[index]


def _quantize(value, minimum, step):
    """把建议值取整到便于阅读的刻度，并保证不低于最小值。"""
    return max(minimum, int(step * round(value / step)))


def build_suggestions():
    """根据最近采样计算建议阈值，不直接修改正在生效的阈值。"""
    with STATE_LOCK:
        samples = list(METRIC_SAMPLES)
    current = {
        'ddos_threshold': CONFIG['ddos_threshold'],
        'port_scan_threshold': CONFIG['port_scan_threshold'],
        'syn_flood_threshold': CONFIG['syn_flood_threshold'],
        'udp_flood_threshold': CONFIG['udp_flood_threshold'],
    }
    sample_count = len(samples)
    window_seconds = sample_count * max(1, CONFIG['refresh_interval'] // 1000)
    if sample_count < SUGGESTION_MIN_SAMPLES:
        return {
            'ready': False,
            'sample_count': sample_count,
            'min_samples': SUGGESTION_MIN_SAMPLES,
            'window_seconds': window_seconds,
            'window_seconds_unit': '秒',
            'current': current,
            'suggested': current,
            'basis': '采样数据不足，暂不给出建议值',
        }
    suggested = {
        'ddos_threshold': _quantize(
            _percentile([item['qps'] for item in samples], 0.95) * 1.2, 50, 10),
        'port_scan_threshold': _quantize(
            _percentile([item['port_count'] for item in samples], 0.95) * 1.2, 20, 5),
        'syn_flood_threshold': _quantize(
            _percentile([item['syn_packets'] for item in samples], 0.95) * 1.2, 20, 5),
        'udp_flood_threshold': _quantize(
            _percentile([item['udp_packets'] for item in samples], 0.95) * 1.2, 20, 5),
    }
    return {
        'ready': True,
        'sample_count': sample_count,
        'min_samples': SUGGESTION_MIN_SAMPLES,
        'window_seconds': window_seconds,
        'window_seconds_unit': '秒',
        'current': current,
        'suggested': suggested,
        'basis': f'基于最近 {sample_count} 个采样点（约 {window_seconds} 秒）的 95 分位 × 1.2 估算',
    }


class AnomalyDetector:
    """根据可配置阈值判断当前流量是否存在常见异常。"""

    def __init__(self, ddos_threshold=500, port_scan_threshold=50,
                 syn_flood_threshold=100, udp_flood_threshold=200):
        self.ddos_threshold = ddos_threshold
        self.port_scan_threshold = port_scan_threshold
        self.syn_flood_threshold = syn_flood_threshold
        self.udp_flood_threshold = udp_flood_threshold

    def check_ddos(self, packet_count_per_second):
        # QPS 使用最近 1 秒内捕获的数据包数量计算。
        if packet_count_per_second > self.ddos_threshold:
            return True, f"检测到疑似 DDoS 攻击 (QPS: {packet_count_per_second})"
        return False, ""

    def check_port_scan(self, ports, src_ip=None):
        # 端口数量来自最近 10 秒内单个源 IP 访问过的目的端口数。
        # 传入集合时按集合大小判断，传入整数时直接使用，兼容模拟模式。
        count = ports if isinstance(ports, int) else len(ports)
        if count > self.port_scan_threshold:
            where = f"{src_ip} " if src_ip else ""
            return True, f"检测到疑似端口扫描行为 ({where}10 秒内访问 {count} 个不同端口)"
        return False, ""

    def check_syn_flood(self, syn_count):
        if syn_count > self.syn_flood_threshold:
            return True, f"检测到疑似 TCP SYN 洪水攻击 (SYN包: {syn_count})"
        return False, ""

    def check_udp_flood(self, udp_count):
        if udp_count > self.udp_flood_threshold:
            return True, f"检测到疑似 UDP 洪水攻击 (UDP包: {udp_count})"
        return False, ""


detector = AnomalyDetector(
    ddos_threshold=CONFIG['ddos_threshold'],
    port_scan_threshold=CONFIG['port_scan_threshold'],
    syn_flood_threshold=CONFIG['syn_flood_threshold'],
    udp_flood_threshold=CONFIG['udp_flood_threshold']
)


def update_traffic_data():
    """生成一组模拟流量数据，用于未接入真实网卡时演示界面。"""
    global traffic_data

    qps = random.randint(100, 800)
    connections = random.randint(50, 200)
    syn_count = random.randint(0, 150)
    udp_count = random.randint(0, 250)
    dns_count = random.randint(0, 50)

    # 模拟模式直接更新统计字段；真实抓包模式由 process_packet 更新。
    with STATE_LOCK:
        traffic_data['qps'] = qps
        traffic_data['connections'] = connections
        traffic_data['packet_count'] += random.randint(10, 50)
        traffic_data['unique_ports'].add(random.randint(1, 65535))
        traffic_data['unique_ports'].add(random.randint(1, 65535))
        # 每次模拟都随机产生几个来源 IP，便于演示 IP 明细面板。
        for _ in range(random.randint(2, 5)):
            ip = f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
            _record_src_ip(ip, random.randint(1, 20))
        traffic_data['syn_packets'] = syn_count
        traffic_data['udp_packets'] = udp_count
        traffic_data['dns_packets'] = dns_count
        traffic_data['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    # 对模拟数据执行与真实抓包相同的检测规则，保证两种模式展示一致。
    with STATE_LOCK:
        # 检测函数会遍历端口集合，必须先取出快照，避免与抓包线程并发修改冲突。
        ports_snapshot = set(traffic_data['unique_ports'])
    alerts = []
    is_ddos, ddos_msg = detector.check_ddos(qps)
    is_scan, scan_msg = detector.check_port_scan(ports_snapshot)
    is_syn_flood, syn_msg = detector.check_syn_flood(syn_count)
    is_udp_flood, udp_msg = detector.check_udp_flood(udp_count)

    if is_ddos:
        alerts.append(ddos_msg)
    if is_scan:
        alerts.append(scan_msg)
    if is_syn_flood:
        alerts.append(syn_msg)
    if is_udp_flood:
        alerts.append(udp_msg)

    with STATE_LOCK:
        if alerts:
            traffic_data['alert'] = " ⚠️ ".join(alerts)
        else:
            traffic_data['alert'] = None

        if alerts:
            alert_entry = {
                'time': traffic_data['timestamp'],
                'message': traffic_data['alert']
            }
            alert_history.insert(0, alert_entry)
            del alert_history[ALERT_HISTORY_LIMIT:]

        # 模拟模式没有 10 秒端口窗口，用随机窗口值近似，供建议阈值采样。
        METRIC_SAMPLES.append({
            'qps': qps,
            'port_count': random.randint(10, 90),
            'syn_packets': syn_count,
            'udp_packets': udp_count,
        })

        history_entry = {
            'time': traffic_data['timestamp'],
            'qps': qps,
            'connections': connections,
            'packet_count': traffic_data['packet_count'],
            'port_count': len(traffic_data['unique_ports']),
            'src_ip_count': len(traffic_data['src_ip_counts']),
            'alert': traffic_data['alert']
        }
        traffic_history.append(history_entry)
        del traffic_history[:-TRAFFIC_HISTORY_LIMIT]


def _top_scan_source():
    """在 10 秒窗口内按源 IP 统计访问过的不同目的端口数，返回最可疑的一个。

    调用方必须已经持有 STATE_LOCK。
    """
    if not CAPTURE_SYN_LOG:
        return None, 0
    ports_by_src = defaultdict(set)
    for _, src, port in CAPTURE_SYN_LOG:
        ports_by_src[src].add(port)
    src, ports = max(ports_by_src.items(), key=lambda item: len(item[1]))
    return src, len(ports)


def _push_alert(message, timestamp):
    """写入告警历史；连续重复的同一告警只保留时间最新的一条。

    调用方必须已经持有 STATE_LOCK。
    """
    if alert_history and alert_history[0]['message'] == message:
        alert_history[0]['time'] = timestamp
        alert_history[0]['repeat'] = alert_history[0].get('repeat', 1) + 1
        return
    alert_history.insert(0, {'time': timestamp, 'message': message, 'repeat': 1})
    del alert_history[ALERT_HISTORY_LIMIT:]


def _evaluate_alerts(now):
    """按固定节流间隔重算检测结果，避免每个数据包都跑一遍规则。

    调用方必须已经持有 STATE_LOCK。
    """
    if now - LAST_CHECK_AT[0] < CHECK_INTERVAL_SECONDS:
        return
    LAST_CHECK_AT[0] = now
    scan_src, scan_ports = _top_scan_source()
    checks = [
        detector.check_ddos(len(CAPTURE_TIMES)),
        detector.check_port_scan(scan_ports, scan_src),
        detector.check_syn_flood(len(CAPTURE_SYN_TIMES)),
        detector.check_udp_flood(len(CAPTURE_UDP_TIMES)),
    ]
    messages = [message for matched, message in checks if matched]
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    traffic_data['timestamp'] = timestamp
    traffic_data['alert'] = " ⚠️ ".join(messages) if messages else None
    if messages:
        _push_alert(traffic_data['alert'], timestamp)


def process_packet(packet):
    """只记录数据包元信息，不保留数据包载荷。"""
    global traffic_data
    try:
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.dns import DNS
        if not packet.haslayer(IP):
            return
        ip = packet[IP]
        with STATE_LOCK:
            if CAPTURE_STATE['mode'] != 'capture' or not CAPTURE_STATE['running']:
                return
            # 使用单调时钟计算时间窗口，避免系统时间调整影响统计结果。
            now = time.monotonic()
            # 清理窗口外的数据，使 QPS 和洪水检测只反映最近一段时间。
            CAPTURE_TIMES.append(now)
            while CAPTURE_TIMES and CAPTURE_TIMES[0] < now - 1:
                CAPTURE_TIMES.popleft()
            while CAPTURE_SYN_TIMES and CAPTURE_SYN_TIMES[0] < now - PORT_SCAN_WINDOW_SECONDS:
                CAPTURE_SYN_TIMES.popleft()
            while CAPTURE_UDP_TIMES and CAPTURE_UDP_TIMES[0] < now - PORT_SCAN_WINDOW_SECONDS:
                CAPTURE_UDP_TIMES.popleft()
            while CAPTURE_DNS_TIMES and CAPTURE_DNS_TIMES[0] < now - PORT_SCAN_WINDOW_SECONDS:
                CAPTURE_DNS_TIMES.popleft()
            while CAPTURE_SYN_LOG and CAPTURE_SYN_LOG[0][0] < now - PORT_SCAN_WINDOW_SECONDS:
                CAPTURE_SYN_LOG.popleft()
            # 仅提取协议、地址和端口等元数据，不读取业务内容。
            traffic_data['packet_count'] += 1
            src = str(ip.src)
            _record_src_ip(src)
            if packet.haslayer(TCP):
                port = int(packet[TCP].dport)
                traffic_data['unique_ports'].add(port)
                if packet[TCP].flags & 0x02:
                    CAPTURE_SYN_TIMES.append(now)
                    CAPTURE_SYN_LOG.append((now, src, port))
            if packet.haslayer(UDP):
                port = int(packet[UDP].dport)
                traffic_data['unique_ports'].add(port)
                CAPTURE_UDP_TIMES.append(now)
            if packet.haslayer(DNS):
                CAPTURE_DNS_TIMES.append(now)
            # 页面展示的各项指标统一使用“最近 10 秒窗口”，口径保持一致。
            traffic_data['connections'] = len(traffic_data['src_ip_counts'])
            traffic_data['qps'] = len(CAPTURE_TIMES)
            traffic_data['syn_packets'] = len(CAPTURE_SYN_TIMES)
            traffic_data['udp_packets'] = len(CAPTURE_UDP_TIMES)
            traffic_data['dns_packets'] = len(CAPTURE_DNS_TIMES)
            _evaluate_alerts(now)
    except (AttributeError, TypeError, ValueError, ImportError):
        return


def capture_worker(interface):
    """在后台线程中运行 Scapy 捕获器，避免阻塞 Flask 主线程。"""
    global CAPTURE_SNIFFER
    try:
        from scapy.all import AsyncSniffer
        from scapy.error import Scapy_Exception

        # store=False 可避免持续保存原始数据包，降低内存占用并减少敏感数据留存。
        sniffer = AsyncSniffer(
            iface=interface or None,
            prn=process_packet,
            store=False,
        )
        with STATE_LOCK:
            CAPTURE_SNIFFER = sniffer
        sniffer.start()
        # 主线程调用 stop_capture 时设置事件，后台线程随后停止抓包。
        CAPTURE_STOP_EVENT.wait()
        if sniffer.running:
            sniffer.stop(join=True)
    except ImportError:
        with STATE_LOCK:
            CAPTURE_STATE['error'] = '未安装 scapy。请运行: python -m pip install -r requirements.txt'
    except (OSError, RuntimeError, Scapy_Exception) as exc:
        message = str(exc)
        if 'winpcap is not installed' in message.lower():
            message = 'Windows 未安装 Npcap/WinPcap。请安装 Npcap 并启用 WinPcap-compatible mode'
        with STATE_LOCK:
            CAPTURE_STATE['error'] = f'网卡捕获失败: {message}'
    finally:
        with STATE_LOCK:
            CAPTURE_SNIFFER = None
            CAPTURE_STATE['running'] = False


def start_capture(interface=None):
    """清理旧状态并启动新的网卡捕获线程。"""
    global CAPTURE_THREAD
    stop_capture()
    with STATE_LOCK:
        CAPTURE_STATE.update({'mode': 'capture', 'running': True,
                              'interface': interface, 'error': None})
        CAPTURE_STOP_EVENT.clear()
        traffic_data['alert'] = None
        CAPTURE_TIMES.clear()
        CAPTURE_SYN_TIMES.clear()
        CAPTURE_UDP_TIMES.clear()
        CAPTURE_DNS_TIMES.clear()
        CAPTURE_SYN_LOG.clear()
        METRIC_SAMPLES.clear()
        alert_history.clear()
        LAST_CHECK_AT[0] = 0.0
    CAPTURE_THREAD = threading.Thread(target=capture_worker, args=(interface,), daemon=True)
    CAPTURE_THREAD.start()


def stop_capture():
    """停止抓包器和后台线程，并将系统恢复到空闲状态。"""
    global CAPTURE_SNIFFER, CAPTURE_THREAD
    with STATE_LOCK:
        CAPTURE_STATE['mode'] = 'idle'
        CAPTURE_STATE['running'] = False
        traffic_data['alert'] = None
        CAPTURE_STOP_EVENT.set()
        sniffer = CAPTURE_SNIFFER
        capture_thread = CAPTURE_THREAD
    if sniffer is not None and sniffer.running:
        sniffer.stop(join=True)
    if (capture_thread is not None
            and capture_thread is not threading.current_thread()
            and capture_thread.is_alive()):
        capture_thread.join(timeout=2)


ENGINE_STOP_EVENT = threading.Event()


def engine_worker():
    """后台线程统一推进模拟数据与采样。

    这样 /api/traffic 变成只读接口：多个页面同时打开时进度一致，
    采样节奏也不再由某个客户端的轮询频率决定。
    """
    last_tick = 0.0
    while not ENGINE_STOP_EVENT.wait(0.2):
        if not CAPTURE_STATE['running']:
            last_tick = 0.0
            continue
        interval = max(0.2, CONFIG['refresh_interval'] / 1000.0)
        now = time.monotonic()
        if now - last_tick < interval:
            continue
        last_tick = now
        if CAPTURE_STATE['mode'] == 'simulation':
            update_traffic_data()
        elif CAPTURE_STATE['mode'] == 'capture':
            with STATE_LOCK:
                if not CAPTURE_STATE['running']:
                    continue
                METRIC_SAMPLES.append({
                    'qps': len(CAPTURE_TIMES),
                    'port_count': len({port for _, _, port in CAPTURE_SYN_LOG}),
                    'syn_packets': len(CAPTURE_SYN_TIMES),
                    'udp_packets': len(CAPTURE_UDP_TIMES),
                })
                # 没有新包时也刷新一次，让窗口外的告警及时消失。
                _evaluate_alerts(now)


ENGINE_THREAD = threading.Thread(target=engine_worker, name='nids-engine', daemon=True)
ENGINE_THREAD.start()

# 导出/保存会写同一批 CSV 文件，用独立锁串行化，避免并发写触发 Windows 文件占用错误。
CSV_WRITE_LOCK = threading.Lock()


def traffic_csv_text():
    """生成流量统计 CSV 文本（不含 BOM），导出与保存共用同一份数据口径。"""
    # 抓包/模拟线程会同时追加 traffic_history，先取快照再生成，避免遍历中被修改。
    with STATE_LOCK:
        rows = [(
            entry['time'],
            entry['qps'],
            entry['connections'],
            entry['packet_count'],
            entry['port_count'],
            entry['src_ip_count'],
            entry['alert'] if entry['alert'] else "Normal",
        ) for entry in traffic_history]
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(["Time", "QPS", "Connections", "PacketCount", "PortCount", "SrcIPCount", "Alert"])
    writer.writerows(rows)
    return buffer.getvalue()


def _write_text_atomic(path, text, encoding="utf-8"):
    """在独立锁内先写临时文件再替换，保证同一时刻只有一个写入者。"""
    with CSV_WRITE_LOCK:
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            tmp.write_text(text, encoding=encoding, newline="")
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass


def save_traffic_data():
    """将内存中的历史统计记录覆盖写入 CSV 文件。"""
    _write_text_atomic(OUTPUT_CSV, traffic_csv_text())


ALERTS_CSV = Path("nids_alerts.csv")


def alerts_csv_text():
    """生成安全警报 CSV 文本（不含 BOM）。"""
    with STATE_LOCK:
        rows = [(entry['time'], entry.get('repeat', 1), entry['message'])
                for entry in alert_history]
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(["Time", "Repeat", "Message"])
    writer.writerows(rows)
    return buffer.getvalue()


def save_alerts_data():
    """把当前安全警报日志覆盖写入 CSV，UTF-8 BOM 便于 Excel 直接打开。"""
    _write_text_atomic(ALERTS_CSV, alerts_csv_text(), encoding="utf-8-sig")


def login_required(view):
    """保护页面和接口；未登录的 API 请求返回 401。"""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'username' not in session:
            if request.path.startswith('/api/'):
                return jsonify({'status': 'error', 'message': '未登录或会话已过期'}), 401
            return redirect(url_for('login', next=request.path))
        if current_user() is None:
            session.clear()
            if request.path.startswith('/api/'):
                return jsonify({'status': 'error', 'message': '账号已不存在，请重新登录'}), 401
            return redirect(url_for('login', next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    """仅管理员可访问；API 返回 403，页面跳回仪表盘。"""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'username' not in session or current_user() is None:
            session.clear()
            if request.path.startswith('/api/'):
                return jsonify({'status': 'error', 'message': '未登录或账号已不存在'}), 401
            return redirect(url_for('login', next=request.path))
        if not current_is_admin():
            if request.path.startswith('/api/'):
                return jsonify({'status': 'error', 'message': '需要管理员权限'}), 403
            return redirect(url_for('dashboard'))
        return view(*args, **kwargs)
    return wrapped


def _safe_next(target):
    """只允许站内相对路径，避免开放重定向。"""
    if not target or not target.startswith('/') or target.startswith('//'):
        return None
    return target


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>AI-NIDS · 校园网加密流量入侵检测</title>
    <style>
        :root {
            --bg: #060a12;
            --panel: rgba(16, 24, 39, 0.82);
            --panel-soft: rgba(22, 32, 51, 0.68);
            --line: rgba(120, 170, 255, 0.14);
            --text: #e8f0ff;
            --muted: #7f8da6;
            --prefix: #38d6c4;
            --accent: #5b8dff;
            --danger: #ff5f73;
            --ok: #3ee0a0;
            --radius: 16px;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            min-height: 100vh;
            color: var(--text);
            font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
            background:
                radial-gradient(1100px 620px at 6% -12%, rgba(56, 214, 196, 0.13), transparent 60%),
                radial-gradient(960px 520px at 96% -6%, rgba(91, 141, 255, 0.16), transparent 55%),
                var(--bg);
            background-attachment: fixed;
        }
        .topbar {
            position: sticky;
            top: 0;
            z-index: 20;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 18px;
            flex-wrap: wrap;
            padding: 16px 28px;
            border-bottom: 1px solid var(--line);
            background: rgba(7, 11, 20, 0.78);
            backdrop-filter: blur(16px);
        }
        .brand { display: flex; align-items: center; gap: 13px; }
        .brand-mark {
            width: 42px; height: 42px; border-radius: 12px; display: grid; place-items: center;
            font-weight: 800; font-size: 20px; color: #04130f;
            background: linear-gradient(135deg, var(--prefix), var(--accent));
            box-shadow: 0 8px 24px rgba(56, 214, 196, 0.26);
        }
        .brand h1 { font-size: 18px; letter-spacing: 0.4px; font-weight: 650; }
        .brand .sub { font-size: 10px; color: var(--muted); letter-spacing: 2.2px; margin-top: 2px; }
        .topbar-right { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
        .live-pill {
            display: inline-flex; align-items: center; gap: 8px; padding: 7px 12px;
            border-radius: 999px; border: 1px solid var(--line);
            background: rgba(255, 255, 255, 0.04); font-size: 12px; color: #b7c4d8;
        }
        .live-dot {
            width: 8px; height: 8px; border-radius: 50%; background: #5f6c84;
            box-shadow: 0 0 0 3px rgba(95, 108, 132, 0.16);
        }
        .live-pill.running .live-dot {
            background: var(--ok); box-shadow: 0 0 0 3px rgba(62, 224, 160, 0.16);
            animation: pulse 1.6s infinite;
        }
        @keyframes pulse {
            0%, 100% { opacity: 1; transform: scale(1); }
            50% { opacity: 0.55; transform: scale(0.9); }
        }
        .clock { font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }
        .user-chip { display: flex; align-items: center; gap: 10px; font-size: 12px; color: #c3cfe3; }
        .user-chip .avatar {
            width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center;
            background: rgba(91, 141, 255, 0.18); border: 1px solid rgba(91, 141, 255, 0.32);
            color: #b9ccff; font-weight: 700; text-transform: uppercase; font-size: 12px;
        }
        .logout, .link-btn {
            color: #93a2ba; text-decoration: none; font-size: 12px;
            padding: 6px 10px; border-radius: 8px; border: 1px solid var(--line);
            transition: 0.18s;
            background: transparent; font-family: inherit; cursor: pointer;
        }
        .logout:hover { color: #fff; border-color: rgba(255, 95, 115, 0.45); background: rgba(255, 95, 115, 0.08); }
        .link-btn:hover { color: #eafffb; border-color: rgba(56, 214, 196, 0.45); background: rgba(56, 214, 196, 0.08); }

        .layout {
            max-width: 1420px;
            margin: 0 auto;
            padding: 22px 28px 52px;
            display: flex;
            flex-direction: column;
            gap: 18px;
        }
        .status-banner {
            display: flex; align-items: center; gap: 12px;
            padding: 13px 18px; border-radius: 14px;
            border: 1px solid rgba(62, 224, 160, 0.26);
            background: linear-gradient(90deg, rgba(62, 224, 160, 0.12), rgba(62, 224, 160, 0.03));
            color: #9af2cd; font-size: 13px;
        }
        .status-banner.danger {
            border-color: rgba(255, 95, 115, 0.36);
            background: linear-gradient(90deg, rgba(255, 95, 115, 0.15), rgba(255, 95, 115, 0.04));
            color: #ffbac4;
        }
        .status-icon {
            width: 26px; height: 26px; border-radius: 50%; display: grid; place-items: center;
            background: rgba(62, 224, 160, 0.16); font-size: 14px; flex: none;
        }
        .status-banner.danger .status-icon { background: rgba(255, 95, 115, 0.18); }

        .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; }
        .kpi {
            position: relative; overflow: hidden; padding: 16px 18px;
            border-radius: var(--radius); border: 1px solid var(--line);
            background: linear-gradient(158deg, var(--panel-soft), rgba(10, 15, 26, 0.78));
            transition: transform 0.2s, border-color 0.2s, box-shadow 0.2s;
        }
        .kpi::before {
            content: ""; position: absolute; top: 0; left: 0; width: 100%; height: 2px;
            background: linear-gradient(90deg, var(--prefix), rgba(91, 141, 255, 0.35), transparent 75%);
        }
        .kpi:hover {
            transform: translateY(-2px);
            border-color: rgba(56, 214, 196, 0.34);
            box-shadow: 0 16px 34px rgba(0, 0, 0, 0.32);
        }
        .kpi-label {
            display: flex; align-items: center; justify-content: space-between; gap: 8px;
            font-size: 12px; color: var(--muted); letter-spacing: 0.3px;
        }
        .kpi-label .hint { font-size: 10px; color: #5c6a82; }
        .kpi.clickable { cursor: pointer; }
        .kpi.clickable .hint { color: var(--prefix); }
        .kpi-value {
            margin-top: 8px; font-size: 32px; font-weight: 700; line-height: 1.15;
            font-variant-numeric: tabular-nums; letter-spacing: 0.3px;
        }
        .kpi-value .unit { font-size: 12px; font-weight: 500; color: var(--muted); margin-left: 6px; }
        .kpi-foot { margin-top: 6px; font-size: 11px; color: #5f6c84; }

        .panel {
            padding: 20px 22px; border-radius: 18px; border: 1px solid var(--line);
            background: var(--panel); backdrop-filter: blur(10px);
        }
        .panel-head {
            display: flex; align-items: center; justify-content: space-between;
            gap: 12px; flex-wrap: wrap; margin-bottom: 16px;
        }
        .panel-title { display: flex; align-items: center; gap: 9px; font-size: 15px; font-weight: 650; }
        .panel-title::before {
            content: ""; width: 4px; height: 16px; border-radius: 2px;
            background: linear-gradient(180deg, var(--prefix), var(--accent));
        }
        .panel-sub { font-size: 12px; color: var(--muted); }

        .chart-wrap { position: relative; height: 320px; }
        canvas { width: 100% !important; height: 100% !important; }
        .chart-fallback {
            display: grid; place-items: center; height: 100%;
            color: var(--muted); font-size: 13px; border: 1px dashed var(--line); border-radius: 12px;
        }

        .controls-grid { display: grid; grid-template-columns: minmax(0, 1.05fr) minmax(0, 1fr); gap: 22px; }
        .field { display: flex; flex-direction: column; gap: 6px; }
        .field label { font-size: 12px; color: var(--muted); }
        select {
            width: 100%; padding: 10px 12px; color: var(--text); font-size: 13px;
            background: #131c2d; border: 1px solid rgba(120, 170, 255, 0.22); border-radius: 10px;
            outline: none; transition: border-color 0.18s;
        }
        select:focus { border-color: rgba(56, 214, 196, 0.55); }
        .actions { display: grid; grid-template-columns: repeat(auto-fit, minmax(132px, 1fr)); gap: 10px; }
        .btn {
            padding: 11px 14px; border-radius: 10px; font-size: 13px; font-weight: 650;
            color: #dfe8f7; cursor: pointer; transition: 0.18s;
            background: rgba(255, 255, 255, 0.05); border: 1px solid rgba(255, 255, 255, 0.09);
        }
        .btn:hover { background: rgba(255, 255, 255, 0.09); border-color: rgba(120, 170, 255, 0.3); }
        .btn:disabled { opacity: 0.5; cursor: wait; }
        .btn.primary {
            color: #04130f; border-color: transparent;
            background: linear-gradient(135deg, #38d6c4, #5b8dff);
            box-shadow: 0 10px 24px rgba(56, 214, 196, 0.2);
        }
        .btn.primary:hover { filter: brightness(1.06); }
        .btn.danger { color: #ff9aa7; background: rgba(255, 95, 115, 0.1); border-color: rgba(255, 95, 115, 0.36); }
        .btn.danger:hover { background: rgba(255, 95, 115, 0.18); }
        .control-message {
            min-height: 34px; margin-top: 14px; padding: 9px 12px; border-radius: 10px;
            font-size: 12px; line-height: 1.5; color: #95a5bd;
            background: rgba(255, 255, 255, 0.03); border: 1px solid var(--line);
        }
        .control-message.error { color: #ffb3bd; border-color: rgba(255, 95, 115, 0.3); background: rgba(255, 95, 115, 0.08); }
        .control-message.success { color: #96f0cc; border-color: rgba(62, 224, 160, 0.3); background: rgba(62, 224, 160, 0.08); }

        .suggest-table { width: 100%; border-collapse: collapse; font-size: 13px; }
        .suggest-table th {
            padding: 7px 8px; text-align: left; font-size: 11px; font-weight: 600;
            color: var(--muted); letter-spacing: 0.4px; border-bottom: 1px solid var(--line);
        }
        .suggest-table td {
            padding: 10px 8px; border-bottom: 1px solid rgba(120, 170, 255, 0.07);
            color: #d3deee; font-variant-numeric: tabular-nums;
        }
        .suggest-table tr:last-child td { border-bottom: none; }
        .rule-unit { font-size: 11px; color: var(--muted); }
        .chip {
            display: inline-block; padding: 3px 9px; border-radius: 999px;
            background: rgba(255, 255, 255, 0.06); border: 1px solid rgba(255, 255, 255, 0.08);
        }
        .chip.suggested {
            color: #7ff0d9; background: rgba(56, 214, 196, 0.1);
            border-color: rgba(56, 214, 196, 0.3);
        }
        .suggest-footer {
            display: flex; align-items: center; justify-content: space-between;
            gap: 12px; flex-wrap: wrap; margin-top: 14px;
        }
        .suggest-info { font-size: 11px; color: var(--muted); line-height: 1.6; flex: 1 1 180px; }

        .alerts-list { display: flex; flex-direction: column; gap: 9px; max-height: 330px; overflow: auto; }
        .alert-item {
            display: flex; gap: 14px; padding: 12px 14px; border-radius: 12px;
            background: rgba(255, 95, 115, 0.07);
            border: 1px solid rgba(255, 95, 115, 0.18);
            border-left: 3px solid var(--danger);
        }
        .alert-time { flex: none; font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; padding-top: 1px; }
        .alert-message { font-size: 13px; line-height: 1.55; color: #ffc7ce; }
        .empty {
            display: grid; place-items: center; min-height: 90px; padding: 22px;
            border: 1px dashed rgba(120, 170, 255, 0.18); border-radius: 12px;
            color: #6d7c94; font-size: 13px;
        }

        .modal {
            position: fixed; inset: 0; z-index: 60; display: none;
            align-items: center; justify-content: center; padding: 24px;
            background: rgba(3, 6, 12, 0.72); backdrop-filter: blur(6px);
        }
        .modal.open { display: flex; }
        .modal-card {
            width: min(660px, 100%); max-height: 82vh; display: flex; flex-direction: column;
            border-radius: 18px; border: 1px solid rgba(120, 170, 255, 0.22);
            background: #0c1322; box-shadow: 0 32px 90px rgba(0, 0, 0, 0.6);
        }
        .modal-card.small { width: min(400px, 100%); }
        .modal-head {
            display: flex; align-items: center; justify-content: space-between;
            padding: 17px 22px; border-bottom: 1px solid var(--line);
        }
        .modal-head h2 { font-size: 15px; font-weight: 650; }
        .modal-head .modal-sub { font-size: 11px; color: var(--muted); margin-top: 3px; }
        .icon-btn {
            width: 32px; height: 32px; border-radius: 9px; cursor: pointer;
            color: #a9b7cd; font-size: 18px; line-height: 1;
            background: rgba(255, 255, 255, 0.05); border: 1px solid var(--line);
        }
        .icon-btn:hover { background: rgba(255, 255, 255, 0.1); color: #fff; }
        .modal-body { padding: 18px 22px 22px; overflow: auto; }
        .ip-table { width: 100%; border-collapse: collapse; font-size: 13px; }
        .ip-table th {
            text-align: left; padding: 7px 8px; font-size: 11px; color: var(--muted);
            border-bottom: 1px solid var(--line); font-weight: 600;
        }
        .ip-table td { padding: 9px 8px; border-bottom: 1px solid rgba(120, 170, 255, 0.06); }
        .ip-table td.mono { font-family: Consolas, "Courier New", monospace; font-size: 12px; color: #c9dcff; }
        .ip-table td.count { text-align: right; font-variant-numeric: tabular-nums; }
        .bar-cell { width: 34%; }
        .ip-bar { height: 6px; border-radius: 3px; background: rgba(120, 170, 255, 0.1); overflow: hidden; }
        .ip-bar > span {
            display: block; height: 100%; border-radius: 3px;
            background: linear-gradient(90deg, var(--prefix), var(--accent));
        }
        .modal-empty { padding: 26px; text-align: center; color: #6d7c94; font-size: 13px; }

        .menu-bar {
            display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
            padding: 6px; border-radius: 14px; border: 1px solid var(--line);
            background: rgba(16, 24, 39, 0.6); backdrop-filter: blur(10px);
        }
        .menu-item {
            padding: 9px 18px; border-radius: 10px; font-size: 13px; font-weight: 650;
            color: #9fb0c8; cursor: pointer; transition: 0.18s;
            background: transparent; border: 1px solid transparent;
        }
        .menu-item:hover { color: #e8f0ff; background: rgba(255, 255, 255, 0.05); }
        .menu-item.active {
            color: #eafffb; border-color: rgba(56, 214, 196, 0.45);
            background: linear-gradient(135deg, rgba(56, 214, 196, 0.18), rgba(91, 141, 255, 0.14));
        }
        .view { display: none; flex-direction: column; gap: 18px; }
        .view.active { display: flex; }
        .role-badge {
            display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px;
            color: #b7c4d8; background: rgba(255, 255, 255, 0.06);
            border: 1px solid rgba(255, 255, 255, 0.1);
        }
        .role-badge.admin {
            color: #7ff0d9; background: rgba(56, 214, 196, 0.1);
            border-color: rgba(56, 214, 196, 0.3);
        }
        .log-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
        .input {
            width: 100%; padding: 10px 12px; color: var(--text); font-size: 13px;
            background: #131c2d; border: 1px solid rgba(120, 170, 255, 0.22);
            border-radius: 10px; outline: none; transition: border-color 0.18s;
        }
        .input:focus { border-color: rgba(56, 214, 196, 0.55); }
        .user-grid { display: grid; grid-template-columns: minmax(0, 0.85fr) minmax(0, 1.15fr); gap: 22px; }
        .user-form { display: flex; flex-direction: column; gap: 10px; }
        .section-label { font-size: 12px; color: var(--muted); margin-bottom: 10px; letter-spacing: 0.3px; }
        .btn.small { padding: 7px 12px; font-size: 12px; font-weight: 600; }

        @media (max-width: 1080px) {
            .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); }
            .controls-grid { grid-template-columns: 1fr; }
            .user-grid { grid-template-columns: 1fr; }
        }
        @media (max-width: 760px) {
            .topbar { padding: 14px 18px; }
            .layout { padding: 18px 18px 40px; }
            .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
            .kpi-value { font-size: 27px; }
            .brand h1 { font-size: 16px; }
            .brand .sub { display: none; }
        }
        @media (max-width: 460px) {
            .kpi-grid { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <header class="topbar">
        <div class="brand">
            <div class="brand-mark">N</div>
            <div>
                <h1>AI-NIDS 校园网流量监控</h1>
                <div class="sub">Encrypted Traffic Intrusion Detection</div>
            </div>
        </div>
        <div class="topbar-right">
            <div class="live-pill" id="livePill">
                <span class="live-dot"></span><span id="liveText">未运行</span>
            </div>
            <div class="clock">最后更新 <span id="updateTime">--</span></div>
            <div class="user-chip">
                <span class="avatar">{{ username[:1]|e }}</span>
                <span>{{ username|e }}</span>
                <span class="role-badge{% if is_admin %} admin{% endif %}">{{ '管理员' if is_admin else '普通用户' }}</span>
                <a class="link-btn" href="/">作品简介</a>
                <button class="link-btn" id="pwdBtn" type="button">改密</button>
                <a class="logout" href="/logout">退出</a>
            </div>
        </div>
    </header>

    <main class="layout">
        <nav class="menu-bar" id="menuBar">
            <button class="menu-item active" data-view="overview">总览</button>
            <button class="menu-item" data-view="trend">流量趋势</button>
            {% if is_admin %}<button class="menu-item" data-view="control">检测控制</button>{% endif %}
            <button class="menu-item" data-view="logs">安全日志</button>
            {% if is_admin %}<button class="menu-item" data-view="users">用户管理</button>{% endif %}
        </nav>

        <section class="view active" id="view-overview">
        <div class="status-banner" id="statusBanner">
            <span class="status-icon" id="statusIcon">✓</span>
            <span id="statusText">当前网络状态正常，未检测到异常流量</span>
        </div>

        <section class="kpi-grid">
            <div class="kpi">
                <div class="kpi-label">QPS<span class="hint">每秒请求数</span></div>
                <div class="kpi-value" id="qps">--<span class="unit">次/秒</span></div>
                <div class="kpi-foot">最近 1 秒窗口</div>
            </div>
            <div class="kpi">
                <div class="kpi-label">活跃连接<span class="hint">按来源 IP 统计</span></div>
                <div class="kpi-value" id="connections">--<span class="unit">个</span></div>
                <div class="kpi-foot">观测到的源 IP 数量</div>
            </div>
            <div class="kpi">
                <div class="kpi-label">累计数据包<span class="hint">进程运行期间</span></div>
                <div class="kpi-value" id="packetCount">--<span class="unit">包</span></div>
                <div class="kpi-foot">仅统计元数据，不保存载荷</div>
            </div>
            <div class="kpi">
                <div class="kpi-label">访问端口<span class="hint">累计去重</span></div>
                <div class="kpi-value" id="portCount">--<span class="unit">个</span></div>
                <div class="kpi-foot">TCP / UDP 目的端口</div>
            </div>
            <div class="kpi clickable" id="srcIpCard" title="点击查看来源 IP 明细">
                <div class="kpi-label">来源 IP<span class="hint">查看明细 ›</span></div>
                <div class="kpi-value" id="srcIpCount">--<span class="unit">个</span></div>
                <div class="kpi-foot">按捕获包数排序</div>
            </div>
            <div class="kpi">
                <div class="kpi-label">TCP SYN 包<span class="hint">10 秒窗口</span></div>
                <div class="kpi-value" id="synPackets">--<span class="unit">包</span></div>
                <div class="kpi-foot">仅统计 SYN 标志位</div>
            </div>
            <div class="kpi">
                <div class="kpi-label">UDP 包<span class="hint">10 秒窗口</span></div>
                <div class="kpi-value" id="udpPackets">--<span class="unit">包</span></div>
                <div class="kpi-foot">含 DNS 查询流量</div>
            </div>
            <div class="kpi">
                <div class="kpi-label">DNS 包<span class="hint">累计</span></div>
                <div class="kpi-value" id="dnsPackets">--<span class="unit">包</span></div>
                <div class="kpi-foot">仅统计 DNS 层出现次数</div>
            </div>
        </section>
        </section>

        <section class="view" id="view-trend">
        <section class="panel">
            <div class="panel-head">
                <div class="panel-title">QPS 实时趋势</div>
                <div class="panel-sub">横轴：时间（时:分:秒）　纵轴：QPS（次/秒）　仅保留最近 30 个点</div>
            </div>
            <div class="chart-wrap">
                <canvas id="qpsChart"></canvas>
            </div>
        </section>
        </section>

        <section class="view" id="view-control">
        <section class="panel">
            <div class="panel-head">
                <div class="panel-title">检测控制与建议阈值</div>
                <div class="panel-sub">建议值随采样自动更新，应用后立即生效并写入 nids_config.json</div>
            </div>
            <div class="controls-grid">
                <div>
                    <div class="field">
                        <label for="interfaceSelect">捕获网卡</label>
                        <select id="interfaceSelect">
                            <option value="">系统默认网卡（由 Scapy 自动选择）</option>
                        </select>
                    </div>
                    <div class="actions" style="margin-top: 14px;">
                        <button class="btn primary" id="startCapture">开始网卡捕获</button>
                        <button class="btn" id="startSimulation">开始模拟流量</button>
                        <button class="btn danger" id="stopCapture">停止</button>
                    </div>
                    <div class="control-message" id="controlMessage">正在加载网卡与配置...</div>
                </div>
                <div>
                    <table class="suggest-table">
                        <thead>
                            <tr>
                                <th>检测规则</th>
                                <th>当前阈值</th>
                                <th>建议阈值</th>
                                <th>单位</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td>疑似 DDoS</td>
                                <td><span class="chip" id="curDdos">--</span></td>
                                <td><span class="chip suggested" id="sugDdos">--</span></td>
                                <td class="rule-unit">次/秒</td>
                            </tr>
                            <tr>
                                <td>疑似端口扫描</td>
                                <td><span class="chip" id="curPort">--</span></td>
                                <td><span class="chip suggested" id="sugPort">--</span></td>
                                <td class="rule-unit">个端口 / 10 秒</td>
                            </tr>
                            <tr>
                                <td>疑似 TCP SYN 洪水</td>
                                <td><span class="chip" id="curSyn">--</span></td>
                                <td><span class="chip suggested" id="sugSyn">--</span></td>
                                <td class="rule-unit">个 SYN 包 / 10 秒</td>
                            </tr>
                            <tr>
                                <td>疑似 UDP 洪水</td>
                                <td><span class="chip" id="curUdp">--</span></td>
                                <td><span class="chip suggested" id="sugUdp">--</span></td>
                                <td class="rule-unit">个 UDP 包 / 10 秒</td>
                            </tr>
                        </tbody>
                    </table>
                    <div class="suggest-footer">
                        <div class="suggest-info" id="suggestInfo">正在采集最近流量采样...</div>
                        <button class="btn primary" id="applySuggestions" disabled>应用建议阈值</button>
                    </div>
                </div>
            </div>
        </section>
        </section>

        <section class="view" id="view-logs">
        <section class="panel">
            <div class="panel-head">
                <div class="panel-title">安全警报日志</div>
                <div class="log-actions">
                    <button class="btn" id="saveAlerts">保存日志</button>
                    <button class="btn primary" id="exportAlerts">导出日志 CSV</button>
                    <button class="btn" id="exportTraffic">导出流量数据 CSV</button>
                </div>
            </div>
            <div class="panel-sub" style="margin-bottom: 12px;">展示最近 20 条触发记录；保存后写入 nids_alerts.csv</div>
            <div class="alerts-list" id="alertsContainer">
                <div class="empty">系统运行正常，暂无安全警报...</div>
            </div>
            <div class="control-message" id="logMessage">日志可保存到本地 CSV，也可直接导出下载</div>
        </section>
        </section>

        {% if is_admin %}
        <section class="view" id="view-users">
            <section class="panel">
                <div class="panel-head">
                    <div class="panel-title">用户管理</div>
                    <div class="panel-sub">管理员可新增或删除账号；普通用户仅能查看监控与导出日志</div>
                </div>
                <div class="user-grid">
                    <div>
                        <div class="section-label">新增账号</div>
                        <div class="user-form">
                            <input class="input" id="newUsername" maxlength="32" placeholder="用户名（不超过 32 个字符）" autocomplete="off">
                            <input class="input" id="newPassword" type="password" placeholder="密码（至少 6 个字符）" autocomplete="new-password">
                            <select id="newRole">
                                <option value="user">普通用户</option>
                                <option value="admin">管理员</option>
                            </select>
                            <button class="btn primary" id="addUserBtn">添加用户</button>
                        </div>
                        <div class="panel-sub" style="margin-top: 12px;">共 <span id="userCount">0</span> 个账号</div>
                    </div>
                    <div>
                        <div class="section-label">现有账号</div>
                        <div id="userList"><div class="empty">正在加载账号...</div></div>
                    </div>
                </div>
                <div class="control-message" id="userMessage">账号修改会立即写入 nids_users.json</div>
            </section>
        </section>
        {% endif %}
    </main>

    <div class="modal" id="ipModal" aria-hidden="true">
        <div class="modal-card" role="dialog" aria-modal="true" aria-labelledby="ipModalTitle">
            <div class="modal-head">
                <div>
                    <h2 id="ipModalTitle">来源 IP 明细</h2>
                    <div class="modal-sub">按捕获包数量排序，最多显示 50 个来源 IP</div>
                </div>
                <button class="icon-btn" id="closeIpModal" aria-label="关闭">×</button>
            </div>
            <div class="modal-body" id="ipModalBody">
                <div class="modal-empty">正在加载来源 IP 数据...</div>
            </div>
        </div>
    </div>

    <div class="modal" id="pwdModal" aria-hidden="true">
        <div class="modal-card small" role="dialog" aria-modal="true" aria-labelledby="pwdModalTitle">
            <div class="modal-head">
                <div>
                    <h2 id="pwdModalTitle">修改密码</h2>
                    <div class="modal-sub">当前账号：{{ username|e }}；修改成功后需要重新登录</div>
                </div>
                <button class="icon-btn" id="closePwdModal" aria-label="关闭">×</button>
            </div>
            <div class="modal-body">
                <div class="user-form">
                    <input class="input" id="oldPassword" type="password" placeholder="原密码" autocomplete="current-password">
                    <input class="input" id="newPasswordConfirm" type="password" placeholder="新密码（至少 6 个字符）" autocomplete="new-password">
                    <input class="input" id="confirmPassword" type="password" placeholder="再次输入新密码" autocomplete="new-password">
                    <button class="btn primary" id="savePwdBtn" type="button">保存新密码</button>
                </div>
                <div class="control-message" id="pwdMessage">密码会以加盐哈希保存，不会明文落盘</div>
            </div>
        </div>
    </div>

    <script>
        const state = { chart: null, suggestions: null };
        const numberFormat = new Intl.NumberFormat('zh-CN');
        const modeLabels = { idle: '空闲', simulation: '模拟流量', capture: '网卡捕获' };

        function el(id) { return document.getElementById(id); }

        function escapeHtml(value) {
            return String(value).replace(/[&<>"']/g, ch => ({
                '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
            }[ch]));
        }

        async function request(url, options) {
            const response = await fetch(url, options);
            if (response.status === 401) {
                window.location.href = '/login';
                throw new Error('登录已过期，正在跳转登录页');
            }
            const data = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(data.message || `请求失败 (${response.status})`);
            }
            return data;
        }

        function setControlMessage(text, kind) {
            const node = el('controlMessage');
            node.textContent = text;
            node.className = 'control-message' + (kind ? ' ' + kind : '');
        }

        function setMessage(id, text, kind) {
            const node = el(id);
            if (!node) return;
            node.textContent = text;
            node.className = 'control-message' + (kind ? ' ' + kind : '');
        }

        function initChart() {
            drawChart();
            window.addEventListener('resize', drawChart);
        }

        const chartState = { labels: [], values: [] };

        function niceStep(raw) {
            // 把刻度间隔取整为 1/2/5/10 的整数倍，保证 Y 轴标签可读。
            const safe = Math.max(1, raw || 1);
            const exponent = Math.floor(Math.log10(safe));
            const base = Math.pow(10, exponent);
            const normalized = safe / base;
            const factor = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 5 ? 5 : 10;
            return factor * base;
        }

        function drawChart() {
            const canvas = el('qpsChart');
            if (!canvas) return;
            const wrap = canvas.parentElement;
            const width = wrap.clientWidth;
            const height = wrap.clientHeight;
            if (!width || !height) return;
            const ratio = window.devicePixelRatio || 1;
            if (canvas.width !== Math.round(width * ratio) || canvas.height !== Math.round(height * ratio)) {
                canvas.width = Math.round(width * ratio);
                canvas.height = Math.round(height * ratio);
            }
            const ctx = canvas.getContext('2d');
            if (!ctx) return;
            ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
            ctx.clearRect(0, 0, width, height);

            const padding = { top: 18, right: 20, bottom: 42, left: 68 };
            const plotWidth = width - padding.left - padding.right;
            const plotHeight = height - padding.top - padding.bottom;
            if (plotWidth < 20 || plotHeight < 20) return;

            const values = chartState.values;
            const labels = chartState.labels;
            const peak = values.length ? Math.max(...values) : 0;
            const step = niceStep(Math.max(1, peak) / 4);
            const yMax = Math.max(step * 4, Math.ceil(peak / step) * step, 10);
            const axisColor = '#7f8da6';
            const gridColor = 'rgba(120, 170, 255, 0.09)';

            // 横向网格线与 Y 轴刻度值
            ctx.font = '10px "Segoe UI", "Microsoft YaHei", sans-serif';
            ctx.textBaseline = 'middle';
            for (let i = 0; i <= 4; i++) {
                const y = padding.top + plotHeight - (plotHeight * i) / 4;
                ctx.strokeStyle = gridColor;
                ctx.lineWidth = 1;
                ctx.beginPath();
                ctx.moveTo(padding.left, y);
                ctx.lineTo(padding.left + plotWidth, y);
                ctx.stroke();
                ctx.fillStyle = axisColor;
                ctx.textAlign = 'right';
                ctx.fillText(numberFormat.format(Math.round((yMax * i) / 4)), padding.left - 10, y);
            }

            // 坐标轴标题与单位
            ctx.fillStyle = axisColor;
            ctx.textAlign = 'center';
            ctx.font = '11px "Segoe UI", "Microsoft YaHei", sans-serif';
            ctx.fillText('时间（时:分:秒）', padding.left + plotWidth / 2, height - 8);
            ctx.save();
            ctx.translate(14, padding.top + plotHeight / 2);
            ctx.rotate(-Math.PI / 2);
            ctx.fillText('QPS（次/秒）', 0, 0);
            ctx.restore();

            if (!values.length) {
                ctx.fillStyle = '#6d7c94';
                ctx.font = '13px "Segoe UI", "Microsoft YaHei", sans-serif';
                ctx.fillText('暂无数据，点击“开始模拟流量”后显示趋势', padding.left + plotWidth / 2, padding.top + plotHeight / 2);
                return;
            }

            const pointX = index => values.length === 1
                ? padding.left + plotWidth / 2
                : padding.left + (plotWidth * index) / (values.length - 1);
            const pointY = value => padding.top + plotHeight - (Math.min(value, yMax) / yMax) * plotHeight;

            // 折线下方的渐变填充
            const fill = ctx.createLinearGradient(0, padding.top, 0, padding.top + plotHeight);
            fill.addColorStop(0, 'rgba(56, 214, 196, 0.26)');
            fill.addColorStop(1, 'rgba(56, 214, 196, 0.02)');
            ctx.beginPath();
            ctx.moveTo(pointX(0), pointY(values[0]));
            values.forEach((value, index) => ctx.lineTo(pointX(index), pointY(value)));
            ctx.lineTo(pointX(values.length - 1), padding.top + plotHeight);
            ctx.lineTo(pointX(0), padding.top + plotHeight);
            ctx.closePath();
            ctx.fillStyle = fill;
            ctx.fill();

            // 折线本身
            ctx.beginPath();
            values.forEach((value, index) => {
                const x = pointX(index);
                const y = pointY(value);
                if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
            });
            ctx.strokeStyle = '#38d6c4';
            ctx.lineWidth = 2;
            ctx.lineJoin = 'round';
            ctx.stroke();

            // 数据点
            ctx.fillStyle = '#38d6c4';
            values.forEach((value, index) => {
                ctx.beginPath();
                ctx.arc(pointX(index), pointY(value), index === values.length - 1 ? 3.5 : 2.5, 0, Math.PI * 2);
                ctx.fill();
            });

            // X 轴时间标签
            ctx.fillStyle = axisColor;
            ctx.font = '10px "Segoe UI", "Microsoft YaHei", sans-serif';
            ctx.textAlign = 'center';
            const tickCount = Math.min(6, labels.length);
            const tickIndexes = new Set();
            for (let i = 0; i < tickCount; i++) {
                tickIndexes.add(Math.round(((labels.length - 1) * i) / Math.max(1, tickCount - 1)));
            }
            tickIndexes.forEach(index => {
                ctx.fillText(labels[index], pointX(index), padding.top + plotHeight + 16);
            });
        }

        function renderMetrics(data) {
            el('qps').innerHTML = `${numberFormat.format(data.qps)}<span class="unit">次/秒</span>`;
            el('connections').innerHTML = `${numberFormat.format(data.connections)}<span class="unit">个</span>`;
            el('packetCount').innerHTML = `${numberFormat.format(data.packet_count)}<span class="unit">包</span>`;
            el('portCount').innerHTML = `${numberFormat.format(data.port_count)}<span class="unit">个</span>`;
            el('srcIpCount').innerHTML = `${numberFormat.format(data.src_ip_count)}<span class="unit">个</span>`;
            el('synPackets').innerHTML = `${numberFormat.format(data.syn_packets)}<span class="unit">包</span>`;
            el('udpPackets').innerHTML = `${numberFormat.format(data.udp_packets)}<span class="unit">包</span>`;
            el('dnsPackets').innerHTML = `${numberFormat.format(data.dns_packets)}<span class="unit">包</span>`;
            el('updateTime').textContent = data.timestamp || '--';

            const pill = el('livePill');
            pill.classList.toggle('running', Boolean(data.running));
            const mode = modeLabels[data.mode] || data.mode || '空闲';
            let liveText = data.running ? `${mode} · 运行中` : `${mode} · 已停止`;
            if (data.error) liveText = '运行异常';
            el('liveText').textContent = liveText;

            const banner = el('statusBanner');
            if (data.alert) {
                banner.classList.add('danger');
                el('statusIcon').textContent = '!';
                el('statusText').textContent = '检测到异常流量：' + data.alert;
            } else {
                banner.classList.remove('danger');
                el('statusIcon').textContent = '✓';
                el('statusText').textContent = '当前网络状态正常，未检测到异常流量';
            }

            if (data.error) {
                setControlMessage(`模式：${mode} | 状态：${data.running ? '运行中' : '已停止'} | ${data.error}`, 'error');
            } else {
                setControlMessage(`模式：${mode} | 状态：${data.running ? '运行中' : '已停止'} | 网卡：${data.interface || '系统默认网卡'}`, 'success');
            }
        }

        function renderChart(data) {
            const timeLabel = (data.timestamp || '').split(' ')[1] || '--:--:--';
            chartState.labels.push(timeLabel);
            chartState.values.push(data.qps);
            if (chartState.labels.length > 30) {
                chartState.labels.shift();
                chartState.values.shift();
            }
            drawChart();
        }

        function renderAlerts(alerts) {
            const container = el('alertsContainer');
            if (!alerts.length) {
                container.innerHTML = '<div class="empty">系统运行正常，暂无安全警报...</div>';
                return;
            }
            container.innerHTML = alerts.map(alert => `
                <div class="alert-item">
                    <div class="alert-time">${escapeHtml(alert.time)}</div>
                    <div class="alert-message">${escapeHtml(alert.message)}</div>
                </div>
            `).join('');
        }

        async function updateDashboard() {
            try {
                const [data, alerts] = await Promise.all([
                    request('/api/traffic'),
                    request('/api/alerts')
                ]);
                renderMetrics(data);
                renderChart(data);
                renderAlerts(alerts);
            } catch (error) {
                setControlMessage('数据获取失败：' + error.message, 'error');
            }
        }

        async function runControl(action) {
            setBusy(true);
            try {
                await request('/api/control', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        action,
                        interface: el('interfaceSelect').value
                    })
                });
                await updateDashboard();
            } catch (error) {
                setControlMessage(error.message, 'error');
            } finally {
                setBusy(false);
            }
        }

        function setBusy(busy) {
            ['startCapture', 'startSimulation', 'stopCapture'].forEach(id => {
                el(id).disabled = busy;
            });
        }

        function setCurrentThresholds(config) {
            el('curDdos').textContent = numberFormat.format(config.ddos_threshold);
            el('curPort').textContent = numberFormat.format(config.port_scan_threshold);
            el('curSyn').textContent = numberFormat.format(config.syn_flood_threshold);
            el('curUdp').textContent = numberFormat.format(config.udp_flood_threshold);
        }

        async function loadControls() {
            try {
                const config = await request('/api/config');
                setCurrentThresholds(config);
            } catch (error) {
                setControlMessage('配置加载失败：' + error.message, 'error');
                return;
            }
            try {
                const interfaces = await request('/api/interfaces');
                const select = el('interfaceSelect');
                const items = interfaces.interfaces || [];
                const defaultInterface = items.find(item => item.id === interfaces.default);
                if (defaultInterface) {
                    select.options[0].textContent = `系统默认网卡（${defaultInterface.label}）`;
                }
                for (const item of items) {
                    const option = document.createElement('option');
                    option.value = item.id;
                    option.textContent = item.label;
                    option.title = [
                        item.description && `描述: ${item.description}`,
                        item.ip && `IP: ${item.ip}`,
                        item.mac && `MAC: ${item.mac}`
                    ].filter(Boolean).join(' | ');
                    select.appendChild(option);
                }
                if (!items.length) {
                    select.options[0].textContent = '未发现可用网卡（将使用系统默认）';
                }
            } catch (error) {
                el('interfaceSelect').options[0].textContent = '网卡列表不可用（' + error.message + '）';
            }
        }

        async function loadSuggestions() {
            try {
                const data = await request('/api/suggestions');
                state.suggestions = data;
                el('sugDdos').textContent = data.ready ? numberFormat.format(data.suggested.ddos_threshold) : '--';
                el('sugPort').textContent = data.ready ? numberFormat.format(data.suggested.port_scan_threshold) : '--';
                el('sugSyn').textContent = data.ready ? numberFormat.format(data.suggested.syn_flood_threshold) : '--';
                el('sugUdp').textContent = data.ready ? numberFormat.format(data.suggested.udp_flood_threshold) : '--';
                el('applySuggestions').disabled = !data.ready;
                el('suggestInfo').textContent = data.ready
                    ? `${data.basis}。点击应用后立即生效。`
                    : `正在积累采样：${data.sample_count}/${data.min_samples}。开始运行后约 ${Math.max(1, Math.ceil((data.min_samples - data.sample_count) * 2))} 秒后可给出建议。`;
            } catch (error) {
                el('suggestInfo').textContent = '建议阈值获取失败：' + error.message;
            }
        }

        async function applySuggestions() {
            const suggestions = state.suggestions;
            if (!suggestions || !suggestions.ready) {
                setControlMessage('采样数据不足，暂时无法应用建议阈值', 'error');
                return;
            }
            el('applySuggestions').disabled = true;
            try {
                const response = await request('/api/config', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(suggestions.suggested)
                });
                setCurrentThresholds(response.config);
                setControlMessage('已应用建议阈值，新的检测规则立即生效', 'success');
                await loadSuggestions();
            } catch (error) {
                setControlMessage('应用建议阈值失败：' + error.message, 'error');
                el('applySuggestions').disabled = false;
            }
        }

        function openIpModal() {
            const modal = el('ipModal');
            modal.classList.add('open');
            modal.setAttribute('aria-hidden', 'false');
            el('ipModalBody').innerHTML = '<div class="modal-empty">正在加载来源 IP 数据...</div>';
            loadSourceIps();
        }

        function closeIpModal() {
            const modal = el('ipModal');
            modal.classList.remove('open');
            modal.setAttribute('aria-hidden', 'true');
        }

        async function loadSourceIps() {
            try {
                const data = await request('/api/source_ips');
                if (!data.ips.length) {
                    el('ipModalBody').innerHTML = '<div class="modal-empty">当前还没有捕获到来源 IP，请先开始采集。</div>';
                    return;
                }
                const rows = data.ips.map((item, index) => `
                    <tr>
                        <td class="rule-unit">${index + 1}</td>
                        <td class="mono">${escapeHtml(item.ip)}</td>
                        <td class="count">${numberFormat.format(item.packets)} 包</td>
                        <td class="count">${item.percent}%</td>
                        <td class="bar-cell">
                            <div class="ip-bar"><span style="width: ${Math.min(100, item.percent)}%"></span></div>
                        </td>
                    </tr>
                `).join('');
                el('ipModalBody').innerHTML = `
                    <div style="margin-bottom: 12px; font-size: 12px; color: #7f8da6;">
                        共 ${numberFormat.format(data.unique)} 个来源 IP，累计 ${numberFormat.format(data.total)} 个包；
                        当前展示前 ${data.ips.length} 个。
                    </div>
                    <table class="ip-table">
                        <thead>
                            <tr><th>#</th><th>来源 IP</th><th style="text-align: right;">捕获包数</th><th style="text-align: right;">占比</th><th>占比条</th></tr>
                        </thead>
                        <tbody>${rows}</tbody>
                    </table>
                `;
            } catch (error) {
                el('ipModalBody').innerHTML = `<div class="modal-empty">来源 IP 获取失败：${escapeHtml(error.message)}</div>`;
            }
        }

        function switchView(name) {
            document.querySelectorAll('.view').forEach(view => {
                view.classList.toggle('active', view.id === 'view-' + name);
            });
            document.querySelectorAll('.menu-item').forEach(item => {
                item.classList.toggle('active', item.dataset.view === name);
            });
            // 图表在隐藏状态下尺寸为 0，切回趋势页时需要重绘。
            if (name === 'trend') drawChart();
            if (name === 'users') loadUsers();
        }

        function renderUsers(users, me) {
            const box = el('userList');
            if (!box) return;
            if (el('userCount')) el('userCount').textContent = users.length;
            const rows = users.map(user => {
                const roleClass = user.role === 'admin' ? 'role-badge admin' : 'role-badge';
                const roleText = user.role === 'admin' ? '管理员' : '普通用户';
                const action = user.username === me
                    ? '<span class="rule-unit">当前账号</span>'
                    : `<button class="btn small" data-reset="${escapeHtml(user.username)}">重置密码</button>`
                      + ` <button class="btn small danger" data-user="${escapeHtml(user.username)}">删除</button>`;
                return `
                    <tr>
                        <td class="mono">${escapeHtml(user.username)}</td>
                        <td><span class="${roleClass}">${roleText}</span></td>
                        <td style="text-align: right;">${action}</td>
                    </tr>`;
            }).join('');
            box.innerHTML = `
                <table class="ip-table">
                    <thead>
                        <tr><th>用户名</th><th>角色</th><th style="text-align: right;">操作</th></tr>
                    </thead>
                    <tbody>${rows}</tbody>
                </table>`;
            box.querySelectorAll('button[data-user]').forEach(button => {
                button.onclick = () => deleteUser(button.dataset.user);
            });
            box.querySelectorAll('button[data-reset]').forEach(button => {
                button.onclick = () => resetUserPassword(button.dataset.reset);
            });
        }

        async function loadUsers() {
            const box = el('userList');
            if (!box) return;
            try {
                const data = await request('/api/users');
                renderUsers(data.users, data.me);
            } catch (error) {
                box.innerHTML = `<div class="empty">账号加载失败：${escapeHtml(error.message)}</div>`;
            }
        }

        async function addUser() {
            const username = el('newUsername').value.trim();
            const password = el('newPassword').value;
            const role = el('newRole').value;
            if (!username || !password) {
                setMessage('userMessage', '请填写用户名和密码', 'error');
                return;
            }
            el('addUserBtn').disabled = true;
            try {
                const data = await request('/api/users', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password, role })
                });
                el('newUsername').value = '';
                el('newPassword').value = '';
                renderUsers(data.users, data.me);
                setMessage('userMessage', data.message || '用户已创建', 'success');
            } catch (error) {
                setMessage('userMessage', error.message, 'error');
            } finally {
                el('addUserBtn').disabled = false;
            }
        }

        async function deleteUser(username) {
            if (!window.confirm(`确定删除账号 ${username} 吗？`)) return;
            try {
                const data = await request('/api/users/' + encodeURIComponent(username), { method: 'DELETE' });
                renderUsers(data.users, data.me);
                setMessage('userMessage', data.message || '账号已删除', 'success');
            } catch (error) {
                setMessage('userMessage', error.message, 'error');
            }
        }

        async function resetUserPassword(username) {
            const password = window.prompt(`为 ${username} 设置新密码（至少 6 个字符）`);
            if (!password) return;
            try {
                const data = await request('/api/users/' + encodeURIComponent(username) + '/password', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ password })
                });
                setMessage('userMessage', data.message || '密码已重置', 'success');
            } catch (error) {
                setMessage('userMessage', error.message, 'error');
            }
        }

        function openPwdModal() {
            el('pwdModal').classList.add('open');
            el('pwdModal').setAttribute('aria-hidden', 'false');
            el('oldPassword').value = '';
            el('newPasswordConfirm').value = '';
            el('confirmPassword').value = '';
            setMessage('pwdMessage', '密码会以加盐哈希保存，不会明文落盘');
            el('oldPassword').focus();
        }

        function closePwdModal() {
            el('pwdModal').classList.remove('open');
            el('pwdModal').setAttribute('aria-hidden', 'true');
        }

        async function savePassword() {
            const oldPassword = el('oldPassword').value;
            const newPassword = el('newPasswordConfirm').value;
            const confirmPassword = el('confirmPassword').value;
            if (!oldPassword || !newPassword) {
                setMessage('pwdMessage', '请填写原密码和新密码', 'error');
                return;
            }
            if (newPassword !== confirmPassword) {
                setMessage('pwdMessage', '两次输入的新密码不一致', 'error');
                return;
            }
            el('savePwdBtn').disabled = true;
            try {
                const data = await request('/api/password', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ old_password: oldPassword, new_password: newPassword })
                });
                setMessage('pwdMessage', data.message || '密码已更新，正在退出登录', 'success');
                setTimeout(() => { window.location.href = '/logout'; }, 1200);
            } catch (error) {
                setMessage('pwdMessage', error.message, 'error');
                el('savePwdBtn').disabled = false;
            }
        }

        async function saveAlerts() {
            try {
                const data = await request('/api/alerts/save', { method: 'POST' });
                setMessage('logMessage', data.message || '安全日志已保存', 'success');
            } catch (error) {
                setMessage('logMessage', '保存失败：' + error.message, 'error');
            }
        }

        el('startCapture').onclick = () => runControl('start_capture');
        el('startSimulation').onclick = () => runControl('start_simulation');
        el('stopCapture').onclick = () => runControl('stop');
        el('applySuggestions').onclick = applySuggestions;
        el('saveAlerts').onclick = saveAlerts;
        el('pwdBtn').onclick = openPwdModal;
        el('closePwdModal').onclick = closePwdModal;
        el('savePwdBtn').onclick = savePassword;
        el('pwdModal').onclick = event => {
            if (event.target === el('pwdModal')) closePwdModal();
        };
        el('exportAlerts').onclick = () => {
            setMessage('logMessage', '正在导出日志 CSV...', 'success');
            window.location.href = '/api/alerts/export';
        };
        el('exportTraffic').onclick = () => {
            setMessage('logMessage', '正在导出流量数据 CSV...', 'success');
            window.location.href = '/api/traffic/export';
        };
        document.querySelectorAll('.menu-item').forEach(item => {
            item.onclick = () => switchView(item.dataset.view);
        });
        if (el('userList')) {
            el('addUserBtn').onclick = addUser;
            el('newPassword').onkeydown = event => {
                if (event.key === 'Enter') addUser();
            };
        }
        el('srcIpCard').onclick = openIpModal;
        el('srcIpCard').onkeydown = event => {
            if (event.key === 'Enter' || event.key === ' ') {
                event.preventDefault();
                openIpModal();
            }
        };
        el('closeIpModal').onclick = closeIpModal;
        el('ipModal').onclick = event => {
            if (event.target === el('ipModal')) closeIpModal();
        };
        document.addEventListener('keydown', event => {
            if (event.key === 'Escape') { closeIpModal(); closePwdModal(); }
        });

        initChart();
        loadControls();
        loadSuggestions();
        updateDashboard();
        setInterval(updateDashboard, 2000);
        setInterval(loadSuggestions, 10000);
    </script>
</body>
</html>
"""


LOGIN_TEMPLATE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>登录 · AI-NIDS 校园网流量监控</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            min-height: 100vh; display: grid; place-items: center; padding: 24px;
            color: #e8f0ff; font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
            background:
                radial-gradient(900px 520px at 10% 0%, rgba(56, 214, 196, 0.14), transparent 60%),
                radial-gradient(800px 480px at 95% 100%, rgba(91, 141, 255, 0.18), transparent 55%),
                #060a12;
        }
        .wrap { width: min(390px, 100%); }
        .brand { display: flex; align-items: center; gap: 13px; justify-content: center; margin-bottom: 26px; }
        .brand-mark {
            width: 46px; height: 46px; border-radius: 13px; display: grid; place-items: center;
            font-weight: 800; font-size: 21px; color: #04130f;
            background: linear-gradient(135deg, #38d6c4, #5b8dff);
            box-shadow: 0 10px 26px rgba(56, 214, 196, 0.28);
        }
        .brand h1 { font-size: 19px; font-weight: 650; letter-spacing: 0.4px; }
        .brand .sub { font-size: 10px; color: #7f8da6; letter-spacing: 2px; margin-top: 3px; }
        .card {
            padding: 26px 24px; border-radius: 20px; border: 1px solid rgba(120, 170, 255, 0.16);
            background: rgba(15, 23, 38, 0.86); backdrop-filter: blur(14px);
            box-shadow: 0 28px 70px rgba(0, 0, 0, 0.45);
        }
        .card h2 { font-size: 17px; font-weight: 650; margin-bottom: 6px; }
        .card .hint { font-size: 12px; color: #7f8da6; margin-bottom: 20px; }
        .error {
            margin-bottom: 16px; padding: 10px 12px; border-radius: 10px; font-size: 12px;
            color: #ffb3bd; background: rgba(255, 95, 115, 0.1);
            border: 1px solid rgba(255, 95, 115, 0.32);
        }
        .field { margin-bottom: 14px; }
        .field label { display: block; font-size: 12px; color: #9aa9c0; margin-bottom: 7px; }
        .field input {
            width: 100%; padding: 11px 13px; font-size: 14px; color: #e8f0ff;
            background: #101a2b; border: 1px solid rgba(120, 170, 255, 0.2);
            border-radius: 10px; outline: none; transition: 0.18s;
        }
        .field input:focus { border-color: rgba(56, 214, 196, 0.55); box-shadow: 0 0 0 3px rgba(56, 214, 196, 0.1); }
        .submit {
            width: 100%; margin-top: 6px; padding: 12px; border: none; border-radius: 10px;
            font-size: 14px; font-weight: 700; color: #04130f; cursor: pointer;
            background: linear-gradient(135deg, #38d6c4, #5b8dff);
            box-shadow: 0 12px 26px rgba(56, 214, 196, 0.22);
            transition: filter 0.18s;
        }
        .submit:hover { filter: brightness(1.06); }
        .foot { margin-top: 18px; text-align: center; font-size: 11px; color: #5f6c84; line-height: 1.6; }
    </style>
</head>
<body>
    <div class="wrap">
        <div class="brand">
            <div class="brand-mark">N</div>
            <div>
                <h1>AI-NIDS 校园网流量监控</h1>
                <div class="sub">Encrypted Traffic Intrusion Detection</div>
            </div>
        </div>
        <div class="card">
            <h2>登录监控中心</h2>
            <p class="hint">请输入账号信息，登录后即可查看实时流量与告警。</p>
            {% if error %}<div class="error">{{ error|e }}</div>{% endif %}
            <form method="post" action="/login" autocomplete="off">
                <div class="field">
                    <label for="username">用户名</label>
                    <input id="username" name="username" required autofocus placeholder="请输入用户名">
                </div>
                <div class="field">
                    <label for="password">密码</label>
                    <input id="password" name="password" type="password" required placeholder="请输入密码">
                </div>
                <input type="hidden" name="next" value="{{ next_url|e }}">
                <button class="submit" type="submit">登录</button>
            </form>
            <p class="foot">默认账号 admin / 123456，登录后可在右上角改密。</p>
        </div>
    </div>
</body>
</html>
"""


LANDING_TEMPLATE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>AI-NIDS · 校园网流量监测与入侵告警</title>
    <style>
        :root {
            --bg: #06090f; --panel: rgba(13, 19, 31, 0.72);
            --text: #e6ecf7; --muted: #8d99ac; --faint: #647083;
            --teal: #3ad6c0; --blue: #7fb0ff;
            --line: rgba(140, 170, 220, 0.12);
        }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        html { scroll-behavior: smooth; }
        body {
            color: var(--text);
            background:
                radial-gradient(900px 480px at 10% -10%, rgba(58, 214, 192, 0.09), transparent 62%),
                radial-gradient(760px 460px at 94% 0%, rgba(127, 176, 255, 0.09), transparent 60%),
                var(--bg);
            font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif;
            font-size: 15px; line-height: 1.9;
            -webkit-font-smoothing: antialiased;
        }
        a { color: inherit; text-decoration: none; }
        .wrap { max-width: 1060px; margin: 0 auto; padding: 0 36px; }

        nav { display: flex; align-items: center; justify-content: space-between; gap: 24px;
            max-width: 1060px; margin: 0 auto; padding: 30px 36px; }
        .brand { display: flex; align-items: center; gap: 11px; font-size: 15px; }
        .mark {
            width: 26px; height: 26px; border-radius: 8px; display: grid; place-items: center;
            font-size: 13px; font-weight: 800; color: #04120f;
            background: linear-gradient(135deg, var(--teal), var(--blue));
        }
        .nav-links { display: flex; gap: 34px; font-size: 13.5px; color: var(--muted); }
        .nav-links a:hover { color: var(--text); }
        .btn {
            display: inline-flex; align-items: center; gap: 8px;
            padding: 12px 24px; border-radius: 10px; font-size: 13.5px; font-weight: 600;
            color: #04120f; background: linear-gradient(135deg, var(--teal), var(--blue));
        }
        .btn:hover { filter: brightness(1.07); }
        .btn.quiet {
            background: none; color: #cdd8ea; font-weight: 500;
            border: 1px solid rgba(140, 170, 220, 0.24);
        }
        .btn.quiet:hover { border-color: rgba(140, 170, 220, 0.45); color: #fff; }

        .hero { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 0.9fr);
            gap: 84px; align-items: center; padding: 92px 0 104px; border-top: none; }
        .eyebrow { font-size: 12px; letter-spacing: 1.8px; color: #5fc7ba; }
        h1 { font-size: 44px; line-height: 1.34; font-weight: 700; letter-spacing: -0.4px; margin: 22px 0 24px; }
        h1 em { font-style: normal; color: var(--blue); }
        .lead { font-size: 15px; line-height: 2.05; color: var(--muted); max-width: 430px; }
        .actions { display: flex; align-items: center; gap: 14px; margin-top: 36px; flex-wrap: wrap; }
        .note { margin-top: 30px; font-size: 12.5px; line-height: 2; color: var(--faint); }

        .panel { border: 1px solid var(--line); border-radius: 18px; background: var(--panel); padding: 34px 36px; }
        .panel .title { font-size: 12px; letter-spacing: 1.4px; color: var(--faint); }
        .panel .row { display: flex; align-items: baseline; justify-content: space-between;
            gap: 16px; padding: 18px 0; border-bottom: 1px solid var(--line); }
        .panel .row span { font-size: 13.5px; color: var(--muted); }
        .panel .row b { font-size: 21px; font-weight: 650; letter-spacing: 0.3px; }
        .panel .row:last-of-type { border-bottom: none; padding-bottom: 4px; }
        .panel .foot { margin-top: 18px; font-size: 12px; color: var(--faint); line-height: 1.9; }

        section { padding: 84px 0; border-top: 1px solid var(--line); }
        .head { margin-bottom: 46px; }
        .head h2 { font-size: 24px; font-weight: 650; letter-spacing: -0.2px; }
        .head p { margin-top: 14px; font-size: 13.5px; color: var(--faint); max-width: 560px; }

        .cols { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 64px; }
        .item h3 { font-size: 15px; font-weight: 650; margin-bottom: 14px; }
        .item p { font-size: 13.5px; line-height: 2.05; color: var(--muted); }

        .steps { display: grid; gap: 34px; max-width: 660px; }
        .step { display: grid; grid-template-columns: 30px minmax(0, 1fr); gap: 20px; }
        .step .no { font-size: 12px; color: #5fc7ba; padding-top: 5px; letter-spacing: 1px; }
        .step h3 { font-size: 15px; font-weight: 650; margin-bottom: 8px; }
        .step p { font-size: 13.5px; line-height: 2.05; color: var(--muted); }
        code { font-family: Consolas, "Courier New", monospace; font-size: 12.5px; color: #9ff0e2; }

        .limits { display: grid; gap: 16px; max-width: 700px; }
        .limits p { font-size: 13.5px; line-height: 2.05; color: var(--muted); padding-left: 18px; position: relative; }
        .limits p::before { content: ""; position: absolute; left: 0; top: 13px; width: 5px; height: 5px;
            border-radius: 50%; background: rgba(95, 199, 186, 0.6); }

        .end { padding: 84px 0 96px; text-align: center; border-top: 1px solid var(--line); }
        .end h2 { font-size: 26px; font-weight: 650; letter-spacing: -0.2px; }
        .end p { margin: 16px 0 34px; font-size: 13.5px; color: var(--faint); }

        footer { border-top: 1px solid var(--line); }
        footer .wrap { display: flex; justify-content: space-between; gap: 20px; flex-wrap: wrap;
            padding-top: 26px; padding-bottom: 26px; font-size: 12px; color: #5b6779; }

        @media (max-width: 900px) {
            .hero { grid-template-columns: minmax(0, 1fr); gap: 56px; padding: 72px 0 80px; }
            .cols { grid-template-columns: minmax(0, 1fr); gap: 40px; }
            .nav-links { display: none; }
            h1 { font-size: 34px; }
            section { padding: 72px 0; }
        }
        @media (max-width: 560px) {
            .wrap, nav { padding-left: 20px; padding-right: 20px; }
            h1 { font-size: 28px; }
            .panel { padding: 24px 22px; }
            .hero { padding: 56px 0 64px; }
        }
    </style>
</head>
<body>

<nav>
    <a class="brand" href="/">
        <span class="mark">N</span>
        <span>AI-NIDS</span>
    </a>
    <div class="nav-links">
        <a href="#ability">功能特性</a>
        <a href="#usage">快速开始</a>
        <a href="#limits">能力边界</a>
    </div>
    <a class="btn" href="/app">进入监控台</a>
</nav>

<div class="wrap">
    <section class="hero">
        <div>
            <div class="eyebrow">网络入侵检测 · 单机部署</div>
            <h1>面向校园网的<br><em>轻量级入侵检测系统</em></h1>
            <p class="lead">
                本系统基于 Flask 与 Scapy 实现，旁路读取网卡流量，仅采集 IP、协议、端口、TCP 标志位与 DNS 层等元数据。
                系统对 QPS、单源端口数、SYN、UDP 四项指标做滑动窗口统计，依据阈值判定 DDoS、端口扫描、SYN 洪水与 UDP 洪水四类行为，
                结果在监控台实时呈现。
            </p>
            <div class="actions">
                <a class="btn" href="/app">进入监控台</a>
                <a class="btn quiet" href="#ability">查看功能</a>
            </div>
            <div class="note">
                初始账号 admin / 123456，首次登录后请修改密码。<br>
                默认监听 127.0.0.1，跨主机访问需设置环境变量 NIDS_HOST=0.0.0.0。
            </div>
        </div>

        <div class="panel">
            <div class="title">规格概览</div>
            <div class="row"><span>检测规则</span><b>4 类</b></div>
            <div class="row"><span>实时指标</span><b>8 项</b></div>
            <div class="row"><span>统计窗口</span><b>1s / 10s</b></div>
            <div class="row"><span>载荷留存</span><b>0 字节</b></div>
            <div class="foot">采集与统计均在内存中完成，页面关闭后停止采集。</div>
        </div>
    </section>

    <section id="ability">
        <div class="head">
            <h2>功能特性</h2>
            <p>覆盖流量采集、规则判定、告警记录与数据导出四个环节。</p>
        </div>
        <div class="cols">
            <div class="item">
                <h3>双数据源采集</h3>
                <p>提供模拟与实时两种采集方式。模拟模式以随机流量驱动完整链路，无需安装抓包驱动；实时模式基于 Scapy 指定网卡采集，运行于后台线程，不影响前端响应。</p>
            </div>
            <div class="item">
                <h3>阈值规则判定</h3>
                <p>内置四条阈值规则：QPS 超过 500 判定疑似 DDoS；单个源 IP 在 10 秒内访问端口数超过 50 判定疑似端口扫描；10 秒窗口内 SYN 超过 100、UDP 超过 200 分别判定洪水。阈值支持在页面上调整并持久化保存。</p>
            </div>
            <div class="item">
                <h3>告警归并与导出</h3>
                <p>告警记录按时间归并，重复触发累加次数。日志与流量统计支持导出 CSV（UTF-8 BOM 编码），可直接用 Excel 打开。</p>
            </div>
        </div>
    </section>

    <section id="usage">
        <div class="head">
            <h2>快速开始</h2>
            <p>安装依赖后，三步完成部署。</p>
        </div>
        <div class="steps">
            <div class="step">
                <div class="no">01</div>
                <div>
                    <h3>启动服务</h3>
                    <p>执行 <code>python ai_nids_monitor.py</code>，服务默认监听 <code>127.0.0.1:5000</code>。</p>
                </div>
            </div>
            <div class="step">
                <div class="no">02</div>
                <div>
                    <h3>登录系统</h3>
                    <p>使用初始账号 admin / 123456 登录，登录后可在页面右上角修改密码。</p>
                </div>
            </div>
            <div class="step">
                <div class="no">03</div>
                <div>
                    <h3>开始采集</h3>
                    <p>在“检测控制”中选择模拟模式或指定网卡。实时采集需安装 Npcap，并以管理员权限运行。</p>
                </div>
            </div>
        </div>
    </section>

    <section id="limits">
        <div class="head">
            <h2>能力边界</h2>
            <p>以下说明描述当前版本的范围，供选型与验收参考。</p>
        </div>
        <div class="limits">
            <p>仅采集网络层与传输层元数据，不解析、不存储报文载荷；采集过程使用 store=False，不在内存中堆积数据包。</p>
            <p>判定逻辑为阈值规则，未引入机器学习模型，也未在带标注的数据集上评测，因此不提供准确率指标。</p>
            <p>未内置 HTTPS、IP 封禁与告警外发能力。对外提供服务时，建议前置反向代理并启用 TLS。</p>
        </div>
    </section>

    <section class="end">
        <h2>登录后开始采集</h2>
        <p>初始账号 admin / 123456，全部功能集中于同一控制台。</p>
        <a class="btn" href="/app">进入监控台</a>
    </section>
</div>

<footer>
    <div class="wrap">
        <span>AI-NIDS · 课程演示项目</span>
        <span>运行环境：Python 3.11 / Flask 3.x / Scapy</span>
    </div>
</footer>

</body>
</html>
"""


@app.route("/")
def landing():
    """作品介绍页：不登录也能看，点“进入监控台”再进真正的程序。"""
    return render_template_string(LANDING_TEMPLATE)


@app.route("/login", methods=["GET", "POST"])
def login():
    """用户名密码登录；成功后将身份写入会话。"""
    next_url = _safe_next(request.values.get('next')) or ""
    if request.method == "POST":
        username = (request.form.get('username') or '').strip()
        password = request.form.get('password') or ''
        key = _login_key(username or '-')
        wait = _login_blocked(key)
        if wait:
            return render_template_string(
                LOGIN_TEMPLATE,
                error=f'失败次数过多，请 {wait} 秒后再试',
                next_url=next_url,
            ), 429
        with USERS_LOCK:
            user = next((item for item in USERS if item['username'] == username), None)
            stored_hash = user['password_hash'] if user else None
            role = user['role'] if user else None
        matched = False
        if stored_hash:
            try:
                matched = check_password_hash(stored_hash, password)
            except (ValueError, TypeError):
                # 账号文件里的哈希损坏时按登录失败处理，而不是抛 500。
                matched = False
        if matched:
            _clear_login_failures(key)
            session.clear()
            session['username'] = username
            session['role'] = role
            return redirect(next_url or url_for('dashboard'))
        _record_login_failure(key)
        return render_template_string(
            LOGIN_TEMPLATE,
            error='用户名或密码错误，请重试',
            next_url=next_url,
        )
    return render_template_string(LOGIN_TEMPLATE, error=None, next_url=next_url)


@app.route("/logout")
def logout():
    """清空会话并回到作品介绍页。"""
    session.clear()
    return redirect(url_for('landing'))


@app.route("/app")
@login_required
def dashboard():
    """返回监控仪表盘页面（真正的程序入口）。"""
    return render_template_string(
        HTML_TEMPLATE,
        username=session.get('username', ''),
        is_admin=current_is_admin(),
    )


@app.route("/api/traffic")
@login_required
def get_traffic_data():
    # 只做读取；模拟推进和采样由后台 engine_worker 负责，接口本身不再产生副作用。
    with STATE_LOCK:
        return jsonify({
            'qps': traffic_data['qps'],
            'connections': traffic_data['connections'],
            'alert': traffic_data['alert'],
            'timestamp': traffic_data['timestamp'],
            'packet_count': traffic_data['packet_count'],
            'port_count': len(traffic_data['unique_ports']),
            'src_ip_count': len(traffic_data['src_ip_counts']),
            'syn_packets': traffic_data['syn_packets'],
            'udp_packets': traffic_data['udp_packets'],
            'dns_packets': traffic_data['dns_packets'],
            'mode': CAPTURE_STATE['mode'],
            'running': CAPTURE_STATE['running'],
            'interface': CAPTURE_STATE['interface'],
            'error': CAPTURE_STATE['error'],
        })


@app.route("/api/alerts")
@login_required
def get_alerts():
    # 只返回最近 20 条，避免前端一次加载过多历史记录；读取时持锁避免与抓包线程冲突。
    with STATE_LOCK:
        recent = [dict(item) for item in alert_history[:20]]
    return jsonify(recent)


@app.route("/api/source_ips")
@login_required
def get_source_ips():
    """返回按包数排序的来源 IP 明细，用于页面弹窗展示。"""
    with STATE_LOCK:
        items = sorted(traffic_data['src_ip_counts'].items(),
                       key=lambda item: item[1], reverse=True)
        total = sum(count for _, count in items)
        unique = len(items)
    top_items = items[:50]
    return jsonify({
        'total': total,
        'unique': unique,
        'ips': [{
            'ip': ip,
            'packets': count,
            'percent': round(count / total * 100, 1) if total else 0,
        } for ip, count in top_items],
    })


@app.route("/api/suggestions")
@login_required
def get_suggestions():
    """返回基于近期采样计算的建议阈值，不直接修改生效阈值。"""
    return jsonify(build_suggestions())


@app.route("/api/config", methods=['GET', 'POST'])
@login_required
def config():
    """读取或更新检测阈值，并将更新后的配置持久化到 JSON 文件。"""
    global CONFIG, detector
    if request.method == 'POST':
        if not current_is_admin():
            return jsonify({'status': 'error', 'message': '需要管理员权限'}), 403
        data = request.get_json(silent=True) or {}
        try:
            # 先在一份副本上校验全部字段，全部合法后再整体生效，避免只改了一半。
            candidate = dict(CONFIG)
            for key in ('ddos_threshold', 'port_scan_threshold',
                        'syn_flood_threshold', 'udp_flood_threshold'):
                if key in data:
                    value = int(data[key])
                    if value < 1:
                        raise ValueError
                    candidate[key] = value
            _write_json_atomic(CONFIG_FILE, candidate)
        except (OSError, TypeError, ValueError):
            return jsonify({
                'status': 'error',
                'message': '阈值必须是大于 0 的整数，且配置文件必须可写',
            }), 400

        CONFIG.update(candidate)
        # 更新配置后重建检测器，使新阈值立即对后续数据生效。
        detector = AnomalyDetector(
            ddos_threshold=CONFIG['ddos_threshold'],
            port_scan_threshold=CONFIG['port_scan_threshold'],
            syn_flood_threshold=CONFIG['syn_flood_threshold'],
            udp_flood_threshold=CONFIG['udp_flood_threshold']
        )
        return jsonify({'status': 'success', 'config': CONFIG})
    return jsonify(CONFIG)


@app.route("/api/save", methods=["POST"])
@login_required
def save_data():
    """提供手动保存当前统计数据的接口。"""
    try:
        save_traffic_data()
    except OSError as exc:
        return jsonify({'status': 'error', 'message': f'保存失败：{exc}'}), 500
    return jsonify({'status': 'success', 'message': '数据已保存到 traffic_data.csv'})


@app.route("/api/alerts/save", methods=["POST"])
@login_required
def save_alerts():
    """保存当前安全警报日志到 CSV 文件。"""
    try:
        save_alerts_data()
    except OSError as exc:
        return jsonify({'status': 'error', 'message': f'保存失败：{exc}'}), 500
    with STATE_LOCK:
        count = len(alert_history)
    return jsonify({
        'status': 'success',
        'message': f'安全日志已保存到 {ALERTS_CSV.name}（共 {count} 条）',
    })


@app.route("/api/alerts/export")
@login_required
def export_alerts():
    """导出安全警报日志 CSV，供其他工具分析。"""
    # 直接在内存里生成下载内容，不再读写磁盘，避免并发导出/保存互相占用文件。
    response = Response("\ufeff" + alerts_csv_text(), mimetype="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = "attachment; filename=nids_alerts.csv"
    return response


@app.route("/api/traffic/export")
@login_required
def export_traffic():
    """导出最近流量统计 CSV。"""
    response = Response("\ufeff" + traffic_csv_text(), mimetype="text/csv; charset=utf-8")
    response.headers["Content-Disposition"] = "attachment; filename=traffic_data.csv"
    return response


@app.route("/api/users", methods=["GET", "POST"])
@admin_required
def users_api():
    """管理员查看账号列表或新增账号。"""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        username = (data.get("username") or "").strip()
        password = data.get("password") or ""
        role = data.get("role") or ROLE_USER
        error = _validate_credentials(username, password)
        if error:
            return jsonify({'status': 'error', 'message': error}), 400
        if role not in VALID_ROLES:
            return jsonify({'status': 'error', 'message': '角色只能是 admin 或 user'}), 400
        with USERS_LOCK:
            if any(item['username'].lower() == username.lower() for item in USERS):
                return jsonify({'status': 'error', 'message': '用户名已存在'}), 409
            USERS.append({
                'username': username,
                'password_hash': generate_password_hash(password),
                'role': role,
            })
            _save_users(USERS)
        return jsonify({
            'status': 'success',
            'message': f'已创建账号 {username}',
            'users': _public_users(),
            'me': session.get('username'),
        })
    return jsonify({
        'users': _public_users(),
        'me': session.get('username'),
        'valid_roles': list(VALID_ROLES),
        'min_password_length': MIN_PASSWORD_LENGTH,
    })


@app.route("/api/users/<username>", methods=["DELETE"])
@admin_required
def delete_user(username):
    """删除账号；不能删除自己和最后一个管理员。"""
    with USERS_LOCK:
        target = next((item for item in USERS if item['username'] == username), None)
        if target is None:
            return jsonify({'status': 'error', 'message': '账号不存在'}), 404
        if username == session.get('username'):
            return jsonify({'status': 'error', 'message': '不能删除当前登录的账号'}), 400
        remaining = [item for item in USERS if item['username'] != username]
        if target['role'] == ROLE_ADMIN and not any(item['role'] == ROLE_ADMIN for item in remaining):
            return jsonify({'status': 'error', 'message': '系统至少需要保留一个管理员账号'}), 400
        USERS[:] = remaining
        _save_users(USERS)
    return jsonify({
        'status': 'success',
        'message': f'已删除账号 {username}',
        'users': _public_users(),
        'me': session.get('username'),
    })


@app.route("/api/users/<username>/password", methods=["POST"])
@admin_required
def reset_user_password(username):
    """管理员重置指定账号的密码，避免忘记密码时只能删号重建。"""
    data = request.get_json(silent=True) or {}
    password = data.get("password") or ""
    error = _validate_credentials(username, password)
    if error:
        return jsonify({'status': 'error', 'message': error}), 400
    with USERS_LOCK:
        target = next((item for item in USERS if item['username'] == username), None)
        if target is None:
            return jsonify({'status': 'error', 'message': '账号不存在'}), 404
        target['password_hash'] = generate_password_hash(password)
        _save_users(USERS)
    return jsonify({'status': 'success', 'message': f'已重置 {username} 的密码'})


@app.route("/api/password", methods=["POST"])
@login_required
def change_own_password():
    """当前登录账号修改自己的密码，需要校验原密码。"""
    data = request.get_json(silent=True) or {}
    old_password = data.get("old_password") or ""
    new_password = data.get("new_password") or ""
    user = current_user()
    if user is None:
        return jsonify({'status': 'error', 'message': '账号不存在'}), 401
    try:
        matched = check_password_hash(user["password_hash"], old_password)
    except (ValueError, TypeError):
        matched = False
    if not matched:
        return jsonify({'status': 'error', 'message': '原密码不正确'}), 400
    error = _validate_credentials(user["username"], new_password)
    if error:
        return jsonify({'status': 'error', 'message': error}), 400
    with USERS_LOCK:
        user["password_hash"] = generate_password_hash(new_password)
        _save_users(USERS)
    return jsonify({'status': 'success', 'message': '密码已更新，请重新登录'})


@app.route("/api/interfaces")
@login_required
def interfaces():
    """枚举 Scapy 可用网卡，并返回页面显示所需的网卡信息。"""
    try:
        from scapy.all import conf, get_if_list
        interface_items = []
        for interface_id in get_if_list():
            details = conf.ifaces.get(interface_id)
            name = str(getattr(details, 'name', '') or interface_id)
            description = str(getattr(details, 'description', '') or '')
            ip = str(getattr(details, 'ip', '') or '')
            mac = str(getattr(details, 'mac', '') or '')
            display_name = description or name
            if ip:
                display_name = f'{display_name} ({ip})'
            interface_items.append({
                'id': interface_id,
                'name': name,
                'description': description,
                'ip': ip,
                'mac': mac,
                'label': display_name,
            })
        default_interface = str(conf.iface)
        return jsonify({
            'interfaces': interface_items,
            'default': default_interface,
        })
    except ImportError:
        return jsonify({'interfaces': [], 'error': '未安装 scapy'}), 503


@app.route("/api/control", methods=["POST"])
@login_required
def control():
    """根据前端动作切换模拟、真实抓包和停止状态。"""
    if not current_is_admin():
        return jsonify({'status': 'error', 'message': '需要管理员权限'}), 403
    data = request.get_json(silent=True) or {}
    action = data.get('action')
    if action == 'start_simulation':
        stop_capture()
        with STATE_LOCK:
            METRIC_SAMPLES.clear()
            CAPTURE_STATE.update({'mode': 'simulation', 'running': True, 'error': None})
    elif action == 'start_capture':
        start_capture(data.get('interface'))
    elif action == 'stop':
        stop_capture()
        with STATE_LOCK:
            CAPTURE_STATE['running'] = False
    else:
        return jsonify({'status': 'error', 'message': 'action 必须是 start_simulation、start_capture 或 stop'}), 400
    return jsonify({'status': 'success', 'state': CAPTURE_STATE})


def run_app():
    # 默认只监听本机，避免未加固的监控面板直接暴露到校园网或公网。
    host = os.environ.get('NIDS_HOST', '127.0.0.1').strip() or '127.0.0.1'
    port = int(os.environ.get('NIDS_PORT', CONFIG['port']))
    # Keep startup output compatible with the default GBK console on Windows.
    print("AI-NIDS 监控系统启动成功")
    print(f"访问地址: http://{'localhost' if host in ('127.0.0.1', 'localhost') else host}:{port}")
    print(f"监听地址: {host}（如需局域网访问，设置环境变量 NIDS_HOST=0.0.0.0）")
    print(f"刷新间隔: {CONFIG['refresh_interval']}ms")
    print(f"数据保存文件: {OUTPUT_CSV}")
    print("=" * 50)
    app.run(debug=False, port=port, host=host, threaded=True)


if __name__ == "__main__":
    run_app()
