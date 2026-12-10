import json, os, re, subprocess, time, pathlib, socket, urllib.request, urllib.error, ipaddress, threading
from concurrent.futures import ThreadPoolExecutor

CONNECT_TIMEOUT = int(os.environ.get("CONNECT_TIMEOUT", "6"))
CONNECT_MAX_RETRIES = int(os.environ.get("CONNECT_MAX_RETRIES", "2"))
try:
    _keep_raw = json.loads(os.environ.get("KEEP_ENDPOINTS", "[]") or "[]")
except Exception:
    _keep_raw = []
KEEP_SET = set()
KEEP_REGION = {}  # (ip, port) -> 配置的地区名（原始数据已知地区；国旗在输出时统一加，这里只留地区名）
if isinstance(_keep_raw, list):
    for _e in _keep_raw:
        _e = str(_e).strip()
        _addr, _, _region = _e.partition("@")
        if ":" in _addr:
            _kip, _kport = _addr.rsplit(":", 1)
            _key = (_kip.strip(), _kport.strip())
            KEEP_SET.add(_key)
            _region = "".join(re.findall(r"[\u4e00-\u9fff]+", _region))  # 去掉国旗 emoji，只留地区名
            if _region:
                KEEP_REGION[_key] = _region
def is_keep(ip, port):
    return (str(ip), str(port)) in KEEP_SET
def keep_region(ip, port):
    return KEEP_REGION.get((str(ip), str(port)), "未知")
API_TIMEOUT = int(os.environ.get("API_TIMEOUT", "10"))
API_RETRY = int(os.environ.get("API_RETRY", "2"))
LOCAL_PORT = int(os.environ.get("LOCAL_PORT_START", "5000"))
PRIMARY_FILE = os.environ.get("PRIMARY_FILE", "warp-ipv4.txt")
EXTRA_FILE = os.environ.get("EXTRA_FILE", "warp-ips.txt")
LOCAL_EXTRA_FILE = os.environ.get("LOCAL_EXTRA_FILE", "ep-warp.txt")
USQUE = os.path.abspath("./usque")
CONFIG = "config.json"
# 数据源：URL + 该接口对应的 country 字段名
API_SOURCES = [
    ("https://ipwho.is/", "country_code"),
    ("https://api.ip2location.io/", "country_code"),
    ("http://ip-api.com/json/", "countryCode"),
    ("https://ipinfo.io/json", "country"),
    ("https://api.ip.sb/geoip", "country_code"),
]

# 剔除列表：命中的 IP 不参与验证
# 支持格式（可混合）：
#   1.1.1.1:8443  精确匹配该 IP + 端口
#   1.1.1.1       匹配该 IP 的所有端口
#   1.1.1         匹配前 3 段为 1.1.1 的所有 IP（任意端口）
#   1.1           匹配前 2 段为 1.1 的所有 IP（任意端口）
BLACKLIST_IPS = [
    # 在这里添加需要剔除的条目，例如：
    # "1.2.3.4:8443",
    # "1.2.3.4",
    # "1.2.3",
    # "1.2",
]

def parse_blacklist(entry):
    entry = (entry or "").strip()
    if not entry:
        return None
    ip_part = entry
    port = None
    if ":" in entry:
        ip_part, port = entry.rsplit(":", 1)
        if not port.isdigit():
            return None
    try:
        octets = [int(p) for p in ip_part.split(".")]
    except ValueError:
        return None
    if not 2 <= len(octets) <= 4:
        return None
    return octets, port

BLACKLIST = [p for p in (parse_blacklist(e) for e in BLACKLIST_IPS) if p]

def is_blacklisted(ip, port):
    # 先查 CIDR 排除列表（官方 马斯克 端点 + 内网/保留地址）
    try:
        ip_obj = ipaddress.ip_address(ip)
        if any(ip_obj in net for net in EXCLUDED_NETS):
            return True
    except ValueError:
        pass
    # 再按条目段数做前缀匹配；条目带端口时端口也必须一致
    try:
        ip_octets = [int(o) for o in ip.split(".")]
    except ValueError:
        return False
    for octets, bl_port in BLACKLIST:
        if bl_port is not None and bl_port != port:
            continue
        if len(ip_octets) >= len(octets) and ip_octets[:len(octets)] == octets:
            return True
    return False

COUNTRY = {
"AF":"阿富汗","AL":"阿尔巴尼亚","DZ":"阿尔及利亚","AS":"美属萨摩亚","AD":"安道尔",
"AO":"安哥拉","AI":"安圭拉","AQ":"南极洲","AG":"安提瓜和巴布达","AR":"阿根廷",
"AM":"亚美尼亚","AW":"阿鲁巴","AU":"澳大利亚","AT":"奥地利","AZ":"阿塞拜疆",
"BS":"巴哈马","BH":"巴林","BD":"孟加拉国","BB":"巴巴多斯","BY":"白俄罗斯",
"BE":"比利时","BZ":"伯利兹","BJ":"贝宁","BM":"百慕大","BT":"不丹",
"BO":"玻利维亚","BA":"波黑","BW":"博茨瓦纳","BR":"巴西","BN":"文莱",
"BG":"保加利亚","BF":"布基纳法索","BI":"布隆迪","KH":"柬埔寨","CM":"喀麦隆",
"CA":"加拿大","CV":"佛得角","KY":"开曼群岛","CF":"中非","TD":"乍得",
"CL":"智利","CN":"中国","CX":"圣诞岛","CC":"科科斯群岛","CO":"哥伦比亚",
"KM":"科摩罗","CG":"刚果（布）","CD":"刚果（金）","CK":"库克群岛","CR":"哥斯达黎加",
"CI":"科特迪瓦","HR":"克罗地亚","CU":"古巴","CY":"塞浦路斯","CZ":"捷克",
"DK":"丹麦","DJ":"吉布提","DM":"多米尼克","DO":"多米尼加","EC":"厄瓜多尔",
"EG":"埃及","SV":"萨尔瓦多","GQ":"赤道几内亚","ER":"厄立特里亚","EE":"爱沙尼亚",
"ET":"埃塞俄比亚","FK":"福克兰群岛","FO":"法罗群岛","FJ":"斐济","FI":"芬兰",
"FR":"法国","GF":"法属圭亚那","PF":"法属波利尼西亚","GA":"加蓬","GM":"冈比亚",
"GE":"格鲁吉亚","DE":"德国","GH":"加纳","GI":"直布罗陀","GR":"希腊",
"GL":"格陵兰","GD":"格林纳达","GP":"瓜德罗普","GU":"关岛","GT":"危地马拉",
"GG":"根西岛","GN":"几内亚","GW":"几内亚比绍","GY":"圭亚那","HT":"海地",
"HN":"洪都拉斯","HK":"香港","HU":"匈牙利","IS":"冰岛","IN":"印度",
"ID":"印度尼西亚","IR":"伊朗","IQ":"伊拉克","IE":"爱尔兰","IM":"马恩岛",
"IL":"以色列","IT":"意大利","JM":"牙买加","JP":"日本","JE":"泽西岛",
"JO":"约旦","KZ":"哈萨克斯坦","KE":"肯尼亚","KI":"基里巴斯","KP":"朝鲜",
"KR":"韩国","KW":"科威特","KG":"吉尔吉斯斯坦","LA":"老挝","LV":"拉脱维亚",
"LB":"黎巴嫩","LS":"莱索托","LR":"利比里亚","LY":"利比亚","LI":"列支敦士登",
"LT":"立陶宛","LU":"卢森堡","MO":"澳门","MK":"北马其顿","MG":"马达加斯加",
"MW":"马拉维","MY":"马来西亚","MV":"马尔代夫","ML":"马里","MT":"马耳他",
"MH":"马绍尔群岛","MQ":"马提尼克","MR":"毛里塔尼亚","MU":"毛里求斯","YT":"马约特",
"MX":"墨西哥","FM":"密克罗尼西亚","MD":"摩尔多瓦","MC":"摩纳哥","MN":"蒙古",
"ME":"黑山","MS":"蒙特塞拉特","MA":"摩洛哥","MZ":"莫桑比克","MM":"缅甸",
"NA":"纳米比亚","NR":"瑙鲁","NP":"尼泊尔","NL":"荷兰","NC":"新喀里多尼亚",
"NZ":"新西兰","NI":"尼加拉瓜","NE":"尼日尔","NG":"尼日利亚","NU":"纽埃",
"NF":"诺福克岛","MP":"北马里亚纳群岛","NO":"挪威","OM":"阿曼","PK":"巴基斯坦",
"PW":"帕劳","PS":"巴勒斯坦","PA":"巴拿马","PG":"巴布亚新几内亚","PY":"巴拉圭",
"PE":"秘鲁","PH":"菲律宾","PN":"皮特凯恩群岛","PL":"波兰","PT":"葡萄牙",
"PR":"波多黎各","QA":"卡塔尔","RE":"留尼汪","RO":"罗马尼亚","RU":"俄罗斯",
"RW":"卢旺达","BL":"圣巴泰勒米","SH":"圣赫勒拿","KN":"圣基茨和尼维斯","LC":"圣卢西亚",
"MF":"法属圣马丁","PM":"圣皮埃尔和密克隆","VC":"圣文森特和格林纳丁斯","WS":"萨摩亚","SM":"圣马力诺",
"ST":"圣多美和普林西比","SA":"沙特阿拉伯","SN":"塞内加尔","RS":"塞尔维亚","SC":"塞舌尔",
"SL":"塞拉利昂","SG":"新加坡","SX":"荷属圣马丁","SK":"斯洛伐克","SI":"斯洛文尼亚",
"SB":"所罗门群岛","SO":"索马里","ZA":"南非","GS":"南乔治亚岛","SS":"南苏丹",
"ES":"西班牙","LK":"斯里兰卡","SD":"苏丹","SR":"苏里南","SJ":"斯瓦尔巴和扬马延",
"SZ":"斯威士兰","SE":"瑞典","CH":"瑞士","SY":"叙利亚","TW":"台湾",
"TJ":"塔吉克斯坦","TZ":"坦桑尼亚","TH":"泰国","TL":"东帝汶","TG":"多哥",
"TK":"托克劳","TO":"汤加","TT":"特立尼达和多巴哥","TN":"突尼斯","TR":"土耳其",
"TM":"土库曼斯坦","TC":"特克斯和凯科斯群岛","TV":"图瓦卢","UG":"乌干达","UA":"乌克兰",
"AE":"阿联酋","GB":"英国","US":"美国","UM":"美国本土外小岛屿","UY":"乌拉圭",
"UZ":"乌兹别克斯坦","VU":"瓦努阿图","VE":"委内瑞拉","VN":"越南","VG":"英属维尔京群岛",
"VI":"美属维尔京群岛","WF":"瓦利斯和富图纳","EH":"西撒哈拉","YE":"也门","ZM":"赞比亚",
"ZW":"津巴布韦","XK":"科索沃",
}

# 日志里的 IP 只留前两段和最后一段，第三段打码（如 83.229.*.16），
# 仓库公开也看不到确切 IP；写进文件里的完整 IP 不动。
def mask_ip(ip):
    parts = str(ip).split(".")
    return f"{parts[0]}.{parts[1]}.*.{parts[3]}" if len(parts) == 4 else ip

def mask_ip_text(s):
    return re.sub(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b",
                  r"\1.\2.*.\4", s or "")

def is_ipv4(s):
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", s))

def country_name(cc):
    return COUNTRY.get(cc.upper(), cc)

def stop_usque():
    subprocess.run(["pkill", "-9", "-f", "[u]sque"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)

def update_endpoint(ip):
    p = pathlib.Path(CONFIG)
    data = json.loads(p.read_text(encoding="utf-8"))
    data["endpoint_v4"] = ip
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

def port_open(port, host="127.0.0.1", timeout=0.4):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False

def parse_cc(text, field):
    if not text:
        return None
    m = re.search(r'"%s"\s*:\s*"([A-Za-z]{2})"' % re.escape(field), text)
    return m.group(1).upper() if m else None

def curl_api(local_port, url, timeout):
    cmd = [
        "curl", "-s",
        "-x", f"socks5h://127.0.0.1:{local_port}",
        "--max-time", str(timeout),
        url,
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
        return r.stdout or ""
    except Exception:
        return ""

# ========== Globalping 中国探针 ==========
# 只用 CN 探针，每次请求 limit=1；城市由 PROBE_CITIES 配置，一轮内全部城市
# 并发请求（分开的测量，结果按配置顺序归位打印），不首通即停。
# 多数门槛 = 城市数 // 2 + 1（5→3，7→4，3→2）。
# 单次只分 通（收到包）/ 不通（rcv=0）/ 接口异常（422、超时、字段异常）；
# 单次丢包率不单独判通/不通，丢包率只在汇总时算平均值过滤。
# 汇总裁决（每轮）：通 >= 多数 → 算平均丢包率、中位延迟，超阈值剔除，否则有效；
# 不通 >= 多数 → 剔除；无多数 → 按 PROBE_MAX_RETRIES 重试，跑满仍无多数 → 剔除。
# 例外：全部尝试都是接口异常（探针服务本身有问题，对端点零证据）→ 跳过不剔除。
# 平均值只对“通”的那几次取，保留 2 位小数；恰好等于阈值算通过（只 > 阈值剔除）。
# token 走环境变量 GLOBALPING_TOKEN / GLOBALPING_TOKEN_2（secret），可只配一个；额度耗尽（429）或无效（401/403）时自动切换下一个，都未设置则匿名调用。
GP_API = "https://api.globalping.io/v1/measurements"
GP_LIMITS_API = "https://api.globalping.io/v1/limits"  # 额度预检接口（不耗测量额度）
# token 池：GLOBALPING_TOKEN（token1）+ GLOBALPING_TOKEN_2（token2），
# 任一未配置则只用另一个；都未配置则匿名。绝不打印 token 本身，只打 token1/token2 标签。
GP_TOKENS = [(label, value) for label, value in (
    ("token1", os.environ.get("GLOBALPING_TOKEN", "").strip()),
    ("token2", os.environ.get("GLOBALPING_TOKEN_2", "").strip()),
) if value]
PROBE_PACKETS = int(os.environ.get("PROBE_PACKETS", "15"))
PROBE_LOSS_MAX = float(os.environ.get("PROBE_LOSS_MAX", "10"))
PROBE_LAT_MAX = float(os.environ.get("PROBE_LAT_MAX", "500"))
PROBE_MAX_RETRIES = int(os.environ.get("PROBE_MAX_RETRIES", "1"))
TOP_PER_COUNTRY = int(os.environ.get("TOP_PER_COUNTRY", "15"))
MAX_PORTS_PER_IP = int(os.environ.get("MAX_PORTS_PER_IP", "5"))

# 排除配置（头部 env：EXCLUDED_CIDRS / EXCLUDED_CC）
def parse_excluded_cidrs(raw):
    nets = []
    for part in (raw or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            print(f"    [..] 排除列表里有无效的 CIDR，已跳过：{part}")
    return nets
EXCLUDED_NETS = parse_excluded_cidrs(os.environ.get("EXCLUDED_CIDRS", ""))
EXCLUDED_CC_SET = {c.strip().upper() for c in (os.environ.get("EXCLUDED_CC", "") or "").split(",") if c.strip()}
PROBE_LOSS_TXT = f"{PROBE_LOSS_MAX:g}"  # 日志里显示的阈值，如 30
PROBE_POLL_TIMEOUT = int(os.environ.get("PROBE_POLL_TIMEOUT", "30"))
PROBE_POLL_INTERVAL = int(os.environ.get("PROBE_POLL_INTERVAL", "1"))
PROBE_SLEEP = float(os.environ.get("PROBE_SLEEP", "1"))
# 探针城市配置（头部 env：PROBE_CITIES）：逗号分隔，每项 "代码:城市名"，
# 城市名留空或只写代码 = 全国（不指定城市）。顺序即打印顺序（并发请求，结果按此归位）。
# 多数门槛 = 城市数 // 2 + 1（5 个→3，7 个→4，3 个→2），增删城市自动适配。
def parse_probe_cities(raw):
    cities = []
    for part in (raw or "").split(","):
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            code, city = part.split(":", 1)
            code, city = code.strip(), (city.strip() or None)
        else:
            code, city = part, None
        if code:
            cities.append((code, city))
    return cities
PROBE_CITIES = parse_probe_cities(os.environ.get("PROBE_CITIES", "BJ:Beijing,SH:Shanghai,GZ:Guangzhou,CD:Chengdu,CN"))
if not PROBE_CITIES:
    PROBE_CITIES = [("BJ", "Beijing"), ("SH", "Shanghai"), ("GZ", "Guangzhou"), ("CD", "Chengdu"), ("CN", None)]

# 额度信息：只记录当前 token 标签和剩余额度，绝不打印 token 本身。
GP_QUOTA = {"label": None, "limit": None, "remaining": None, "consumed": None, "logged": False}
GP_QUOTA_LOCK = threading.Lock()  # 探针并发时保护额度字典、token 切换和额度日志
# token 切换状态：idx 为当前使用的 token 在 GP_TOKENS 中的下标；
# dead 记录已耗尽/无效的 token 标签，切换后本轮运行内不再切回。
GP_TOKEN_STATE = {"idx": 0, "dead": set()}

def gp_current_token():
    # 返回 (下标, 标签, 值)；未配置 token（匿名）返回 (None, "匿名", None)；
    # 全部 token 已耗尽/无效时返回 (None, "已耗尽", None)，调用方直接算接口异常，不再发请求。
    with GP_QUOTA_LOCK:
        if not GP_TOKENS:
            return None, "匿名", None
        idx = GP_TOKEN_STATE["idx"]
        if idx >= len(GP_TOKENS):
            return None, "已耗尽", None
        label, value = GP_TOKENS[idx]
        return idx, label, value

def gp_switch_token(used_idx, code):
    # 当前 token 额度耗尽（429）或无效（401/403）时切到下一个 token。
    # 并发下多个线程可能同时收到 429：只有第一个真正推进下标并打印切换日志，
    # 其余线程发现下标已变，直接用新 token 重试，不会来回乱切。
    # 返回切换后是否还有可用 token。
    with GP_QUOTA_LOCK:
        if used_idx is None:
            return False  # 匿名无可切换
        if GP_TOKEN_STATE["idx"] != used_idx:
            return GP_TOKEN_STATE["idx"] < len(GP_TOKENS)
        label = GP_TOKENS[used_idx][0]
        GP_TOKEN_STATE["dead"].add(label)
        GP_TOKEN_STATE["idx"] = used_idx + 1
        GP_QUOTA["logged"] = False  # 新 token 的额度重新打一次
        reason = "额度耗尽" if code == 429 else "无效"
        if GP_TOKEN_STATE["idx"] < len(GP_TOKENS):
            nxt = GP_TOKENS[GP_TOKEN_STATE["idx"]][0]
            print(f"    [..] Globalping: {label} {reason}（{code}），切换 {nxt}")
            return True
        print(f"    [..] Globalping: {label} {reason}（{code}），无可用 token（已配置 {len(GP_TOKENS)} 个）")
        return False

def gp_update_quota(headers, label=None):
    # 从响应头更新额度信息（X-RateLimit-*），失败则忽略。并发调用，加锁防竞态。
    # 成功响应和 429 等错误响应的响应头都带额度，两种都记录。
    try:
        if headers is None:
            return
        def _int(v):
            try:
                return int(v)
            except Exception:
                return None
        limit = _int(headers.get("X-RateLimit-Limit"))
        remaining = _int(headers.get("X-RateLimit-Remaining"))
        consumed = _int(headers.get("X-RateLimit-Consumed"))
        with GP_QUOTA_LOCK:
            if label is not None and (limit is not None or remaining is not None):
                GP_QUOTA["label"] = label
            if limit is not None:
                GP_QUOTA["limit"] = limit
            if remaining is not None:
                GP_QUOTA["remaining"] = remaining
            if consumed is not None:
                GP_QUOTA["consumed"] = consumed
    except Exception:
        pass

def gp_log_quota(force=False):
    # 打印当前 token 标签和本小时剩余额度；force=True 时在最终汇总里再打一次。
    # 并发调用，加锁防重复打印和日志串行。
    with GP_QUOTA_LOCK:
        if GP_QUOTA.get("logged") and not force:
            return
        if GP_QUOTA.get("remaining") is None and not force:
            return
        GP_QUOTA["logged"] = True
        if not GP_TOKENS:
            mode = "匿名（未配置 token）"
        else:
            label = GP_QUOTA.get("label") or GP_TOKENS[min(GP_TOKEN_STATE["idx"], len(GP_TOKENS) - 1)][0]
            mode = f"{label}（已配置 {len(GP_TOKENS)} 个 token）"
            if len(GP_TOKEN_STATE["dead"]) >= len(GP_TOKENS):
                mode += "，全部已耗尽/无效"
        limit = GP_QUOTA.get("limit")
        remaining = GP_QUOTA.get("remaining")
        if remaining is None:
            print(f"    [..] Globalping: {mode} | 未获取到额度信息（探针接口未成功调用）")
        else:
            print(f"    [..] Globalping: {mode} | 额度上限 {limit if limit is not None else '?'} /小时 | 本小时剩余 {remaining}")

def gp_check_quotas():
    # 开始检测前预检每个 token 的额度并打印（GET /v1/limits，官方接口，不耗测量额度，
    # 也不用真发测量）。带 token 返回该账号额度，匿名返回当前出口 IP 额度。
    # 预检发现当前 token 已耗尽（剩余 0 且无 credits）或无效（401/403）时，
    # 直接切到下一个可用 token 开始，省得第一轮先吃一排 429。
    targets = GP_TOKENS if GP_TOKENS else [("匿名", None)]
    for pos, (label, value) in enumerate(targets):
        req = urllib.request.Request(GP_LIMITS_API, headers=gp_headers(value), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                data = json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            print(f"    [..] Globalping {label} 额度查询失败（{e.code}）")
            if GP_TOKENS and e.code in (401, 403):
                with GP_QUOTA_LOCK:
                    GP_TOKEN_STATE["dead"].add(label)
                    if GP_TOKEN_STATE["idx"] == pos:
                        GP_TOKEN_STATE["idx"] = pos + 1
            continue
        except Exception as e:
            print(f"    [..] Globalping {label} 额度查询失败（{gp_err_label(e)}）")
            continue
        create = (((data or {}).get("rateLimit") or {}).get("measurements") or {}).get("create") or {}
        limit = create.get("limit")
        remaining = create.get("remaining")
        reset = create.get("reset")
        credits = ((data or {}).get("credits") or {}).get("remaining")
        parts = [f"Globalping {label} 额度"]
        if limit is not None:
            parts.append(f"上限 {limit}/小时")
        if remaining is not None:
            parts.append(f"剩余 {remaining}")
        if isinstance(reset, (int, float)) and reset > 0:
            parts.append(f"约 {int(reset // 60) + 1} 分钟后重置")
        if credits is not None:
            parts.append(f"credits {credits}")
        print("    [..] " + " | ".join(parts))
        if GP_TOKENS and remaining == 0 and not credits:
            with GP_QUOTA_LOCK:
                GP_TOKEN_STATE["dead"].add(label)
                if GP_TOKEN_STATE["idx"] == pos:
                    GP_TOKEN_STATE["idx"] = pos + 1
                    if GP_TOKEN_STATE["idx"] < len(GP_TOKENS):
                        print(f"    [..] Globalping: {label} 额度已耗尽（预检），直接使用 {GP_TOKENS[GP_TOKEN_STATE['idx']][0]}")
        # 当前 token 的额度记入 GP_QUOTA，避免检测中重复打印同一份
        with GP_QUOTA_LOCK:
            if remaining is not None and (not GP_TOKENS or GP_TOKEN_STATE["idx"] == pos):
                GP_QUOTA.update({"label": label, "limit": limit, "remaining": remaining, "logged": True})

def gp_headers(token_value=None):
    h = {"Content-Type": "application/json"}
    if token_value:
        h["Authorization"] = f"Bearer {token_value}"
    return h

def gp_err_label(e):
    # 把非 HTTP 异常归类成短标签，打印在接口异常后面，如 接口异常（网络超时）。
    if isinstance(e, (TimeoutError, socket.timeout)):
        return "网络超时"
    if isinstance(e, urllib.error.URLError):
        return "网络超时" if isinstance(e.reason, (TimeoutError, socket.timeout)) else "网络错误"
    return "请求异常"

def gp_post(ip, port, city=None):
    # 创建一次测量。返回 (measurement id, token 值, token 标签, 异常标签)；
    # 成功时异常标签为 None；失败时 id 为 None，异常标签为状态码或原因
    # （如 "429"/"401"/"422"/"网络超时"），打印成 接口异常（429），
    # 便于区分额度耗尽、token 无效、城市无探针、网络问题。
    # token 额度耗尽（429）或无效（401/403）时自动切换下一个 token 并重试本次创建，
    # 全部 token 不可用才算接口异常；422（城市无探针）和网络错误与 token 无关，不切换。
    # city 指定时只用该城市探针；city=None 时用全国 CN 探针（不指定城市）。
    if city:
        locations = [{"country": "CN", "city": city, "limit": 1}]
    else:
        locations = [{"country": "CN", "limit": 1}]
    body = json.dumps({
        "type": "ping",
        "target": ip,
        "locations": locations,
        "measurementOptions": {"port": port, "protocol": "TCP", "packets": PROBE_PACKETS},
    }).encode()
    while True:
        idx, label, value = gp_current_token()
        if label == "已耗尽":
            return None, None, None, "429"
        req = urllib.request.Request(GP_API, data=body, headers=gp_headers(value), method="POST")
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                gp_update_quota(r.headers, label)
                data = json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            gp_update_quota(e.headers, label)  # 429 响应头也带剩余额度，照样记录
            if e.code in (401, 403, 429) and gp_switch_token(idx, e.code):
                continue  # 已切换 token，重试本次创建
            return None, None, None, str(e.code)
        except Exception as e:
            return None, None, None, gp_err_label(e)
        gp_log_quota()
        mid = data.get("id") if isinstance(data, dict) else None
        if isinstance(mid, str) and mid:
            return mid, value, label, None
        return None, None, None, "字段异常"

def gp_probe_info(probe):
    # 从测量结果的 probe 对象拼探针信息：实际城市 + ASN + 网络名。
    # 例："Beijing AS45090 Tencent"、"Wuhan AS4134 Chinanet Backbone"；无信息返回 None。
    # 固定城市也打实际城市：网络名是 ASN 注册公司名（如深圳腾讯），不代表探针位置，
    # 打出实际城市可避免误会，也能验证探针确实落在目标城市。
    if not isinstance(probe, dict):
        return None
    parts = []
    if probe.get("city"):
        parts.append(str(probe["city"]))
    if probe.get("asn"):
        parts.append(f"AS{probe['asn']}")
    if probe.get("network"):
        parts.append(str(probe["network"]))
    return " ".join(parts) if parts else None

def gp_poll(mid, token_value=None, label=None):
    # 轮询一次测量直到 finished。用创建该测量时的 token 轮询，中途切换不影响。
    # 返回 (status, avg, loss, 异常标签, 探针信息)：status 为 ok/unreachable/abnormal；
    # abnormal = 接口级异常（轮询超时、返回字段异常等），无法确定通不通；
    # 探针信息为实际执行测量的探针城市/ASN/网络（见 gp_probe_info），无则 None。
    # ok = 收到包（rcv>0），loss/avg 原样返回；单次丢包率不再单独判通/不通，
    # 丢包率只在汇总时算平均值过滤（见 gp_probe_cn）。
    deadline = time.time() + PROBE_POLL_TIMEOUT
    while time.time() < deadline:
        time.sleep(PROBE_POLL_INTERVAL)
        try:
            req = urllib.request.Request(f"{GP_API}/{mid}", headers=gp_headers(token_value), method="GET")
            with urllib.request.urlopen(req, timeout=15) as r:
                gp_update_quota(r.headers, label)
                data = json.loads(r.read().decode())
        except Exception:
            continue
        if not isinstance(data, dict):
            return "abnormal", None, None, "字段异常", None
        if data.get("status") != "finished":
            continue
        results = data.get("results")
        if not isinstance(results, list) or not results:
            return "abnormal", None, None, "字段异常", None
        res = results[0] or {}
        info = gp_probe_info(res.get("probe"))
        stats = (res.get("result") or {}).get("stats")
        if not isinstance(stats, dict) or "rcv" not in stats:
            return "abnormal", None, None, "字段异常", info
        if stats.get("rcv", 0) and stats.get("rcv", 0) > 0:
            avg = stats.get("avg")
            avg = float(avg) if isinstance(avg, (int, float)) else None
            loss = stats.get("loss")
            loss = float(loss) if isinstance(loss, (int, float)) else None
            return "ok", avg, loss, None, info
        return "unreachable", None, None, None, info
    return "abnormal", None, None, "轮询超时", None

def gp_probe_once(ip, port, city=None):
    # 单次探针尝试。返回 (status, avg, loss, 异常标签, 探针信息)：
    # ok（通）/ unreachable（不通）/ abnormal（接口异常，标签为状态码或原因）；
    # 探针信息为实际执行测量的探针城市/ASN/网络，无则 None。
    # 固定城市 422（该城市此刻无可用探针）时回退全国 CN 重试一次，
    # 日志探针信息前标回退+实际城市（如 回退Nanning AS4837 ...），不冒充原城市；回退仍失败才算接口异常。
    # 429 已有 token 切换、网络错误/轮询超时与城市无关，都不回退。
    mid, token_value, label, err = gp_post(ip, port, city)
    if not mid and err == "422" and city is not None:
        mid, token_value, label, err = gp_post(ip, port, None)
        if not mid:
            return "abnormal", None, None, err, None
        status, avg, loss, err, info = gp_poll(mid, token_value, label)
        info = f"回退{info}" if info else "回退CN"
        return status, avg, loss, err, info
    if not mid:
        return "abnormal", None, None, err, None
    return gp_poll(mid, token_value, label)

def gp_probe_cn(ip, port):
    # 配置化多城探测 + 通用多数裁决 + 无多数重试：
    # 每轮全部城市并发请求（分开的测量，结果按配置顺序归位，不首通即停）。
    # 多数门槛 = 城市数 // 2 + 1（5→3，7→4，3→2）。
    # 单次只分 通 / 不通 / 接口异常；丢包率只在汇总算平均过滤。
    # 每轮裁决：通 >= 多数 → 算平均丢包/中位延迟，超阈值剔除，否则有效；
    # 不通 >= 多数 → 剔除；无多数 → 重试（PROBE_MAX_RETRIES 轮），
    # 跑满仍无多数 → 剔除；例外：全部接口异常 → 跳过不剔除。
    # 平均值只对通的取，保留 2 位小数。422（城市无探针）算接口异常。
    # 返回 (status, avg, loss, attempts, retried, sort_lat)：status 为 ok/unreachable/abnormal；
    # avg/loss 为裁决那轮的平均延迟/平均丢包率（日志打印用，阈值剔除时两者都返回；
    # sort_lat 为中位延迟（阈值过滤与排序都用它：有效延迟 >=3 取中位数，=2 取平均数，
    # =1 取该值，无有效延迟为 None）；
    # 多数不通 / 跑满无多数剔除时两者为 None）；attempts 为全部尝试列表，
    # 每项为 (标签如 "1BJ"/"6SH"，结果词，延迟，丢包率)，标签序号跨轮连续；
    # retried 表示是否跑了重试轮。
    cities = PROBE_CITIES
    n_cities = len(cities)
    majority = n_cities // 2 + 1
    attempts = []
    total_abnormal = 0
    rounds_run = 0

    def _round_avg(ok_items):
        # ok_items: [(avg, loss), ...]，只含通的尝试；
        # 返回 (平均丢包率, 平均延迟, 中位延迟)，保留 2 位小数；无有效数据对应项为 None。
        # 平均延迟只用于日志打印，平均丢包率用于阈值过滤与日志打印；
        # 中位延迟用于阈值过滤与排序：有效延迟 >=3 取中位数（偶数个取中间两数平均），
        # =2 取平均数，=1 取该值。
        losses = [l for _, l in ok_items if l is not None]
        avgs = [a for a, _ in ok_items if a is not None]
        avg_loss = round(sum(losses) / len(losses), 2) if losses else None
        avg_lat = round(sum(avgs) / len(avgs), 2) if avgs else None
        if len(avgs) >= 3:
            _s = sorted(avgs)
            _m = len(_s) // 2
            sort_lat = _s[_m] if len(_s) % 2 else (_s[_m - 1] + _s[_m]) / 2
            sort_lat = round(sort_lat, 2)
        elif avgs:
            sort_lat = avg_lat
        else:
            sort_lat = None
        return avg_loss, avg_lat, sort_lat

    def _one_round(start_num):
        # 并发跑一轮（全部城市同时请求，分开的测量互不影响；结果按配置顺序归位）。
        # 返回 (n_ok, n_unreach, n_abn, ok_items, round_attempts)。
        with ThreadPoolExecutor(max_workers=n_cities) as ex:
            futures = [ex.submit(gp_probe_once, ip, port, city) for code, city in cities]
            results = [f.result() for f in futures]
        n_ok = n_unreach = n_abn = 0
        ok_items = []
        round_attempts = []
        for i, ((code, city), (status, avg, loss, err, info)) in enumerate(zip(cities, results)):
            tag = f"{start_num + i}{code}"
            if status == "ok":
                round_attempts.append((tag, "通", avg, loss, info))
                n_ok += 1
                ok_items.append((avg, loss))
            elif status == "unreachable":
                round_attempts.append((tag, "不通", None, None, info))
                n_unreach += 1
            else:  # abnormal（含 422）
                round_attempts.append((tag, f"接口异常（{err}）" if err else "接口异常", None, None, info))
                n_abn += 1
        return n_ok, n_unreach, n_abn, ok_items, round_attempts

    for round_idx in range(1 + PROBE_MAX_RETRIES):
        rounds_run += 1
        start_num = round_idx * n_cities + 1
        n_ok, n_unreach, n_abn, ok_items, round_attempts = _one_round(start_num)
        attempts.extend(round_attempts)
        total_abnormal += n_abn
        if n_ok >= majority:
            avg_loss, avg_lat, sort_lat = _round_avg(ok_items)
            if avg_loss is not None and avg_loss > PROBE_LOSS_MAX:
                return "unreachable", avg_lat, avg_loss, attempts, rounds_run > 1, sort_lat
            if sort_lat is not None and PROBE_LAT_MAX > 0 and sort_lat > PROBE_LAT_MAX:
                return "unreachable", avg_lat, avg_loss, attempts, rounds_run > 1, sort_lat
            return "ok", avg_lat, avg_loss, attempts, rounds_run > 1, sort_lat
        if n_unreach >= majority:
            return "unreachable", None, None, attempts, rounds_run > 1, None
        # 无多数：还有重试机会则继续，否则跳出循环
        if round_idx < PROBE_MAX_RETRIES:
            time.sleep(PROBE_SLEEP)
            continue
        break
    # 跑满所有轮仍无多数：全部尝试都是接口异常 → 跳过；否则剔除
    if total_abnormal == len(attempts) and len(attempts) > 0:
        return "abnormal", None, None, attempts, rounds_run > 1, None
    return "unreachable", None, None, attempts, rounds_run > 1, None

def decide_cc(values):
    # values: 按接口顺序的 country_code（失败为 None）
    # 返回 (结果, 是否需要重试)
    ok = [v for v in values if v]
    if not ok:
        return None, True  # 全部失败：重试
    counts = {}
    for v in ok:
        counts[v] = counts.get(v, 0) + 1
    top = max(counts.values())
    leaders = [v for v, c in counts.items() if c == top]
    if len(counts) == 1:
        return ok[0], False          # 全部一致
    if top >= 2 and len(leaders) == 1:
        return leaders[0], False     # 唯一多数/相对多数
    if len(ok) == 2:
        return ok[0], False          # 仅两个成功且不同：取第一个
    # 其余（全不同或票数并列）：重试，先拿第一个兜底
    return ok[0], True

def start_usque(local_port, remote_port, log_path):
    stop_usque()
    logf = open(log_path, "w", encoding="utf-8", buffering=1)
    proc = subprocess.Popen(
        [USQUE, "socks", "-b", "127.0.0.1", "-p", str(local_port), "-P", str(remote_port)],
        stdout=logf,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc, logf

def read_log(path):
    try:
        return pathlib.Path(path).read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""

def parse_ip_port_lines(text):
    items = []
    for line in text.splitlines():
        clean = re.sub(r"\s+", "", line)
        if not clean:
            continue
        m = re.match(r"^([^:@]+):(\d+)", clean)
        if m:
            items.append((m.group(1), m.group(2)))
    return items

# 合并主数据源 + 可选附加数据源（远端 EXTRA + 本地 LOCAL_EXTRA，去重保序）
primary_text = pathlib.Path(PRIMARY_FILE).read_text(encoding="utf-8", errors="ignore")
items = parse_ip_port_lines(primary_text)
seen = set(items)
# 远端附加源
extra_path = pathlib.Path(EXTRA_FILE)
if extra_path.is_file():
    extra_text = extra_path.read_text(encoding="utf-8", errors="ignore")
    extra_items = parse_ip_port_lines(extra_text)
    if extra_items:
        added = 0
        for it in extra_items:
            if it not in seen:
                items.append(it)
                seen.add(it)
                added += 1
        print(f"Merged remote extra {EXTRA_FILE}: +{added} unique (raw {len(extra_items)})", flush=True)
    else:
        print(f"Remote extra {EXTRA_FILE} is empty, ignore", flush=True)
else:
    print(f"Remote extra {EXTRA_FILE} not found, ignore", flush=True)
# 本地附加源（仓库根目录的 ep-wp.txt / ep-zt.txt）
local_extra_path = pathlib.Path(LOCAL_EXTRA_FILE)
if local_extra_path.is_file():
    local_extra_text = local_extra_path.read_text(encoding="utf-8", errors="ignore")
    local_extra_items = parse_ip_port_lines(local_extra_text)
    if local_extra_items:
        added = 0
        for it in local_extra_items:
            if it not in seen:
                items.append(it)
                seen.add(it)
                added += 1
        print(f"Merged local extra {LOCAL_EXTRA_FILE}: +{added} unique (raw {len(local_extra_items)})", flush=True)
    else:
        print(f"Local extra {LOCAL_EXTRA_FILE} is empty, ignore", flush=True)
else:
    print(f"Local extra {LOCAL_EXTRA_FILE} not found, ignore", flush=True)

# 剔除黑名单：命中 IP / IP:端口 / 网段前缀的，任意端口都排除
original_count = len(items)
items = [(ip, port) for ip, port in items if is_keep(ip, port) or not is_blacklisted(ip, port)]
skipped = original_count - len(items)
if skipped:
    print(f"Skipped {skipped} endpoints from blacklist (excluded CIDRs / manual entries)", flush=True)

print(f"Total endpoints to test: {len(items)}", flush=True)
gp_check_quotas()  # 检测前预检各 token 额度并打印
results = []
probe_latency = {}  # (ip, port) -> 排序延迟 ms（>=3 中位数/=2 平均数/=1 该值）；None 表示探针接口异常跳过
local_port = LOCAL_PORT

for idx, (ip, rport) in enumerate(items, 1):
    print(f"\n[{idx}] test {mask_ip(ip)}:{rport}  local:{local_port}")
    if not is_ipv4(ip):
        print("    [SKIP] not IPv4")
        local_port += 1
        continue

    try:
        update_endpoint(ip)
    except Exception as e:
        print(f"    [FAIL] config update: {e}")
        local_port += 1
        continue

    connected = False
    early_ok = False
    curl_proc = None
    logf = None
    proc = None
    for _attempt in range(1 + max(0, CONNECT_MAX_RETRIES)):
        if _attempt:
            print(f"    [..] 阿斯克 建连无效，重试 {_attempt}/{CONNECT_MAX_RETRIES}")
        log_path = f"usque_{local_port}.log"
        try:
            if os.path.exists(log_path):
                os.remove(log_path)
        except Exception:
            pass

        proc, logf = start_usque(local_port, rport, log_path)

        ready = False
        for _ in range(20):
            time.sleep(0.35)
            if port_open(local_port):
                ready = True
                break
            if "listening on" in read_log(log_path):
                ready = True
                break
            if proc.poll() is not None:
                break

        if not ready:
            print("    [FAIL] local port not ready")
            log = read_log(log_path).strip()
            if log:
                print("    ---- usque log ----")
                print(mask_ip_text(log))
                print("    -------------------")
            try:
                logf.close()
            except Exception:
                pass
            stop_usque()
            continue

        curl_cmd = [
            "curl", "-s",
            "-x", f"socks5h://127.0.0.1:{local_port}",
            "--max-time", str(API_TIMEOUT),
            "-o", f"resp_{local_port}.txt",
            API_SOURCES[0][0],
        ]
        curl_proc = subprocess.Popen(curl_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        connected = False
        early_ok = False
        deadline = time.time() + CONNECT_TIMEOUT
        while time.time() < deadline:
            time.sleep(0.12)
            log = read_log(log_path)
            if "Connected to MASQUE server" in log:
                connected = True
                break
            if curl_proc.poll() is not None:
                resp = ""
                try:
                    resp = pathlib.Path(f"resp_{local_port}.txt").read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    pass
                if parse_cc(resp, API_SOURCES[0][1]):
                    early_ok = True
                if "Connected to MASQUE server" in read_log(log_path):
                    connected = True
                break

        if not connected and not early_ok:
            print(f"    [FAIL] no MASQUE connect within {CONNECT_TIMEOUT}s after API start")
            if curl_proc.poll() is None:
                curl_proc.kill()
            log = read_log(log_path).strip()
            if log:
                print("    ---- usque log ----")
                print(mask_ip_text(log))
                print("    -------------------")
            try:
                logf.close()
            except Exception:
                pass
            stop_usque()
            continue

        break
    if not connected and not early_ok:
        if is_keep(ip, rport):
            print(f"    [KEEP] {mask_ip(ip)}:{rport}  ->  {keep_region(ip, rport)}（不可剔除列表，建连失败仍保留，地区用配置值）")
            results.append(f"{ip}:{rport}@{keep_region(ip, rport)} | {ip} | {rport} |")
            probe_latency[(ip, rport)] = None
        local_port += 1
        continue
    print("    [..] 马斯克 Connected")

    # ========== Globalping 中国探针（阿斯克 连通后、地理位置查询前） ==========
    probe_status, probe_avg, probe_loss, probe_attempts, probe_retried, probe_sort_lat = gp_probe_cn(ip, int(rport))
    print("    [..] probe CN:")
    _n_cities = len(PROBE_CITIES)
    for _idx, (_tag, _word, _avg, _loss, _info) in enumerate(probe_attempts):
        _suffix = f" {_info}" if _info else ""
        if _idx > 0 and _idx % _n_cities == 0:
            print("        无多数，重试")
        if _word == "通":
            # 每个探针的延迟和丢包率都打出来，保留 2 位小数
            if _avg is not None and _loss is not None:
                print(f"        {_tag}通({_avg:.2f}ms, {_loss:.2f}%){_suffix}")
            elif _avg is not None:
                print(f"        {_tag}通({_avg:.2f}ms){_suffix}")
            elif _loss is not None:
                print(f"        {_tag}通({_loss:.2f}%){_suffix}")
            else:
                print(f"        {_tag}通{_suffix}")
        else:
            print(f"        {_tag}{_word}{_suffix}")
    _sum_parts = []
    if probe_sort_lat is not None:
        _sum_parts.append(f"中位avg={probe_sort_lat:.2f}ms")
    if probe_avg is not None:
        _sum_parts.append(f"平均avg={probe_avg:.2f}ms")
    if probe_loss is not None:
        _sum_parts.append(f"平均loss={probe_loss:.2f}%")
    _sum_parts.append({"ok": "有效", "unreachable": "剔除", "abnormal": "跳过"}[probe_status])
    print("        " + "，".join(_sum_parts))
    probe_dropped = (probe_status == "unreachable")

    # 地理位置查询：探针剔除也照常执行并打印，让日志能看出剔除的是哪个地区节点
    if curl_proc.poll() is None:
        try:
            curl_proc.wait(timeout=API_TIMEOUT + 2)
        except subprocess.TimeoutExpired:
            curl_proc.kill()

    resp = ""
    try:
        resp = pathlib.Path(f"resp_{local_port}.txt").read_text(encoding="utf-8", errors="ignore")
    except Exception:
        pass

    # 各接口分别查询 country_code（首个接口复用上面的探测结果）
    api_values = [parse_cc(resp, API_SOURCES[0][1])]
    if api_values[0] is None:
        api_values[0] = parse_cc(curl_api(local_port, API_SOURCES[0][0], API_TIMEOUT), API_SOURCES[0][1])
    for url, field in API_SOURCES[1:]:
        api_values.append(parse_cc(curl_api(local_port, url, API_TIMEOUT), field))
    print(f"    [..] API cc: {api_values}")

    cc, need_retry = decide_cc(api_values)
    attempt = 1
    while need_retry and attempt <= API_RETRY:
        attempt += 1
        print(f"    [..] API retry {attempt}/{1+API_RETRY}...")
        time.sleep(0.4)
        new_values = [parse_cc(curl_api(local_port, url, API_TIMEOUT), field) for url, field in API_SOURCES]
        print(f"    [..] API cc: {new_values}")
        new_cc, need_retry = decide_cc(new_values)
        if new_cc is not None:
            cc = new_cc

    if probe_dropped and not is_keep(ip, rport):
        # 探针已剔除：只打印地区，不收录（不可剔除列表命中则落到下面收录）
        _region = f"{country_name(cc)} ({cc})" if cc else "未知"
        print(f"    [FAIL] {mask_ip(ip)}:{rport}  ->  {_region}，探针剔除，不收录")
    elif cc and cc.upper() in EXCLUDED_CC_SET and not is_keep(ip, rport):
        # 地理位置在排除国家列表里（如 CN）→ 剔除，不收录（不可剔除列表命中则落到下面收录）
        print(f"    [DROP] {mask_ip(ip)}:{rport}  ->  {country_name(cc)} ({cc})，在排除国家列表里，剔除")
    else:
        if cc:
            name = country_name(cc)
            _keep_tag = "（不可剔除列表，探针/地区剔除仍保留）" if is_keep(ip, rport) and (probe_dropped or cc.upper() in EXCLUDED_CC_SET) else ""
            print(f"    [OK] {mask_ip(ip)}:{rport}  ->  {name} ({cc}){_keep_tag}")
        else:
            name = keep_region(ip, rport) if is_keep(ip, rport) else "未知"
            print(f"    [OK] {mask_ip(ip)}:{rport}  ->  {name} (API failed, MASQUE connected)")

        results.append(f"{ip}:{rport}@{name} | {ip} | {rport} |")
        probe_latency[(ip, rport)] = probe_sort_lat

    try:
        logf.close()
    except Exception:
        pass
    if proc.poll() is None:
        try:
            proc.kill()
        except Exception:
            pass
    stop_usque()
    local_port += 1

stop_usque()
# 不可剔除列表里不在测试列表中的端点：补进最终列表，地区未知
_tested = {(str(_ip), str(_port)) for _ip, _port in items}
for _kip, _kport in sorted(KEEP_SET):
    if (_kip, _kport) not in _tested:
        print(f"[KEEP] {mask_ip(_kip)}:{_kport}  ->  {keep_region(_kip, _kport)}（不可剔除列表，不在测试列表，补入，地区用配置值）")
        results.append(f"{_kip}:{_kport}@{keep_region(_kip, _kport)} | {_kip} | {_kport} |")
        probe_latency[(_kip, _kport)] = None
print("\n========================================")
print(f"  Done  total_source={len(items)}  valid={len(results)}")
print("========================================")
gp_log_quota(force=True)

if not results:
    print("No valid endpoints → skip commit")
    pathlib.Path("check_should_commit").write_text("0\n", encoding="utf-8")
    raise SystemExit(0)

def region_of(line):
    # ip:port@NAME | ...
    try:
        return line.split("@", 1)[1].split("|", 1)[0].strip()
    except Exception:
        return "未知"

if all(region_of(line) == "未知" for line in results) and not any(is_keep(*line.split("|",1)[0].split("@",1)[0].strip().rsplit(":",1)) for line in results):
    print("All regions are 未知 → skip commit")
    pathlib.Path("check_should_commit").write_text("0\n", encoding="utf-8")
    raise SystemExit(0)

# ========== 需求2：同一 IP 多端口处理（优先新端口，最多保留 MAX_PORTS_PER_IP 个） ==========
# 解析旧文件中的 (ip, port) 作为“旧端口”
old_items = parse_ip_port_lines(primary_text)
old_set = set(old_items)

# 按 IP 分组当前有效结果
from collections import defaultdict
ip_groups = defaultdict(list)  # ip -> list of (port, line, is_new)
for line in results:
    try:
        left = line.split("|", 1)[0].strip()
        ip_port, name = left.split("@", 1)
        ip, port = ip_port.split(":", 1)
        is_new = (ip, port) not in old_set
        ip_groups[ip].append((port, line, is_new))
    except Exception:
        continue

final_results = []
for ip, entries in ip_groups.items():
    # 新端口优先，然后按端口号排序保证稳定
    entries.sort(key=lambda x: (not x[2], int(x[0]) if x[0].isdigit() else 0))
    # 最多保留 MAX_PORTS_PER_IP 个
    kept = entries[:MAX_PORTS_PER_IP]
    for e in entries[MAX_PORTS_PER_IP:]:
        if is_keep(ip, e[0]):
            kept.append(e)  # 不可剔除列表命中：不受同 IP 端口上限剔除
    final_results.extend([e[1] for e in kept])

results = final_results

# ========== 新增：按国家分组，组内按排序延迟从低到高（>=3 中位数/=2 平均数/=1 该值），每国只留最低前 TOP_PER_COUNTRY 个 ==========
# 延迟为 None（探针接口异常跳过）排在组内最后；国家顺序仍由下面 PRIORITY 数组定。
_by_region = {}
for _line in results:
    _by_region.setdefault(region_of(_line), []).append(_line)

def _lat_key(_line):
    try:
        _left = _line.split("|", 1)[0].strip()
        _ip_port = _left.split("@", 1)[0].strip()
        _ip, _port = _ip_port.split(":", 1)
        _avg = probe_latency.get((_ip, _port))
    except Exception:
        _avg = None
    return (1, 0) if _avg is None else (0, _avg)

results = []
for _region, _lines in _by_region.items():
    _lines.sort(key=_lat_key)
    _kept_lines = _lines[:TOP_PER_COUNTRY]
    for _line in _lines[TOP_PER_COUNTRY:]:
        _k = _line.split("|", 1)[0].split("@", 1)[0].strip().rsplit(":", 1)
        if len(_k) == 2 and is_keep(_k[0], _k[1]):
            _kept_lines.append(_line)  # 不可剔除列表命中：不受每国上限剔除
    results.extend(_kept_lines)

# ========== 需求1：最终排序（相同地区挨在一起，优先顺序：日本 > 韩国 > 新加坡 > 香港） ==========
PRIORITY = {
    "日本": 0,
    "香港": 1,
    "韩国": 2,
    "新加坡": 3,
}

def sort_key(line):
    region = region_of(line)
    prio = PRIORITY.get(region, 100)  # 其它地区排后面
    return (prio, region, _lat_key(line), line)

results.sort(key=sort_key)

# 广告后缀数组与兜底：从环境变量读（仓库 Variables 里配），不写进 yml，避免关键字被搜索到
try:
    AD_SUFFIXES = json.loads(os.environ.get("AD_SUFFIXES_JSON", "") or "[]")
except Exception:
    AD_SUFFIXES = []
if not isinstance(AD_SUFFIXES, list):
    AD_SUFFIXES = []
AD_FALLBACK = os.environ.get("AD_FALLBACK", "")

# 后缀规则：第一行=时间，广告后缀在最后面的端点，其余行用兜底
if results:
    import datetime
    bj_now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))
    time_str = bj_now.strftime("%m-%d %H:%M")

    # 第一行
    first = results[0]
    parts = first.rsplit("|", 1)
    if len(parts) == 2:
        results[0] = parts[0] + f"| {os.environ.get('RESULT_TAG', 'WARP')} {time_str}"

    # 第二行起：广告后缀放到最后面的端点，数组自上而下排列；
    # 广告不够时前面的端点用兜底，广告多于端点时截掉多余的广告
    n_ads = len(AD_SUFFIXES)
    start = max(1, len(results) - n_ads)  # 广告块的第一行下标
    for i in range(1, len(results)):
        if i >= start:
            suffix = AD_SUFFIXES[i - start]
        else:
            suffix = AD_FALLBACK
        parts = results[i].rsplit("|", 1)
        if len(parts) == 2:
            if suffix:
                results[i] = parts[0] + f"| {suffix}"
            else:
                results[i] = parts[0].rstrip()

# 输出时给地区名加上国旗 emoji，未知地区用 🇺🇳
def cc_to_flag(cc):
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc.upper())

NAME_TO_FLAG = {v: cc_to_flag(k) for k, v in COUNTRY.items()}
NAME_TO_CC = {v: k for k, v in COUNTRY.items()}

def add_flag(line):
    # ip:port@NAME | ip | port | tag  ->  ip:port@🇭🇰 NAME | ip | port | tag
    head, sep, tail = line.partition("@")
    if not sep:
        return line
    name, _, rest = tail.partition("|")
    name = name.strip()
    prefix = NAME_TO_FLAG.get(name, "🇺🇳")
    return f"{head}@{prefix} {name} |{rest}"

results = [add_flag(line) for line in results]

pathlib.Path(PRIMARY_FILE).parent.mkdir(parents=True, exist_ok=True)
pathlib.Path(PRIMARY_FILE).write_text("\n".join(results) + "\n", encoding="utf-8")

try:
    pathlib.Path(EXTRA_FILE).write_text("", encoding="utf-8")
    print(f"Cleared all text in {EXTRA_FILE}")
except Exception as e:
    print(f"Failed to clear {EXTRA_FILE}: {e}")  
    
pathlib.Path("check_should_commit").write_text("1\n", encoding="utf-8")
print(f"Wrote {len(results)} lines to {PRIMARY_FILE}")

# ========== 统计：按 ip:port 比对，只打印 脱敏ip@端口-国家地区二字码（不打印后缀和地区全名） ==========
def line_key(line):
    try:
        ip_port = line.split("|", 1)[0].split("@", 1)[0].strip()
        ip, port = ip_port.split(":", 1)
        return (ip, port)
    except Exception:
        return None

def short_endpoint(line):
    """把完整清单行拼成 脱敏ip@端口-国家地区二字码，如 34.177.*.97@9443-SG。
    只留 ip@port 和二字码，不打印后缀（广告语）和地区全名。"""
    try:
        head = line.split("|", 1)[0].strip()
        ip_port, _, region = head.partition("@")
        ip, port = ip_port.split(":", 1)
        name = "".join(re.findall(r"[\u4e00-\u9fff]+", region))
        cc = NAME_TO_CC.get(name, "")
        masked = mask_ip_text(ip)
        return f"{masked}@{port}-{cc}" if cc else f"{masked}@{port}"
    except Exception:
        return mask_ip_text(line.split("|", 1)[0].strip())  # 异常兜底也不打印后缀

old_lines = {}
for ln in primary_text.splitlines():
    if not ln.strip():
        continue
    k = line_key(ln)
    if k and k not in old_lines:
        old_lines[k] = ln

final_lines = {}
for ln in results:
    k = line_key(ln)
    if k and k not in final_lines:
        final_lines[k] = ln

added = [ln for k, ln in final_lines.items() if k not in old_lines]
removed = [ln for k, ln in old_lines.items() if k not in final_lines]

print("\n---- 与主数据源对比 ----")
print(f"新增 {len(added)} 条：")
for x in added:
    print(f"  + {short_endpoint(x)}")
print(f"删除 {len(removed)} 条：")
for x in removed:
    print(f"  - {short_endpoint(x)}")
