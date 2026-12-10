import json, os, re, subprocess, time, pathlib, socket, ipaddress

CONNECT_TIMEOUT = int(os.environ.get("CONNECT_TIMEOUT", "5"))
API_TIMEOUT = int(os.environ.get("API_TIMEOUT", "10"))
API_RETRY = int(os.environ.get("API_RETRY", "2"))
LOCAL_PORT = int(os.environ.get("LOCAL_PORT_START", "5000"))
INPUT_FILE = os.environ.get("INPUT_FILE", "warp-ips-loc.txt")
OUTPUT_FILE = os.environ.get("OUTPUT_FILE", "ep-warp.txt")
USQUE = os.path.abspath("./usque")
CONFIG = "config.json"
# 数据源：URL + 该接口对应的 country 字段名
API_SOURCES = [
    ("https://ipwho.is/", "country_code"),
    ("https://api.ip2location.io/", "country_code"),
    ("http://ip-api.com/json/", "countryCode"),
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
    # 本地文件没有日期：只看 ip:端口格式，符合格式就是合法的，不做日期过滤。
    # 日期过滤只对远程拉取的外部源做（parse_external_lines）。
    items = []
    for line in text.splitlines():
        clean = re.sub(r"\s+", "", line)
        if not clean:
            continue
        m = re.match(r"^([^:@]+):(\d+)", clean)
        if m:
            items.append((m.group(1), m.group(2)))
    return items
def parse_external_lines(text, now=None):
    # 外部源每行格式：ip:port@备注 | MM-DD HH:MM（北京时间，无年份）
    # 只保留北京时间 24 小时内的条目；日期缺失或解析失败的行跳过。
    # now 参数只用于测试；正常调用时用当前北京时间。
    from datetime import datetime, timedelta, timezone
    bj = timezone(timedelta(hours=8))
    if now is None:
        now = datetime.now(bj)
    items = []
    for line in text.splitlines():
        if not line.strip():
            continue
        # ip:port 在 @ 前面；日期在最后一个 | 后面
        head, sep, date_part = line.rpartition("|")
        m = re.match(r"\s*([^:@\s]+):(\d+)", head if sep else line)
        if not m:
            continue
        if not sep:
            continue  # 没有日期，无法判断 24 小时，跳过
        try:
            # 年份先写进输入再解析：不带年份的 "%m-%d %H:%M" 会触发 DeprecationWarning，
            # 且 Python 3.15 起可能直接报错（https://github.com/python/cpython/issues/70647）。
            dt = datetime.strptime(f"{now.year}-{date_part.strip()}", "%Y-%m-%d %H:%M").replace(tzinfo=bj)
            if dt > now:
                dt = dt.replace(year=now.year - 1)  # 跨年：去年
        except ValueError:
            continue
        if dt > now or (now - dt) > timedelta(hours=24):
            continue
        items.append((m.group(1), m.group(2)))
    # 日志只打印符合条件的条数，不打印跳过/过期/格式错误的条数（外部源内容是隐私）。
    # 24 小时内超过 50 条只取前 50 条（按源文件顺序）。
    EXTERNAL_KEEP_MAX = 50
    items = items[:EXTERNAL_KEEP_MAX]
    print(f"    [..] 外部源：{len(items)} 条符合条件（24 小时内）")
    return items

# 读取本地输入文件（手动维护，只读不写，不改动其中内容）
input_path = pathlib.Path(INPUT_FILE)
if not input_path.is_file():
    raise SystemExit(f"Input file not found: {INPUT_FILE}")
primary_text = input_path.read_text(encoding="utf-8", errors="ignore")
items = parse_ip_port_lines(primary_text)
print(f"Loaded {len(items)} endpoints from {INPUT_FILE}")
# 外部源（EXTERNAL_URL_wp 拉取的文本）：只取北京时间 24 小时内的条目，
# 与 wp-ips-loc.txt 去重（ip:端口完全相同视为重复，只保留一条）。
external_path = pathlib.Path("external.txt")
if external_path.is_file():
    external_text = external_path.read_text(encoding="utf-8", errors="ignore")
    external_items = parse_external_lines(external_text)
    if external_items:
        seen = set(items)
        added = 0
        for it in external_items:
            if it not in seen:
                items.append(it)
                seen.add(it)
                added += 1
        print(f"Merged external source: +{added} unique")
    else:
        print("External source: no entries merged")
else:
    print("External source not found, ignore")

# 上一次提交的结果文件，仅用于对比新增/删除；不存在则视为空
out_path = pathlib.Path(OUTPUT_FILE)
old_text = out_path.read_text(encoding="utf-8", errors="ignore") if out_path.is_file() else ""

# 剔除黑名单：命中 IP / IP:端口 / 网段前缀的，任意端口都排除
original_count = len(items)
items = [(ip, port) for ip, port in items if not is_blacklisted(ip, port)]
skipped = original_count - len(items)
if skipped:
    print(f"Skipped {skipped} endpoints from blacklist (excluded CIDRs / manual entries)", flush=True)

print(f"Total endpoints to test: {len(items)}", flush=True)
results = []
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
        local_port += 1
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
        local_port += 1
        continue


    print("    [..] Connected / early OK, waiting API...")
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

    # 地理位置在排除国家列表里（如 CN）→ 剔除，不收录
    if cc and cc.upper() in EXCLUDED_CC_SET:
        print(f"    [DROP] {mask_ip(ip)}:{rport}  ->  {country_name(cc)} ({cc})，在排除国家列表里，剔除")
    else:
        if cc:
            name = country_name(cc)
            print(f"    [OK] {mask_ip(ip)}:{rport}  ->  {name} ({cc})")
        else:
            name = "未知"
            print(f"    [OK] {mask_ip(ip)}:{rport}  ->  未知 (API failed, MASQUE connected)")

        results.append(f"{ip}:{rport}@{name}")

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
print("\n========================================")
print(f"  Done  total_source={len(items)}  valid={len(results)}")
print("========================================")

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

if all(region_of(line) == "未知" for line in results):
    print("All regions are 未知 → skip commit")
    pathlib.Path("check_should_commit").write_text("0\n", encoding="utf-8")
    raise SystemExit(0)

# ========== 需求2：同一 IP 多端口处理（优先新端口，最多保留5个） ==========
# 解析旧文件中的 (ip, port) 作为“旧端口”
old_items = parse_ip_port_lines(old_text)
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
    # 最多保留 5 个
    kept = entries[:5]
    final_results.extend([e[1] for e in kept])

results = final_results

# 按国家分组，每国只留前 15 个（按合并顺序，即输入文件与外部源的顺序）。
_by_region = {}
for _line in results:
    _by_region.setdefault(region_of(_line), []).append(_line)


results = []
for _region, _lines in _by_region.items():
    results.extend(_lines[:15])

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
    return (prio, region)

results.sort(key=sort_key)

pathlib.Path(OUTPUT_FILE).parent.mkdir(parents=True, exist_ok=True)
pathlib.Path(OUTPUT_FILE).write_text("\n".join(results) + "\n", encoding="utf-8")

pathlib.Path("check_should_commit").write_text("1\n", encoding="utf-8")
print(f"Wrote {len(results)} lines to {OUTPUT_FILE}")

# ========== 统计：按 ip:port 比对，打印完整行文本（含 @ 后地区） ==========
def line_key(line):
    try:
        ip_port = line.split("|", 1)[0].split("@", 1)[0].strip()
        ip, port = ip_port.split(":", 1)
        return (ip, port)
    except Exception:
        return None

old_lines = {}
for ln in old_text.splitlines():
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

print("\n---- 与上次结果对比 ----")
print(f"新增 {len(added)} 条：")
for x in added:
    print(f"  + {mask_ip_text(x)}")
print(f"删除 {len(removed)} 条：")
for x in removed:
    print(f"  - {mask_ip_text(x)}")
