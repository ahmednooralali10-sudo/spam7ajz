#!/usr/bin/env python3
"""
FF OB56 Invite Website + API (Render Ready)
===========================================
GET  /            -> موقع لإدخال UID وإرسال الطلب
POST /send        -> يبدأ الطلب فوراً (uid, count, squad_size)
GET  /job/<id>    -> حالة الطلب
GET  /status      -> حالة الحسابات
GET  /health      -> Health Check فوري لـ Render
POST /q6?uid=...  -> متوافق مع API القديم
"""

import os, sys, json, time, socket, random, urllib3, uuid, threading, queue
import requests
from Crypto.Util.Padding import pad
from Crypto.Cipher import AES
from flask import Flask, request, jsonify, Response

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============== OB56 Constants ==============
OB_VERSION     = "OB56"
CLIENT_VERSION = "1.135.4"
VERSION_CODE   = "2019121489"

AES_KEY = bytes([52, 62, 33, 63, 68, 77, 70, 42, 52, 85, 43, 58, 84, 36, 46, 52])
AES_IV  = bytes([116, 114, 117, 49, 42, 101, 78, 33, 116, 73, 67, 46, 98, 125, 106, 126])

FIELD_57      = '7428b253defc164018c604a1ebbfebdf'
FIELD_74      = '/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/lib/arm64'
FIELD_77      = '2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/base.apk'
FIELD_94      = 'KqsHT1m12gXw39I5SpFZOfGWIfwno/o4hdm7Qgn1vZRO4zhLN13TRgoFV4AtlhuyhQ+bnv1ZPTAM3duJuW/Vr5nlK7U='
FIELD_102_HEX = '44061141540d0b064d565d140d054d0a13670c025d040f74040a7750535f6f5c5037'
FIELD_106     = 'https://dl.gmc.freefiremobile.com/live/ABHotUpdates/|https://core-gmc.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685'
FIELD_107     = '1.4e21d38902f781fc'
FIELD_108_HEX = '47475245010101007a0200005a697027fc7c7c202441e293ae463c8843fb71ed4317fbabaa59bd2f1b239062840cd65c480953e7cb033b3469c984f2b468ae134abd6483fc90b01b81fecb3af8919ca637bf1a9fbd3b110c6857015148a1f3a6d6b2b382672ddf81b5a597c9929aff398aa1dcb2071b8aa0cde41d38198eb27991865de9b701b213008d8c413f09bb8352f2e483a74920edafd1a033cc32b4d24fc26400049542462526d6afb60772c05ec1c812f6a89b48e098f023d437fff9253538a06c103eafe86450a6af08ab7171eb9115eda98376d2815f3bf32f7c8813c907fd9c5671aa340d1f2f1186eabdf799baf18ee19dd2b94cfccac70b523e28611024a99b1b32e04ae55594819cde04b69a59ff03692bac374bd433cc4a57fb216c45cd4768f45f9d73acb0eab8dd346d440d8f7717d1c7b25bc012b9faaf6f53a524085346a52591c2d635a2045aabdf91125b57034d57f092796e40725743bb17f883af42c55a1b026733f40e3ef4d1c02f3d714990e071fa9d6482ed3370debf1abd4da1a2d01ae75eee5419b2323e13da1f6ba5ccfbf970005aacf95383a64faad2bd98bf73c472e9e180579e89b31bfe4cd8b073908c7e9a15b861ffd7b5d1c6dc181b17d4bb5c8f0c278ee08e499c21a526ed1b21b01722add0be62012046c719712d77fcc20766faca2987243c04367c8aa393f80294a5e013f8b2264466c20d80620a0d97da1636c20dde192d46aec660c1902a98517f3c05d8e0672434cee8986bfd111c5ff096953f2f4713b30118b89ad3322aff05875725fd298ad77dfb17f90b6f424d5ccac2bfa6ff07ba5fad2151d5572166b383cf55e65edb0266022537d8c919d311fcb1daf5a0e3e25167f573496f7172f4bc17af5084e3910c632ff856458797d0f843968b8a2c296252bf391adbe4f8bd00f9b69abbdc439ef99c4171bb1337bf0873'

# ============== Protobuf Helpers ==============
def EnV_VaRiAnT(n):
    d = []
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        d.append(b)
        if not n: break
    return bytes(d)

def Read_VaRiAnT(data, pos):
    result = 0; shift = 0
    while pos < len(data):
        b = data[pos]; pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80): break
        shift += 7
    return result, pos

def Parse_ProToBuF(data):
    fields = {}; pos = 0; n = len(data)
    while pos < n:
        try: key, pos = Read_VaRiAnT(data, pos)
        except: break
        fn = key >> 3; wt = key & 0x07
        try:
            if wt == 0: val, pos = Read_VaRiAnT(data, pos)
            elif wt == 2:
                ln, pos = Read_VaRiAnT(data, pos)
                val = data[pos:pos + ln]; pos += ln
            elif wt == 5: val = data[pos:pos + 4]; pos += 4
            elif wt == 1: val = data[pos:pos + 8]; pos += 8
            else: break
        except: break
        fields.setdefault(fn, []).append(val)
    return fields

def CrEaTe_VarianT(field_number, value):
    return EnV_VaRiAnT((field_number << 3) | 0) + EnV_VaRiAnT(value)

def CrEaTe_LenGTh(field_number, value):
    encoded = value.encode() if isinstance(value, str) else value
    return EnV_VaRiAnT((field_number << 3) | 2) + EnV_VaRiAnT(len(encoded)) + encoded

def CrEaTe_ProTo(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, dict):
            packet.extend(CrEaTe_LenGTh(field, CrEaTe_ProTo(value)))
        elif isinstance(value, int):
            packet.extend(CrEaTe_VarianT(field, value))
        elif isinstance(value, (str, bytes)):
            packet.extend(CrEaTe_LenGTh(field, value))
    return packet

def _pb_varint(n): return EnV_VaRiAnT(n)
def _pb_tag(f, wt): return _pb_varint((f << 3) | wt)
def _pb_str_field(f, v):
    d = v.encode("utf-8") if isinstance(v, str) else bytes(v)
    return _pb_tag(f, 2) + _pb_varint(len(d)) + d
def _pb_int_field(f, v): return _pb_tag(f, 0) + _pb_varint(int(v))

# ============== Crypto ==============
def aes_encrypt(payload, key, iv):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(payload, 16))

def EnC_PacKeT(HeX, K, V):
    return AES.new(K, AES.MODE_CBC, V).encrypt(pad(bytes.fromhex(HeX), 16)).hex()

def DecodE_HeX(H):
    F = str(hex(H))[2:]
    return "0" + F if len(F) == 1 else F

def GeneRaTePk(Pk, N, K, V):
    PkEnc = EnC_PacKeT(Pk, K, V)
    _ = DecodE_HeX(int(len(PkEnc) // 2))
    if   len(_) == 2: HeadEr = N + "000000"
    elif len(_) == 3: HeadEr = N + "00000"
    elif len(_) == 4: HeadEr = N + "0000"
    elif len(_) == 5: HeadEr = N + "000"
    else:             HeadEr = N + "00000"
    return bytes.fromhex(HeadEr + _ + PkEnc)

def Ua():
    return random.choice(['4.0.18P6','4.0.19P7','4.0.20P1','4.1.0P3','4.1.5P2','4.2.1P8','4.2.3P1','5.0.1B2','5.0.2P4','5.1.0P1','5.2.0B1','5.2.5P3','5.3.0B1','5.3.2P2','5.4.0P1','5.4.3B2','5.5.0P1','5.5.2P3'])

# ============== Login Builders ==============
def build_majorlogin_payload(open_id, access_token, platform, client_version, gld=False):
    device_id = f"Google|{uuid.uuid4()}"
    client_ip = f"{random.randint(103,223)}.{random.randint(10,250)}.{random.randint(10,250)}.{random.randint(10,250)}"
    f = {
        3: time.strftime('%Y-%m-%d %H:%M:%S'),
        4: 'free fire', 5: int(platform), 7: client_version,
        8: 'Android OS 9 / API-28 (PQ3A.190605.09022056/3793265)',
        9: 'Handheld', 10: 'Verizon', 11: 'WIFI',
        12: 1280, 13: 720, 14: '240',
        15: 'x86-64 SSE3 SSE4.1 SSE4.2 AVX | 2865 | 4',
        16: 7971, 17: 'Adreno (TM) 750', 18: 'OpenGL ES 3.1 v1',
        19: device_id, 20: client_ip, 21: 'en', 22: open_id,
        23: '4', 24: 'Handheld', 25: 'Xiaomi 2210132C', 26: 'ME',
        29: access_token, 30: 1,
        41: 'Verizon', 42: 'WIFI',
        57: FIELD_57,
        60: 52692, 61: 47181, 62: 2519, 63: 726, 64: 24041, 65: 28234,
        66: 49505, 67: 52692, 73: 2,
        74: FIELD_74, 76: 1, 77: FIELD_77,
        78: 3, 79: 2, 81: '64', 83: VERSION_CODE,
        85: 3, 86: 'OpenGLES2', 87: 4095, 88: 4,
        92: 9889, 93: 'android', 94: FIELD_94, 95: 51111207,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1, 99: '0' if gld else '4', 100: '4',
        102: bytes.fromhex(FIELD_102_HEX),
        104: 16793, 105: 1,
        106: FIELD_106, 107: FIELD_107,
        108: bytes.fromhex(FIELD_108_HEX),
    }
    if gld:
        f[90] = 'Cairo'; f[91] = 'C'; f[103] = 1
    p = bytearray()
    for field, value in f.items():
        p += _pb_int_field(field, value) if isinstance(value, int) else _pb_str_field(field, value)
    return aes_encrypt(bytes(p), AES_KEY, AES_IV)

def PyL(access_token, open_id):
    return build_majorlogin_payload(open_id, access_token, 1, CLIENT_VERSION, gld=False)

def PyL_GLD(access_token, open_id):
    return build_majorlogin_payload(open_id, access_token, 1, CLIENT_VERSION, gld=True)

# ============== Auth APIs ==============
def GeT_AccEss(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": Ua(),
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close",
    }
    data = {
        "uid": uid, "password": password,
        "response_type": "token", "client_type": "2",
        "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
        "client_id": "100067",
    }
    try:
        R = requests.post(url, headers=headers, data=data, verify=False, timeout=15)
        if R.status_code not in (200, 201): return None
        J = R.json()
        if "data" in J and isinstance(J["data"], dict):
            d = J["data"]
            return {"access_token": d.get("access_token"), "open_id": d.get("open_id")}
        if "error" in J: return None
        return {"access_token": J.get("access_token"), "open_id": J.get("open_id")}
    except Exception as e:
        print(f"[auth] err: {e}", flush=True); return None

def InspectToken(access_token):
    url = f"https://100067.connect.garena.com/oauth/token/inspect?token={access_token}"
    headers = {"Connection": "close", "Host": "100067.connect.garena.com",
               "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)"}
    try:
        R = requests.get(url, headers=headers, verify=False, timeout=15)
        if R.status_code != 200: return None
        J = R.json()
        if 'error' in J: return None
        return int(J.get('platform', 2))
    except: return None

def _headers(auth_token=None):
    h = {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*", "Accept-Encoding": "deflate, gzip",
        "X-GA-SV": str(int(time.time())), "X-GA": "v1 1",
        "ReleaseVersion": OB_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
    }
    h["Authorization"] = f"Bearer {auth_token}" if auth_token else "Bearer "
    return h

def MajorLogin(Payload):
    h = _headers(); h["Host"] = "loginbp.ppmainecoonghj.com"
    try:
        R = requests.post("https://loginbp.ppmainecoonghj.com/MajorLogin",
                          headers=h, data=Payload, verify=False, timeout=15)
        return R.content if R.status_code in (200, 201) and R.content else None
    except Exception as e:
        print(f"[MajorLogin] err: {e}", flush=True); return None

def GeTLoginDaTa(client_url, payload, jwt):
    h = _headers(jwt); h["Host"] = "clientbp.ppmainecoonghj.com"
    try:
        R = requests.post(f"{client_url}/GetLoginData",
                          headers=h, data=payload, verify=False, timeout=15)
        return R.content if R.status_code == 200 and R.content else None
    except Exception as e:
        print(f"[GetLoginData] err: {e}", flush=True); return None

def _gv(fields, n):
    v = fields.get(n)
    if v is None: return None
    return v[0] if isinstance(v, list) else v

def ExtractMajorLogin(ml_resp):
    for offset in range(min(150, len(ml_resp))):
        try:
            f = Parse_ProToBuF(ml_resp[offset:])
            uid_v = _gv(f, 1); tok_v = _gv(f, 8)
            key_v = _gv(f, 22); iv_v = _gv(f, 23)
            if (isinstance(uid_v, int) and uid_v > 0
                    and isinstance(tok_v, bytes) and len(tok_v) > 50
                    and isinstance(key_v, bytes) and len(key_v) == 16
                    and isinstance(iv_v, bytes) and len(iv_v) == 16):
                url_v = _gv(f, 10)
                url = url_v.decode() if isinstance(url_v, bytes) else (url_v or "https://clientbp.ppmainecoonghj.com")
                ts_v = _gv(f, 21)
                ts = ts_v if isinstance(ts_v, int) else int(time.time())
                return {"jwt": tok_v.decode(), "url": url, "ts": ts,
                        "key": key_v, "iv": iv_v, "account_id": uid_v}
        except: continue
    return None

# ============== Auth Token ==============
def BuildAuthToken(uid, jwt_str, ts, key, iv, mode="online"):
    ah = f"{int(uid):016x}"
    th = f"{int(ts):08x}"
    enc = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(jwt_str.encode(), 16)).hex()
    ep_len = f"{len(enc)//2:08x}"
    prefix = f"{random.randint(101, 149):02x}15"
    if mode == "chat":
        return f"{prefix}{ah}{th}{ep_len}{enc}"
    ts2 = int(time.time())
    return f"{prefix}{ah}{th}00000000{ts2:08x}{ep_len}{enc}"

# ============== Squad Packets ==============
def OpenSq(K, V):
    fields = {1: 1, 2: {2: '011d', 3: 1, 4: 3, 5: 'ar',
        8: {1: 'IDC4', 2: 145, 3: "ME"}, 9: 1,
        10: '01030407090a0b12191a201d2729', 11: 1, 13: 1,
        14: {1: {6: 56}, 2: 731,
            3: '745d59541601024c01015f02020d0905030304570608570d57060d53540402025f5707545301060613050645775945454c18021c051e1a0306491a4760785c53477d735a53486073421b5d5841075642426f5c63610914084e1f005e721f6001467e0c51634263771f5f554642434556660104040f13050445636e74634379505365047256665e405459657766510f615a5250420d11084858416a0d7a470c720065655c5f5a0370584559584a457f43675f460c16024e477a4258430c6050417a45545c47786456597a7a7163545907714109160849667377607d0b4a07657c5c45045f5d784f5b5665096464065875620411050d4d7f7444766661406a6205545d5b5f74507e0b0b535c67580877607d0a1a0148761e795678487f7871465874697177534971666d5a7574677075550d17034503781a675e60787f4d406d7a625d57797d441b47057b026d1a685a0d1102044b0d60040d706067756547767d66777b7f46007346667e43065e5c780813074c5606764057727546596364037054674d590161467f73416209077108',
            4: 'w]ZP', 6: 11, 7: '140b7d71715b751011',
            8: '1.126.8', 9: 3, 10: 2,
            11: '0362625351363559382b505637416456324b796f566c6364724541566d46795954394b384445494d7a4b646d4b4231562f2b5a727775754a307847426c36712b38683863796b56447967524f4e3676493259347a646974684371364b73464d33724e534a4c4274594f3256565a5465786235484c324c39544a7652514c55374a525663696154544d46776e594e4b4c35353150336c5831475150635668615a77396251674b4d30395a4b6a2f4d675a38656d66757a6e4b356f5a6734367841626a7761363273366235636469637867386a6d4e4944594c383638686e756c3044316a4e445636444a4a69614758456154782b5450696c6f69476f58333638497234563266697a63783934436f5562735039765855683438356a626233356a717a5577504365554c55776374534574456d68426c3957453943524873422b76504a39704863323479517a70446c74644779536f6a6a4f573166433343413733374e617255546d734a70355431686b35635853307134557a6f7a6b75684b6d42423067354f4563634b627a68506c585943712f666a59767531624174504d766437486f4e6e39696e53767679796c6156386e315837636b7978384575626b5868414734565069425961556a75667a2b75675a474164356872324c3156615434613143485745702f6b446142364849434b756f705770706c703151373265463252744f62544957487775305a6753474659514266396f6e48744e7a5035336e72457072366f6c5349455354393839414f494858313471384d4a5763546d514267486d6c3456454c617354426d6f2b36764149525752783664617256692f345147566f4c785944593359477a366e513d3d'},
        19: 329, 21: '374f5219', 24: {1: 21}}}
    return GeneRaTePk(CrEaTe_ProTo(fields).hex(), '0515', K, V)

def ChSq(Nu, Uid, K, V):
    fields = {1: 17, 2: {1: int(Uid), 2: 1, 3: int(Nu - 1), 4: 1, 5: '011d', 8: 1}}
    return GeneRaTePk(CrEaTe_ProTo(fields).hex(), '0515', K, V)

def SendSq(bot_uid, uid, K, V):
    Vals = [1048576, 32768, 2048, 64, 11233, 262144]
    r = random.choice(Vals)
    fields = {1: 33, 2: {
        1: int(uid), 2: "ME", 3: 1, 4: 1, 6: "yyt", 7: 330, 8: 1000, 9: 100, 10: "DZ",
        12: 1, 13: int(uid), 16: 1,
        17: {2: 159, 4: "y[WW", 6: 11, 8: CLIENT_VERSION, 9: 3, 10: 1},
        18: 306, 19: 18, 24: 902027027,
        26: {}, 27: {1: 11, 2: int(bot_uid), 3: 1000}, 28: {},
        31: {1: 1, 2: r}, 32: r,
        34: {1: int(bot_uid), 2: 8, 3: "\u0010\u0015\b\n\u000b\u0013\f\u000f\u0011\u0004\u0007\u0002\u0003\r\u000e\u0012\u0001\u0005\u0006"}
    }}
    return GeneRaTePk(str(CrEaTe_ProTo(fields).hex()), '0515', K, V)

# ============== Socket ==============
def _TuneSock(s):
    s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 30)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except: pass

# ============== Session Thread ==============
class SessionThread(threading.Thread):
    def __init__(self, host, port, uid, jwt, ts, key, iv, mode, tag):
        super().__init__(daemon=True)
        self.host = host; self.port = port
        self.uid = uid; self.jwt = jwt; self.ts = ts
        self.key = key; self.iv = iv; self.mode = mode; self.tag = tag
        self.cmd_queue = queue.Queue()
        self.sock = None
        self.ready = False

    def run(self):
        while True:
            try:
                self._connect()
                self.ready = True
                print(f"[{self.tag}] connected {self.host}:{self.port}", flush=True)
                while self.ready:
                    try:
                        cmd = self.cmd_queue.get(timeout=1)
                        self._handle(cmd)
                    except queue.Empty:
                        try:
                            if self.sock:
                                self.sock.sendall(bytes.fromhex("0215"))
                        except:
                            self.ready = False
            except Exception as e:
                print(f"[{self.tag}] err: {e}", flush=True)
            finally:
                self._close()
                time.sleep(3)

    def _connect(self):
        s = socket.create_connection((self.host, int(self.port)), timeout=15)
        s.settimeout(20)
        _TuneSock(s)
        auth_hex = BuildAuthToken(self.uid, self.jwt, self.ts, self.key, self.iv, mode=self.mode)
        s.sendall(bytes.fromhex(auth_hex))
        self.sock = s
        time.sleep(0.5)

    def _handle(self, cmd):
        if cmd.get("type") != "invite": return
        target = cmd["target"]
        count = cmd.get("count", 50)
        squad_size = cmd.get("squad_size", 5)
        rq = cmd.get("result")

        sent = 0; accepted = 0
        try:
            self.sock.sendall(OpenSq(self.key, self.iv))
            time.sleep(0.3)
            self.sock.sendall(ChSq(squad_size, self.uid, self.key, self.iv))
            time.sleep(0.5)
            pkt = SendSq(self.uid, target, self.key, self.iv)
            self.sock.settimeout(1.0)
            for _ in range(count):
                try:
                    self.sock.sendall(pkt); sent += 1
                except: break
                try:
                    resp = self.sock.recv(9999)
                    if len(resp) >= 20: accepted += 1
                except socket.timeout: pass
                except: break
                time.sleep(0.3)
            if rq: rq.put({"ok": True, "sent": sent, "accepted": accepted})
        except Exception as e:
            self.ready = False
            if rq: rq.put({"ok": False, "error": str(e), "sent": sent, "accepted": accepted})

    def _close(self):
        self.ready = False
        if self.sock:
            try: self.sock.close()
            except: pass
        self.sock = None

# ============== Worker (per account) ==============
class BotWorker(threading.Thread):
    def __init__(self, uid, password, idx):
        super().__init__(daemon=True)
        self.uid = uid
        self.password = password
        self.idx = idx
        self.state = {"ready": False}
        self.sessions = []
        self.cmd_queue = queue.Queue()

    def run(self):
        while True:
            try:
                self._connect()
                self.state["ready"] = True
                while self.state["ready"]:
                    try:
                        cmd = self.cmd_queue.get(timeout=1)
                        self._handle(cmd)
                    except queue.Empty:
                        continue
            except Exception as e:
                print(f"[w{self.idx}] err: {e}", flush=True)
            finally:
                self._close()
                time.sleep(5)

    def _connect(self):
        td = GeT_AccEss(self.uid, self.password)
        if not td: raise RuntimeError("auth failed")
        access_token = td["access_token"]; open_id = td["open_id"]
        if not access_token or not open_id: raise RuntimeError("token missing")

        platform_id = 1
        login_payload = PyL(access_token, open_id)
        ml = MajorLogin(login_payload)
        if not ml:
            p = InspectToken(access_token)
            if p:
                platform_id = p
                login_payload = build_majorlogin_payload(open_id, access_token, platform_id, CLIENT_VERSION)
                ml = MajorLogin(login_payload)
            if not ml: raise RuntimeError("majorlogin failed")

        ad = ExtractMajorLogin(ml)
        if not ad: raise RuntimeError("parse ML failed")

        jwt = ad["jwt"]; ts = ad["ts"]; key = ad["key"]; iv = ad["iv"]
        url = ad["url"]
        if not url.startswith(("http://", "https://")): url = "https://" + url
        account_id = ad["account_id"]

        gld_payload = PyL_GLD(access_token, open_id)
        ld = GeTLoginDaTa(url, gld_payload, jwt)
        if not ld: raise RuntimeError("getlogindata failed")

        gl = Parse_ProToBuF(ld)
        def gv(n):
            v = gl.get(n)
            if v is None: return None
            return v[0] if isinstance(v, list) else v
        def gs(n):
            v = gv(n)
            return v.decode() if isinstance(v, bytes) else v

        func_addr = gs(14); info_addr = gs(32)
        if not func_addr or not info_addr: raise RuntimeError("no ip:port")
        ip, port = func_addr.split(":")
        ip2, port2 = info_addr.split(":")
        player_name = gs(4) or ""
        region = gs(3) or "ME"

        self.sessions = [
            SessionThread(ip, port, account_id, jwt, ts, key, iv, "online", "ChaT"),
            SessionThread(ip2, port2, account_id, jwt, ts, key, iv, "chat", "OnLinE"),
        ]
        for s in self.sessions: s.start()

        for _ in range(250):
            if any(s.ready for s in self.sessions): break
            time.sleep(0.1)

        self.state = {
            "ready": True, "account_uid": account_id,
            "name": player_name, "region": region,
        }
        print(f"[w{self.idx}] ready: {player_name} | {account_id} | {region}", flush=True)

    def _handle(self, cmd):
        if cmd.get("type") != "invite": return
        target = cmd["target"]
        count = cmd.get("count", 50)
        squad_size = cmd.get("squad_size", 5)
        rq = cmd.get("result")

        ready_sessions = [s for s in self.sessions if s.ready]
        if not ready_sessions:
            if rq: rq.put({"ok": False, "error": "no ready sessions"})
            return

        session_results = [queue.Queue() for _ in ready_sessions]
        for s, srq in zip(ready_sessions, session_results):
            s.cmd_queue.put({
                "type": "invite", "target": target,
                "count": count, "squad_size": squad_size, "result": srq
            })

        total_sent = 0; total_accepted = 0
        timeout = count * 2 + 60
        for srq in session_results:
            try:
                r = srq.get(timeout=timeout)
                total_sent += r.get("sent", 0)
                total_accepted += r.get("accepted", 0)
            except queue.Empty: pass

        if rq:
            rq.put({
                "ok": True, "sent": total_sent, "accepted": total_accepted,
                "sessions": len(ready_sessions), "squad_size": squad_size
            })

    def _close(self):
        self.state["ready"] = False
        for s in self.sessions:
            try: s.ready = False; s._close()
            except: pass
        self.sessions = []

# ============== Accounts Loader ==============
def load_accounts():
    candidates = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "account.txt"),
        os.path.join(os.getcwd(), "account.txt"),
        "/app/account.txt",
    ]
    path = next((p for p in candidates if os.path.exists(p)), None)
    if not path:
        print("[accounts] account.txt not found in:", candidates, flush=True)
        return []
    accounts = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line: continue
                uid, pw = line.split(":", 1)
                uid, pw = uid.strip(), pw.strip()
                if uid and pw: accounts.append((uid, pw))
        print(f"[accounts] loaded {len(accounts)} from {path}", flush=True)
    except OSError as e:
        print(f"[accounts] read err: {e}", flush=True)
    return accounts

# ============== Flask + Workers ==============
app = Flask(__name__)
workers = []
_jobs = {}
_jobs_lock = threading.Lock()
_workers_started = threading.Event()
_start_lock = threading.Lock()

def _start_workers_bg():
    with _start_lock:
        if _workers_started.is_set():
            return
        _workers_started.set()
    def _run():
        accounts = load_accounts()
        if not accounts:
            print("[main] No accounts in account.txt", flush=True)
            return
        for i, (uid, pw) in enumerate(accounts):
            w = BotWorker(uid, pw, i)
            w.start()
            workers.append(w)
        print(f"[main] started {len(accounts)} worker(s)", flush=True)
    threading.Thread(target=_run, daemon=True, name="workers-init").start()

def _run_invite_job(job_id, target, count, squad_size):
    try:
        deadline = time.time() + 90
        ready = []
        while time.time() < deadline:
            ready = [w for w in workers if w.state.get("ready")]
            if ready: break
            time.sleep(1)
        if not ready:
            with _jobs_lock:
                _jobs[job_id].update({"status": "error", "error": "لا توجد حسابات جاهزة — تحقق من account.txt أو اللوق"})
            return
        with _jobs_lock:
            _jobs[job_id]["status"] = "running"
            _jobs[job_id]["workers"] = len(ready)
        results = {}
        threads = []
        timeout = count * 2 + 120
        for w in ready:
            rq = queue.Queue()
            w.cmd_queue.put({
                "type": "invite", "target": target,
                "count": count, "squad_size": squad_size, "result": rq
            })
            def collector(w=w, rq=rq):
                try: results[str(w.idx)] = rq.get(timeout=timeout)
                except queue.Empty: results[str(w.idx)] = {"ok": False, "error": "timeout"}
            t = threading.Thread(target=collector, daemon=True); t.start(); threads.append(t)
        for t in threads: t.join()
        total_sent = sum(r.get("sent", 0) for r in results.values())
        total_acc = sum(r.get("accepted", 0) for r in results.values())
        with _jobs_lock:
            _jobs[job_id].update({
                "status": "done",
                "sent": total_sent, "accepted": total_acc,
                "results": results
            })
    except Exception as e:
        with _jobs_lock:
            _jobs[job_id].update({"status": "error", "error": str(e)})

# ============== HTML Website ==============
HTML_PAGE = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>FF Squad Invite</title>
<style>
  * { box-sizing: border-box; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
  body { margin:0; min-height:100vh; background:#0b1020; color:#e8eefc; display:flex; align-items:center; justify-content:center; padding:18px; }
  .card { width:100%; max-width:460px; background:#141b33; border:1px solid #24325c; border-radius:20px; padding:22px; box-shadow:0 20px 60px rgba(0,0,0,.45); }
  h1 { margin:0 0 6px; font-size:22px; text-align:center; }
  p.sub { margin:0 0 18px; text-align:center; color:#9fb0d9; font-size:13px; }
  label { display:block; margin:12px 0 6px; font-size:13px; color:#b8c6ea; }
  input { width:100%; padding:13px 14px; border-radius:12px; border:1px solid #2d3c6b; background:#0f1630; color:#fff; font-size:16px; outline:none; }
  input:focus { border-color:#5b8cff; }
  .row { display:flex; gap:10px; }
  .row > div { flex:1; }
  button { width:100%; margin-top:18px; padding:14px; border:none; border-radius:12px; background:linear-gradient(135deg,#3b82f6,#8b5cf6); color:#fff; font-size:16px; font-weight:700; cursor:pointer; }
  button:disabled { opacity:.55; cursor:not-allowed; }
  .status { margin-top:16px; padding:12px; border-radius:12px; background:#0f1630; border:1px solid #24325c; font-size:13px; line-height:1.7; white-space:pre-wrap; }
  .badge { display:inline-block; padding:3px 10px; border-radius:99px; font-size:12px; font-weight:700; }
  .ok { background:#0f3d2e; color:#4ade80; }
  .warn { background:#3d2f0f; color:#fbbf24; }
  .err { background:#3d1515; color:#f87171; }
</style>
</head>
<body>
<div class="card">
  <h1>🔥 دعوات سكواد OB56</h1>
  <p class="sub">أدخل UID الهدف واضغط إرسال — تتم الدعوات على 5 لاعبين</p>

  <div id="botStatus" class="status">جاري فحص حالة الحسابات...</div>

  <form id="form">
    <label>UID الهدف</label>
    <input id="uid" type="text" inputmode="numeric" placeholder="مثال: 11877711994" required>

    <div class="row">
      <div>
        <label>عدد الدعوات (لكل جلسة)</label>
        <input id="count" type="number" value="15" min="1" max="100">
      </div>
      <div>
        <label>حجم السكواد</label>
        <select id="squad" style="width:100%;padding:13px;border-radius:12px;border:1px solid #2d3c6b;background:#0f1630;color:#fff;font-size:16px;">
          <option value="5" selected>5 لاعبين</option>
          <option value="4">4 لاعبين</option>
          <option value="3">3 لاعبين</option>
          <option value="2">2 لاعبين</option>
        </select>
      </div>
    </div>

    <button id="sendBtn" type="submit">🚀 إرسال الدعوات</button>
  </form>

  <div id="result" class="status" style="display:none;"></div>
</div>

<script>
const uidEl = document.getElementById('uid');
const countEl = document.getElementById('count');
const squadEl = document.getElementById('squad');
const btn = document.getElementById('sendBtn');
const botStatusEl = document.getElementById('botStatus');
const resultEl = document.getElementById('result');

async function refreshStatus() {
  try {
    const r = await fetch('/status', {cache:'no-store'});
    const j = await r.json();
    const ready = j.workers ? j.workers.filter(w => w.ready).length : 0;
    const total = j.total || 0;
    if (ready > 0) {
      botStatusEl.innerHTML = `الحسابات الجاهزة: <span class="badge ok">${ready}/${total}</span>`;
      btn.disabled = false;
    } else if (total === 0) {
      botStatusEl.innerHTML = `الحالة: <span class="badge err">لا توجد حسابات في account.txt</span>`;
      btn.disabled = true;
    } else {
      botStatusEl.innerHTML = `جاري تسجيل دخول الحسابات... <span class="badge warn">${ready}/${total}</span>`;
      btn.disabled = true;
      setTimeout(refreshStatus, 2500);
    }
  } catch(e) {
    botStatusEl.innerHTML = `تعذر الاتصال بالخادم، إعادة المحاولة...`;
    setTimeout(refreshStatus, 3000);
  }
}

document.getElementById('form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const uid = uidEl.value.trim();
  const count = parseInt(countEl.value || '15');
  const squad = parseInt(squadEl.value || '5');
  if (!/^\d+$/.test(uid)) { alert('UID غير صحيح'); return; }
  btn.disabled = true;
  btn.textContent = '⏳ جاري الإرسال...';
  resultEl.style.display = 'block';
  resultEl.textContent = 'يتم الآن تجهيز السكواد وإرسال الدعوات...';

  try {
    const resp = await fetch(`/send?uid=${encodeURIComponent(uid)}&count=${count}&squad_size=${squad}`, {method:'POST'});
    const data = await resp.json();
    if (!data.ok) {
      resultEl.innerHTML = `<span class="badge err">خطأ</span>\n${data.error || 'فشل'}`;
      btn.disabled = false; btn.textContent = '🚀 إرسال الدعوات';
      return;
    }
    const jobId = data.job_id;
    const poll = async () => {
      try {
        const jr = await fetch('/job/' + jobId, {cache:'no-store'});
        const jd = await jr.json();
        if (jd.status === 'done') {
          resultEl.innerHTML = `<span class="badge ok">تم</span>\nتم الإرسال: ${jd.sent || 0}\nتم القبول: ${jd.accepted || 0}`;
          btn.disabled = false; btn.textContent = '🚀 إرسال الدعوات';
        } else if (jd.status === 'error') {
          resultEl.innerHTML = `<span class="badge err">فشل</span>\n${jd.error || ''}`;
          btn.disabled = false; btn.textContent = '🚀 إرسال الدعوات';
        } else {
          resultEl.textContent = `جاري الإرسال... (الحالة: ${jd.status})`;
          setTimeout(poll, 1500);
        }
      } catch(e) {
        setTimeout(poll, 2000);
      }
    };
    poll();
  } catch(e) {
    resultEl.innerHTML = `<span class="badge err">فشل الاتصال</span>\n${e}`;
    btn.disabled = false; btn.textContent = '🚀 إرسال الدعوات';
  }
});

refreshStatus();
</script>
</body>
</html>"""

@app.route("/")
def home():
    return Response(HTML_PAGE, mimetype="text/html")

@app.route("/health")
def health():
    ready = sum(1 for w in workers if w.state.get("ready"))
    return jsonify(ok=True, workers=len(workers), ready=ready), 200

@app.route("/status")
def status():
    return jsonify(
        ok=True, total=len(workers),
        workers=[{
            "index": w.idx,
            "uid": w.state.get("account_uid"),
            "name": w.state.get("name"),
            "region": w.state.get("region"),
            "ready": w.state.get("ready", False),
        } for w in workers]
    )

@app.route("/send", methods=["POST", "GET"])
def send():
    uid = request.args.get("uid")
    if not uid and request.is_json:
        body = request.get_json(silent=True) or {}
        uid = body.get("uid")
    if not uid or not str(uid).isdigit():
        return jsonify(ok=False, error="uid required"), 400
    uid = str(uid).strip()
    try: count = int(request.args.get("count", 15))
    except: return jsonify(ok=False, error="invalid count"), 400
    count = max(1, min(100, count))
    try: squad = int(request.args.get("squad_size", 5))
    except: return jsonify(ok=False, error="invalid squad_size"), 400
    squad = max(1, min(5, squad))

    job_id = uuid.uuid4().hex[:12]
    with _jobs_lock:
        _jobs[job_id] = {"status": "queued", "uid": uid, "count": count, "squad_size": squad}
    threading.Thread(target=_run_invite_job, args=(job_id, uid, count, squad), daemon=True).start()
    return jsonify(ok=True, job_id=job_id)

@app.route("/job/<job_id>")
def job(job_id):
    with _jobs_lock:
        j = _jobs.get(job_id)
    if not j:
        return jsonify(ok=False, error="job not found"), 404
    return jsonify(ok=True, **j)

@app.route("/q6", methods=["POST", "GET"])
def q6():
    return send()

_start_workers_bg()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    print(f"[API] http://0.0.0.0:{port}", flush=True)
    app.run(host="0.0.0.0", port=port, threaded=True, use_reloader=False)
