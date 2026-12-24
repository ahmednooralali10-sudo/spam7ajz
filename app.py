#!/usr/bin/env python3
"""
Free Fire OB56 Invite API
=========================
- Put accounts in account.txt (uid:password, one per line)
- Run:  python api.py
- Call: GET /Xxmahdi?7ajz=TARGET_UID
- Stop: Ctrl+C
"""

import os, sys, json, time, socket, random, urllib3, uuid, threading, queue
import requests
from Crypto.Util.Padding import pad
from Crypto.Cipher import AES
from flask import Flask, request, jsonify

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
def _pb_varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        out.append(b)
        if not n: break
    return bytes(out)

def _pb_tag(f, wt): return _pb_varint((f << 3) | wt)

def _pb_str_field(f, v):
    d = v.encode("utf-8") if isinstance(v, str) else bytes(v)
    return _pb_tag(f, 2) + _pb_varint(len(d)) + d

def _pb_int_field(f, v):
    return _pb_tag(f, 0) + _pb_varint(int(v))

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
        try:
            key, pos = Read_VaRiAnT(data, pos)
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
    return _pb_varint((field_number << 3) | 0) + _pb_varint(value)

def CrEaTe_LenGTh(field_number, value):
    encoded = value.encode() if isinstance(value, str) else value
    return _pb_varint((field_number << 3) | 2) + _pb_varint(len(encoded)) + encoded

def CrEaTe_ProTo(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, dict):
            packet.extend(CrEaTe_LenGTh(field, CrEaTe_ProTo(value)))
        elif isinstance(value, int):
            packet.extend(CrEaTe_VarianT(field, value))
        elif isinstance(value, (str, bytes)):
            packet.extend(CrEaTe_LenGTh(field, value))
    return bytes(packet)

# ============== Crypto ==============
def aes_encrypt(payload, key, iv):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(payload, 16))

def EnC_PacKeT(HeX, K, V):
    return AES.new(K, AES.MODE_CBC, V).encrypt(pad(bytes.fromhex(HeX), 16)).hex()

def DecodE_HeX(H):
    F = hex(H)[2:]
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

def build_getlogindata_payload(open_id, access_token, platform, client_version):
    return build_majorlogin_payload(open_id, access_token, platform, client_version, gld=True)

# ============== Auth APIs ==============
def GeNeRaTeAccEss(uid, password):
    url = "https://100067.connect.garena.com/oauth/guest/token/grant"
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": "GarenaMSDK/4.0.19P4(G011A ;Android 9;en;US;)",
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
        if R.status_code != 200: return None, None
        J = R.json()
        return J.get("open_id"), J.get("access_token")
    except Exception as e:
        print(f"[auth] err: {e}"); return None, None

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

def base_headers(auth_token=None):
    h = {
        'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
        'Connection': 'close', 'Accept-Encoding': 'gzip',
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Unity-Version': '2018.4.12f1',
        'X-GA-SV': str(int(time.time())), 'X-GA': 'v1 1',
        'ReleaseVersion': OB_VERSION,
    }
    if auth_token: h['Authorization'] = f"Bearer {auth_token}"
    return h

def MajorLogin(payload):
    headers = base_headers(); headers['Host'] = 'loginbp.ppmainecoonghj.com'
    try:
        R = requests.post("https://loginbp.ppmainecoonghj.com/MajorLogin",
                          data=payload, headers=headers, verify=False, timeout=15)
        return R.content if R.status_code == 200 else None
    except Exception as e:
        print(f"[MajorLogin] err: {e}"); return None

def GetLoginData(base_url, payload, token):
    headers = base_headers(token); headers['Host'] = 'clientbp.ppmainecoonghj.com'
    try:
        R = requests.post(f"{base_url}/GetLoginData",
                          data=payload, headers=headers, verify=False, timeout=15)
        return R.content if R.status_code == 200 else None
    except Exception as e:
        print(f"[GetLoginData] err: {e}"); return None

def PingLogin():
    try:
        data = aes_encrypt(b"", AES_KEY, AES_IV)
        headers = base_headers()
        headers['Host'] = 'loginbp.ppmainecoonghj.com'
        headers['Authorization'] = 'Bearer'
        requests.post("https://loginbp.ppmainecoonghj.com/Ping",
                      data=data, headers=headers, verify=False, timeout=15)
    except: pass

def equie_emote(JWT, url):
    h = {
        "Accept-Encoding": "gzip", "Authorization": f"Bearer {JWT}",
        "Connection": "Keep-Alive",
        "Content-Type": "application/x-www-form-urlencoded",
        "Expect": "100-continue",
        "ReleaseVersion": OB_VERSION, "X-GA-SV": str(int(time.time())),
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; G011A Build/PI)",
        "X-GA": "v1 1", "X-Unity-Version": "2018.4.11f1",
    }
    data = bytes.fromhex("CA F6 83 22 2A 25 C7 BE FE B5 1F 59 54 4D B3 13")
    try:
        requests.post(f"{url}/ChooseEmote", headers=h, data=data, verify=False, timeout=15)
    except: pass

# ============== Response Parsers ==============
def _gv(fields, n):
    v = fields.get(n)
    if v is None: return None
    return v[0] if isinstance(v, list) else v

def ParseMajorLogin(resp):
    for offset in range(min(150, len(resp))):
        try:
            f = Parse_ProToBuF(resp[offset:])
            uid_v = _gv(f, 1); tok_v = _gv(f, 8)
            key_v = _gv(f, 22); iv_v = _gv(f, 23)
            if (isinstance(uid_v, int) and uid_v > 0
                    and isinstance(tok_v, bytes) and len(tok_v) > 50
                    and isinstance(key_v, bytes) and len(key_v) == 16
                    and isinstance(iv_v, bytes) and len(iv_v) == 16):
                return f
        except: continue
    return None

def ParseGetLoginData(resp):
    for offset in range(min(150, len(resp))):
        try:
            f = Parse_ProToBuF(resp[offset:])
            op_v = _gv(f, 14)
            if isinstance(op_v, bytes) and b':' in op_v: return f
        except: continue
    return None

# ============== Auth Token + Packets ==============
def xAuThSTarTuP(TarGeT, token, timestamp, key, iv, chat=False):
    account_hex = f"{int(TarGeT):016x}"
    timestamp_hex = f"{int(timestamp):08x}"
    encrypted_packet = EnC_PacKeT(token.encode().hex(), key, iv)
    ep_len = f"{len(encrypted_packet) // 2:08x}"
    prefix = f"{random.randint(101, 149):02x}15"
    if chat:
        return f"{prefix}{account_hex}{timestamp_hex}{ep_len}{encrypted_packet}"
    ts2 = int(time.time())
    return f"{prefix}{account_hex}{timestamp_hex}00000000{ts2:08x}{ep_len}{encrypted_packet}"

def _hdr(region):
    r = (region or "ME").upper()
    if r == "IND": return "0514"
    if r == "BD":  return "0519"
    return "0515"

def ExiT(idT, key, iv):
    return GeneRaTePk(CrEaTe_ProTo({1: 7, 2: {1: idT}}).hex(), "0515", key, iv)

def CreateNewSquad(key, iv, region):
    fields = {
        1: 1,
        2: {
            2: '011d', 3: 1, 4: 3, 5: 'ar',
            8: {1: 'xAyOuB', 2: 145, 3: 'ME'},
            9: 1, 10: '01030407090a0b12191a201d2729', 11: 1, 13: 1,
            14: {
                1: {6: 56}, 2: 731,
                3: '745d59541601024c01015f02020d0905030304570608570d57060d53540402025f5707545301060613050645775945454c18021c051e1a0306491a4760785c53477d735a53486073421b5d5841075642426f5c63610914084e1f005e721f6001467e0c51634263771f5f554642434556660104040f13050445636e74634379505365047256665e405459657766510f615a5250420d11084858416a0d7a470c720065655c5f5a0370584559584a457f43675f460c16024e477a4258430c6050417a45545c47786456597a7a7163545907714109160849667377607d0b4a07657c5c45045f5d784f5b5665096464065875620411050d4d7f7444766661406a6205545d5b5f74507e0b0b535c67580877607d0a1a0148761e795678487f7871465874697177534971666d5a7574677075550d17034503781a675e60787f4d406d7a625d57797d441b47057b026d1a685a0d1102044b0d60040d706067756547767d66777b7f46007346667e43065e5c780813074c5606764057727546596364037054674d590161467f73416209077108',
                4: 'w]ZP', 6: 11, 7: '140b7d71715b751011',
                8: CLIENT_VERSION, 9: 3, 10: 2,
                11: '0362625351363559382b505637416456324b796f566c6364724541566d46795954394b384445494d7a4b646d4b4231562f2b5a727577754a307847426c36712b38683863796b56447967524f4e3676493259347a646974684371364b73464d33724e534a4c4274594f3256565a5465786235484c324c39544a7652514c55374a525663696154544d46776e594e4b4c35353150336c5831475150635668615a77396251674b4d30395a4b6a2f4d675a38656d66757a6e4b356f5a6734367841626a7761363273366235636469637867386a6d4e4944594c383638686e756c3044316a4e445636444a4a69614758456154782b5450696c6f69476f58333638497234563266697a63783934436f5562735039765855683438356a626233356a717a5577504365554c55776374534574456d68426c3957453943524873422b76504a39704863323479517a70446c74644779536f6a6a4f573166433343413733374e617255546d734a70355431686b35635853307134557a6f7a6b75684b6d42423067354f4563634b627a68506c585943712f666a59767531624174504d766437486f4e6e39696e53767679796c6156386e315837636b7978384575626b5868414734565069425961556a75667a2b75675a474164356872324c3156615434613143485745702f6b446142364849434b756f705770706c703151373265463252744f62544957487775305a6753474659514266396f6e48744e7a5035336e72457072366f6c5349455354393839414f494858313471384d4a5763546d514267486d6c3456454c617354426d6f2b36764149525752783664617256692f345147566f4c785944593359477a366e513d3d',
            },
            19: 329, 21: '374f5219', 24: {1: 21},
        },
    }
    return GeneRaTePk(CrEaTe_ProTo(fields).hex(), _hdr(region), key, iv)

def ChangeSquadTo5(uid, key, iv, region):
    fields = {1: 17, 2: {1: int(uid), 2: 1, 3: 4, 4: 1, 5: '011d', 8: 1}}
    return GeneRaTePk(CrEaTe_ProTo(fields).hex(), _hdr(region), key, iv)

def SendInvite(target_uid, key, iv, region):
    fields = {1: 2, 2: {1: int(target_uid), 2: 'ME', 4: 1}}
    return GeneRaTePk(CrEaTe_ProTo(fields).hex(), _hdr(region), key, iv)

# ============== Accounts Loader ==============
def load_accounts():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "account.txt")
    accounts = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line: continue
                uid, pw = line.split(":", 1)
                uid, pw = uid.strip(), pw.strip()
                if uid and pw:
                    accounts.append((uid, pw))
    except OSError:
        pass
    return accounts

# ============== Worker ==============
class BotWorker(threading.Thread):
    def __init__(self, uid, password, idx):
        super().__init__(daemon=True)
        self.uid = uid
        self.password = password
        self.idx = idx
        self.cmd_queue = queue.Queue()
        self.state = {}
        self.sock = None
        self.last_keepalive = 0

    def run(self):
        while True:
            try:
                self._connect()
                print(f"[w{self.idx}] ready: {self.state['account_name']} ({self.state['account_uid']}) region={self.state['region']}")
                while self.state.get("ready"):
                    if time.time() - self.last_keepalive > 8:
                        self._keepalive()
                    try:
                        cmd = self.cmd_queue.get(timeout=1)
                    except queue.Empty:
                        continue
                    self._handle(cmd)
            except Exception as e:
                print(f"[w{self.idx}] err: {e}")
                self._close()
                time.sleep(5)

    def _connect(self):
        open_id, access_token = GeNeRaTeAccEss(self.uid, self.password)
        if not open_id or not access_token:
            raise RuntimeError("access token failed")

        platform_id = 2
        payload = build_majorlogin_payload(open_id, access_token, platform_id, CLIENT_VERSION)
        ml_resp = MajorLogin(payload)
        if not ml_resp:
            p = InspectToken(access_token)
            if p:
                platform_id = p
                payload = build_majorlogin_payload(open_id, access_token, platform_id, CLIENT_VERSION)
                ml_resp = MajorLogin(payload)
            if not ml_resp:
                raise RuntimeError("MajorLogin failed")

        ml_fields = ParseMajorLogin(ml_resp)
        if not ml_fields:
            raise RuntimeError("parse MajorLogin failed")

        account_uid = _gv(ml_fields, 1)
        region_v = _gv(ml_fields, 2)
        region = region_v.decode() if isinstance(region_v, bytes) else (region_v or "ME")
        token_v = _gv(ml_fields, 8)
        jwt = token_v.decode() if isinstance(token_v, bytes) else token_v
        url_v = _gv(ml_fields, 10)
        url = url_v.decode() if isinstance(url_v, bytes) else (url_v or "https://clientbp.ppmainecoonghj.com")
        timestamp = _gv(ml_fields, 21) or int(time.time())
        key = _gv(ml_fields, 22)
        iv = _gv(ml_fields, 23)

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        PingLogin()
        gld_payload = build_getlogindata_payload(open_id, access_token, platform_id, CLIENT_VERSION)
        gld_resp = GetLoginData(url, gld_payload, jwt)
        if not gld_resp:
            raise RuntimeError("GetLoginData failed")
        gld_fields = ParseGetLoginData(gld_resp)
        if not gld_fields:
            raise RuntimeError("parse GetLoginData failed")

        online_port_v = _gv(gld_fields, 14)
        account_name_v = _gv(gld_fields, 4)
        account_name = account_name_v.decode() if isinstance(account_name_v, bytes) else ""
        online_str = online_port_v.decode() if isinstance(online_port_v, bytes) else str(online_port_v)
        if ':' not in online_str:
            raise RuntimeError(f"invalid online addr: {online_str}")
        ip_online, port_online = online_str.split(":")

        equie_emote(jwt, url)
        auth_token = xAuThSTarTuP(account_uid, jwt, timestamp, key, iv)

        s = socket.create_connection((ip_online, int(port_online)), timeout=15)
        s.settimeout(5.0)
        try: s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except: pass
        s.sendall(bytes.fromhex(auth_token))
        time.sleep(0.5)

        self.sock = s
        self.state = {
            "ready": True, "key": key, "iv": iv, "region": region,
            "account_uid": account_uid, "account_name": account_name,
            "jwt": jwt, "url": url,
        }
        self.last_keepalive = time.time()

    def _keepalive(self):
        try:
            if self.sock:
                self.sock.sendall(bytes.fromhex("0215"))
                self.last_keepalive = time.time()
        except Exception as e:
            print(f"[w{self.idx}] keepalive err: {e}")
            self.state["ready"] = False

    def _handle(self, cmd):
        kind = cmd.get("kind")
        rq = cmd.get("result")
        if kind == "invite":
            target = cmd["target"]; count = cmd.get("count", 1)
            try:
                self._send_invite(target, count)
                if rq: rq.put({"ok": True, "target": target, "count": count})
            except Exception as e:
                if rq: rq.put({"ok": False, "target": target, "error": str(e)})
                if isinstance(e, (ConnectionResetError, BrokenPipeError, OSError)):
                    self.state["ready"] = False

    def _send_invite(self, target_uid, count=1):
        k = self.state["key"]; iv = self.state["iv"]
        region = self.state["region"]; account_uid = self.state["account_uid"]
        for _ in range(count):
            self.sock.sendall(ExiT(target_uid, k, iv))
            time.sleep(0.2)
            self.sock.sendall(CreateNewSquad(k, iv, region))
            time.sleep(0.3)
            self.sock.sendall(ChangeSquadTo5(account_uid, k, iv, region))
            time.sleep(0.3)
            self.sock.sendall(SendInvite(target_uid, k, iv, region))
            time.sleep(3.5)
            self.sock.sendall(ExiT(None, k, iv))
            time.sleep(0.3)

    def _close(self):
        self.state["ready"] = False
        if self.sock:
            try: self.sock.close()
            except: pass
        self.sock = None

# ============== Flask App ==============
app = Flask(__name__)
workers = []

@app.route("/")
def home():
    return jsonify(
        name="FF OB56 Invite API",
        endpoint="/Xxmahdi?7ajz=UID",
        status="/status",
        workers=len(workers)
    )

@app.route("/Xxmahdi", methods=["GET"])
def x_handle():
    target_uid = (request.args.get("7ajz") or "").strip()
    if not target_uid.isdigit():
        return jsonify(ok=False, error="Missing or invalid ?7ajz=UID"), 400

    count = 1
    cp = request.args.get("count")
    if cp:
        try:
            count = int(cp)
            if count < 1 or count > 50:
                return jsonify(ok=False, error="count must be 1-50"), 400
        except:
            return jsonify(ok=False, error="count must be integer"), 400

    if not workers:
        return jsonify(ok=False, error="no workers loaded"), 503

    ap = request.args.get("accounts")
    if ap:
        try:
            indices = [int(x.strip()) for x in ap.split(",") if x.strip()]
            selected = [workers[i] for i in indices if 0 <= i < len(workers)]
        except:
            return jsonify(ok=False, error="invalid ?accounts=0,1,2"), 400
    else:
        selected = workers

    if not selected:
        return jsonify(ok=False, error="no accounts selected"), 400

    not_ready = [w.idx for w in selected if not w.state.get("ready")]
    if not_ready:
        return jsonify(ok=False, error="accounts not ready", not_ready=not_ready), 503

    results = {}
    threads = []
    timeout = count * 5 + 15

    for w in selected:
        rq = queue.Queue()
        w.cmd_queue.put({"kind": "invite", "target": target_uid, "count": count, "result": rq})

        def collector(w=w, rq=rq):
            try: results[str(w.idx)] = rq.get(timeout=timeout)
            except queue.Empty: results[str(w.idx)] = {"ok": False, "error": "timeout"}

        t = threading.Thread(target=collector); t.start(); threads.append(t)

    for t in threads: t.join()

    all_ok = all(r.get("ok") for r in results.values())
    return jsonify(ok=all_ok, target=target_uid, count=count, results=results), (200 if all_ok else 207)

@app.route("/status")
def status():
    return jsonify(
        ok=True, total=len(workers),
        workers=[{
            "index": w.idx,
            "uid": w.state.get("account_uid"),
            "name": w.state.get("account_name"),
            "region": w.state.get("region"),
            "ready": w.state.get("ready", False),
        } for w in workers]
    )

# ============== Main ==============
def main():
    accounts = load_accounts()
    if not accounts:
        print("[main] No accounts found in account.txt")
        print("[main] Format: uid:password (one per line)")
        sys.exit(1)

    print(f"[main] Starting {len(accounts)} worker(s)...")
    for i, (uid, pw) in enumerate(accounts):
        w = BotWorker(uid, pw, i)
        w.start()
        workers.append(w)

    # Wait up to 60s for at least some workers to be ready
    print("[main] Waiting for workers to connect...")
    start = time.time()
    while time.time() - start < 60:
        ready = sum(1 for w in workers if w.state.get("ready"))
        if ready == len(workers):
            print(f"[main] All {ready} workers ready")
            break
        if ready > 0 and time.time() - start > 10:
            print(f"[main] {ready}/{len(workers)} workers ready, continuing...")
            break
        time.sleep(1)

    port = int(os.environ.get("PORT", "5000"))
    print(f"\n[API] Listening on http://0.0.0.0:{port}")
    print(f"[API] Endpoint : GET /Xxmahdi?7ajz=UID")
    print(f"[API] Options  : &count=N (1-50) | &accounts=0,1,2")
    print(f"[API] Status   : GET /status\n")

    try:
        app.run(host="0.0.0.0", port=port, threaded=True, use_reloader=False)
    except KeyboardInterrupt:
        print("\n[main] Shutdown")
        for w in workers: w._close()

if __name__ == "__main__":
    main()
