import asyncio
import time
import httpx
import json
import os
import logging
from collections import defaultdict
from flask import Flask, request, jsonify
from flask_cors import CORS
from cachetools import TTLCache
from typing import Tuple, Optional
from proto import FreeFire_pb2, main_pb2, AccountPersonalShow_pb2
from google.protobuf import json_format, message
from google.protobuf.message import Message
from Crypto.Cipher import AES
import base64

# === গেম ভার্সন ইম্পোর্ট ===
import game_version

# === Logging Setup ===
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# === Settings ===
MAIN_KEY = base64.b64decode('WWcmdGMlREV1aDYlWmNeOA==')
MAIN_IV = base64.b64decode('Nm95WkRyMjJFM3ljaGpNJQ==')

# game_version.py থেকে ডাইনামিকভাবে ভ্যালু নেওয়া হচ্ছে
RELEASEVERSION = game_version.RELEASE_VERSION
UNITY_VERSION = game_version.UNITY_VERSION
# UserAgent-কেও ডাইনামিক করা হলো
USERAGENT = f"Dalvik/2.1.0 (Linux; U; {game_version.ANDROID_OS_VERSION}; {game_version.USER_AGENT_MODEL} Build/RKQ1.211119.001)"

SUPPORTED_REGIONS = {"IND", "BR", "US", "SAC", "NA", "SG", "RU", "ID", "TW", "VN", "TH", "ME", "PK", "CIS", "BD", "EU"}

# === Flask App Setup ===
app = Flask(__name__)
CORS(app)
cache = TTLCache(maxsize=100, ttl=300)
cached_tokens = defaultdict(dict)

# === Helper Functions ===
def pad(text: bytes) -> bytes:
    padding_length = AES.block_size - (len(text) % AES.block_size)
    return text + bytes([padding_length] * padding_length)

def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    aes = AES.new(key, AES.MODE_CBC, iv)
    return aes.encrypt(pad(plaintext))

def decode_protobuf(encoded_data: bytes, message_type: message.Message) -> message.Message:
    instance = message_type()
    try:
        instance.ParseFromString(encoded_data)
        return instance
    except Exception as e:
        logger.error(f"Protobuf decoding failed: {str(e)}")
        raise ValueError("Failed to parse response from server. Check game version or server status.")

def json_to_proto(json_data: str, proto_message: Message) -> bytes:
    json_format.ParseDict(json.loads(json_data), proto_message)
    return proto_message.SerializeToString()

def get_account_credentials(region: str) -> str:
    r = region.upper()
    credentials = {
        "ME": "uid=3825052753&password=2D99628D3083D88F0997093B5D3E65F5ED13321941FB7B3FCDFB207E203832BE",
        "BD": "uid=3957595605&password=7203510AB3D87E06CE54FC93ABE40D48AA6AEA55E2DEA2D2AA3487CBB20650D7",
    }
    default_cred = "uid=3788023112&password=5356B7495AC2AD04C0A483CF234D6E56FB29080AC2461DD51E0544F8D455CC24"
    fallback_cred = "uid=3301239795&password=DD40EE772FCBD61409BB15033E3DE1B1C54EDA83B75DF0CDD24C34C7C8798475"
    
    if r in credentials:
        return credentials[r]
    elif r in {"BR", "US", "SAC"}:
        return default_cred
    else:
        return fallback_cred

# === Token Generation ===
async def get_access_token(account: str) -> Tuple[str, str]:
    url = "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant"
    payload = f"{account}&response_type=token&client_type=2&client_secret=2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3&client_id=100067"
    headers = {
        'User-Agent': USERAGENT, 
        'Connection': "Keep-Alive", 
        'Accept-Encoding': "gzip", 
        'Content-Type': "application/x-www-form-urlencoded"
    }
    
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(url, data=payload, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        return data.get("access_token", "0"), str(data.get("open_id", "0"))

async def create_jwt(region: str):
    try:
        account = get_account_credentials(region)
        token_val, open_id = await get_access_token(account)
        
        body = json.dumps({"open_id": open_id, "open_id_type": "4", "login_token": token_val, "orign_platform_type": "4"})
        proto_bytes = json_to_proto(body, FreeFire_pb2.LoginReq())
        payload = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, proto_bytes)
        
        url = "https://loginbp.ggblueshark.com/MajorLogin"
        headers = {
            'User-Agent': USERAGENT, 
            'Connection': "Keep-Alive", 
            'Accept-Encoding': "gzip",
            'Content-Type': "application/octet-stream", 
            'Expect': "100-continue",
            'X-Unity-Version': UNITY_VERSION, # game_version.py থেকে আসবে
            'X-GA': "v1 1", 
            'ReleaseVersion': RELEASEVERSION # game_version.py থেকে আসবে
        }
        
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, data=payload, headers=headers)
            resp.raise_for_status()
            
            decoded_msg = decode_protobuf(resp.content, FreeFire_pb2.LoginRes)
            msg = json.loads(json_format.MessageToJson(decoded_msg))
            
            cached_tokens[region] = {
                'token': f"Bearer {msg.get('token','0')}",
                'region': msg.get('lockRegion','0'),
                'server_url': msg.get('serverUrl','0'),
                'expires_at': time.time() + 25200
            }
            
    except Exception as e:
        logger.error(f"Failed to create JWT for {region}: {str(e)}")
        raise RuntimeError(f"Authentication failed for region {region}.")

async def get_token_info(region: str) -> Tuple[str, str, str]:
    info = cached_tokens.get(region)
    if info and time.time() < info['expires_at']:
        return info['token'], info['region'], info['server_url']
    
    await create_jwt(region)
    info = cached_tokens[region]
    return info['token'], info['region'], info['server_url']

async def GetAccountInformation(uid: str, unk: str, region: str, endpoint: str) -> dict:
    payload = json_to_proto(json.dumps({'a': int(uid), 'b': int(unk)}), main_pb2.GetPlayerPersonalShow())
    data_enc = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, payload)
    
    token, lock, server = await get_token_info(region)
    headers = {
        'User-Agent': USERAGENT, 
        'Connection': "Keep-Alive", 
        'Accept-Encoding': "gzip",
        'Content-Type': "application/octet-stream", 
        'Expect': "100-continue",
        'Authorization': token, 
        'X-Unity-Version': UNITY_VERSION, # game_version.py থেকে আসবে
        'X-GA': "v1 1",
        'ReleaseVersion': RELEASEVERSION # game_version.py থেকে আসবে
    }
    
    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(server + endpoint, data=data_enc, headers=headers)
        resp.raise_for_status()
        
        decoded_response = decode_protobuf(resp.content, AccountPersonalShow_pb2.AccountPersonalShowInfo)
        return json.loads(json_format.MessageToJson(decoded_response))

def format_response(data: dict) -> dict:
    basic_info = data.get("basicInfo", {})
    profile_info = data.get("profileInfo", {})
    clan_info = data.get("clanBasicInfo", {})
    
    return {
        "AccountInfo": {
            "AccountAvatarId": basic_info.get("headPic"),
            "AccountBPBadges": basic_info.get("badgeCnt"),
            "AccountLevel": basic_info.get("level"),
            "AccountLikes": basic_info.get("liked"),
            "AccountName": basic_info.get("nickname"),
            "AccountRegion": basic_info.get("region"),
            "ReleaseVersion": basic_info.get("releaseVersion"),
            "Title": basic_info.get("title")
        },
        "GuildInfo": {
            "GuildID": str(clan_info.get("clanId")) if clan_info.get("clanId") else None,
            "GuildLevel": clan_info.get("clanLevel"),
            "GuildName": clan_info.get("clanName"),
        }
    }

# === API Routes ===
@app.route('/get', methods=['GET'])
async def get_account_info():
    uid = request.args.get('uid')
    if not uid or not uid.isdigit():
        return jsonify({"error": "Please provide a valid numeric UID."}), 400
    
    try:
        region = "ME"
        return_data = await GetAccountInformation(uid, "7", region, "/GetPlayerPersonalShow")
        formatted = format_response(return_data)
        return jsonify(formatted), 200
        
    except httpx.HTTPStatusError as e:
        return jsonify({"error": "Failed to connect to server. Game version might be outdated."}), 502
    except Exception as e:
        return jsonify({"error": "An internal server error occurred."}), 500

@app.route('/refresh', methods=['GET', 'POST'])
async def refresh_tokens_endpoint():
    cached_tokens.clear()
    return jsonify({'message': 'Token cache cleared.'}), 200

# === Entry Point ===
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get("PORT", 5000)))
