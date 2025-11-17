import os
import requests
from dotenv import load_dotenv

# 1. Muat API Key dari .env
dotenv_path = os.path.join(os.path.dirname(__file__), '..', '.env')
load_dotenv(dotenv_path)

# Pastikan Anda menambahkan ABUSEIPDB_API_KEY="...key_anda..." ke file .env
API_KEY = os.getenv("ABUSEIPDB_API_KEY")

def check_abuseipdb(ioc_value, ioc_type):
    """
    Cek skor reputasi IP di AbuseIPDB.
    Akan mengembalikan skor (0-100) sebagai string.
    """
    
    # 2. API ini HANYA untuk IP.
    if ioc_type != 'ip':
        return "N/A" # Jangan jalankan untuk domain atau hash

    if not API_KEY:
        print("Error AbuseIPDB: Kunci API 'ABUSEIPDB_API_KEY' tidak ditemukan di .env")
        return "Auth Error"
    
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Accept": "application/json",
        "Key": API_KEY
    }
    params = {
        "ipAddress": ioc_value,
        "maxAgeInDays": "90"
    }

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        
        # 4. Tangani error API yang umum
        if response.status_code == 401:
             print("Error AbuseIPDB: API Key tidak valid (401)")
             return "Auth Error"
        if response.status_code == 402:
             print("Error AbuseIPDB: Akun tidak berlangganan (402)")
             return "Auth Error"
        if response.status_code == 429:
             print("Error AbuseIPDB: Melebihi batas request (429)")
             return "Rate Limit"

        response.raise_for_status() # Error untuk 404, 500, dll.
        
        data = response.json().get("data")
        if not data:
            return "Error"
            
        # 5. Kembalikan skor (0-100) sebagai string
        return str(data.get("abuseConfidenceScore", 0))

    except requests.exceptions.Timeout:
        print("Error AbuseIPDB: Timeout")
        return "Error"
    except Exception as e:
        print(f"Error AbuseIPDB: {e}")
        return "Error"