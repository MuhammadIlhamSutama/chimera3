import os
import requests
from dotenv import load_dotenv
from requests.auth import HTTPBasicAuth

# Muat environment variables
load_dotenv()

IBM_API_KEY = "499127c0-619d-449d-9eb8-ae92ebe47b05"
IBM_API_SECRET = "cbc4ed7d-65b7-406b-8830-22978858c69f"

def check_ip_reputation(ip_address):
    """
    Mengecek reputasi IP menggunakan IBM X-Force Exchange API (Freemium)
    """
    url = f"https://api.xforce.ibmcloud.com/ipr/{ip_address}"

    # Auth Basic dengan API key dan secret
    response = requests.get(url, auth=HTTPBasicAuth(IBM_API_KEY, IBM_API_SECRET))

    if response.status_code == 200:
        data = response.json()
        score = data.get("score", "N/A")
        cats = data.get("cats", {})
        history = data.get("history", [])
        
        print(f"📡 IP: {ip_address}")
        print(f"🧠 Reputasi Score: {score}")
        if cats:
            print(f"🏷️ Kategori: {', '.join(cats.keys())}")
        else:
            print("🏷️ Kategori: Tidak ada")
        if history:
            last_seen = history[-1].get("created", "N/A")
            print(f"📅 Terakhir tercatat: {last_seen}")
        print("-" * 40)
    else:
        print(f"❌ Error {response.status_code}: {response.text}")

# === GANTI IP DI SINI ===
if __name__ == "__main__":
    target_ip = "199.59.243.228"  # contoh IP
    check_ip_reputation(target_ip)
