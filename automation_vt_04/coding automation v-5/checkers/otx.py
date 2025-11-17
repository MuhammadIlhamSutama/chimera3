import os
import time
import requests

# Mapping tipe IoC ke path OTX API
IOC_TYPE_PATHS_OTX = {
    "hash": "file",
    "ip": "IPv4",
    "domain": "domain"
}

def check_otx(ioc_value, ioc_type, retries=3, delay=5):
    """
    Memeriksa IoC di OTX AlienVault secara sesuai TOS.
    - Menggunakan API key dari environment variable OTX_API_KEY
    - Menghormati rate limit (delay + exponential backoff)
    - Tidak melakukan scraping berlebihan
    - Transparan melalui User-Agent
    """

    path_segment = IOC_TYPE_PATHS_OTX.get(ioc_type)
    if not path_segment:
        print(f"[!] Error OTX: Tipe IoC tidak dikenal: {ioc_type}")
        return "Error: Invalid IoC Type"

    endpoint = "analysis" if path_segment == "file" else "general"
    url = f"https://otx.alienvault.com/api/v1/indicators/{path_segment}/{ioc_value}/{endpoint}"

    # Ambil API key dari environment
    api_key = os.getenv("OTX_API_KEY")

    # User-Agent transparan sesuai etika API usage
    headers = {
        "User-Agent": "EducationalSecurityResearch/1.0 (contact: your_email@domain.com)",
    }
    if api_key:
        headers["X-OTX-API-KEY"] = api_key

    for attempt in range(1, retries + 1):
        try:
            response = requests.get(url, headers=headers, timeout=10)

            # Tangani rate limit (kode 429)
            if response.status_code == 429:
                print(f"⚠️  Rate limit reached (attempt {attempt}/{retries}). "
                      f"Tunggu {delay}s sebelum retry...")
                time.sleep(delay)
                delay *= 2  # exponential backoff
                continue

            # Jika indikator tidak ditemukan
            if response.status_code == 404:
                return "none"

            response.raise_for_status()
            data = response.json()

            # Ekstraksi aman tanpa scraping
            pulses = 0
            asn = "N/A"

            if endpoint == "general":
                pulses = data.get("pulse_info", {}).get("count", 0)
                asn = data.get("asn", "N/A")
            elif endpoint == "analysis":
                pulses = data.get("general", {}).get("pulse_info", {}).get("count", 0)

            result_parts = []
            if pulses > 0:
                result_parts.append(f"{pulses} pulses")
            if ioc_type == "ip" and asn != "N/A":
                result_parts.append(asn)

            # Delay kecil tambahan antar request untuk menghormati rate limit
            time.sleep(2)

            return " ".join(result_parts) if result_parts else "none"

        except requests.exceptions.HTTPError as e:
            print(f"[!] Error OTX HTTP: {e}")
            return f"Error: HTTP {response.status_code}"
        except requests.exceptions.RequestException as e:
            print(f"[!] Error OTX request: {e}")
            return "Error: Request Failed"

    print("[!] Rate limit terus tercapai — hentikan permintaan untuk sementara.")
    return "Error: Rate limit exceeded"
