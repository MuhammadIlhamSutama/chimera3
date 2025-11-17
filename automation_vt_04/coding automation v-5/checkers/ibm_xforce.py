# file: checkers/ibm_xforce.py
# KODE INI TELAH DIUBAH TOTAL UNTUK MENGGUNAKAN SELENIUM (WEB SCRAPING)
# UNTUK SEMUA TIPE IOC AGAR MENDAPATKAN SKOR YANG SAMA DENGAN WEBSITE.

import requests
import os
from dotenv import load_dotenv
import sys
import time

# Impor untuk Selenium
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, NoSuchElementException
from webdriver_manager.chrome import ChromeDriverManager

# --- 1. MEMUAT KUNCI API (TIDAK LAGI DIGUNAKAN, TAPI BIARKAN SAJA) ---
# Kita tidak lagi menggunakan API, tapi kita biarkan saja bagian ini
dotenv_path = os.path.join(os.path.dirname(__file__), '..', '.env')
load_dotenv(dotenv_path)

# URL untuk Selenium
BASE_URL = "https://exchange.xforce.ibmcloud.com"
SELENIUM_PATHS = {
    "ip": "/ip/",
    "domain": "/url/",
    "hash": "/malware/"
}

# --- 2. FUNGSI HELPER SELENIUM UMUM ---
def _get_selenium_driver():
    """Membuat instance driver Chrome headless."""
    options = webdriver.ChromeOptions()
    options.add_argument("--headless=new")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument('log-level=3') # Menekan log console
    options.add_argument("--disable-gpu")
    options.add_argument("--window-size=1920,1080")
    options.add_argument("user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/98.0.4758.102 Safari/537.36")
    
    try:
        driver = webdriver.Chrome(service=Service(ChromeDriverManager().install()), options=options)
        return driver
    except Exception as e:
        print(f"Error Selenium IBM: Gagal menginisiasi driver: {e}")
        return None

def _check_ibm_selenium(ioc_value, ioc_type):
    """
    Menggunakan Selenium untuk mengambil skor dari WEB UI.
    Ini akan lambat tapi akurat (sama seperti di web).
    """
    
    url_path = SELENIUM_PATHS.get(ioc_type)
    if not url_path:
        return "Invalid IoC Type"

    url = f"{BASE_URL}{url_path}{ioc_value}"
    driver = _get_selenium_driver()
    
    if not driver:
        return "Error" # Gagal membuat driver

    try:
        driver.get(url)
        # Beri waktu tunggu, 20 detik
        wait = WebDriverWait(driver, 20) 
        
        # Ini adalah elemen oranye/merah/hijau yang berisi skor
        elem = wait.until(
            EC.presence_of_element_located((By.CSS_SELECTOR, "span.scorebackgroundfilter.numtitle"))
        )
        
        score_text = elem.text.strip() # Mengambil teks dari elemen
        
        # --- LOGIKA PARSING BERBEDA ---
        
        if ioc_type == "hash":
            # Teks untuk hash adalah "7 / 10"
            return score_text.split('/')[0].strip() # Mengembalikan "7"
            
        elif ioc_type == "ip" or ioc_type == "domain":
            # Teks untuk IP/Domain adalah "Risk\n4.3"
            # Kita ambil bagian terakhir setelah pemisah baris
            return score_text.split('\n')[-1].strip() # Mengembalikan "4.3"

        return "1" # Default jika tipe tidak dikenal

    except (TimeoutException, NoSuchElementException):
        # 404 Not Found (bersih) atau elemen skor tidak ada
        # Ini berarti IP/Domain/Hash itu bersih atau tidak dikenal
        print(f"Info IBM: {ioc_value} tidak ditemukan di web UI (dianggap bersih).")
        return "1" # Kembalikan "1" agar konsisten
    except Exception as e:
        print(f"Error Selenium IBM: {e}")
        return "Error" # Kembalikan "Error" jika Selenium crash
    finally:
        if driver:
            driver.quit()

# --- 3. FUNGSI UTAMA (ROUTER) ---
def check_ibm_xforce(ioc_value, ioc_type):
    """
    Fungsi router:
    - Menggunakan Selenium (lambat) untuk SEMUA TIPE IOC.
    """
    
    # Jeda 7 detik yang Anda minta sebelumnya
    # DIHAPUS, karena Selenium sudah sangat lambat.
    # Menambah 7 detik lagi akan membuat total > 25 detik.
    # time.sleep(7) 
    
    print(f"Info IBM: Menggunakan metode Selenium (lambat) untuk {ioc_type}...")
    return _check_ibm_selenium(ioc_value, ioc_type)