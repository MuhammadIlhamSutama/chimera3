# --- KODE LENGKAP YANG DIPERBARUI (Termasuk AbuseIPDB) ---

import asyncio
import sys
import json
import os
import re
import concurrent.futures
import time
from flask import Flask, render_template, request, jsonify

# Import semua fungsi dari folder checkers
# --- CATATAN: Pastikan file-file ini ada di folder /checkers ---
try:
    from checkers.ctx import check_ctx
    from checkers.ibm_xforce import check_ibm_xforce
    from checkers.otx import check_otx
    from checkers.virustotal import check_virustotal
    from checkers.abuseipdb import check_abuseipdb
except ImportError:
    # Fallback jika file checker tidak ada, agar server tetap bisa jalan
    print("PERINGATAN: Tidak dapat mengimpor dari folder /checkers. Menggunakan fungsi placeholder.")
    # Definisikan fungsi placeholder di sini agar 'app.run' tidak error
    def placeholder_check(ioc_value, ioc_type):
        print(f"Placeholder check dipanggil untuk {ioc_value} (Tipe: {ioc_type})")
        return "N/A (Placeholder)"
    
    check_ctx = placeholder_check
    check_ibm_xforce = placeholder_check
    check_otx = placeholder_check
    check_virustotal = placeholder_check
    check_abuseipdb = placeholder_check
# -----------------------------------------------------------------


# Solusi untuk beberapa masalah event loop di Windows
if sys.platform == "win32" and sys.version_info >= (3, 8):
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

app = Flask(__name__)

# Buat pemetaan kunci JS ke fungsi Python dan nama tampilan
# Kunci (e.g., 'levelblue') HARUS COCOK dengan ID kartu di JS
ALL_CHECKERS_MAP = {
    # 'js_key': (fungsi_python, 'Nama Tampilan untuk Hasil Dict')
    'virustotal': (check_virustotal, 'VirusTotal'),
    'ctx': (check_ctx, 'CTX.io'),
    'levelblue': (check_otx, 'OTX AlienVault'), 
    'ibm_xforce': (check_ibm_xforce, 'IBM X-Force'),
    'abuseipdb': (check_abuseipdb, 'AbuseIPDB')
}


def run_all_checks(ioc_value, ioc_type, checkers_to_run):
    """
    Menjalankan checker yang DIPILIH secara paralel menggunakan ThreadPoolExecutor.
    'checkers_to_run' adalah daftar string, cth: ['virustotal', 'ctx']
    """
    
    results_raw = {}
    print(f"\n--- MEMULAI PENGECEKAN PARALEL UNTUK {ioc_value} ---")
    print(f"--- CHECKER YANG DIMINTA: {checkers_to_run} ---")

    with concurrent.futures.ThreadPoolExecutor() as executor:
        future_map = {}
        
        # Filter dan siapkan tugas berdasarkan checkers_to_run
        for js_key in checkers_to_run:
            if js_key in ALL_CHECKERS_MAP:
                func, display_name = ALL_CHECKERS_MAP[js_key]
                
                start_time = time.time()
                future = executor.submit(func, ioc_value, ioc_type)
                future_map[future] = (display_name, start_time) # Gunakan nama tampilan
            else:
                print(f"Peringatan: Kunci checker tidak dikenal '{js_key}' dilewati.")

        # Kumpulkan hasil saat selesai
        for future in concurrent.futures.as_completed(future_map):
            name, start_time = future_map[future]
            duration = time.time() - start_time
            try:
                result = future.result()
                results_raw[name] = result
                print(f"✅ [{name}] Selesai dalam {duration:.2f} detik.")
            except Exception as exc:
                results_raw[name] = "Error"
                print(f"❌ [{name}] GAGAL setelah {duration:.2f} detik. Error: {exc}")
                
    print("--- SEMUA PENGECEKAN PARALEL SELESAI ---")
    return results_raw


# --- Rute untuk Halaman HTML ---

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/bulk')
def bulk(): # <-- PERBAIKAN: Mengganti nama fungsi 'home' menjadi 'bulk'
    return render_template('bulk.html')

# Halaman-halaman ini belum ada di templates/, tapi rutenya ada
@app.route('/ip')
def ip_page():
    # return render_template('index_ip.html')
    return "Halaman IP (dalam pengembangan)", 200


@app.route('/domain')
def domain_page():
    # return render_template('index_domain.html')
    return "Halaman Domain (dalam pengembangan)", 200

@app.route('/favicon.ico')
def favicon():
    return ('', 204)    # Mengembalikan respons kosong


# --- Rute untuk API ---

@app.route('/api/templates')
def get_templates():
    try:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        templates_path = os.path.join(script_dir, 'templates.json')
        with open(templates_path, 'r', encoding='utf-8') as f:
            templates = json.load(f)
        return jsonify(templates)
    except FileNotFoundError:
        return jsonify({"error": "templates.json not found"}), 404

@app.route('/api/check', methods=['POST'])
def api_check():
    """
    API endpoint utama untuk menjalankan checker CTI YANG DIPILIH.
    """
    total_start_time = time.time()
    data = request.json
    ioc_value = data.get('ioc_value')
    ioc_type = data.get('ioc_type')
    file_name = data.get('file_name', '') 
    
    # Ambil daftar checker dari request, default ke semua jika tidak disediakan
    default_checkers = list(ALL_CHECKERS_MAP.keys())
    checkers_list = data.get('checkers', default_checkers)

    if not ioc_value or not ioc_type:
        return jsonify({"error": "ioc_value and ioc_type are required"}), 400

    
    # 1. Jalankan checker yang dipilih secara PARALEL
    results = run_all_checks(ioc_value, ioc_type, checkers_list)
    
    # Gunakan .get() dengan default 'N/A'
    vt_result_raw = results.get('VirusTotal', 'N/A')
    ibm_result_raw = results.get('IBM X-Force', 'N/A')
    otx_result_raw = results.get('OTX AlienVault', 'N/A')
    ctx_result_raw = results.get('CTX.io', 'N/A')
    abuseipdb_result_raw = results.get('AbuseIPDB', 'N/A')

    
    # 2. Format hasil menjadi string untuk text area
    if ioc_type == 'ip' or ioc_type == 'domain':
        display_ioc = ioc_value.replace('.', '[.]')
    else:
        display_ioc = ioc_value

    header_line = f"1. {display_ioc} {file_name}" if (ioc_type == 'hash' or ioc_type == 'ip') else f"1. *.{display_ioc}"
    
    vt_str = str(vt_result_raw)
    
    ibm_risk_str = "N/A"
    try:
        score = float(ibm_result_raw)
        if score >= 7: ibm_risk_str = 'high'
        elif score >= 4: ibm_risk_str = 'medium'
        else: ibm_risk_str = 'low'
    except (ValueError, TypeError):
        ibm_risk_str = str(ibm_result_raw).lower()
        
    otx_str = str(otx_result_raw).lower()
    ctx_str = str(ctx_result_raw).lower()
    
    abuseipdb_str = str(abuseipdb_result_raw) 

    scan_output_lines = [header_line]
    if vt_result_raw != 'N/A':
        scan_output_lines.append(f"* Virus Total {vt_str}")
    if ibm_result_raw != 'N/A':
        scan_output_lines.append(f"* Ibm exchange {ibm_risk_str}")
    if otx_result_raw != 'N/A':
        scan_output_lines.append(f"* Otx alienvault {otx_str}")
    if ctx_result_raw != 'N/A':
        scan_output_lines.append(f"* CTX {ctx_str}")
    
    if abuseipdb_result_raw != 'N/A':
        scan_output_lines.append(f"* AbuseIPDB Score {abuseipdb_str}")
        
    scan_output = "\n".join(scan_output_lines)

    
    # 3. Buat 'summary' object untuk CTI Cards
    summary_data = {}
    
    if vt_result_raw != 'N/A':
        try:
            match = re.match(r'(\d+)/(\d+)', vt_str)
            if match:
                summary_data['virustotal'] = {'score': int(match.group(1)), 'total': int(match.group(2))}
            else:
                summary_data['virustotal'] = {'score': 0, 'total': 0}
        except Exception:
            summary_data['virustotal'] = {'score': 0, 'total': 0}
    
    if ibm_result_raw != 'N/A':
        summary_data['ibm_xforce'] = {'risk': ibm_risk_str.capitalize()}

    if otx_result_raw != 'N/A':
        try:
            pulses = 0
            if "pulses" in otx_str:
                pulses = int(otx_str.split(' ')[0])
            summary_data['levelblue'] = {'pulses': pulses}
        except Exception:
            summary_data['levelblue'] = {'pulses': 0}

    if ctx_result_raw != 'N/A':
        if ctx_str in ['none', 'clean', 'benign', 'n/a', 'error', '', 'normal']:
            summary_data['ctx'] = {'status': 'Normal'}
        else:
            summary_data['ctx'] = {'status': 'Malicious'}

    if abuseipdb_result_raw != 'N/A':
        summary_data['abuseipdb'] = {'score': abuseipdb_str}

        
    # 4. Kirim JSON LENGKAP ke frontend
    total_duration = time.time() - total_start_time
    print(f"--- TOTAL WAKTU PROSES: {total_duration:.2f} detik ---")
    
    return jsonify({
        "ioc_value": ioc_value,
        "file_name": file_name,
        "scan_output": scan_output,
        "summary": summary_data
    })

# --- Menjalankan Aplikasi ---

if __name__ == '__main__':
    # Pastikan file .env ada di direktori yang sama atau satu tingkat di atas
    dotenv_path = os.path.join(os.path.dirname(__file__), '.env')
    if not os.path.exists(dotenv_path):
         dotenv_path = os.path.join(os.path.dirname(__file__), '..', '.env')
        
    # Muat .env HANYA jika file .env ada (untuk menghindari error saat import dotenv)
    try:
        from dotenv import load_dotenv
        if os.path.exists(dotenv_path):
            load_dotenv(dotenv_path)
            print(f"Memuat variabel lingkungan dari {dotenv_path}")
        else:
            print("Peringatan: File .env tidak ditemukan.")
    except ImportError:
        print("Peringatan: 'python-dotenv' tidak terinstal. Kunci API harus diatur secara manual di lingkungan.")
        
    app.run(debug=True, use_reloader=False)