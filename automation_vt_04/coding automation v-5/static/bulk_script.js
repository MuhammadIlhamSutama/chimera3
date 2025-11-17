document.addEventListener('DOMContentLoaded', () => {
    const scanBtn = document.getElementById('scan-all-btn');
    const clearBtn = document.getElementById('clear-data-btn');
    const copyExcelBtn = document.getElementById('copy-excel-btn');
    const tableBody = document.querySelector('#iocTable tbody');

    // ==========================================
    // 1. FITUR AUTO-SAVE (LOCAL STORAGE)
    // ==========================================

    /**
     * Menyimpan data tabel (Input & Hasil Scan beserta warnanya) ke browser.
     */
    function saveToLocalStorage() {
        const rows = tableBody.querySelectorAll('tr');
        const data = [];

        rows.forEach(row => {
            const inputVal = row.querySelector('.ioc-input').value;
            const vtContent = row.querySelector('[data-col="vt"]').innerHTML;
            
            // Simpan hanya jika ada input atau sudah ada hasil scan
            if (inputVal || vtContent) {
                data.push({
                    idx: row.querySelector('.row-idx').textContent,
                    input: inputVal,
                    // Kita simpan HTML dan Class agar warna (merah/hijau) tetap ada saat direload
                    vt: { 
                        html: row.querySelector('[data-col="vt"]').innerHTML, 
                        class: row.querySelector('[data-col="vt"]').className 
                    },
                    ipa: { 
                        html: row.querySelector('[data-col="ipa"]').innerHTML, 
                        class: row.querySelector('[data-col="ipa"]').className 
                    },
                    ctx: { 
                        html: row.querySelector('[data-col="ctx"]').innerHTML, 
                        class: row.querySelector('[data-col="ctx"]').className 
                    },
                    otx: { 
                        html: row.querySelector('[data-col="otx"]').innerHTML, 
                        class: row.querySelector('[data-col="otx"]').className 
                    }
                });
            }
        });

        localStorage.setItem('iocScanData', JSON.stringify(data));
    }

    /**
     * Mengambil data dari browser dan mengisi ulang tabel.
     */
    function loadFromLocalStorage() {
        const savedData = localStorage.getItem('iocScanData');
        if (!savedData) return;

        const data = JSON.parse(savedData);
        const rows = tableBody.querySelectorAll('tr');

        data.forEach((item) => {
            const rowIndex = parseInt(item.idx) - 1; // Sesuaikan index (1-based ke 0-based)

            if (rows[rowIndex]) {
                // Restore Input
                rows[rowIndex].querySelector('.ioc-input').value = item.input;

                // Restore Hasil (Helper Function)
                const restoreCell = (colName, dataObj) => {
                    const cell = rows[rowIndex].querySelector(`[data-col="${colName}"]`);
                    if(cell && dataObj) {
                        cell.innerHTML = dataObj.html;
                        cell.className = dataObj.class;
                    }
                };

                restoreCell('vt', item.vt);
                restoreCell('ipa', item.ipa);
                restoreCell('ctx', item.ctx);
                restoreCell('otx', item.otx);
            }
        });
    }

    // Event: Simpan data setiap kali user mengetik
    tableBody.addEventListener('input', (e) => {
        if (e.target.classList.contains('ioc-input')) {
            saveToLocalStorage();
        }
    });

    // Event: Tombol Clear Data
    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            if(confirm('Are you sure you want to clear all data?')) {
                localStorage.removeItem('iocScanData');
                location.reload(); // Refresh halaman agar bersih
            }
        });
    }

    // ==========================================
    // 2. FITUR COPY TO EXCEL (SINGLE BUTTON)
    // ==========================================

    if (copyExcelBtn) {
        copyExcelBtn.addEventListener('click', async () => {
            const rows = tableBody.querySelectorAll('tr');
            let clipboardText = "";

            let hasData = false;

            rows.forEach(row => {
                const iocInput = row.querySelector('.ioc-input').value.trim();
                
                // Hanya copy jika ada input
                if (iocInput) {
                    hasData = true;
                    const vt = row.querySelector('[data-col="vt"]').textContent.trim();
                    const ipa = row.querySelector('[data-col="ipa"]').textContent.trim();
                    const ctx = row.querySelector('[data-col="ctx"]').textContent.trim();
                    const otx = row.querySelector('[data-col="otx"]').textContent.trim();

                    // Format: Tab Separated Values (\t)
                    clipboardText += `${vt}\t${ipa}\t${ctx}\t${otx}\n`;
                }
            });

            if (!hasData) {
                alert("No data to copy.");
                return;
            }

            try {
                await navigator.clipboard.writeText(clipboardText);
                
                // Visual Feedback (Ubah tombol jadi Hijau sebentar)
                const originalHTML = copyExcelBtn.innerHTML;
                copyExcelBtn.innerHTML = `<iconify-icon icon="mdi:check"></iconify-icon> Copied!`;
                copyExcelBtn.style.backgroundColor = '#198754'; // Bootstrap Green
                copyExcelBtn.style.color = 'white';
                
                setTimeout(() => {
                    copyExcelBtn.innerHTML = originalHTML;
                    copyExcelBtn.style.backgroundColor = ''; // Reset
                    copyExcelBtn.style.color = ''; 
                }, 2000);
                
            } catch (err) {
                console.error('Failed to copy:', err);
                alert('Failed to copy data.');
            }
        });
    }

    // ==========================================
    // 3. GENERATE TABEL
    // ==========================================

    function populateTable(rowCount) {
        let html = '';
        for (let i = 1; i <= rowCount; i++) {
            html += `
                <tr>
                    <td class="row-idx">${i}</td>
                    <td class="input-cell">
                        <input type="text" class="ioc-input" placeholder="">
                    </td>
                    <td class="result-cell" data-col="vt"></td>
                    <td class="result-cell" data-col="ipa"></td>
                    <td class="result-cell" data-col="ctx"></td>
                    <td class="result-cell" data-col="otx"></td>
                </tr>
            `;
        }
        tableBody.innerHTML = html;
        
        // Load data dari storage setelah tabel dibuat
        loadFromLocalStorage();
    }

    // ==========================================
    // 4. LOGIKA SCANNING (DENGAN DELAY & COUNTDOWN)
    // ==========================================

    const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));

    async function countdownDelay(row, totalDuration) {
        let remaining = Math.round(totalDuration / 1000);
        
        while (remaining > 0) {
            setRowStatus(row, `Waiting ${remaining}s...`);
            const waitTime = Math.min(1000, totalDuration); 
            if (waitTime <= 0) break;

            await delay(waitTime);
            totalDuration -= waitTime;
            remaining = Math.round(totalDuration / 1000);
        }
        clearRowResults(row); 
    }

    function findNextRowToScan(startIndex, allRows) {
        for (let i = startIndex; i < allRows.length; i++) {
            const inputEl = allRows[i].querySelector('.ioc-input');
            // Cek kolom VT, jika kosong/error berarti belum discan sukses
            const vtCell = allRows[i].querySelector('[data-col="vt"]');
            const hasResult = vtCell.textContent.trim() !== '' && 
                              !vtCell.textContent.includes('Error') && 
                              !vtCell.textContent.includes('Unknown');
            
            if (inputEl && inputEl.value.trim() && !hasResult) {
                return allRows[i];
            }
        }
        return null;
    }

    async function scanAllIoCs() {
        scanBtn.classList.add('loading');
        scanBtn.disabled = true;
        scanBtn.querySelector('span:last-child').textContent = 'Scanning...';

        const rows = tableBody.querySelectorAll('tr');

        for (let i = 0; i < rows.length; i++) {
            const row = rows[i];
            const inputEl = row.querySelector('.ioc-input');
            const iocValue = inputEl.value.trim();

            // Cek apakah sudah ada hasil scan valid? Jika ya, skip.
            const vtCell = row.querySelector('[data-col="vt"]');
            const isAlreadyScanned = vtCell.textContent.trim() !== '' && 
                                     !vtCell.textContent.includes('Error') && 
                                     !vtCell.textContent.includes('Unknown');

            if (!iocValue || isAlreadyScanned) continue;

            // Reset status baris ini
            clearRowResults(row); 
            setRowStatus(row, 'Scanning...');
            
            const iocType = getIoCType(iocValue);
            if (iocType === 'unknown') {
                setRowStatus(row, 'Unknown Type', 'error');
            } else {
                // 1. Jalankan Scan
                await processSingleIoC(row, iocValue, iocType);
                
                // 2. Simpan ke storage setelah scan berhasil
                saveToLocalStorage();

                // 3. Cek apakah masih ada baris selanjutnya
                const nextRow = findNextRowToScan(i + 1, rows);
                
                // 4. Jika ada, lakukan Jeda "Manusiawi"
                if (nextRow) {
                    const baseDelay = 10000; // 10 detik
                    const randomVariation = (Math.random() * 4000) - 2000; // +/- 2 detik
                    const humanDelay = Math.round(baseDelay + randomVariation);
                    
                    await countdownDelay(nextRow, humanDelay);
                }
            }
        }

        console.log('Bulk scan complete.');
        scanBtn.classList.remove('loading');
        scanBtn.disabled = false;
        scanBtn.querySelector('span:last-child').textContent = 'Scan All';
        
        // Simpan final state
        saveToLocalStorage();
    }

    async function processSingleIoC(row, iocValue, iocType) {
        try {
            const payload = {
                ioc_value: iocValue,
                ioc_type: iocType,
                checkers: ['virustotal', 'ctx', 'levelblue', 'abuseipdb']
            };

            const response = await fetch('/api/check', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });

            if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);

            const data = await response.json();
            updateRowResults(row, data.summary);

        } catch (error) {
            console.error(`Error scanning ${iocValue}:`, error);
            setRowStatus(row, 'Scan Error', 'error');
        }
    }

    function updateRowResults(row, summary) {
        // --- 1. VirusTotal ---
        const vtCell = row.querySelector('[data-col="vt"]');
        if (summary.virustotal) {
            const { score, total } = summary.virustotal;
            vtCell.textContent = `${score}/${total}.`;
            vtCell.className = score > 0 ? 'result-cell suspicious' : 'result-cell clean';
        } else {
            vtCell.textContent = 'N/A';
        }

        // --- 2. AbuseIPDB (Kolom ke-2) ---
        const ipaCell = row.querySelector('[data-col="ipa"]');
        if (summary.abuseipdb) {
            const score = parseInt(summary.abuseipdb.score, 10);
            ipaCell.textContent = summary.abuseipdb.score;
            
            if (!isNaN(score)) {
                if (score >= 90) ipaCell.className = 'result-cell malicious';
                else if (score >= 30) ipaCell.className = 'result-cell suspicious';
                else ipaCell.className = 'result-cell clean';
            } else if(summary.abuseipdb.score !== 'N/A') {
                ipaCell.className = 'result-cell error';
            }
        } else {
            ipaCell.textContent = 'N/A';
        }

        // --- 3. CTX (Kolom ke-3) ---
        const ctxCell = row.querySelector('[data-col="ctx"]');
        if (summary.ctx) {
            ctxCell.textContent = summary.ctx.status;
            ctxCell.className = summary.ctx.status === 'Malicious' ? 'result-cell malicious' : 'result-cell clean';
        } else {
            ctxCell.textContent = 'N/A';
        }

        // --- 4. OTX (Kolom ke-4) ---
        const otxCell = row.querySelector('[data-col="otx"]');
        if (summary.levelblue) {
            otxCell.textContent = `${summary.levelblue.pulses}`;
            if (summary.levelblue.pulses > 0) otxCell.className = 'result-cell suspicious';
        } else {
            otxCell.textContent = 'N/A';
        }
    }

    // ==========================================
    // 5. HELPER & PASTE HANDLING
    // ==========================================

    function setRowStatus(row, text, className = '') {
        const cells = row.querySelectorAll('.result-cell');
        cells.forEach((cell, index) => {
            cell.className = `result-cell ${className}`;
            // Tampilkan status text hanya di sel pertama (VT)
            cell.textContent = (index === 0) ? text : ''; 
        });
    }

    function clearRowResults(row) {
        const cells = row.querySelectorAll('.result-cell');
        cells.forEach(cell => {
            cell.textContent = '';
            cell.className = 'result-cell';
        });
    }

    function getIoCType(value) {
        const ipRegex = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
        const domainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;
        const md5Regex = /^[a-fA-F0-9]{32}$/;
        const sha1Regex = /^[a-fA-F0-9]{40}$/;
        const sha256Regex = /^[a-fA-F0-9]{64}$/;

        if (ipRegex.test(value)) return 'ip';
        if (domainRegex.test(value)) return 'domain';
        if (md5Regex.test(value) || sha1Regex.test(value) || sha256Regex.test(value)) return 'hash';
        return 'unknown';
    }

    // Handle Paste (Multi-line support)
    tableBody.addEventListener('paste', (event) => {
        if (event.target && event.target.classList.contains('ioc-input')) {
            event.preventDefault();
            const pasteData = (event.clipboardData || window.clipboardData).getData('text');
            const lines = pasteData.split(/\r?\n/).filter(line => line.trim() !== '');

            if (lines.length === 0) return;

            const allInputs = tableBody.querySelectorAll('.ioc-input');
            const currentIndex = Array.from(allInputs).indexOf(event.target);

            if (currentIndex === -1) return;

            for (let i = 0; i < lines.length; i++) {
                const targetIndex = currentIndex + i;
                if (allInputs[targetIndex]) {
                    allInputs[targetIndex].value = lines[i].trim();
                }
            }
            // Simpan setelah paste selesai
            saveToLocalStorage();
        }
    });

    // Jalankan saat load
    populateTable(100);
    scanBtn.addEventListener('click', scanAllIoCs);
});