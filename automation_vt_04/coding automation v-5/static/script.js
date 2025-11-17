// file: static/script.js
// --- KODE LENGKAP YANG DIPERBARUI (dengan Peringatan) ---

document.addEventListener('DOMContentLoaded', () => {
    // --- DEKLARASI ELEMEN ---
    const iocInput = document.getElementById('hash-input'); 
    const filenameInput = document.getElementById('filename-input');
    const resultContent = document.getElementById('result-content');
    const copyButton = document.getElementById('copy-button');
    const templateControls = document.querySelector('.template-controls');
    const addTemplateOverlay = document.getElementById('add-template-overlay');
    const templateNameInput = document.getElementById('template-name-input');
    const templateContentInput = document.getElementById('template-content-input');
    const saveTemplateBtn = document.getElementById('save-template-btn');
    const cancelTemplateBtn = document.getElementById('cancel-template-btn');
    const dialogOverlay = document.getElementById('dialog-overlay');
    const dialogMessage = document.getElementById('dialog-message');
    const dialogCloseBtn = document.getElementById('dialog-close-btn');

    // --- STATE MANAGEMENT ---
    let currentCtiData = null;
    let baseTemplates = {};
    let userTemplates = {};
    let activeTemplateId = null;

    /**
     * =================================================================
     * PERUBAHAN DI SINI: IBM non-aktif secara default
     * =================================================================
     */
    let activeCheckers = {
        'virustotal': true,
        'ctx': true,
        'ibm_xforce': false, // <-- Non-aktif secara default
        'levelblue': true,
        'abuseipdb': false
    };

    /**
     * =================================================================
     * FUNGSI DIPERBARUI: Menambahkan dialog confirm() untuk IBM
     * =================================================================
     */
    function setupCardToggles() {
        document.querySelectorAll('.cti-card').forEach(card => {
            const checkerId = card.id.replace('card-', '');
            
            // Set status visual awal saat load
            if (activeCheckers[checkerId] === false) {
                card.classList.add('card-disabled');
            }

            // Tambahkan event listener
            card.addEventListener('click', () => {
                const checkerId = card.id.replace('card-', '');
                const isCurrentlyEnabled = activeCheckers[checkerId];

                // --- LOGIKA BARU: Khusus untuk IBM ---
                if (checkerId === 'ibm_xforce') {
                    if (isCurrentlyEnabled) {
                        // User menonaktifkan (selalu izinkan)
                        activeCheckers[checkerId] = false;
                        card.classList.add('card-disabled');
                        resetCtiCards(false, checkerId);
                        showDialog('Checker IBM X-Force is now DISABLED.');
                    } else {
                        // User mengaktifkan -> Tampilkan peringatan
                        const warningMsg = "PERINGATAN:\n\nKarena batasan API gratis, pengecekan HASH dengan IBM X-Force akan menggunakan Selenium yang lambat (±90 detik).\n\nPengecekan IP dan Domain akan tetap cepat (via API).\n\nApakah Anda yakin ingin mengaktifkan IBM X-Force?";
                        
                        if (confirm(warningMsg)) {
                            // User setuju
                            activeCheckers[checkerId] = true;
                            card.classList.remove('card-disabled');
                            showDialog('Checker IBM X-Force is now ENABLED.');
                        }
                        // Jika user 'Cancel', tidak terjadi apa-apa, kartu tetap non-aktif
                    }
                } else {
                    // --- Logika untuk kartu lain (non-IBM) ---
                    activeCheckers[checkerId] = !isCurrentlyEnabled;
                    card.classList.toggle('card-disabled', !activeCheckers[checkerId]);
                    
                    if (!activeCheckers[checkerId]) {
                        resetCtiCards(false, checkerId); // Reset jika dinonaktifkan
                    }
                    
                    const status = activeCheckers[checkerId] ? "ENABLED" : "DISABLED";
                    showDialog(`Checker ${checkerId.toUpperCase()} is now ${status}.`);
                }
            });
        });
    }

    // --- TEMPLATE MANAGEMENT ---
    // (Tidak berubah)
    async function loadTemplates() {
        try {
            const response = await fetch('/api/templates');
            if (!response.ok) throw new Error('Failed to load base templates');
            baseTemplates = await response.json();
            const storedUserTemplates = localStorage.getItem('userCustomTemplates');
            userTemplates = storedUserTemplates ? JSON.parse(storedUserTemplates) : {};
            renderTemplateButtons();
        } catch (error) {
            console.error('Error loading templates:', error);
            templateControls.innerHTML = '<p style="color: red;">Could not load templates.</p>';
        }
    }
    function renderTemplateButtons() {
        templateControls.innerHTML = ''; 
        createTemplateButton('Raw CTI Result', 'raw', false); 
        for (const id in baseTemplates) {
            createTemplateButton(baseTemplates[id].name, id, false);
        }
        for (const id in userTemplates) {
            createTemplateButton(userTemplates[id].name, id, true); 
        }
        const addButtonIcon = `<svg width="28" height="28" viewBox="0 0 28 28" fill="none" xmlns="http://www.w3.org/2000/svg"><circle cx="14" cy="14" r="14" fill="#D9D9D9"/><path d="M13 15H7V13H13V7H15V13H21V15H15V21H13V15Z" fill="#757575"/></svg>`;
        const container = document.createElement('div');
        container.className = 'template-btn-container';
        const addButton = document.createElement('button');
        addButton.className = 'template-btn add-template-btn';
        addButton.innerHTML = `Add Template${addButtonIcon}`;
        addButton.addEventListener('click', () => {
            templateNameInput.value = '';
            templateContentInput.value = '';
            addTemplateOverlay.style.display = 'flex';
        });
        container.appendChild(addButton);
        templateControls.appendChild(container);
        updateActiveButton();
    }
    function createTemplateButton(name, id, isDeletable) {
        const container = document.createElement('div');
        container.className = 'template-btn-container';
        const button = document.createElement('button');
        button.className = 'template-btn';
        button.textContent = name;
        button.dataset.templateId = id;
        button.addEventListener('click', () => applyTemplate(id));
        container.appendChild(button);
        if (isDeletable) {
            const deleteBtn = document.createElement('button');
            deleteBtn.className = 'delete-template-btn';
            deleteBtn.innerHTML = '&times;'; 
            deleteBtn.title = 'Delete this template';
            deleteBtn.addEventListener('click', (e) => {
                e.stopPropagation(); 
                deleteTemplate(id, name);
            });
            container.appendChild(deleteBtn);
        }
        templateControls.appendChild(container);
    }
    function deleteTemplate(templateId, templateName) {
        if (confirm(`Are you sure you want to delete the template "${templateName}"?`)) {
            delete userTemplates[templateId];
            localStorage.setItem('userCustomTemplates', JSON.stringify(userTemplates));
            if (activeTemplateId === templateId) {
                applyTemplate('raw');
            }
            renderTemplateButtons();
            showDialog('Template has been deleted.');
        }
    }
    function saveNewTemplate() {
        const name = templateNameInput.value.trim();
        const content = templateContentInput.value.trim();
        if (!name || !content) {
            showDialog('Template name and content cannot be empty.');
            return;
        }
        const id = `user_${name.toLowerCase().replace(/\s+/g, '_')}_${Date.now()}`;
        userTemplates[id] = { name, content };
        localStorage.setItem('userCustomTemplates', JSON.stringify(userTemplates));
        addTemplateOverlay.style.display = 'none';
        renderTemplateButtons();
        showDialog('Template saved successfully!');
    }

    // --- FUNGSI DETEKSI TIPE IOC ---
    // (Tidak berubah)
    function getIocType(value) {
        const IPV4_REGEX = /^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
        const HASH_REGEX = /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/;
        if (IPV4_REGEX.test(value)) return 'ip';
        if (HASH_REGEX.test(value)) return 'hash';
        return 'domain';
    }

    // --- CORE APPLICATION LOGIC ---

    /**
     * FUNGSI performSearch
     * (Tidak berubah dari implementasi toggle sebelumnya)
     */
    async function performSearch() {
        const iocValue = iocInput.value.trim();
        const fileName = filenameInput.value.trim();
        
        if (!iocValue) {
            showDialog('Please enter a value (Hash, IP, or Domain).');
            return;
        }
        
        const iocType = getIocType(iocValue);

        const checkersToRun = Object.keys(activeCheckers).filter(key => activeCheckers[key]);
        
        if (checkersToRun.length === 0) {
            showDialog('Please enable at least one CTI checker by clicking on its card.');
            return;
        }

        resultContent.textContent = `Searching for ${iocType}: ${iocValue} using [${checkersToRun.join(', ')}]... Please wait.`;
        currentCtiData = null;
        
        resetCtiCards(); 

        try {
            const response = await fetch('/api/check', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    ioc_value: iocValue,
                    ioc_type: iocType,
                    file_name: fileName,
                    checkers: checkersToRun
                }),
            });
            if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
            currentCtiData = await response.json();
            
            if (currentCtiData.summary) {
                renderCtiCards(currentCtiData.summary);
            }

            applyTemplate(activeTemplateId || 'raw');

        } catch (error) {
            console.error('Search error:', error);
            resultContent.textContent = `Error during search: ${error.message}`;
            currentCtiData = null;
            resetCtiCards(true);
        }
    }

    /**
     * FUNGSI resetCtiCards
     * (Tidak berubah dari implementasi toggle sebelumnya)
     */
    function resetCtiCards(isError = false, specificCardId = null) {
        const defaultText = isError ? "Error" : "...";
        const defaultNum = isError ? "X" : "...";
        const defaultTotal = isError ? "X" : "...";

        const resetCard = (cardId, resetLogic) => {
            if (specificCardId && specificCardId !== cardId) return;
            const card = document.getElementById(`card-${cardId}`);
            if (card && !card.classList.contains('card-disabled')) {
                resetLogic(card);
            }
            else if (card && card.classList.contains('card-disabled')) {
                resetLogic(card, true); // Kirim flag 'disabled'
            }
        };

        resetCard('virustotal', (card, disabled) => {
            const num = disabled ? "N/A" : defaultNum;
            const total = disabled ? "" : `<span class="progress-total">/ ${defaultTotal}</span>`;
            card.querySelector('.progress-circle').style.setProperty('--progress-percent', '0%');
            card.querySelector('.progress-text').innerHTML = `${num} ${total}`;
        });

        resetCard('ctx', (card, disabled) => {
            const text = disabled ? "N/A" : defaultText;
            card.querySelector('.card-text-status').textContent = text;
            card.querySelector('.card-text-status').className = 'card-text-status';
            card.querySelector('.card-icon').className = 'card-icon default';
        });
        
        resetCard('ibm_xforce', (card, disabled) => {
            const text = disabled ? "N/A" : defaultText;
            card.querySelector('.card-text-risk').textContent = text;
            card.querySelector('.card-text-risk').className = 'card-text-risk';
        });

        resetCard('abuseipdb', (card, disabled) => {
            const text = disabled ? "N/A" : defaultText;
            card.querySelector('.card-text-risk').textContent = text;
            card.querySelector('.card-text-risk').className = 'card-text-risk';
        });

        resetCard('levelblue', (card, disabled) => {
            card.querySelector('.pulse-text').textContent = disabled ? 'N/A' : (defaultNum === '...' ? '...' : '0');
        });
    }


    /**
     * FUNGSI renderCtiCards
     * (Tidak berubah dari implementasi toggle sebelumnya)
     */
    function renderCtiCards(summary) {
        const vtCard = document.getElementById('card-virustotal');
        if (summary.virustotal && vtCard && !vtCard.classList.contains('card-disabled')) {
            const vt = summary.virustotal;
            const percent = (vt.total > 0) ? (vt.score / vt.total) * 100 : 0;
            vtCard.querySelector('.progress-circle').style.setProperty('--progress-percent', `${percent}%`);
            vtCard.querySelector('.progress-text').innerHTML = `${vt.score} <span class="progress-total">/ ${vt.total}</span>`;
        }

        const ctxCard = document.getElementById('card-ctx');
        if (summary.ctx && ctxCard && !ctxCard.classList.contains('card-disabled')) {
            const ctx = summary.ctx;
            const statusClass = ctx.status.toLowerCase().includes('malicious') ? 'malicious' : 'benign';
            ctxCard.querySelector('.card-text-status').textContent = ctx.status;
            ctxCard.querySelector('.card-text-status').className = `card-text-status ${statusClass}`;
            ctxCard.querySelector('.card-icon').className = `card-icon ${statusClass}`;
        }

        const ibmCard = document.getElementById('card-ibm_xforce');
        if (summary.ibm_xforce && ibmCard && !ibmCard.classList.contains('card-disabled')) {
            const ibm = summary.ibm_xforce;
            const riskClass = ibm.risk.toLowerCase();
            ibmCard.querySelector('.card-text-risk').textContent = ibm.risk;
            ibmCard.querySelector('.card-text-risk').className = `card-text-risk ${riskClass}`;
        }

        const abuseCard = document.getElementById('card-abuseipdb');
        if (summary.abuseipdb && abuseCard && !abuseCard.classList.contains('card-disabled')) {
            const abuseData = summary.abuseipdb;
            const scoreText = abuseData.score; // Ini bisa jadi string "50" atau "Auth Error"
            let riskClass = 'N/A'; // Default
            
            try {
                // Coba parse skor menjadi angka
                const scoreNum = parseInt(scoreText, 10);
                
                if (!isNaN(scoreNum)) {
                    // Jika berhasil parse angka
                    if (scoreNum >= 90) {
                        riskClass = 'high'; // Sangat berbahaya
                    } else if (scoreNum >= 1) {
                        riskClass = 'medium'; // Ada laporan
                    } else {
                        riskClass = 'low'; // Skor 0 (Bersih)
                    }
                    abuseCard.querySelector('.card-text-risk').textContent = `${scoreNum}`;
                } else {
                    // Jika isinya "Auth Error", "N/A", "Rate Limit", dll.
                    riskClass = 'error'; // Beri kelas error agar mudah terlihat
                    abuseCard.querySelector('.card-text-risk').textContent = scoreText;
                }
            } catch (e) {
                // Fallback jika ada error
                riskClass = 'error';
                abuseCard.querySelector('.card-text-risk').textContent = 'Error';
            }
            
            // Terapkan kelas (high, medium, low) untuk styling
            abuseCard.querySelector('.card-text-risk').className = `card-text-risk ${riskClass}`;
        }

        const otxCard = document.getElementById('card-levelblue');
        if (summary.levelblue && otxCard && !otxCard.classList.contains('card-disabled')) {
            const lb = summary.levelblue;
            otxCard.querySelector('.pulse-text').textContent = lb.pulses;
        }
    }
    
    // --- FUNGSI UTILITAS LAINNYA ---
    // (Tidak berubah)
    function applyTemplate(templateId) {
        if (templateId !== 'raw' && !currentCtiData) {
            showDialog('Please run a scan first to apply a template.');
            return;
        }
        activeTemplateId = templateId;
        const allTemplates = { ...baseTemplates, ...userTemplates };
        let finalContent = '';
        if (templateId === 'raw') {
            finalContent = currentCtiData ? currentCtiData.scan_output : '* Results will be displayed here after searching...';
        } else if (allTemplates[templateId]) {
            const templateContent = allTemplates[templateId].content;
            finalContent = replacePlaceholders(templateContent, currentCtiData);
        } else {
            finalContent = 'Template not found.';
        }
        resultContent.textContent = finalContent;
        updateActiveButton();
    }
    function replacePlaceholders(templateString, data) {
        const now = new Date();
        const date = now.toLocaleDateString('id-ID', { year: 'numeric', month: 'long', day: 'numeric' });
        const time = now.toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        return templateString
            .replace(/{{ioc_value}}/g, data.ioc_value || 'N/A')
            .replace(/{{filename}}/g, data.file_name || 'N/A')
            .replace(/{{hasil_cti}}/g, data.scan_output || 'No CTI results available.')
            .replace(/{{date}}/g, date)
            .replace(/{{time}}/g, time);
    }
    function updateActiveButton() {
        document.querySelectorAll('.template-btn-container').forEach(container => {
            const button = container.querySelector('.template-btn');
            if(button){
                button.classList.toggle('active', button.dataset.templateId === activeTemplateId);
            }
        });
    }
    function showDialog(message) {
        dialogMessage.textContent = message;
        dialogOverlay.style.display = 'flex';
    }

    // --- EVENT LISTENERS ---
    // (Tidak berubah)
    iocInput.addEventListener('keypress', (e) => e.key === 'Enter' && performSearch());
    filenameInput.addEventListener('keypress', (e) => e.key === 'Enter' && performSearch());
    copyButton.addEventListener('click', () => {
        navigator.clipboard.writeText(resultContent.textContent)
            .then(() => showDialog('Result copied to clipboard!'))
            .catch(err => {
                console.error('Copy failed:', err);
                showDialog('Failed to copy text.');
            });
    });
    saveTemplateBtn.addEventListener('click', saveNewTemplate);
    cancelTemplateBtn.addEventListener('click', () => addTemplateOverlay.style.display = 'none');
    dialogCloseBtn.addEventListener('click', () => dialogOverlay.style.display = 'none');

    // --- INISIALISASI ---
    loadTemplates();
    setupCardToggles(); // <-- PANGGIL FUNGSI BARU
    resetCtiCards();     // <-- Reset kartu saat load
});