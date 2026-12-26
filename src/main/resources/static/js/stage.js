(() => {
    const activeAgent = document.body.dataset.activeAgent || 'left';
    const currentUserEmail = (document.body.dataset.userEmail || '').toLowerCase();
    const sessionToken = document.body.dataset.token || '';

    // Agent cards & presence indicators
    const leftNameEl = document.getElementById('left-agent-name');
    const leftEmailEl = document.getElementById('left-agent-email');
    const rightNameEl = document.getElementById('right-agent-name');
    const rightEmailEl = document.getElementById('right-agent-email');
    const statusLeftEl = document.getElementById('status-left');
    const statusRightEl = document.getElementById('status-right');
    const statusEveEl = document.getElementById('status-eve');
    const cardLeft = document.getElementById('card-left');
    const cardRight = document.getElementById('card-right');
    const sendMailBtn = document.getElementById('send-mail-btn');

    // Agent B Picker modal
    const pickerModal = document.getElementById('agent-picker-modal');
    const closePickerBtn = document.getElementById('close-picker-btn');
    const pickerListEl = document.getElementById('agent-picker-list');

    // Compose modal
    const composeModal = document.getElementById('compose-modal');
    const modalTitle = document.getElementById('modal-title');
    const modalTargetEmail = document.getElementById('modal-target-email');
    const composeForm = document.getElementById('compose-form');
    const closeComposeBtn = document.getElementById('close-modal-btn');
    const cancelComposeBtn = document.getElementById('cancel-modal-btn');

    // Inbox modal
    const inboxModal = document.getElementById('inbox-modal');
    const closeInboxBtn = document.getElementById('close-inbox-btn');
    const inboxListEl = document.getElementById('inbox-list');
    const inboxDetailEl = document.getElementById('inbox-detail');
    const inboxBackBtn = document.getElementById('inbox-back-btn');
    const inboxBadge = document.getElementById('inbox-badge');

    // Hacker modal
    const hackerModal = document.getElementById('hacker-modal');
    const closeHackerBtn = document.getElementById('close-hacker-btn');
    const hackerAttackBtn = document.getElementById('hacker-attack-btn');
    const hackerBadge = document.getElementById('hacker-packet-badge');
    const hackerEmpty = document.getElementById('hacker-empty');
    const hackerActive = document.getElementById('hacker-active');
    const hackerRouteLabel = document.getElementById('hacker-route-label');
    const hackerMethodPill = document.getElementById('hacker-method-pill');
    const hackerStatusPill = document.getElementById('hacker-status-pill');
    const hackerCiphertext = document.getElementById('hacker-ciphertext');
    const hackerLog = document.getElementById('hacker-log');
    const crackConsole = document.getElementById('crack-console');
    const crackConsoleTitle = document.getElementById('crack-console-title');
    const crackTimer = document.getElementById('crack-timer');
    const crackProgressBar = document.getElementById('crack-progress-bar');
    const crackStepsList = document.getElementById('crack-steps-list');
    const crackVerdict = document.getElementById('crack-verdict');
    const atkCrackBtn = document.getElementById('atk-crack');

    // Channel wire
    const bridge = document.getElementById('channel-bridge');
    const wireAlgos = document.getElementById('wire-algos');
    const wireProgress = document.getElementById('wire-progress');
    const movingPacket = document.getElementById('moving-packet');
    const wireStatus = document.getElementById('wire-status');

    let liveState = null;
    let onlineEmailSet = new Set();
    let clockOffsetMs = 0;
    let lastDeliveredId = null;
    let crackedEmailId = null;
    let crackedDetectedLabel = null;
    let crackedWasBlocked = false;
    let isCracking = false;

    function escapeHtml(str) {
        return String(str ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;');
    }

    function formatTime(iso) {
        if (!iso) return '';
        return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    }

    function formatCountdown(sec) {
        const m = String(Math.floor(sec / 60)).padStart(2, '0');
        const s = String(sec % 60).padStart(2, '0');
        return `${m}:${s}`;
    }

    async function api(url, options = {}) {
        const headers = {
            ...(options.headers || {}),
            'X-Auth-Token': sessionToken
        };
        const res = await fetch(url, { ...options, headers });
        if (res.status === 401) {
            window.location.href = '/login';
            throw new Error('Session expired');
        }
        const data = await res.json();
        if (!res.ok) {
            throw new Error(data.message || 'Request failed');
        }
        return data;
    }

    function setPresencePill(el, online) {
        if (!el) return;
        el.classList.toggle('online', online);
        el.classList.toggle('offline', !online);
        const label = el.querySelector('span:last-child');
        if (label) label.textContent = online ? 'Online' : 'Offline';
    }

    function refreshAllCardPresence() {
        const leftEmail = (leftEmailEl?.textContent || '').trim().toLowerCase();
        const rightEmail = (rightEmailEl?.textContent || '').trim().toLowerCase();
        setPresencePill(statusLeftEl, onlineEmailSet.has(leftEmail));
        setPresencePill(statusRightEl, onlineEmailSet.has(rightEmail));
        setPresencePill(statusEveEl, onlineEmailSet.has('hacker@ciphermail.com'));
    }

    // ==================== AGENT B PICKER MODAL ====================
    async function openAgentPicker() {
        if (activeAgent !== 'left') return;
        pickerModal.classList.remove('hidden');
        await loadAgentPickerList();
    }

    async function loadAgentPickerList() {
        if (!pickerModal || pickerModal.classList.contains('hidden')) return;
        try {
            const agents = await api('/api/users/agents');
            const selectedEmail = (rightEmailEl?.textContent || '').trim().toLowerCase();

            if (agents.length === 0) {
                pickerListEl.innerHTML = '<div class="inbox-empty">No other registered users yet.</div>';
                return;
            }

            pickerListEl.innerHTML = agents.map((a) => {
                const isSelected = a.email.toLowerCase() === selectedEmail;
                return `
                    <div class="picker-row ${isSelected ? 'selected' : ''}"
                         data-name="${escapeHtml(a.fullName)}"
                         data-email="${escapeHtml(a.email)}">
                        <div class="picker-row-info">
                            <strong>${escapeHtml(a.fullName)} ${isSelected ? '✓' : ''}</strong>
                            <small>${escapeHtml(a.email)}</small>
                        </div>
                        <span class="presence-pill ${a.online ? 'online' : 'offline'}">
                            <span class="p-dot"></span><span>${a.online ? 'Online' : 'Offline'}</span>
                        </span>
                    </div>
                `;
            }).join('');

            pickerListEl.querySelectorAll('.picker-row').forEach((row) => {
                row.addEventListener('click', () => {
                    selectAgentB(row.dataset.name, row.dataset.email);
                    pickerModal.classList.add('hidden');
                });
            });
        } catch (err) {
            pickerListEl.innerHTML = `<div class="inbox-empty">${escapeHtml(err.message)}</div>`;
        }
    }

    function selectAgentB(fullName, email) {
        rightNameEl.textContent = fullName;
        rightEmailEl.textContent = email;
        if (sendMailBtn) {
            sendMailBtn.dataset.targetName = fullName;
            sendMailBtn.dataset.targetEmail = email;
        }
        refreshAllCardPresence();
    }

    // Click anywhere on Agent B card (except the Send Mail icon) to open the Agent Picker
    cardRight?.addEventListener('click', (e) => {
        if (activeAgent !== 'left') return;
        if (e.target.closest('.js-open-compose')) return;
        openAgentPicker();
    });

    // ==================== LIVE SERVER CHANNEL SYNC ====================
    async function pollLiveChannel() {
        try {
            const data = await api('/api/channel/live');
            clockOffsetMs = data.serverNowEpochMs - Date.now();
            onlineEmailSet = new Set((data.onlineEmails || []).map((e) => e.toLowerCase()));

            if (inboxBadge) {
                inboxBadge.textContent = data.unreadInboxCount;
                inboxBadge.classList.toggle('hidden', data.unreadInboxCount === 0);
            }

            if (data.active) {
                const isNew = !liveState || liveState.emailId !== data.emailId;
                liveState = data;
                if (isNew) {
                    if (activeAgent === 'eve') {
                        wireAlgos.innerHTML = '<span class="algo-pill unknown-pill">CIPHER: UNKNOWN</span>';
                        resetCrackConsole();
                    } else {
                        const algos = data.cryptoSuiteLabel.split('+').map((s) => s.trim());
                        wireAlgos.innerHTML = algos
                            .map((a) => `<span class="algo-pill active-pill">${escapeHtml(a)}</span>`)
                            .join('');
                    }
                }
                if (activeAgent === 'eve') {
                    leftNameEl.textContent = data.senderName;
                    leftEmailEl.textContent = data.senderEmail;
                    rightNameEl.textContent = data.recipientName;
                    rightEmailEl.textContent = data.recipientEmail;
                }
                updateHackerIndicator(true);
                renderHackerModal();
            } else {
                if (liveState && liveState.active && lastDeliveredId !== liveState.emailId) {
                    lastDeliveredId = liveState.emailId;
                    wireStatus.textContent = liveState.tampered
                        ? `🚨 Delivered (Tampered!) → ${liveState.recipientName}`
                        : `✅ Delivered to ${liveState.recipientName}`;
                    const targetCard = isRightToLeft(liveState) ? cardLeft : cardRight;
                    targetCard?.classList.add('delivered-glow');
                    setTimeout(() => targetCard?.classList.remove('delivered-glow'), 3000);
                }
                liveState = null;
                bridge.classList.remove('is-transmitting', 'is-rtl');
                movingPacket.classList.add('hidden');
                wireProgress.style.width = '0%';
                updateHackerIndicator(false);
                renderHackerModal();
            }

            refreshAllCardPresence();
            if (pickerModal && !pickerModal.classList.contains('hidden')) {
                loadAgentPickerList();
            }
        } catch (_) {
            // ignore transient polling errors
        }
    }

    function isRightToLeft(state) {
        return activeAgent === 'left' && state.recipientEmail.toLowerCase() === currentUserEmail;
    }

    function animateWireFrame() {
        if (!liveState || !liveState.active) return;

        const nowMs = Date.now() + clockOffsetMs;
        const totalMs = Math.max(1000, liveState.deliverAtEpochMs - liveState.sentAtEpochMs);
        const elapsedMs = Math.max(0, nowMs - liveState.sentAtEpochMs);
        const ratio = Math.min(elapsedMs / totalMs, 1);
        const remainingSec = Math.max(0, Math.ceil((liveState.deliverAtEpochMs - nowMs) / 1000));
        const rtl = isRightToLeft(liveState);

        bridge.classList.add('is-transmitting');
        bridge.classList.toggle('is-rtl', rtl);
        movingPacket.classList.remove('hidden');
        movingPacket.classList.toggle('packet-tampered', Boolean(liveState.tampered));

        const posPercent = rtl ? (1 - ratio) * 100 : ratio * 100;
        movingPacket.style.left = `${posPercent}%`;
        wireProgress.style.width = `${ratio * 100}%`;

        const prefix = liveState.tampered ? '⚠️ Tampered Packet' : '📦 In Transit';
        wireStatus.textContent = `${prefix} → ${liveState.recipientName} (${formatCountdown(remainingSec)})`;
    }

    function updateHackerIndicator(inTransit) {
        if (!hackerBadge || !hackerAttackBtn) return;
        hackerBadge.classList.toggle('hidden', !inTransit);
        hackerAttackBtn.classList.toggle('pulse-crimson', inTransit);
    }

    // ==================== COMPOSE & SEND ====================
    function openComposeModal() {
        const targetName = sendMailBtn?.dataset.targetName || rightNameEl.textContent;
        const targetEmail = sendMailBtn?.dataset.targetEmail || rightEmailEl.textContent;
        modalTitle.textContent = `Send to ${targetName}`;
        modalTargetEmail.textContent = targetEmail;
        composeModal.classList.remove('hidden');
        document.getElementById('mail-subject').focus();
    }

    function closeComposeModal() {
        composeModal.classList.add('hidden');
    }

    composeForm?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = composeForm.querySelector('button[type="submit"]');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Encrypting...';
        try {
            const payload = {
                recipientEmail: modalTargetEmail.textContent.trim(),
                cryptoSuite: document.getElementById('crypto-suite').value,
                subject: document.getElementById('mail-subject').value.trim(),
                body: document.getElementById('mail-body').value
            };
            const data = await api('/api/emails', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            composeForm.reset();
            closeComposeModal();
            clockOffsetMs = data.serverNowEpochMs - Date.now();
            liveState = data;
            const algos = data.cryptoSuiteLabel.split('+').map((s) => s.trim());
            wireAlgos.innerHTML = algos
                .map((a) => `<span class="algo-pill active-pill">${escapeHtml(a)}</span>`)
                .join('');
            animateWireFrame();
        } catch (err) {
            alert(err.message);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = '🔒 Encrypt & Send';
        }
    });

    // ==================== INBOX & 4-STEP VERIFICATION ====================
    async function openInboxModal() {
        inboxModal.classList.remove('hidden');
        await loadInboxList();
    }

    async function loadInboxList() {
        inboxDetailEl.classList.add('hidden');
        inboxListEl.classList.remove('hidden');
        inboxListEl.innerHTML = '<div class="inbox-empty">Loading...</div>';

        try {
            const items = await api('/api/emails/inbox');
            if (items.length === 0) {
                inboxListEl.innerHTML = '<div class="inbox-empty">No delivered messages yet.</div>';
                return;
            }
            inboxListEl.innerHTML = items.map((m) => `
                <div class="inbox-row ${m.read ? '' : 'unread'}" data-id="${m.id}">
                    <div class="inbox-row-top">
                        <strong>${escapeHtml(m.senderName)} (${escapeHtml(m.senderEmail)})</strong>
                        <span class="inbox-time">${formatTime(m.sentAt)}</span>
                    </div>
                    <div class="inbox-row-subject">${escapeHtml(m.subject)}</div>
                    <div class="inbox-row-tags">
                        <span class="algo-pill active-pill">${escapeHtml(m.cryptoSuiteLabel)}</span>
                        ${m.tampered ? '<span class="v-pill bad">⚠ Alert</span>' : '<span class="v-pill ok">🔒 Encrypted</span>'}
                    </div>
                </div>
            `).join('');

            inboxListEl.querySelectorAll('.inbox-row').forEach((row) => {
                row.addEventListener('click', () => openEmailDetail(Number(row.dataset.id)));
            });
        } catch (err) {
            inboxListEl.innerHTML = `<div class="inbox-empty">${escapeHtml(err.message)}</div>`;
        }
    }

    async function openEmailDetail(id) {
        try {
            const d = await api(`/api/emails/${id}`);
            document.getElementById('inbox-detail-subject').textContent = d.subject;
            document.getElementById('inbox-detail-method').textContent = d.cryptoSuiteLabel;
            document.getElementById('inbox-detail-from').textContent = `From: ${d.senderName} (${d.senderEmail})`;
            document.getElementById('inbox-detail-time').textContent = formatTime(d.sentAt);

            const pill = (ok, label) => `<span class="v-pill ${ok ? 'ok' : 'bad'}">${ok ? '✓' : '✕'} ${label}</span>`;
            document.getElementById('inbox-verify-row').innerHTML =
                pill(d.keyDecrypted, 'Key') +
                pill(d.messageDecrypted, 'Decrypt') +
                pill(d.hashMatches, 'Hash') +
                pill(d.signatureValid, 'Signature');

            const errBox = document.getElementById('inbox-error-box');
            if (d.errorMessage) {
                errBox.textContent = d.errorMessage;
                errBox.classList.remove('hidden');
            } else {
                errBox.classList.add('hidden');
            }

            document.getElementById('inbox-detail-body').textContent = d.decryptedBody !== null
                ? d.decryptedBody
                : '[Decryption blocked — tampered ciphertext rejected!]';

            document.getElementById('cd-cipher').textContent = d.encryptedBody;
            document.getElementById('cd-key').textContent = d.encryptedSymmetricKey;
            document.getElementById('cd-stored-hash').textContent = d.storedHash;
            document.getElementById('cd-computed-hash').textContent = d.computedHash || '(unavailable)';
            document.getElementById('cd-sig').textContent = d.digitalSignature;

            inboxListEl.classList.add('hidden');
            inboxDetailEl.classList.remove('hidden');
            pollLiveChannel();
        } catch (err) {
            alert(err.message);
        }
    }

    // ==================== HACKER LIVE INTERCEPT (BLIND MITM) ====================
    function sleep(ms) {
        return new Promise((resolve) => setTimeout(resolve, ms));
    }

    function resetCrackConsole() {
        crackedEmailId = null;
        crackedDetectedLabel = null;
        crackedWasBlocked = false;
        isCracking = false;
        crackConsole?.classList.add('hidden');
        crackVerdict?.classList.add('hidden');
        if (crackStepsList) crackStepsList.innerHTML = '';
        if (crackProgressBar) {
            crackProgressBar.style.width = '0%';
            crackProgressBar.classList.remove('bar-blocked');
        }
        if (atkCrackBtn) {
            atkCrackBtn.disabled = false;
            atkCrackBtn.textContent = '💥 Crack Message';
        }
    }

    function renderHackerModal() {
        if (!hackerModal || hackerModal.classList.contains('hidden')) return;
        if (!liveState || !liveState.active) {
            hackerRouteLabel.textContent = 'No active packet';
            hackerEmpty.classList.remove('hidden');
            hackerActive.classList.add('hidden');
            return;
        }
        hackerEmpty.classList.add('hidden');
        hackerActive.classList.remove('hidden');
        hackerRouteLabel.textContent = `${liveState.senderEmail} → ${liveState.recipientEmail}`;

        // Blind MITM: Hacker does NOT know the cipher until/unless cryptanalysis runs!
        if (crackedEmailId === liveState.emailId && crackedDetectedLabel) {
            hackerMethodPill.className = crackedWasBlocked
                ? 'algo-pill active-pill'
                : 'algo-pill cracked-pill';
            hackerMethodPill.textContent = crackedWasBlocked
                ? `Cipher: ${crackedDetectedLabel}`
                : `Detected: ${crackedDetectedLabel}`;
        } else {
            hackerMethodPill.className = 'algo-pill unknown-pill';
            hackerMethodPill.textContent = 'Cipher: UNKNOWN';
        }

        hackerStatusPill.className = liveState.tampered ? 'v-pill bad' : 'v-pill ok';
        hackerStatusPill.textContent = liveState.tampered ? 'Tampered' : 'Clean';
        hackerCiphertext.textContent = liveState.ciphertextPreview;
    }

    async function runBlindCrackSequence() {
        if (!liveState || !liveState.emailId || isCracking) return;
        const targetEmailId = liveState.emailId;
        isCracking = true;
        crackedEmailId = null;
        crackedDetectedLabel = null;

        hackerLog.classList.add('hidden');
        crackConsole.classList.remove('hidden');
        crackVerdict.classList.add('hidden');
        crackStepsList.innerHTML = '';
        crackProgressBar.style.width = '8%';
        crackProgressBar.classList.remove('bar-blocked');
        crackConsoleTitle.textContent = 'Running Blind Cryptanalysis...';
        atkCrackBtn.disabled = true;
        atkCrackBtn.textContent = '⏳ Cracking...';

        const startedAt = performance.now();
        const timerHandle = setInterval(() => {
            const secs = (performance.now() - startedAt) / 1000;
            crackTimer.textContent = `⏱ ${secs.toFixed(2)}s`;
        }, 50);

        try {
            const res = await api(`/api/hacker/packets/${targetEmailId}/crack`, { method: 'POST' });
            const steps = res.steps || [];
            const phaseDelays = [750, 950, 1200, 1100];

            for (let i = 0; i < steps.length; i++) {
                const step = steps[i];
                const row = document.createElement('div');
                row.className = 'crack-step';
                row.innerHTML = `
                    <div class="crack-step-top">
                        <span class="crack-step-phase">${escapeHtml(step.phase)}</span>
                        <span class="step-badge running">SCANNING...</span>
                    </div>
                    <div class="crack-step-detail">Testing blindly against raw intercepted ciphertext...</div>
                `;
                crackStepsList.appendChild(row);

                const pct = Math.min(92, Math.round(((i + 0.5) / steps.length) * 100));
                crackProgressBar.style.width = `${pct}%`;

                await sleep(phaseDelays[i] || 900);

                const badgeClass = step.status.toLowerCase();
                row.querySelector('.step-badge').className = `step-badge ${badgeClass}`;
                row.querySelector('.step-badge').textContent = step.status;
                row.querySelector('.crack-step-detail').textContent = step.detail;
                crackProgressBar.style.width = `${Math.round(((i + 1) / steps.length) * 100)}%`;
            }

            clearInterval(timerHandle);
            const totalElapsedSec = ((performance.now() - startedAt) / 1000).toFixed(2);
            crackTimer.textContent = `⏱ ${totalElapsedSec}s`;

            crackedEmailId = targetEmailId;
            crackedDetectedLabel = res.detectedCipher || (res.blocked ? 'UNBROKEN' : 'WEAK CIPHER');
            crackedWasBlocked = Boolean(res.blocked);

            if (!res.blocked) {
                crackConsoleTitle.textContent = '💥 Cipher Cracked!';
                crackVerdict.className = 'crack-verdict cracked';
                crackVerdict.innerHTML = `
                    <strong>CRACKED (${escapeHtml(res.detectedCipher)})</strong> · Scan Time: <strong>${totalElapsedSec}s</strong> (Brute-Force CPU: <strong>${res.totalDurationMs} ms</strong>)
                    <div class="crack-plaintext">Recovered Plaintext: "${escapeHtml(res.recoveredPlaintext)}"</div>
                `;
            } else {
                crackConsoleTitle.textContent = '🛡️ Attack Blocked';
                crackProgressBar.classList.add('bar-blocked');
                crackVerdict.className = 'crack-verdict blocked';
                crackVerdict.innerHTML = `
                    <strong>UNBREAKABLE CIPHER</strong> · Scan Time: <strong>${totalElapsedSec}s</strong> (CPU: ${res.totalDurationMs} ms)<br>
                    All blind attacks failed — 0 plaintext bytes exposed.
                `;
            }
            crackVerdict.classList.remove('hidden');
            renderHackerModal();
        } catch (err) {
            clearInterval(timerHandle);
            crackConsole.classList.add('hidden');
            hackerLog.textContent = `[ERROR] ${err.message}`;
            hackerLog.classList.remove('hidden');
        } finally {
            isCracking = false;
            atkCrackBtn.disabled = false;
            atkCrackBtn.textContent = '💥 Crack Message';
        }
    }

    async function runHackerAttack(action) {
        if (!liveState || !liveState.emailId) return;
        try {
            const res = await api(`/api/hacker/packets/${liveState.emailId}/${action}`, { method: 'POST' });
            liveState.tampered = res.tampered;
            liveState.ciphertextPreview = res.currentCiphertext;
            renderHackerModal();
            hackerLog.textContent = `[${res.attackType}] ${res.message}`;
            hackerLog.classList.remove('hidden');
            animateWireFrame();
        } catch (err) {
            hackerLog.textContent = `[ERROR] ${err.message}`;
            hackerLog.classList.remove('hidden');
        }
    }

    // ==================== EVENT WIRING ====================
    document.querySelectorAll('.js-open-compose').forEach((b) => b.addEventListener('click', (e) => {
        e.stopPropagation();
        openComposeModal();
    }));
    document.querySelectorAll('.js-open-inbox').forEach((b) => b.addEventListener('click', openInboxModal));
    document.querySelectorAll('.js-open-hacker').forEach((b) => b.addEventListener('click', () => {
        hackerLog.classList.add('hidden');
        hackerModal.classList.remove('hidden');
        renderHackerModal();
    }));

    closePickerBtn?.addEventListener('click', () => pickerModal.classList.add('hidden'));
    pickerModal?.addEventListener('click', (e) => { if (e.target === pickerModal) pickerModal.classList.add('hidden'); });

    closeComposeBtn?.addEventListener('click', closeComposeModal);
    cancelComposeBtn?.addEventListener('click', closeComposeModal);
    composeModal?.addEventListener('click', (e) => { if (e.target === composeModal) closeComposeModal(); });

    closeInboxBtn?.addEventListener('click', () => inboxModal.classList.add('hidden'));
    inboxBackBtn?.addEventListener('click', loadInboxList);
    inboxModal?.addEventListener('click', (e) => { if (e.target === inboxModal) inboxModal.classList.add('hidden'); });

    closeHackerBtn?.addEventListener('click', () => hackerModal.classList.add('hidden'));
    hackerModal?.addEventListener('click', (e) => { if (e.target === hackerModal) hackerModal.classList.add('hidden'); });

    document.getElementById('atk-crack')?.addEventListener('click', runBlindCrackSequence);
    document.getElementById('atk-tamper')?.addEventListener('click', () => runHackerAttack('tamper'));
    document.getElementById('atk-forge')?.addEventListener('click', () => runHackerAttack('forge'));
    document.getElementById('atk-restore')?.addEventListener('click', () => runHackerAttack('restore'));

    // Live polling + smooth animation loop
    pollLiveChannel();
    setInterval(pollLiveChannel, 1000);
    setInterval(animateWireFrame, 100);
})();
