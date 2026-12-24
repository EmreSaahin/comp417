(() => {
    const activeAgent = document.body.dataset.activeAgent || 'left';
    const currentUserEmail = (document.body.dataset.userEmail || '').toLowerCase();
    const sessionToken = document.body.dataset.token || '';

    // Agent cards & target switcher
    const leftNameEl = document.getElementById('left-agent-name');
    const leftEmailEl = document.getElementById('left-agent-email');
    const rightNameEl = document.getElementById('right-agent-name');
    const rightEmailEl = document.getElementById('right-agent-email');
    const cardLeft = document.getElementById('card-left');
    const cardRight = document.getElementById('card-right');
    const targetSelect = document.getElementById('target-user-select');
    const sendMailBtn = document.getElementById('send-mail-btn');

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

    // Channel wire
    const bridge = document.getElementById('channel-bridge');
    const wireAlgos = document.getElementById('wire-algos');
    const wireProgress = document.getElementById('wire-progress');
    const movingPacket = document.getElementById('moving-packet');
    const wireStatus = document.getElementById('wire-status');

    let liveState = null;
    let clockOffsetMs = 0;
    let lastDeliveredId = null;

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

    // ==================== TARGET AGENT SWITCHER ====================
    targetSelect?.addEventListener('change', () => {
        const opt = targetSelect.options[targetSelect.selectedIndex];
        const name = opt.dataset.name || opt.textContent;
        const email = opt.value;
        rightNameEl.textContent = name;
        rightEmailEl.textContent = email;
        if (sendMailBtn) {
            sendMailBtn.dataset.targetName = name;
            sendMailBtn.dataset.targetEmail = email;
        }
    });

    // ==================== LIVE SERVER CHANNEL SYNC ====================
    async function pollLiveChannel() {
        try {
            const data = await api('/api/channel/live');
            clockOffsetMs = data.serverNowEpochMs - Date.now();

            if (inboxBadge) {
                inboxBadge.textContent = data.unreadInboxCount;
                inboxBadge.classList.toggle('hidden', data.unreadInboxCount === 0);
            }

            if (data.active) {
                const isNew = !liveState || liveState.emailId !== data.emailId;
                liveState = data;
                if (isNew) {
                    const algos = data.cryptoSuiteLabel.split('+').map((s) => s.trim());
                    wireAlgos.innerHTML = algos
                        .map((a) => `<span class="algo-pill active-pill">${escapeHtml(a)}</span>`)
                        .join('');
                }
                // Update Hacker's left/right cards dynamically to whoever is communicating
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
        } catch (_) {
            // ignore transient network errors during polling
        }
    }

    function isRightToLeft(state) {
        // For a normal user (always on the left card), incoming mail travels Right -> Left!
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

    // ==================== COMPOSE & SEND (REAL BACKEND) ====================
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

    // ==================== INBOX & 4-STEP VERIFICATION (REAL BACKEND) ====================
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
                : '[Decryption blocked — tampered ciphertext rejected by AEAD authentication tag!]';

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

    // ==================== HACKER LIVE INTERCEPT & ATTACKS (REAL BACKEND) ====================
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
        hackerMethodPill.textContent = liveState.cryptoSuiteLabel;
        hackerStatusPill.className = liveState.tampered ? 'v-pill bad' : 'v-pill ok';
        hackerStatusPill.textContent = liveState.tampered ? 'Tampered' : 'Clean';
        hackerCiphertext.textContent = liveState.ciphertextPreview;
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
    document.querySelectorAll('.js-open-compose').forEach((b) => b.addEventListener('click', openComposeModal));
    document.querySelectorAll('.js-open-inbox').forEach((b) => b.addEventListener('click', openInboxModal));
    document.querySelectorAll('.js-open-hacker').forEach((b) => b.addEventListener('click', () => {
        hackerLog.classList.add('hidden');
        hackerModal.classList.remove('hidden');
        renderHackerModal();
    }));

    closeComposeBtn?.addEventListener('click', closeComposeModal);
    cancelComposeBtn?.addEventListener('click', closeComposeModal);
    composeModal?.addEventListener('click', (e) => { if (e.target === composeModal) closeComposeModal(); });

    closeInboxBtn?.addEventListener('click', () => inboxModal.classList.add('hidden'));
    inboxBackBtn?.addEventListener('click', loadInboxList);
    inboxModal?.addEventListener('click', (e) => { if (e.target === inboxModal) inboxModal.classList.add('hidden'); });

    closeHackerBtn?.addEventListener('click', () => hackerModal.classList.add('hidden'));
    hackerModal?.addEventListener('click', (e) => { if (e.target === hackerModal) hackerModal.classList.add('hidden'); });

    document.getElementById('atk-wrong-key')?.addEventListener('click', () => runHackerAttack('wrong-key'));
    document.getElementById('atk-tamper')?.addEventListener('click', () => runHackerAttack('tamper'));
    document.getElementById('atk-forge')?.addEventListener('click', () => runHackerAttack('forge'));
    document.getElementById('atk-restore')?.addEventListener('click', () => runHackerAttack('restore'));

    // Live polling + smooth 100ms animation loop
    pollLiveChannel();
    setInterval(pollLiveChannel, 1000);
    setInterval(animateWireFrame, 100);
})();
