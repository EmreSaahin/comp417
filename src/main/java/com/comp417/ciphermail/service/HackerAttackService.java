package com.comp417.ciphermail.service;

import com.comp417.ciphermail.crypto.asymmetric.AsymmetricCipher;
import com.comp417.ciphermail.crypto.asymmetric.RsaDirectMessageCipher;
import com.comp417.ciphermail.crypto.attack.CaesarBruteForceCracker;
import com.comp417.ciphermail.crypto.attack.XorStreamBruteForceCracker;
import com.comp417.ciphermail.crypto.signature.DigitalSignature;
import com.comp417.ciphermail.dto.AttackResultResponse;
import com.comp417.ciphermail.dto.AttackResultResponse.AttackStep;
import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.exception.AuthException;
import com.comp417.ciphermail.exception.CryptoException;
import com.comp417.ciphermail.model.EmailMessage;
import com.comp417.ciphermail.model.SecurityEventType;
import com.comp417.ciphermail.repository.EmailMessageRepository;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Live Blind MITM Hacker attack service (HACKER_ADMIN only).
 * Hacker does NOT inspect which encryption algorithm the sender chose; instead it runs
 * a genuine multi-stage cryptanalysis pipeline on the raw intercepted ciphertext:
 *   1. Payload & Shannon Entropy Analysis
 *   2. Blind Caesar (ROT-K) Brute-Force (25 shifts)
 *   3. Blind Repeating XOR Stream Brute-Force (255 byte keys)
 *   4. RSA-2048 Private Key & Modern Keyspace Attack
 */
@Service
public class HackerAttackService {

    private final EmailMessageRepository emailRepository;
    private final AsymmetricCipher rsaOaep;
    private final RsaDirectMessageCipher rsaDirectCipher;
    private final CaesarBruteForceCracker caesarCracker;
    private final XorStreamBruteForceCracker xorCracker;
    private final EmailService emailService;
    private final AuditLogService auditLogService;

    public HackerAttackService(EmailMessageRepository emailRepository,
                               AsymmetricCipher rsaOaep,
                               RsaDirectMessageCipher rsaDirectCipher,
                               CaesarBruteForceCracker caesarCracker,
                               XorStreamBruteForceCracker xorCracker,
                               EmailService emailService,
                               AuditLogService auditLogService) {
        this.emailRepository = emailRepository;
        this.rsaOaep = rsaOaep;
        this.rsaDirectCipher = rsaDirectCipher;
        this.caesarCracker = caesarCracker;
        this.xorCracker = xorCracker;
        this.emailService = emailService;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public AttackResultResponse attemptCrackOrWrongKey(SessionUser hacker, Long emailId) {
        requireHacker(hacker);
        EmailMessage msg = findEmail(emailId);
        long totalStartNs = System.nanoTime();
        List<AttackStep> steps = new ArrayList<>();

        // Phase 1: Blind Traffic & Shannon Entropy Analysis
        long p1Start = System.nanoTime();
        byte[] rawCipherBytes = Base64.getDecoder().decode(msg.getEncryptedBody());
        double entropy = shannonEntropy(rawCipherBytes);
        long p1Ms = elapsedMs(p1Start);
        String entropyHint = entropy < 5.0
                ? "Low entropy — classical/weak cipher suspected"
                : "High entropy — modern block/asymmetric cipher likely";
        steps.add(new AttackStep(
                "1. Entropy & Payload Analysis",
                String.format(Locale.US, "%d bytes captured · Shannon entropy: %.2f bits/byte (%s)",
                        rawCipherBytes.length, entropy, entropyHint),
                "PASS",
                p1Ms
        ));

        // Phase 2: Blind Attack #1 — Caesar (ROT-K) Brute-Force (25 shifts)
        CaesarBruteForceCracker.CrackResult caesar = caesarCracker.crack(msg.getEncryptedBody());
        if (caesar.cracked()) {
            long totalMs = elapsedMs(totalStartNs);
            steps.add(new AttackStep(
                    "2. Caesar (ROT-K) Brute-Force [25 keys]",
                    "MATCH FOUND! Shift K=" + caesar.discoveredShift() + " recovered readable plaintext (" + caesar.durationMs() + " ms CPU)",
                    "CRACKED",
                    caesar.durationMs()
            ));
            auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                    "Blind MITM CRACKED email #" + emailId + " at Phase 2 (Caesar ROT-K, K=" + caesar.discoveredShift() + ").");
            return new AttackResultResponse(
                    emailId,
                    "BRUTE_FORCE_CRACKED",
                    false,
                    "CRACKED via blind Caesar brute-force (K=" + caesar.discoveredShift() + ") in " + totalMs + " ms.",
                    msg.isTampered(),
                    msg.getEncryptedBody(),
                    "Caesar (ROT-K)",
                    caesar.recoveredPlaintext(),
                    totalMs,
                    steps
            );
        }
        steps.add(new AttackStep(
                "2. Caesar (ROT-K) Brute-Force [25 keys]",
                "No readable UTF-8 text found across 25 shifts (" + caesar.durationMs() + " ms) — not Caesar.",
                "FAIL",
                caesar.durationMs()
        ));

        // Phase 3: Blind Attack #2 — Weak XOR Stream Brute-Force (255 byte keys)
        XorStreamBruteForceCracker.CrackResult xor = xorCracker.crack(msg.getEncryptedBody());
        if (xor.cracked()) {
            long totalMs = elapsedMs(totalStartNs);
            String hexKey = String.format("0x%02X", xor.discoveredKeyByte());
            steps.add(new AttackStep(
                    "3. XOR Stream Brute-Force [255 keys]",
                    "MATCH FOUND! Key " + hexKey + " recovered readable plaintext (" + xor.durationMs() + " ms CPU)",
                    "CRACKED",
                    xor.durationMs()
            ));
            auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                    "Blind MITM CRACKED email #" + emailId + " at Phase 3 (Weak XOR Stream, key=" + hexKey + ").");
            return new AttackResultResponse(
                    emailId,
                    "BRUTE_FORCE_CRACKED",
                    false,
                    "CRACKED via blind XOR brute-force (Key=" + hexKey + ") in " + totalMs + " ms.",
                    msg.isTampered(),
                    msg.getEncryptedBody(),
                    "XOR Stream (1-Byte)",
                    xor.recoveredPlaintext(),
                    totalMs,
                    steps
            );
        }
        steps.add(new AttackStep(
                "3. XOR Stream Brute-Force [255 keys]",
                "0 valid UTF-8 candidates across 255 byte keys (" + xor.durationMs() + " ms) — not weak XOR.",
                "FAIL",
                xor.durationMs()
        ));

        // Phase 4: Blind Attack #3 — Private Key & Modern Keyspace Probe (RSA-2048 / AES)
        long p4Start = System.nanoTime();
        boolean unexpectedlyDecrypted = false;
        try {
            if ("DIRECT_RSA_2048".equals(msg.getEncryptedSymmetricKey())) {
                rsaDirectCipher.decryptMessage(msg.getEncryptedBody(), hacker.privateKey());
            } else {
                rsaOaep.decryptKey(msg.getEncryptedSymmetricKey(), hacker.privateKey());
            }
            unexpectedlyDecrypted = true;
        } catch (CryptoException ignored) {
            // Expected: RSA-2048 OAEP rejects wrong private key
        }
        long p4Ms = elapsedMs(p4Start);
        long totalMs = elapsedMs(totalStartNs);

        if (unexpectedlyDecrypted) {
            return AttackResultResponse.simple(emailId, "CRACK_ATTEMPT", false,
                    "Unexpectedly decrypted key.", msg.isTampered(), msg.getEncryptedBody());
        }

        steps.add(new AttackStep(
                "4. RSA Key & Modern Keyspace Probe",
                "RSA-2048 OAEP rejected Hacker's private key (" + p4Ms + " ms) · Brute-force infeasible (≥ 2^128 keys).",
                "BLOCKED",
                p4Ms
        ));

        auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                "Blind MITM cryptanalysis on email #" + emailId + " FAILED across all 4 phases (strong cipher).");

        return new AttackResultResponse(
                emailId,
                "CRACK_BLOCKED",
                true,
                "ATTACK FAILED! Cipher resisted all blind attacks (0 plaintext bytes leaked).",
                msg.isTampered(),
                msg.getEncryptedBody(),
                "UNBROKEN (Strong Cipher)",
                null,
                totalMs,
                steps
        );
    }

    @Transactional
    public AttackResultResponse tamperCiphertext(SessionUser hacker, Long emailId) {
        requireHacker(hacker);
        EmailMessage msg = findEmail(emailId);
        backupIfMissing(msg);

        msg.setDigitalSignature(msg.getOriginalDigitalSignature());
        byte[] bytes = Base64.getDecoder().decode(msg.getOriginalEncryptedBody());
        if (bytes.length > 0) {
            bytes[0] ^= (byte) 0xFF;
        }
        msg.setEncryptedBody(Base64.getEncoder().encodeToString(bytes));
        msg.setTampered(true);
        emailRepository.save(msg);

        auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                "MITM flipped byte 0 of ciphertext on email #" + emailId + ".");

        return AttackResultResponse.simple(emailId, "TAMPER_CIPHERTEXT", false,
                "MITM ATTACK INJECTED: Flipped byte 0 of ciphertext. Recipient will detect integrity failure!",
                true, msg.getEncryptedBody());
    }

    @Transactional
    public AttackResultResponse forgeSignature(SessionUser hacker, Long emailId) {
        requireHacker(hacker);
        EmailMessage msg = findEmail(emailId);
        backupIfMissing(msg);

        msg.setEncryptedBody(msg.getOriginalEncryptedBody());
        DigitalSignature signer = emailService.signatureAlgorithm();
        String forgedSignature = signer.sign(msg.getMessageHash(), hacker.privateKey());
        msg.setDigitalSignature(forgedSignature);
        msg.setTampered(true);
        emailRepository.save(msg);

        auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                "MITM replaced sender signature on email #" + emailId + " with Hacker's forged signature.");

        return AttackResultResponse.simple(emailId, "FORGE_SIGNATURE", false,
                "FORGED SIGNATURE INJECTED: Signed hash with Hacker's private key. Recipient's Step 4 will reject it!",
                true, msg.getEncryptedBody());
    }

    @Transactional
    public AttackResultResponse restorePacket(SessionUser hacker, Long emailId) {
        requireHacker(hacker);
        EmailMessage msg = findEmail(emailId);

        if (msg.getOriginalEncryptedBody() != null) {
            msg.setEncryptedBody(msg.getOriginalEncryptedBody());
        }
        if (msg.getOriginalDigitalSignature() != null) {
            msg.setDigitalSignature(msg.getOriginalDigitalSignature());
        }
        msg.setTampered(false);
        emailRepository.save(msg);

        auditLogService.record(hacker.email(), SecurityEventType.ATTACK_EXECUTED,
                "Restored original encrypted payload and signature on email #" + emailId + ".");

        return AttackResultResponse.simple(emailId, "RESTORE", true,
                "RESTORED: Clean ciphertext and authentic sender signature restored.",
                false, msg.getEncryptedBody());
    }

    private double shannonEntropy(byte[] data) {
        if (data.length == 0) {
            return 0.0;
        }
        int[] freq = new int[256];
        for (byte b : data) {
            freq[b & 0xFF]++;
        }
        double entropy = 0.0;
        for (int count : freq) {
            if (count > 0) {
                double p = (double) count / data.length;
                entropy -= p * (Math.log(p) / Math.log(2));
            }
        }
        return entropy;
    }

    private long elapsedMs(long startNs) {
        return Math.max(1L, (System.nanoTime() - startNs) / 1_000_000L);
    }

    private void requireHacker(SessionUser user) {
        if (user == null || !user.isHacker()) {
            throw new AuthException("Only the Hacker/Admin account can run MITM attacks.");
        }
    }

    private EmailMessage findEmail(Long emailId) {
        return emailRepository.findById(emailId)
                .orElseThrow(() -> new IllegalArgumentException("Packet #" + emailId + " not found."));
    }

    private void backupIfMissing(EmailMessage msg) {
        if (msg.getOriginalEncryptedBody() == null) {
            msg.setOriginalEncryptedBody(msg.getEncryptedBody());
        }
        if (msg.getOriginalDigitalSignature() == null) {
            msg.setOriginalDigitalSignature(msg.getDigitalSignature());
        }
    }
}
