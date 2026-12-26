package com.comp417.ciphermail.crypto.attack;

import com.comp417.ciphermail.crypto.symmetric.WeakXorStreamCipher;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Blind brute-force attacker for Weak 1-Byte Repeating XOR Stream Cipher (Week 2).
 * Exhaustively tests all 255 non-zero byte keys and only succeeds when a key produces
 * strict valid UTF-8 readable plaintext (rejecting high-entropy AES/RSA ciphertexts).
 */
@Component
public class XorStreamBruteForceCracker {

    private static final String COMMON_LETTERS = "aeinrtolsdkumybcghpvwz";
    private static final Set<String> COMMON_WORDS = Set.of(
            "the", "and", "you", "for", "that", "with", "this", "from", "meet", "hello", "secret", "test", "code", "lab",
            "bir", "ve", "bu", "ile", "selam", "merhaba", "saat", "kanka", "mesaj", "gizli", "tamam", "naber", "deneme", "proje", "sifre"
    );

    public record CrackResult(boolean cracked, int discoveredKeyByte, String recoveredPlaintext, int keysTried, long durationMs) {
    }

    public CrackResult crack(String ciphertextBase64) {
        long startNs = System.nanoTime();
        byte[] cipherBytes = Base64.getDecoder().decode(ciphertextBase64);

        int bestKey = 0;
        String bestPlaintext = null;
        double bestScore = Double.NEGATIVE_INFINITY;

        for (int key = 1; key <= 255; key++) {
            byte[] decrypted = WeakXorStreamCipher.xorBytes(cipherBytes, (byte) key);
            String candidate = decodeStrictUtf8(decrypted);
            if (candidate == null || !isPlausiblePlaintext(candidate)) {
                continue;
            }
            double score = scoreCandidate(candidate);
            if (score > bestScore) {
                bestScore = score;
                bestKey = key;
                bestPlaintext = candidate;
            }
        }

        boolean cracked = bestPlaintext != null;
        return new CrackResult(cracked, bestKey, bestPlaintext, 255, elapsedMs(startNs));
    }

    private String decodeStrictUtf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException ex) {
            return null;
        }
    }

    private boolean isPlausiblePlaintext(String text) {
        if (text.isEmpty()) {
            return false;
        }
        int readable = 0;
        int lettersOrDigits = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c < 32 && c != '\n' && c != '\r' && c != '\t') || c == 127) {
                return false;
            }
            if (Character.isLetterOrDigit(c)) {
                lettersOrDigits++;
                readable++;
            } else if (c == ' ' || c == '\n' || c == '\r' || c == '\t'
                    || ".,!?:;-'\"()/@#%&+*_=".indexOf(c) >= 0) {
                readable++;
            }
        }
        return lettersOrDigits >= 1 && ((double) readable / text.length()) >= 0.88;
    }

    private double scoreCandidate(String text) {
        double score = 0;
        String lower = text.toLowerCase(Locale.ROOT);
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            int idx = COMMON_LETTERS.indexOf(c);
            if (idx >= 0) {
                score += (COMMON_LETTERS.length() - idx);
            } else if (c == ' ') {
                score += 18;
            } else if (Character.isLetterOrDigit(c)) {
                score += 10;
            }
        }
        for (String word : lower.split("[^a-z]+")) {
            if (COMMON_WORDS.contains(word)) {
                score += 60;
            }
        }
        return score;
    }

    private long elapsedMs(long startNs) {
        return Math.max(1L, (System.nanoTime() - startNs) / 1_000_000L);
    }
}
