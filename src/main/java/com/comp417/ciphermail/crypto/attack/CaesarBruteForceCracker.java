package com.comp417.ciphermail.crypto.attack;

import com.comp417.ciphermail.crypto.symmetric.CaesarRotKCipher;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * Blind brute-force attacker for Caesar (ROT-K) from COMP417 Week 2 ("Attacking ROT-K").
 * First validates whether raw ciphertext bytes could plausibly be shifted UTF-8 text;
 * if not (e.g., binary AES/RSA/XOR ciphertext), rejects without false positives.
 */
@Component
public class CaesarBruteForceCracker {

    private static final String COMMON_LETTERS = "aeinrtolsdkumybcghpvwz";
    private static final Set<String> COMMON_WORDS = Set.of(
            "the", "and", "you", "for", "that", "with", "this", "from", "meet", "hello", "secret", "test", "code", "lab",
            "bir", "ve", "bu", "ile", "selam", "merhaba", "saat", "kanka", "mesaj", "gizli", "tamam", "naber", "deneme", "proje", "sifre"
    );

    public record CrackResult(boolean cracked, int discoveredShift, String recoveredPlaintext, int keysTried, long durationMs) {
    }

    public CrackResult crack(String ciphertextBase64) {
        long startNs = System.nanoTime();
        byte[] raw = Base64.getDecoder().decode(ciphertextBase64);

        String encodedText = decodeStrictUtf8(raw);
        if (encodedText == null || !isPlausibleCaesarText(encodedText)) {
            return new CrackResult(false, 0, null, 25, elapsedMs(startNs));
        }

        int bestShift = 1;
        String bestPlaintext = encodedText;
        double bestScore = Double.NEGATIVE_INFINITY;

        for (int shift = 1; shift <= 25; shift++) {
            String candidate = CaesarRotKCipher.shiftText(encodedText, 26 - shift);
            double score = scoreCandidate(candidate);
            if (score > bestScore) {
                bestScore = score;
                bestShift = shift;
                bestPlaintext = candidate;
            }
        }
        return new CrackResult(true, bestShift, bestPlaintext, 25, elapsedMs(startNs));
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

    private boolean isPlausibleCaesarText(String text) {
        if (text.isEmpty()) {
            return false;
        }
        int asciiLetters = 0;
        int readable = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if ((c < 32 && c != '\n' && c != '\r' && c != '\t') || c == 127) {
                return false;
            }
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                asciiLetters++;
                readable++;
            } else if (Character.isLetterOrDigit(c) || c == ' ' || c == '\n' || c == '\r' || c == '\t'
                    || ".,!?:;-'\"()/@#%&+*_=".indexOf(c) >= 0) {
                readable++;
            }
        }
        return asciiLetters >= 1 && ((double) readable / text.length()) >= 0.90;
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
                score += 12;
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
