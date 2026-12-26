package com.comp417.ciphermail.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.comp417.ciphermail.crypto.asymmetric.RsaDirectMessageCipher;
import com.comp417.ciphermail.crypto.asymmetric.RsaOaepCipher;
import com.comp417.ciphermail.crypto.attack.CaesarBruteForceCracker;
import com.comp417.ciphermail.crypto.attack.XorStreamBruteForceCracker;
import com.comp417.ciphermail.crypto.hash.Sha256Hash;
import com.comp417.ciphermail.crypto.key.RsaKeyVault;
import com.comp417.ciphermail.crypto.key.RsaKeyVault.ProtectedKeyPair;
import com.comp417.ciphermail.crypto.password.BCryptPasswordHasher;
import com.comp417.ciphermail.crypto.signature.RsaSha256Signature;
import com.comp417.ciphermail.crypto.symmetric.Aes128CbcCipher;
import com.comp417.ciphermail.crypto.symmetric.Aes256GcmCipher;
import com.comp417.ciphermail.crypto.symmetric.CaesarRotKCipher;
import com.comp417.ciphermail.crypto.symmetric.SymmetricCipher.EncryptedPayload;
import com.comp417.ciphermail.crypto.symmetric.WeakXorStreamCipher;
import com.comp417.ciphermail.exception.CryptoException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class CryptoAlgorithmsTest {

    private final BCryptPasswordHasher passwordHasher = new BCryptPasswordHasher();
    private final RsaKeyVault keyVault = new RsaKeyVault();
    private final Aes256GcmCipher aes256Gcm = new Aes256GcmCipher();
    private final Aes128CbcCipher aes128Cbc = new Aes128CbcCipher();
    private final CaesarRotKCipher caesarCipher = new CaesarRotKCipher();
    private final WeakXorStreamCipher weakXorCipher = new WeakXorStreamCipher();
    private final CaesarBruteForceCracker caesarCracker = new CaesarBruteForceCracker();
    private final XorStreamBruteForceCracker xorCracker = new XorStreamBruteForceCracker();
    private final RsaOaepCipher rsaOaep = new RsaOaepCipher();
    private final RsaDirectMessageCipher rsaDirectCipher = new RsaDirectMessageCipher();
    private final Sha256Hash sha256 = new Sha256Hash();
    private final RsaSha256Signature rsaSha256Sig = new RsaSha256Signature();

    @Test
    void bcryptHashesWithRandomSaltAndVerifies() {
        String h1 = passwordHasher.hash("Secret417!");
        String h2 = passwordHasher.hash("Secret417!");
        assertThat(h1).startsWith("$2a$12$").isNotEqualTo(h2);
        assertThat(passwordHasher.matches("Secret417!", h1)).isTrue();
        assertThat(passwordHasher.matches("WrongPass", h1)).isFalse();
    }

    @Test
    void aes256AndAes128EncryptDecryptAndDetectTampering() {
        SecretKey key256 = aes256Gcm.generateKey();
        EncryptedPayload gcmEnc = aes256Gcm.encrypt("Hello Agent Bob", key256);
        assertThat(aes256Gcm.decrypt(gcmEnc.ciphertextBase64(), gcmEnc.ivBase64(), key256))
                .isEqualTo("Hello Agent Bob");

        String tamperedGcm = flipByte(gcmEnc.ciphertextBase64());
        assertThatThrownBy(() -> aes256Gcm.decrypt(tamperedGcm, gcmEnc.ivBase64(), key256))
                .isInstanceOf(CryptoException.class);

        SecretKey key128 = aes128Cbc.generateKey();
        EncryptedPayload cbcEnc = aes128Cbc.encrypt("Hello Agent Bob via AES-128", key128);
        assertThat(aes128Cbc.decrypt(cbcEnc.ciphertextBase64(), cbcEnc.ivBase64(), key128))
                .isEqualTo("Hello Agent Bob via AES-128");
    }

    @Test
    void weakWeek2CiphersAreCrackedViaBruteForce() {
        String secretMessage = "Hello Bob meet at the secret lab with the code";

        SecretKey caesarKey = caesarCipher.generateKey();
        EncryptedPayload caesarEnc = caesarCipher.encrypt(secretMessage, caesarKey);
        assertThat(caesarCipher.decrypt(caesarEnc.ciphertextBase64(), caesarEnc.ivBase64(), caesarKey))
                .isEqualTo(secretMessage);
        assertThat(caesarCracker.crack(caesarEnc.ciphertextBase64()).recoveredPlaintext())
                .isEqualTo(secretMessage);

        SecretKey xorKey = weakXorCipher.generateKey();
        EncryptedPayload xorEnc = weakXorCipher.encrypt(secretMessage, xorKey);
        assertThat(weakXorCipher.decrypt(xorEnc.ciphertextBase64(), xorEnc.ivBase64(), xorKey))
                .isEqualTo(secretMessage);
        assertThat(xorCracker.crack(xorEnc.ciphertextBase64()).recoveredPlaintext())
                .isEqualTo(secretMessage);
    }

    @Test
    void rsaDirectMessageEncryptionKeyWrappingHashAndSignatureWorkEndToEnd() {
        ProtectedKeyPair alicePair = keyVault.generateProtectedKeyPair("AlicePass!1");
        ProtectedKeyPair bobPair = keyVault.generateProtectedKeyPair("BobPass!1");
        ProtectedKeyPair evePair = keyVault.generateProtectedKeyPair("EvePass!1");

        PublicKey alicePub = keyVault.decodePublicKey(alicePair.publicKeyBase64());
        PrivateKey alicePriv = keyVault.unlockPrivateKey(
                alicePair.encryptedPrivateKeyBase64(), alicePair.saltBase64(), alicePair.ivBase64(), "AlicePass!1");
        PublicKey bobPub = keyVault.decodePublicKey(bobPair.publicKeyBase64());
        PrivateKey bobPriv = keyVault.unlockPrivateKey(
                bobPair.encryptedPrivateKeyBase64(), bobPair.saltBase64(), bobPair.ivBase64(), "BobPass!1");
        PrivateKey evePriv = keyVault.unlockPrivateKey(
                evePair.encryptedPrivateKeyBase64(), evePair.saltBase64(), evePair.ivBase64(), "EvePass!1");

        // Direct RSA-2048 multi-block message encryption (including Turkish UTF-8 characters)
        String longMessage = "Merhaba Bob! ".repeat(25) + "COMP417 gizli şifreli mesaj ğüşıöç.";
        String rsaEncrypted = rsaDirectCipher.encryptMessage(longMessage, bobPub);
        assertThat(rsaDirectCipher.decryptMessage(rsaEncrypted, bobPriv)).isEqualTo(longMessage);
        assertThatThrownBy(() -> rsaDirectCipher.decryptMessage(rsaEncrypted, evePriv))
                .isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> rsaDirectCipher.decryptMessage(flipByte(rsaEncrypted), bobPriv))
                .isInstanceOf(CryptoException.class);

        // RSA-OAEP symmetric key wrapping
        SecretKey sessionKey = aes256Gcm.generateKey();
        String wrappedKey = rsaOaep.encryptKey(sessionKey, bobPub);
        assertThat(rsaOaep.decryptKey(wrappedKey, bobPriv).getEncoded()).isEqualTo(sessionKey.getEncoded());
        assertThatThrownBy(() -> rsaOaep.decryptKey(wrappedKey, evePriv))
                .isInstanceOf(CryptoException.class);

        // SHA-256 + SHA256withRSA
        String hash256 = sha256.hash("Top Secret Message");
        assertThat(sha256.matches("Top Secret Message", hash256)).isTrue();
        assertThat(sha256.matches("Altered Message", hash256)).isFalse();
        String sig256 = rsaSha256Sig.sign(hash256, alicePriv);
        assertThat(rsaSha256Sig.verify(hash256, sig256, alicePub)).isTrue();
        assertThat(rsaSha256Sig.verify(hash256, rsaSha256Sig.sign(hash256, evePriv), alicePub)).isFalse();
    }

    private String flipByte(String base64) {
        byte[] bytes = Base64.getDecoder().decode(base64);
        bytes[0] ^= (byte) 0xFF;
        return Base64.getEncoder().encodeToString(bytes);
    }
}
