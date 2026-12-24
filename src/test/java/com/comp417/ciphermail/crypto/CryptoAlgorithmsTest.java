package com.comp417.ciphermail.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.comp417.ciphermail.crypto.asymmetric.RsaOaepCipher;
import com.comp417.ciphermail.crypto.hash.Sha256Hash;
import com.comp417.ciphermail.crypto.hash.Sha512Hash;
import com.comp417.ciphermail.crypto.key.RsaKeyVault;
import com.comp417.ciphermail.crypto.key.RsaKeyVault.ProtectedKeyPair;
import com.comp417.ciphermail.crypto.password.BCryptPasswordHasher;
import com.comp417.ciphermail.crypto.signature.RsaSha256Signature;
import com.comp417.ciphermail.crypto.signature.RsaSha512Signature;
import com.comp417.ciphermail.crypto.symmetric.Aes128CbcCipher;
import com.comp417.ciphermail.crypto.symmetric.Aes256GcmCipher;
import com.comp417.ciphermail.crypto.symmetric.SymmetricCipher.EncryptedPayload;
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
    private final RsaOaepCipher rsaOaep = new RsaOaepCipher();
    private final Sha256Hash sha256 = new Sha256Hash();
    private final Sha512Hash sha512 = new Sha512Hash();
    private final RsaSha256Signature rsaSha256Sig = new RsaSha256Signature();
    private final RsaSha512Signature rsaSha512Sig = new RsaSha512Signature();

    @Test
    void bcryptHashesWithRandomSaltAndVerifies() {
        String h1 = passwordHasher.hash("Secret417!");
        String h2 = passwordHasher.hash("Secret417!");
        assertThat(h1).startsWith("$2a$12$").isNotEqualTo(h2);
        assertThat(passwordHasher.matches("Secret417!", h1)).isTrue();
        assertThat(passwordHasher.matches("WrongPass", h1)).isFalse();
    }

    @Test
    void aes256GcmAndAes128CbcEncryptDecryptAndDetectTampering() {
        SecretKey key256 = aes256Gcm.generateKey();
        EncryptedPayload gcmEnc = aes256Gcm.encrypt("Hello Agent Bob", key256);
        assertThat(aes256Gcm.decrypt(gcmEnc.ciphertextBase64(), gcmEnc.ivBase64(), key256))
                .isEqualTo("Hello Agent Bob");

        // Flip 1 byte in AES-256-GCM ciphertext -> AEAD immediately rejects
        String tamperedGcm = flipByte(gcmEnc.ciphertextBase64());
        assertThatThrownBy(() -> aes256Gcm.decrypt(tamperedGcm, gcmEnc.ivBase64(), key256))
                .isInstanceOf(CryptoException.class);

        SecretKey key128 = aes128Cbc.generateKey();
        EncryptedPayload cbcEnc = aes128Cbc.encrypt("Hello Agent Bob via CBC", key128);
        assertThat(aes128Cbc.decrypt(cbcEnc.ciphertextBase64(), cbcEnc.ivBase64(), key128))
                .isEqualTo("Hello Agent Bob via CBC");
    }

    @Test
    void rsaOaepKeyWrappingHashesAndSignaturesWorkEndToEnd() {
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

        // Wrap AES key for Bob; Bob decrypts it, Eve fails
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

        // SHA-512 + SHA512withRSA
        String hash512 = sha512.hash("Top Secret Message");
        assertThat(sha512.matches("Top Secret Message", hash512)).isTrue();
        String sig512 = rsaSha512Sig.sign(hash512, alicePriv);
        assertThat(rsaSha512Sig.verify(hash512, sig512, alicePub)).isTrue();
    }

    private String flipByte(String base64) {
        byte[] bytes = Base64.getDecoder().decode(base64);
        bytes[0] ^= (byte) 0xFF;
        return Base64.getEncoder().encodeToString(bytes);
    }
}
