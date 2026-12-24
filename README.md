# CipherMail — COMP417 Introduction to Cryptography

Confidential and authentic email system built with **Spring Boot**, **Thymeleaf**, **H2 Embedded Database**, and **built-in Java JCA/JCE & Spring Security Crypto** primitives.

## Features
- **User Registration & Authentication:** Salted `BCrypt` (cost 12) password hashing, 5-attempt brute-force lockout, and per-tab server-side session tokens.
- **Modular Cryptographic Architecture (1 Algorithm = 1 Class):**
  - `crypto/password/` — `BCryptPasswordHasher`
  - `crypto/symmetric/` — `Aes256GcmCipher` (AES-256-GCM), `Aes128CbcCipher` (AES-128-CBC)
  - `crypto/asymmetric/` — `RsaOaepCipher` (RSA-2048 OAEP with SHA-256)
  - `crypto/hash/` — `Sha256Hash`, `Sha512Hash`
  - `crypto/signature/` — `RsaSha256Signature`, `RsaSha512Signature`
  - `crypto/key/` — `RsaKeyVault` (RSA-2048 key pairs + PBKDF2WithHmacSHA256 & AES-256-GCM private key protection)
- **3-Agent Live Channel & MITM Hacker Console:**
  - Users select their encryption suite (`AES-256 + RSA + SHA-256`, `AES-128 + RSA + SHA-256`, `AES-256 + RSA + SHA-512`) when composing mail.
  - Messages travel across the channel over a 60-second live transit window.
  - The `HACKER_ADMIN` account intercepts encrypted traffic in real time and can test **Wrong-Key Decryption**, **MITM Ciphertext Tampering**, **Forged Signature**, and **Restore**.
  - Recipients verify every delivered email across 4 explicit steps: Key Decryption, Message Decryption, Hash Integrity, and Digital Signature Verification.

## Quick Start

### Prerequisites
- Java 17+
- Maven 3.9+

### Run Locally
```bash
mvn spring-boot:run
```
Open: **http://localhost:8080/login**

### Build Executable JAR
```bash
mvn clean package
java -jar target/ciphermail.jar
```

### Demo Accounts (Auto-initialized on first startup)
| Agent | Email | Password | Role |
|---|---|---|---|
| Agent Alice | `alice@ciphermail.com` | `Alice1234!` | `USER` |
| Agent Bob | `bob@ciphermail.com` | `Bob1234!` | `USER` |
| Agent Eve | `hacker@ciphermail.com` | `Hacker1234!` | `HACKER_ADMIN` |

*(You can also register new accounts at `/register`.)*

### H2 Database Console
- URL: **http://localhost:8080/h2-console**
- JDBC URL: `jdbc:h2:file:./data/ciphermaildb`
- User Name: `sa`
- Password: *(leave empty)*
