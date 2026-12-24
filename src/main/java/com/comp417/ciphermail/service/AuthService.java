package com.comp417.ciphermail.service;

import com.comp417.ciphermail.crypto.key.RsaKeyVault;
import com.comp417.ciphermail.crypto.key.RsaKeyVault.ProtectedKeyPair;
import com.comp417.ciphermail.crypto.password.PasswordHasher;
import com.comp417.ciphermail.dto.SessionUser;
import com.comp417.ciphermail.exception.AuthException;
import com.comp417.ciphermail.model.SecurityEventType;
import com.comp417.ciphermail.model.User;
import com.comp417.ciphermail.model.UserRole;
import com.comp417.ciphermail.repository.UserRepository;
import java.security.PrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final long LOCKOUT_SECONDS = 120;

    private final UserRepository userRepository;
    private final PasswordHasher passwordHasher;
    private final RsaKeyVault rsaKeyVault;
    private final AuditLogService auditLogService;

    public AuthService(UserRepository userRepository,
                       PasswordHasher passwordHasher,
                       RsaKeyVault rsaKeyVault,
                       AuditLogService auditLogService) {
        this.userRepository = userRepository;
        this.passwordHasher = passwordHasher;
        this.rsaKeyVault = rsaKeyVault;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public User register(String fullName, String email, String password, String confirmPassword, UserRole role) {
        String cleanName = fullName == null ? "" : fullName.trim();
        String cleanEmail = normalizeEmail(email);

        if (cleanName.length() < 2) {
            throw new AuthException("Full name must be at least 2 characters.");
        }
        if (cleanEmail.isEmpty() || !cleanEmail.contains("@")) {
            throw new AuthException("Please enter a valid email address.");
        }
        if (password == null || password.length() < 8) {
            throw new AuthException("Password must be at least 8 characters long.");
        }
        if (!password.equals(confirmPassword)) {
            throw new AuthException("Passwords do not match.");
        }
        if (userRepository.existsByEmail(cleanEmail)) {
            throw new AuthException("An account with this email already exists.");
        }

        String passwordHash = passwordHasher.hash(password);
        ProtectedKeyPair keyPair = rsaKeyVault.generateProtectedKeyPair(password);

        User user = new User();
        user.setFullName(cleanName);
        user.setEmail(cleanEmail);
        user.setPasswordHash(passwordHash);
        user.setRole(role);
        user.setPublicKey(keyPair.publicKeyBase64());
        user.setEncryptedPrivateKey(keyPair.encryptedPrivateKeyBase64());
        user.setPrivateKeySalt(keyPair.saltBase64());
        user.setPrivateKeyIv(keyPair.ivBase64());

        User saved = userRepository.save(user);
        auditLogService.record(cleanEmail, SecurityEventType.REGISTER,
                "Registered with BCrypt password hash and RSA-2048 key pair (" + role + ").");
        return saved;
    }

    @Transactional(noRollbackFor = AuthException.class)
    public SessionUser login(String email, String password) {
        String cleanEmail = normalizeEmail(email);
        User user = userRepository.findByEmail(cleanEmail).orElse(null);

        if (user == null) {
            auditLogService.record(cleanEmail, SecurityEventType.LOGIN_FAILED, "Login failed: unknown email.");
            throw new AuthException("Invalid email or password.");
        }

        Instant now = Instant.now();
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
            long secondsLeft = Math.max(1, Duration.between(now, user.getLockedUntil()).getSeconds());
            auditLogService.record(cleanEmail, SecurityEventType.LOGIN_FAILED,
                    "Blocked login while account locked (" + secondsLeft + "s left).");
            throw new AuthException("Account temporarily locked. Try again in " + secondsLeft + " seconds.");
        }

        if (!passwordHasher.matches(password, user.getPasswordHash())) {
            int attempts = user.getFailedLoginAttempts() + 1;
            if (attempts >= MAX_FAILED_ATTEMPTS) {
                user.setFailedLoginAttempts(0);
                user.setLockedUntil(now.plusSeconds(LOCKOUT_SECONDS));
                userRepository.save(user);
                auditLogService.record(cleanEmail, SecurityEventType.ACCOUNT_LOCKED,
                        "Account locked for " + LOCKOUT_SECONDS + "s after " + MAX_FAILED_ATTEMPTS + " failed logins.");
                throw new AuthException("Too many failed attempts. Account locked for " + LOCKOUT_SECONDS + " seconds.");
            } else {
                user.setFailedLoginAttempts(attempts);
                userRepository.save(user);
                int remaining = MAX_FAILED_ATTEMPTS - attempts;
                auditLogService.record(cleanEmail, SecurityEventType.LOGIN_FAILED,
                        "Invalid password (" + attempts + "/" + MAX_FAILED_ATTEMPTS + ").");
                throw new AuthException("Invalid email or password. " + remaining + " attempt(s) remaining.");
            }
        }

        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        PrivateKey privateKey = rsaKeyVault.unlockPrivateKey(
                user.getEncryptedPrivateKey(),
                user.getPrivateKeySalt(),
                user.getPrivateKeyIv(),
                password
        );

        auditLogService.record(cleanEmail, SecurityEventType.LOGIN_SUCCESS,
                "Password hash verified and RSA-2048 private key unlocked.");

        return new SessionUser(user.getId(), user.getFullName(), user.getEmail(), user.getRole(), privateKey);
    }

    @Transactional(readOnly = true)
    public List<User> listStandardUsers() {
        return userRepository.findByRoleOrderByFullNameAsc(UserRole.USER);
    }

    public static String normalizeEmail(String email) {
        return email == null ? "" : email.trim().toLowerCase(Locale.ROOT);
    }
}
