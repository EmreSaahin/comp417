package com.comp417.ciphermail.service;

import com.comp417.ciphermail.model.SecurityAuditLog;
import com.comp417.ciphermail.model.SecurityEventType;
import com.comp417.ciphermail.repository.SecurityAuditLogRepository;
import java.util.List;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditLogService {

    private final SecurityAuditLogRepository auditLogRepository;

    public AuditLogService(SecurityAuditLogRepository auditLogRepository) {
        this.auditLogRepository = auditLogRepository;
    }

    @Transactional
    public void record(String userEmail, SecurityEventType type, String details) {
        String safeEmail = (userEmail == null || userEmail.isBlank()) ? "anonymous" : userEmail.trim();
        auditLogRepository.save(new SecurityAuditLog(safeEmail, type, details));
    }

    @Transactional(readOnly = true)
    public List<SecurityAuditLog> recentLogs() {
        return auditLogRepository.findTop50ByOrderByEventTimeDesc();
    }
}
