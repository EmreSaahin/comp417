package com.comp417.ciphermail.repository;

import com.comp417.ciphermail.model.SecurityAuditLog;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface SecurityAuditLogRepository extends JpaRepository<SecurityAuditLog, Long> {

    List<SecurityAuditLog> findTop50ByOrderByEventTimeDesc();
}
