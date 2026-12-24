package com.comp417.ciphermail.repository;

import com.comp417.ciphermail.model.EmailMessage;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface EmailMessageRepository extends JpaRepository<EmailMessage, Long> {

    List<EmailMessage> findByRecipientIdAndDeliverAtLessThanEqualOrderBySentAtDesc(Long recipientId, Instant now);

    long countByRecipientIdAndIsReadFalseAndDeliverAtLessThanEqual(Long recipientId, Instant now);

    Optional<EmailMessage> findFirstByDeliverAtAfterOrderBySentAtDesc(Instant now);

    List<EmailMessage> findTop20ByOrderBySentAtDesc();
}
