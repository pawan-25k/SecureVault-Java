package com.securevault.repository;

import com.securevault.entity.AuditLog;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public interface AuditLogRepository extends JpaRepository<AuditLog, Long> {

    long countByActionAndPerformedByAndTimestampAfter(
            String action,
            String performedBy,
            LocalDateTime timestamp
    );
    boolean existsByPerformedByAndUserAgentAndActionIn(
            String performedBy,
            String userAgent,
            java.util.List<String> actions
    );
    Page<AuditLog> findByPerformedByOrderByTimestampDesc(
            String performedBy,
            Pageable pageable
    );
    long countByActionAndPerformedBy(
            String action,
            String performedBy
    );

    List<AuditLog> findTop10ByPerformedByAndActionInOrderByTimestampDesc(
            String performedBy,
            List<String> actions
    );
    long countByPerformedByAndAction(
            String performedBy,
            String action
    );

    long countByPerformedByAndRiskLevel(
            String performedBy,
            String riskLevel
    );

    List<AuditLog> findTop10ByPerformedByAndActionOrderByTimestampDesc(
            String performedBy,
            String action
    );
    List<AuditLog> findTop10ByPerformedByOrderByTimestampDesc(
            String performedBy
    );
}