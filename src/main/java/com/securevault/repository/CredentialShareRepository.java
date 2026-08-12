package com.securevault.repository;

import com.securevault.entity.CredentialShare;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CredentialShareRepository extends JpaRepository<CredentialShare, Long> {

    Optional<CredentialShare> findByCredentialIdAndSharedWithUserEmailAndActiveTrue(
            Long credentialId,
            String email
    );

    List<CredentialShare> findByOwnerEmailAndActiveTrue(String ownerEmail);

    List<CredentialShare> findBySharedWithUserEmailAndActiveTrue(String email);

    // OPTIMIZED: Fetch shares with credential, owner, and sharedWithUser in one query
    @Query("SELECT cs FROM CredentialShare cs " +
            "JOIN FETCH cs.credential c " +
            "JOIN FETCH c.user " +
            "JOIN FETCH cs.owner " +
            "JOIN FETCH cs.sharedWithUser " +
            "WHERE cs.sharedWithUser.email = :email AND cs.active = true")
    List<CredentialShare> findReceivedSharesWithDetails(@Param("email") String email);

    // OPTIMIZED: Fetch single share with all relations for permission updates
    @Query("SELECT cs FROM CredentialShare cs " +
            "JOIN FETCH cs.credential c " +
            "JOIN FETCH c.user " +
            "JOIN FETCH cs.owner " +
            "JOIN FETCH cs.sharedWithUser " +
            "WHERE cs.id = :shareId")
    Optional<CredentialShare> findByIdWithDetails(@Param("shareId") Long shareId);
}