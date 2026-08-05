package com.securevault.repository;

import com.securevault.entity.CredentialShare;
import org.springframework.data.jpa.repository.JpaRepository;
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
}