package com.securevault.repository;

import com.securevault.entity.Credential;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CredentialRepository extends JpaRepository<Credential, Long>, JpaSpecificationExecutor<Credential> {

    List<Credential> findByUserEmailAndDeletedFalse(String email);

    Optional<Credential> findByIdAndUserEmailAndDeletedFalse(Long id, String email);

    Optional<Credential> findByIdAndUserEmail(Long id, String email);

    // Step 6: Fetch all soft-deleted records for Trash view
    List<Credential> findByUserEmailAndDeletedTrue(String email);
}