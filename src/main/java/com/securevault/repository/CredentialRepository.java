package com.securevault.repository;

import com.securevault.entity.Credential;
import com.securevault.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CredentialRepository extends JpaRepository<Credential, Long>, JpaSpecificationExecutor<Credential> {

    // Add this method:
    Optional<Credential> findByIdAndDeletedFalse(Long id);

    // Existing repository methods
    List<Credential> findByUserEmailAndDeletedFalse(String email);
    List<Credential> findByUserEmailAndDeletedTrue(String email);
    Optional<Credential> findByIdAndUserEmail(Long id, String email);
    Optional<Credential> findByIdAndUserEmailAndDeletedFalse(Long id, String email);
    List<Credential> findByUserAndDeletedFalse(User user);
}