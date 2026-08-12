package com.securevault.repository;

import com.securevault.entity.Credential;
import com.securevault.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface CredentialRepository extends JpaRepository<Credential, Long>, JpaSpecificationExecutor<Credential> {

    @Query("SELECT c FROM Credential c JOIN FETCH c.user WHERE c.id = :id AND c.deleted = false")
    Optional<Credential> findByIdWithOwner(@Param("id") Long id);

    @Query("SELECT c FROM Credential c JOIN FETCH c.user WHERE c.id = :id")
    Optional<Credential> findByIdWithOwnerIncludingDeleted(@Param("id") Long id);

    // Existing repository methods
    Optional<Credential> findByIdAndDeletedFalse(Long id);

    List<Credential> findByUserEmailAndDeletedFalse(String email);

    List<Credential> findByUserEmailAndDeletedTrue(String email);

    Optional<Credential> findByIdAndUserEmail(Long id, String email);

    Optional<Credential> findByIdAndUserEmailAndDeletedFalse(Long id, String email);

    List<Credential> findByUserAndDeletedFalse(User user);
    long countByUserEmailAndDeletedFalse(String email);

    long countByUserEmailAndDeletedFalseAndEncryptedPasswordIsNotNull(
            String email
    );
}