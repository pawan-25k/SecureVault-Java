package com.securevault.specification;

import com.securevault.entity.Credential;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

public class CredentialSpecification {

    public static Specification<Credential> filterCredentials(
            String email,
            String title,
            String username,
            String website) {

        return (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();

            // 1. MUST NOT BE DELETED (Soft delete condition)
            predicates.add(cb.isFalse(root.get("deleted")));

            // 2. MUST BELONG TO USER
            predicates.add(cb.equal(root.get("user").get("email"), email));

            // 3. Filter by Title
            if (StringUtils.hasText(title)) {
                predicates.add(
                        cb.like(cb.lower(root.get("title")), "%" + title.toLowerCase() + "%")
                );
            }

            // 4. Filter by Username
            if (StringUtils.hasText(username)) {
                predicates.add(
                        cb.like(cb.lower(root.get("username")), "%" + username.toLowerCase() + "%")
                );
            }

            // 5. Filter by Website
            if (StringUtils.hasText(website)) {
                predicates.add(
                        cb.like(cb.lower(root.get("website")), "%" + website.toLowerCase() + "%")
                );
            }

            return cb.and(predicates.toArray(new Predicate[0]));
        };
    }
}