package com.securevault.specification;

import com.securevault.entity.Credential;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.util.StringUtils;

public class CredentialSpecification {

    public static Specification<Credential> filterCredentials(
            String email,
            String title,
            String username,
            String website) {

        return (root, query, criteriaBuilder) -> {
            var predicates = criteriaBuilder.conjunction();

            // Always enforce user scope for security
            predicates.getExpressions().add(
                    criteriaBuilder.equal(root.get("user").get("email"), email)
            );

            // Filter by Title (case-insensitive substring match)
            if (StringUtils.hasText(title)) {
                predicates.getExpressions().add(
                        criteriaBuilder.like(
                                criteriaBuilder.lower(root.get("title")),
                                "%" + title.toLowerCase() + "%"
                        )
                );
            }

            // Filter by Username (case-insensitive substring match)
            if (StringUtils.hasText(username)) {
                predicates.getExpressions().add(
                        criteriaBuilder.like(
                                criteriaBuilder.lower(root.get("username")),
                                "%" + username.toLowerCase() + "%"
                        )
                );
            }

            // Filter by Website (case-insensitive substring match)
            if (StringUtils.hasText(website)) {
                predicates.getExpressions().add(
                        criteriaBuilder.like(
                                criteriaBuilder.lower(root.get("website")),
                                "%" + website.toLowerCase() + "%"
                        )
                );
            }

            return predicates;
        };
    }
}