package com.example.auth.JWT.Authentication.Project.entity;


import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.*;

import java.util.HashSet;
import java.util.Set;

@Builder
@Setter
@Getter
@AllArgsConstructor
@NoArgsConstructor
@Entity
@Table(name = "users",
        uniqueConstraints = { @UniqueConstraint(columnNames = "username") })
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // username must be unique
    @Column(nullable = false, unique = true, length = 100)
    private String username;

    // store hashed password (BCrypt) - never store plain text
    @Column(nullable = false)
    private String password;

    /**
     * Roles stored as a simple collection of strings.
     * Using ElementCollection simplifies schema for small role lists:
     *   users table + user_roles table (user_id, role)
     *
     * FetchType.EAGER: we load roles with the user immediately because
     * Spring Security often needs roles during authentication/authorization.
     * For many users and many roles, consider LAZY or a separate Role entity.
     */
    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_roles", joinColumns = @JoinColumn(name = "user_id"))
    @Column(name = "role", nullable = false, length = 50)
    private Set<String> roles = new HashSet<>();



}
