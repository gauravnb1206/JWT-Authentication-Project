package com.example.auth.JWT.Authentication.Project.service;

import com.example.auth.JWT.Authentication.Project.entity.User;
import com.example.auth.JWT.Authentication.Project.payload.LoginRequest;
import com.example.auth.JWT.Authentication.Project.payload.SignupRequest;
import com.example.auth.JWT.Authentication.Project.repository.UserRepository;
import com.example.auth.JWT.Authentication.Project.security.JwtUtils;
import com.example.auth.JWT.Authentication.Project.security.TokenBlacklist;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtUtils jwtUtils;
    private final TokenBlacklist tokenBlacklist;
    private final long jwtExpirationMs; // used to blacklist tokens until their expiry

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       AuthenticationManager authenticationManager,
                       JwtUtils jwtUtils,
                       TokenBlacklist tokenBlacklist,
                       @Value("${jwt.expirationMs}") long jwtExpirationMs) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtUtils = jwtUtils;
        this.tokenBlacklist = tokenBlacklist;
        this.jwtExpirationMs = jwtExpirationMs;
    }

    /**
     * Register a new user. Throws RuntimeException on duplicate username (you can change to custom exception).
     * Password is hashed using PasswordEncoder (BCrypt).
     */
    public void register(SignupRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username is already taken");
        }

        if (request.getPassword() == null) {
            log.error("Register called with null password for username={}", request.getUsername());
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password is required");
        }

        log.debug("Encoding password for username={}", request.getUsername());
        String hashed = passwordEncoder.encode(request.getPassword());

        // Normalize and compute roles (default to ROLE_USER)
        Set<String> roles = Optional.ofNullable(request.getRoles())
                .filter(r -> !r.isEmpty())
                .map(rset -> rset.stream()
                        .map(String::trim)
                        .map(String::toUpperCase)
                        .map(r -> r.startsWith("ROLE_") ? r : "ROLE_" + r)
                        .collect(Collectors.toSet()))
                .orElseGet(() -> Set.of("ROLE_USER"));

        // whitelist check
        Set<String> allowed = Set.of("ROLE_USER", "ROLE_ADMIN");
        if (!allowed.containsAll(roles)) {
            throw new RuntimeException("Invalid roles: " + roles);
        }

        // Make a mutable copy to avoid any side effects from Set.of(...) immutability
        Set<String> rolesToSave = new HashSet<>(roles);

        User user = User.builder()
                .username(request.getUsername())
                .password(hashed)
                .roles(rolesToSave)   // <--- use computed roles here
                .build();

        log.debug("Saving user: username={}, roles={}, passwordPresent={}",
                user.getUsername(), user.getRoles(), user.getPassword() != null);
        userRepository.save(user);
    }


    /**
     * Authenticate user with AuthenticationManager. On success, generate JWT and return it.
     */
    public String login(LoginRequest request) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        // collect authorities/roles
        List<String> roles = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();

        return jwtUtils.generateToken(authentication.getName(), roles);
    }

    /**
     * Blacklist the provided token until it expires.
     */
    public void logout(String token) {
        tokenBlacklist.blacklistToken(token, jwtExpirationMs);
    }
}
