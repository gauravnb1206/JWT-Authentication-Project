package com.example.auth.JWT.Authentication.Project.config;

import com.example.auth.JWT.Authentication.Project.entity.User;
import com.example.auth.JWT.Authentication.Project.repository.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Set;

@Configuration
public class DataInitializer {

    @Bean
    CommandLineRunner init(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        return args -> {
            if (!userRepository.existsByUsername("admin")) {
                User admin = User.builder()

                        .username("admin")
                .password(passwordEncoder.encode("AdminPass123"))
                .roles(Set.of("ROLE_ADMIN"))
                        .build();

                userRepository.save(admin);
                System.out.println("✅ Admin user created: admin / AdminPass123");
            } else {
                System.out.println("ℹ️ Admin user already exists.");
            }
        };
    }
}
