package com.example.auth.JWT.Authentication.Project.controller;

import com.example.auth.JWT.Authentication.Project.entity.User;
import com.example.auth.JWT.Authentication.Project.repository.UserRepository;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/admin")
public class AdminController {
    private final UserRepository userRepository;

    public AdminController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @GetMapping("/users")
    public List<User> getAllUsers() {
        return userRepository.findAll();
    }

    @PostMapping("/promote/{username}")
    public String promoteToAdmin(@PathVariable String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));
        user.getRoles().add("ROLE_ADMIN");
        userRepository.save(user);
        return "User " + username + " promoted to ADMIN";
    }
}
