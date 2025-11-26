package com.example.auth.JWT.Authentication.Project.controller;

import com.example.auth.JWT.Authentication.Project.entity.User;
import com.example.auth.JWT.Authentication.Project.payload.LoginRequest;
import com.example.auth.JWT.Authentication.Project.payload.LoginResponse;
import com.example.auth.JWT.Authentication.Project.payload.SignupRequest;
import com.example.auth.JWT.Authentication.Project.repository.UserRepository;
import com.example.auth.JWT.Authentication.Project.security.JwtUtils;
import com.example.auth.JWT.Authentication.Project.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
@RequiredArgsConstructor
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UserRepository userRepository;
    private final AuthService authService;
    private final AuthenticationManager authenticationManager;
    private final JwtUtils jwtUtils;
    private final UserDetailsService userDetailsService;

    @PostMapping("/signup")
    public ResponseEntity<?> register(@Valid @RequestBody SignupRequest request){
        log.info("signup body: username={}, passwordPresent={}", request.getUsername(), request.getPassword() != null);
        authService.register(request);
        return ResponseEntity.ok(Collections.singletonMap("message", "User Registered Successfully"));
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginRequest request) {
        // 1) Authenticate username/password
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword())
        );

        // 2) Put authentication into SecurityContext (optional but recommended)
        SecurityContextHolder.getContext().setAuthentication(authentication);

        // 3) Get user details and roles AFTER successful authentication
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        Set<String> rolesSet = userDetails.getAuthorities()
                .stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());

        // Convert to List<String> if jwtUtils expects a List

        List<String> rolesList = new ArrayList<>(rolesSet);

        // 4) Generate JWT (rolesList must not be null)
        String token = jwtUtils.generateToken(userDetails.getUsername(), rolesList);

        // 5) Build response (include token type)
        LoginResponse resp = new LoginResponse(token, "Bearer", userDetails.getUsername(), rolesSet);

        return ResponseEntity.ok(resp);
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(HttpServletRequest request){
        String header = request.getHeader("Authorization");
        if(header != null && header.startsWith("Bearer ")) {
            String token = header.substring(7);
            authService.logout(token);
        }
        return ResponseEntity.ok(Collections.singletonMap("message", "Logged Out"));
    }

    @GetMapping("/protected")
    public ResponseEntity<?> protectedEndpoint() {
        return ResponseEntity.ok(Collections.singletonMap("Message", "You are authenticated"));
    }

}
