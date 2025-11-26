package com.example.auth.JWT.Authentication.Project.config;

import com.example.auth.JWT.Authentication.Project.security.JwtAuthFilter;
import com.example.auth.JWT.Authentication.Project.security.JwtUtils;
import com.example.auth.JWT.Authentication.Project.security.TokenBlacklist;
import com.example.auth.JWT.Authentication.Project.service.CustomUserDetailsService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    private final JwtUtils jwtUtils;
    private final CustomUserDetailsService userDetailsService;
    private final TokenBlacklist tokenBlacklist; // if your JwtAuthFilter needs it, adjust constructor

    public SecurityConfig(JwtUtils jwtUtils,
                          CustomUserDetailsService userDetailsService,
                          TokenBlacklist tokenBlacklist) {
        this.jwtUtils = jwtUtils;
        this.userDetailsService = userDetailsService;
        this.tokenBlacklist = tokenBlacklist;
    }

    /**
     * PasswordEncoder bean - used to hash passwords on signup and compare during authentication.
     * BCrypt is recommended for password storage.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * DaoAuthenticationProvider - ties together UserDetailsService and PasswordEncoder.
     * This provider is used by AuthenticationManager to authenticate username/password.
     */
    @Bean
    public DaoAuthenticationProvider daoAuthenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
        provider.setUserDetailsService(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder());
        return provider;
    }

    /**
     * Expose AuthenticationManager so other beans (like AuthService) can call authenticationManager.authenticate(...)
     * Spring will wire it so that the DaoAuthenticationProvider above is used.
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration authConfig) throws Exception {
        return authConfig.getAuthenticationManager();
    }

    /**
     * Create the JWT filter. The filter will validate tokens and populate SecurityContext.
     * If your JwtAuthFilter constructor requires TokenBlacklist, add it here.
     */
    @Bean
    public JwtAuthFilter jwtAuthFilter() {
        // If JwtAuthFilter constructor requires TokenBlacklist, adjust: new JwtAuthFilter(jwtUtils, userDetailsService, tokenBlacklist)
        return new JwtAuthFilter(jwtUtils, userDetailsService);
    }

    /**
     * Main security filter chain configured with modern lambda-style DSL.
     * - CSRF disabled (acceptable for stateless header-token REST APIs)
     * - Stateless session management
     * - CORS enabled (see corsConfigurationSource bean)
     * - Public endpoints: /api/auth/**  (signup/login/logout)
     * - All other endpoints require authentication
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                // disable CSRF for stateless APIs; if you use cookie-based auth, do not disable
                .csrf(AbstractHttpConfigurer::disable)

                // enable CORS (CorsConfigurationSource bean below)
                .cors(cors -> {})

                // stateless session, JWT handles auth per request
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // authorization rules
                .authorizeHttpRequests(auth -> auth
                        // allow unauthenticated access to auth endpoints
                        .requestMatchers("/api/auth/**").permitAll()
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        // allow OPTIONS preflight (useful for browsers)
                        .requestMatchers(HttpMethod.OPTIONS).permitAll()

                        // example: permit H2 console in dev (remove in production)
                        .requestMatchers("/h2-console/**").permitAll()

                        // everything else requires authentication
                        .anyRequest().authenticated()
                );

        // If you use H2 console in dev, allow frame embedding
        http.headers(headers -> headers.frameOptions(frame -> frame.sameOrigin()));

        // Register JWT filter BEFORE UsernamePasswordAuthenticationFilter so Spring uses SecurityContext we set
        http.addFilterBefore(jwtAuthFilter(), UsernamePasswordAuthenticationFilter.class);

        // Make sure our DaoAuthenticationProvider is used by the AuthenticationManager
        http.authenticationProvider(daoAuthenticationProvider());

        return http.build();
    }

    /**
     * CORS configuration source. Adjust origins as per your frontend dev/prod domains.
     * For development you may set allowedOrigins to "*" but in production set explicit domains.
     */
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(List.of("http://localhost:3000")); // allow your frontend origin(s)
        configuration.setAllowedMethods(List.of("GET","POST","PUT","DELETE","OPTIONS"));
        configuration.setAllowedHeaders(List.of("Authorization","Cache-Control","Content-Type"));
        configuration.setAllowCredentials(true); // if sending cookies; for token-in-header this can be false
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
