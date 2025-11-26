package com.example.auth.JWT.Authentication.Project.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Filter that runs once per request. It:
 *  - reads Authorization header,
 *  - validates JWT,
 *  - loads UserDetails,
 *  - builds and sets Authentication into SecurityContext.
 *
 * It explicitly skips authentication attempts for:
 *  - /api/auth/** endpoints (signup/login) and
 *  - OPTIONS requests (CORS preflight).
 */
public class JwtAuthFilter extends OncePerRequestFilter {

    private final JwtUtils jwtUtils;
    private final UserDetailsService userDetailsService;

    public JwtAuthFilter(JwtUtils jwtUtils, UserDetailsService userDetailsService) {
        this.jwtUtils = jwtUtils;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(@NonNull HttpServletRequest request,
                                    @NonNull HttpServletResponse response,
                                    @NonNull FilterChain filterChain)
            throws ServletException, IOException {

        try {
            String path = request.getServletPath();

            // Skip token validation for auth endpoints and OPTIONS (CORS preflight)
            if (path.startsWith("/api/auth/") || "OPTIONS".equalsIgnoreCase(request.getMethod())) {
                filterChain.doFilter(request, response);
                return;
            }

            String header = request.getHeader("Authorization");

            // header format: "Bearer <token>"
            if (StringUtils.hasText(header) && header.startsWith("Bearer ")) {
                String token = header.substring(7).trim();

                // validate the token
                if (jwtUtils.validateToken(token)) {
                    String username = jwtUtils.getUsernameFromToken(token);

                    if (username != null && SecurityContextHolder.getContext().getAuthentication() == null) {
                        // load user details from DB (or cache)
                        UserDetails userDetails = userDetailsService.loadUserByUsername(username);

                        // Create authentication token with authorities from userDetails
                        UsernamePasswordAuthenticationToken authentication =
                                new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());

                        // Set authentication in context
                        SecurityContextHolder.getContext().setAuthentication(authentication);
                    }
                }
            }
        } catch (Exception ex) {
            // Log the exception for debugging (don't leak sensitive data)
            logger.error("Could not set user authentication in security context", ex);
        }

        // continue filter chain (either authenticated or not)
        filterChain.doFilter(request, response);
    }
}
