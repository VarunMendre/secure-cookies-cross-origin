// ============================================================================
// SERVER-SIDE AUTHENTICATION API - SameSite Cookie Demonstration
// ============================================================================
// This Express.js server demonstrates how SameSite=None cookies work with
// cross-site fetch requests (top-level navigation).
//
// Key concepts demonstrated:
// 1. HTTPS server with SSL (REQUIRED for SameSite=None)
// 2. CORS middleware for cross-site request handling
// 3. Cookie-based session authentication
// 4. Protected endpoints requiring valid session cookies
// ============================================================================

import https from "https";
import express from "express";
import cookieParser from "cookie-parser";
import { readFileSync } from "fs";

const app = express();
const PORT = 443; // HTTPS port - MANDATORY for SameSite=None cookies

// ============================================================================
// MIDDLEWARE SETUP
// ============================================================================

// Middleware 1: Parse URL-encoded form data (e.g., from HTML forms)
app.use(express.urlencoded({ extended: false }));

// Middleware 2: Parse cookies from incoming requests
// This populates req.cookies object so we can access cookies like req.cookies.sid
app.use(cookieParser());

// ============================================================================
// CORS MIDDLEWARE - Cross-Origin Resource Sharing Configuration
// ============================================================================
//
// Why CORS matters for SameSite cookies:
// By default, browsers block cookies in cross-site requests for security.
// These headers tell the browser it's OK to include cookies in CORS requests.
//
// Critical headers for SameSite=None cookie handling:
// 1. Access-Control-Allow-Origin: Which domain can make cross-site requests
// 2. Access-Control-Allow-Credentials: MUST be "true" to allow cookies
//
// Without "Access-Control-Allow-Credentials: true", fetch() will fail to
// include cookies even if you specify credentials: "include"
// ============================================================================

app.use((req, res, next) => {
  // Allow requests from this specific client domain
  res.setHeader("Access-Control-Allow-Origin", "http://locals.com:5500");

  // This header MUST be present for SameSite=None cookies to work
  res.setHeader("Access-Control-Allow-Credentials", "true");

  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  next();
});

// ============================================================================
// AUTHENTICATION MIDDLEWARE - Session Verification
// ============================================================================
//
// Purpose: Protect endpoints by verifying a valid session cookie exists
//
// Logic:
// - Allow request if SID cookie is present → User is authenticated
// - Allow request if accessing /login endpoint → Anyone can login
// - Deny request → Return 401 Unauthorized
//
// In production:
// - Verify the SID cookie's actual value (e.g., look up in database)
// - Check if session has expired
// - Validate CSRF tokens if applicable
// ============================================================================

const authMiddleware = (req, res, next) => {
  // Check if SID cookie exists OR if this is a login request
  if (req.cookies.sid || req.url === "/login") {
    return next(); // Proceed to the actual route handler
  }

  // User is not authenticated - reject the request
  return res.status(401).json({ error: "Not logged in!" });
};

// ============================================================================
// GET /user - Protected Endpoint (Requires Authentication)
// ============================================================================
//
// This endpoint demonstrates how:
// 1. The authMiddleware ensures only authenticated users can access it
// 2. The SID cookie is received from the client (included via credentials: "include")
// 3. The server validates the session and returns user data
//
// Why the cookie is included in this cross-site request:
// 1. Client calls fetch("https://api.local.com/user", { credentials: "include" })
// 2. Server set the cookie with SameSite=None and Secure=true during login
// 3. Server sent Access-Control-Allow-Credentials: true header
// 4. Browser now allows the cookie in this cross-site request
// 5. The cookie is automatically sent by the browser with the request
//
// In production:
// - Use req.cookies.sid to look up the session in a database
// - Fetch and return the actual user data from your database
// - Add error handling for invalid/expired sessions
// ============================================================================

app.get("/user", authMiddleware, (req, res) => {
  // Return user data
  // Note: In a real app, you would query a database using req.cookies.sid
  res.json({
    name: "Varun Mendre",
    email: "varun@gmail.com",
  });
});

// ============================================================================
// POST /login - Login Endpoint (Authentication Route)
// ============================================================================
//
// This endpoint demonstrates SameSite=None cookie configuration.
//
// What happens:
// 1. Client makes a cross-site POST request to /login
// 2. Server authenticates the user (simplified: no actual auth in this demo)
// 3. Server sets a session cookie with specific SameSite configuration
// 4. Cookie is now stored in the browser and included in future requests
//
// CRITICAL: SameSite Cookie Modes Explained
//
// SameSite=Strict (Most Restrictive)
//   ❌ Cookie NOT sent in cross-site requests
//   ❌ Cookie NOT sent in cross-site top-level navigation (links, redirects)
//   ❌ Cookie only sent in same-site requests
//   Use case: Highly sensitive operations on single-domain apps
//
// SameSite=Lax (Default - Moderate Security)
//   ✅ Cookie sent in cross-site top-level navigation (GET links/redirects)
//   ❌ Cookie NOT sent in cross-site POST, fetch, etc.
//   ❌ Cookie only sent in safe HTTP methods (GET)
//   Use case: General purpose - good balance of security and usability
//
// SameSite=None (Least Restrictive - Requires HTTPS)
//   ✅ Cookie sent in ALL cross-site requests (fetch, forms, navigation)
//   ⚠️  REQUIRES secure: true (HTTPS only - not HTTP)
//   Use case: Embedded content, federated logins, cross-domain APIs
//
// This endpoint uses SameSite=None because:
// - The client is fetching from a different domain
// - The cookie MUST be included in subsequent fetch requests
// - HTTPS is used, so secure: true requirement is met
// ============================================================================

app.post("/login", (req, res) => {
  res.cookie("sid", "12345", {
    // sameSite: "none" allows this cookie to be sent in cross-site requests
    // This is the key setting that enables the demo to work across domains
    sameSite: "none",

    // secure: true is MANDATORY when sameSite: "none"
    // The browser will refuse to set the cookie if secure is false
    // This enforces HTTPS-only communication for security
    secure: true,

    // In production, consider adding these settings:
    // httpOnly: true,       // Prevents JavaScript from accessing the cookie (XSS protection)
    // maxAge: 3600000,      // Cookie expires in 1 hour (milliseconds)
    // path: "/",            // Cookie sent to all paths on the domain
    // domain: ".api.local.com" // Specify if sharing across subdomains
  });

  // Return success response with user info
  res.json({
    message: "Logged in successfully.",
    user: req.body,
    info: "Session cookie (sid) has been set with SameSite=None",
  });
});

// ============================================================================
// HTTPS SERVER CONFIGURATION
// ============================================================================
//
// Why HTTPS is required for SameSite=None:
// Browsers enforce a security requirement: SameSite=None cookies ONLY work
// over HTTPS. This prevents the cookie settings from being used on insecure
// connections where attackers could intercept or modify them.
//
// SSL Certificate Setup:
// - key.pem: Private key (keep secret - used to decrypt traffic)
// - cert.pem: Public certificate (sent to browsers)
// These files should be:
// - Generated by a trusted Certificate Authority (CA) in production
// - For local testing, self-signed certificates are acceptable
// ============================================================================

const sslOptions = {
  key: readFileSync("./key.pem"), // Read private SSL key
  cert: readFileSync("./cert.pem"), // Read SSL certificate
};

// Start the HTTPS server on port 443 (standard HTTPS port)
https.createServer(sslOptions, app).listen(PORT, "127.0.0.2", () => {
  console.log(`🚀 HTTPS server running at https://localhost:${PORT}`);
});
