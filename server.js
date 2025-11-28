import express from "express";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import { authenticateToken } from "./middleware/auth.js";
dotenv.config();

const app = express(); 
app.use(express.json()); 

// Temporary in-memory user store (for testing) 
const users = []; 

// POST /register 
app.post("/register", (req, res) => { const { username, password } = req.body;
 
// Check for missing fields 
if (!username || !password) { 
return res.status(400).json({ message: "Username and password required" }); 
} 

// Check if user already exists 
const exists = users.find((u) => u.username === username); 
if (exists) { return res.status(409).json({ message: "User already exists" });
} 

// Save user 
users.push({ username, password }); 
console.log("User registered:", username); 
return res.status(201).json({ message: "User registered successfully" }); });

let refreshTokens = [];

// POST /login
app.post("/login", (req, res) => {
const { username, password } = req.body;

// Check if user exists
const user = users.find(
(u) => u.username === username && u.password === password
);

if (!user) {
return res.status(401).json({ message: "Invalid username or password" });
}

// Generate JWT Token
const token = jwt.sign(
{ username: user.username }, // payload
process.env.JWT_SECRET, // secret key from .env
{ expiresIn: "60s" } // token lifetime
);

// Generate Refresh Token (long-lived)
  const refreshToken = jwt.sign(               
    { username: user.username },               
    process.env.JWT_REFRESH_SECRET             
  );                                           

// Store refresh token in memory
  refreshTokens.push(refreshToken);            

return res.json({
message: "Login successful",
token,
refreshToken,                              
});
});


// GET /proteched 
app.get("/protected", authenticateToken, (req, res) => {
  res.json({ message: "Access granted", user: req.user });
});


// POST /refresh 
app.post("/refresh", (req, res) => { 
const { refreshToken } = req.body; 
if (!refreshToken) { 
return res.status(401).json({ message: "Refresh token required" }); } 
if (!refreshTokens.includes(refreshToken)) { 
return res.status(403).json({ message: "Invalid refresh token" }); } 
try { 
const payload = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET); 
const newAccessToken = jwt.sign( 
{ username: payload.username }, 
process.env.JWT_SECRET, 
{ expiresIn: "60s" } 
); 
return res.json({ 
message: "New access token issued", 
token: newAccessToken, 
}); 
} catch (err) { 
return res.status(403).json({ message: "Refresh token expired or invalid" }); 
} 
});


// POST /logout
app.post("/logout", (req, res) => {
  const { refreshToken } = req.body;

  if (!refreshToken) {
    return res.status(400).json({ message: "Refresh token required" });
  }

  if (!refreshTokens.includes(refreshToken)) {
    return res.status(403).json({ message: "Invalid refresh token" });
  }

  // ลบ token ที่ถูกต้องออกจาก memory
  refreshTokens = refreshTokens.filter((t) => t !== refreshToken);

  return res.json({ message: "Logged out successfully" });
});

 
// Export so login can access the user list later 
export { users }; 


// Start server 
app.listen(3000, () => { console.log("Server running at http://localhost:3000"); });