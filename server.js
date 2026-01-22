// server.js
const isProduction = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 5000;

const express = require("express");
const cors = require("cors");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");
const PDFDocument = require('pdfkit');
const axios = require('axios');

const app = express();
const PORT = 5000;

// Enhanced CORS configuration
app.use(cors({
  origin: ["http://localhost:5000", "http://127.0.0.1:5000"],
  credentials: true
}));

// Middleware
app.use(express.json());
app.use(express.static(path.join(__dirname, isProduction ? "public" : ".")));

// Database Setup
const dbPath = "./5guard.db";
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error(" Database connection error:", err.message);
  } else {
    console.log(" Connected to SQLite database.");
    
    // Create scans table if it doesn't exist
    db.run(`CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      url TEXT,
      status TEXT,
      date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      result TEXT
    )`, (err) => {
      if (err) {
        console.error(" Error creating table:", err.message);
      } else {
        console.log(" Scans table is ready.");
      }
    });
  }
});

// Mock vulnerability scanner function
async function scanWebsite(url) {
  try {
    // Simulate scanning delay
    await new Promise(resolve => setTimeout(resolve, 2000));
    
    // Generate mock vulnerabilities
    const vulnerabilities = [];
    const vulnerabilityTemplates = [
      {
        title: "Missing X-Frame-Options Header",
        severity: "medium",
        description: "The X-Frame-Options header is not set, which could allow clickjacking attacks.",
        solution: "Add X-Frame-Options header with value 'SAMEORIGIN' or 'DENY'."
      },
      {
        title: "Missing Content Security Policy",
        severity: "high",
        description: "Content Security Policy (CSP) header is not implemented.",
        solution: "Implement a Content Security Policy to mitigate XSS attacks."
      },
      {
        title: "Missing HTTP Strict Transport Security",
        severity: "high",
        description: "HSTS header is not implemented, which could allow SSL stripping attacks.",
        solution: "Implement HSTS header with a long max-age value."
      },
      {
        title: "Server Information Disclosure",
        severity: "low",
        description: "Server header reveals unnecessary information about the server.",
        solution: "Configure server to remove or genericize the Server header."
      },
      {
        title: "Clickjacking Protection",
        severity: "info",
        description: "X-Frame-Options header is properly set.",
        solution: "No action needed."
      },
      {
        title: "SQL Injection Vulnerability",
        severity: "critical",
        description: "Input parameters are not properly sanitized, allowing SQL injection attacks.",
        solution: "Use parameterized queries and input validation."
      },
      {
        title: "Cross-Site Scripting (XSS)",
        severity: "high",
        description: "User input is not properly encoded, allowing XSS attacks.",
        solution: "Implement proper output encoding and input validation."
      }
    ];
    
    // Randomly select 3-5 vulnerabilities for demo purposes
    const count = Math.floor(Math.random() * 3) + 3;
    const selectedIndices = new Set();
    
    while (selectedIndices.size < count) {
      selectedIndices.add(Math.floor(Math.random() * vulnerabilityTemplates.length));
    }
    
    for (const index of selectedIndices) {
      const vuln = {...vulnerabilityTemplates[index]};
      vuln.url = url;
      vulnerabilities.push(vuln);
    }
    
    return {
      timestamp: new Date().toISOString(),
      results: vulnerabilities
    };
  } catch (error) {
    console.error("Scan error:", error);
    throw new Error("Failed to scan website");
  }
}

// API Routes

// Test route
app.get("/api", (req, res) => {
  res.json({ message: "5GUARD API is running " });
});

// Add a new scan
app.post("/api/scan", async (req, res) => {
  const { url } = req.body;
  
  if (!url) {
    return res.status(400).json({ error: "URL is required" });
  }
  
  // Validate URL format
  try {
    new URL(url);
  } catch (e) {
    return res.status(400).json({ error: "Invalid URL format" });
  }
  
  try {
    console.log(`🔍 Scanning website: ${url}`);
    
    // Perform the scan
    const scanResult = await scanWebsite(url);
    
    // Determine overall status based on highest severity vulnerability
    let status = "clean";
    const severities = scanResult.results.map(v => v.severity);
    
    if (severities.includes("critical")) status = "critical";
    else if (severities.includes("high")) status = "high";
    else if (severities.includes("medium")) status = "medium";
    else if (severities.includes("low")) status = "low";
    else if (severities.includes("info")) status = "info";
    
    // Save to database
    db.run(
      "INSERT INTO scans (url, status, result) VALUES (?, ?, ?)",
      [url, status, JSON.stringify(scanResult)],
      function (err) {
        if (err) {
          console.error(" Database error:", err.message);
          return res.status(500).json({ error: "Failed to save scan results: " + err.message });
        }
        
        console.log(` Scan saved with ID: ${this.lastID}`);
        
        // Return the scan results
        res.json({
          id: this.lastID,
          url,
          status,
          timestamp: scanResult.timestamp,
          results: scanResult.results
        });
      }
    );
  } catch (error) {
    console.error(" Scan error:", error.message);
    res.status(500).json({ error: error.message });
  }
});

// Fetch all scans
app.get("/api/scans", (req, res) => {
  db.all("SELECT * FROM scans ORDER BY date DESC", [], (err, rows) => {
    if (err) {
      console.error(" Database error:", err.message);
      return res.status(500).json({ error: err.message });
    }
    
    // Parse the result JSON and add vulnerability count
    const scansWithCount = rows.map(scan => {
      let vulnerabilityCount = 0;
      try {
        if (scan.result) {
          const result = JSON.parse(scan.result);
          vulnerabilityCount = result.results ? result.results.length : 0;
        }
      } catch (e) {
        console.error(" Error parsing scan result:", e.message);
      }
      
      return {
        id: scan.id,
        url: scan.url,
        status: scan.status,
        date: scan.date,
        vulnerabilityCount
      };
    });
    
    res.json(scansWithCount);
  });
});

// Get specific scan results
app.get("/api/scan/:id", (req, res) => {
  const { id } = req.params;
  
  db.get("SELECT * FROM scans WHERE id = ?", [id], (err, row) => {
    if (err) {
      console.error(" Database error:", err.message);
      return res.status(500).json({ error: err.message });
    }
    
    if (!row) {
      return res.status(404).json({ error: "Scan not found" });
    }
    
    try {
      const result = row.result ? JSON.parse(row.result) : { results: [] };
      res.json({
        id: row.id,
        url: row.url,
        status: row.status,
        date: row.date,
        timestamp: result.timestamp || row.date,
        results: result.results || []
      });
    } catch (e) {
      console.error(" Error parsing scan result:", e.message);
      res.status(500).json({ error: "Failed to parse scan results" });
    }
  });
});

// Export scan as JSON
app.get("/api/scan/:id/export/json", (req, res) => {
  const { id } = req.params;
  
  db.get("SELECT * FROM scans WHERE id = ?", [id], (err, row) => {
    if (err) {
      console.error(" Database error:", err.message);
      return res.status(500).json({ error: err.message });
    }
    
    if (!row) {
      return res.status(404).json({ error: "Scan not found" });
    }
    
    try {
      const result = row.result ? JSON.parse(row.result) : { results: [] };
      const fileName = `5Guard-scan-${id}-${new Date().toISOString().split('T')[0]}.json`;
      
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
      
      res.json({
        id: row.id,
        url: row.url,
        status: row.status,
        date: row.date,
        timestamp: result.timestamp || row.date,
        results: result.results || []
      });
    } catch (e) {
      console.error(" Error parsing scan result:", e.message);
      res.status(500).json({ error: "Failed to parse scan results" });
    }
  });
});

// Export scan as PDF
app.get("/api/scan/:id/export/pdf", (req, res) => {
  const { id } = req.params;
  
  db.get("SELECT * FROM scans WHERE id = ?", [id], (err, row) => {
    if (err) {
      console.error(" Database error:", err.message);
      return res.status(500).json({ error: err.message });
    }
    
    if (!row) {
      return res.status(404).json({ error: "Scan not found" });
    }
    
    try {
      const result = row.result ? JSON.parse(row.result) : { results: [] };
      const doc = new PDFDocument();
      const fileName = `5Guard-scan-${id}-${new Date().toISOString().split('T')[0]}.pdf`;
      
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`);
      
      doc.pipe(res);
      
      // Add title
      doc.fontSize(20).text('5Guard Vulnerability Scan Report', 50, 50);
      doc.fontSize(12).text(`Generated on: ${new Date().toLocaleString()}`, 50, 80);
      doc.text(`Scanned URL: ${row.url}`, 50, 100);
      doc.text(`Scan Date: ${row.date}`, 50, 115);
      doc.text(`Status: ${row.status}`, 50, 130);
      
      // Add vulnerabilities
      let y = 170;
      (result.results || []).forEach((vuln, index) => {
        if (y > 700) {
          doc.addPage();
          y = 50;
        }
        
        doc.fontSize(14).text(`${index + 1}. ${vuln.title}`, 50, y);
        y += 20;
        
        // Severity with color
        doc.fontSize(12);
        const severityColors = {
          critical: '#ff4444',
          high: '#ff6666',
          medium: '#ff9966',
          low: '#ffcc66',
          info: '#66ccff'
        };
        
        doc.fillColor(severityColors[vuln.severity] || '#000000')
           .text(`Severity: ${vuln.severity.toUpperCase()}`, 50, y);
        doc.fillColor('#000000');
        
        y += 20;
        doc.text(`Description: ${vuln.description}`, 50, y, { width: 500 });
        y += 30;
        doc.text(`Solution: ${vuln.solution}`, 50, y, { width: 500 });
        y += 30;
        doc.text(`URL: ${vuln.url}`, 50, y, { width: 500 });
        y += 40;
      });
      
      if ((result.results || []).length === 0) {
        doc.text('No vulnerabilities found.', 50, y);
      }
      
      doc.end();
    } catch (e) {
      console.error(" Error generating PDF:", e.message);
      res.status(500).json({ error: "Failed to generate PDF" });
    }
  });
});

// Frontend Fallback
app.get(/.*/, (req, res) => {
  res.sendFile(path.join(__dirname, isProduction ? "public/index.html" : "index.html"));
});

// Start Server
app.listen(PORT, () => {
  console.log(` Server running at http://localhost:${PORT}`);
});