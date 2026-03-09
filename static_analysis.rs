#![allow(dead_code)]
#![allow(unused_variables)]

// src/static_analysis.rs
//! Módulo de análisis estático de código
//! Detecta patrones sospechosos en código Rust

use std::collections::HashSet;

// Patrones de código peligroso/sospechoso
pub const UNSAFE_PATTERNS: [&str; 10] = [
    "unsafe {",
    "std::ptr::",
    "*const ",
    "*mut ",
    "transmute",
    "mem::transmute",
    "core::ptr::",
    "pointer",
    "asm!(",
    "llvm_asm!",
];

// Patrones de exfiltración de datos
pub const EXFILTRATION_PATTERNS: [&str; 15] = [
    "reqwest::",
    "http::",
    "curl",
    "tcp_stream",
    "TcpStream::connect",
    "std::net::TcpStream",
    "std::net::UdpSocket",
    "send(",
    "recv(",
    "post(",
    "get(",
    "client.post",
    "client.get",
    "https://",
    "http://",
];

// Archivos sensibles a los que no se debería acceder
pub const SENSITIVE_FILES: [&str; 10] = [
    "id.json",
    "keypair.json",
    "wallet.json",
    ".env",
    ".secret",
    "private.key",
    "privkey",
    "~/.config/solana/",
    "~/.ssh/",
    "id_rsa",
];

// IPs y dominios sospechosos conocidos
pub const SUSPICIOUS_DOMAINS: [&str; 8] = [
    "185.142.53.12",
    "45.227.253.0",
    "malicious.com",
    "evil.com",
    "hacker.net",
    "pastebin.com",
    "webhook.site",
    "requestbin.net",
];

/// Analiza código en busca de patrones unsafe
pub fn detect_unsafe_code(code: &str) -> Vec<String> {
    let mut findings = Vec::new();
    
    for &pattern in UNSAFE_PATTERNS.iter() {
        if code.contains(pattern) {
            findings.push(format!("Código unsafe detectado: '{}'", pattern));
        }
    }
    
    findings
}

/// Analiza código en busca de intentos de exfiltración
pub fn detect_exfiltration(code: &str) -> Vec<String> {
    let mut findings = Vec::new();
    
    // Detectar conexiones de red
    for &pattern in EXFILTRATION_PATTERNS.iter() {
        if code.contains(pattern) {
            findings.push(format!("Posible exfiltración: '{}'", pattern));
        }
    }
    
    // Detectar IPs sospechosas
    for &ip in SUSPICIOUS_DOMAINS.iter() {
        if code.contains(ip) {
            findings.push(format!("Conexión a IP/dominio sospechoso: {}", ip));
        }
    }
    
    // Buscar URLs completas
    let lines: Vec<&str> = code.split('\n').collect();
    for line in lines {
        if line.contains("http") || line.contains("https") {
            if line.contains("://") {
                findings.push(format!(" URL detectada: {}", line.trim()));
            }
        }
    }
    
    findings
}

/// Analiza código en busca de acceso a archivos sensibles
pub fn detect_sensitive_file_access(code: &str) -> Vec<String> {
    let mut findings = Vec::new();
    
    for &file in SENSITIVE_FILES.iter() {
        if code.contains(file) {
            findings.push(format!("Posible acceso a archivo sensible: '{}'", file));
        }
    }
    
    // Detectar lectura de archivos
    let file_access_patterns = [
        "read_to_string",
        "std::fs::read",
        "File::open",
        "read_dir",
        "fs::read",
        "include_bytes",
        "include_str",
    ];
    
    for &pattern in file_access_patterns.iter() {
        if code.contains(pattern) {
            findings.push(format!(" Operación de lectura detectada: '{}'", pattern));
        }
    }
    
    findings
}

/// Analiza variables de entorno (posible robo de keys)
pub fn detect_env_access(code: &str) -> Vec<String> {
    let mut findings = Vec::new();
    
    let env_patterns = [
        "env::var",
        "std::env::var",
        "getenv",
        "get_env",
        "environment",
    ];
    
    for &pattern in env_patterns.iter() {
        if code.contains(pattern) {
            findings.push(format!(" Acceso a variable de entorno: '{}'", pattern));
        }
    }
    
    // Buscar nombres de variables sensibles
    let sensitive_vars = [
        "PRIVATE_KEY",
        "SECRET",
        "PASSWORD",
        "API_KEY",
        "MNEMONIC",
        "SEED_PHRASE",
    ];
    
    for &var in sensitive_vars.iter() {
        if code.contains(var) {
            findings.push(format!("Variable sensible mencionada: '{}'", var));
        }
    }
    
    findings
}

/// Función principal que ejecuta todos los análisis
pub fn analyze_code(code: &str, crate_name: &str) -> (u8, Vec<String>) {
    let mut all_findings = Vec::new();
    let mut risk_score = 0;
    
    // 1. Detectar código unsafe
    let unsafe_findings = detect_unsafe_code(code);
    if !unsafe_findings.is_empty() {
        risk_score += unsafe_findings.len() as u8 * 3; // 3 puntos por cada hallazgo unsafe
        all_findings.extend(unsafe_findings);
    }
    
    // 2. Detectar exfiltración
    let exfil_findings = detect_exfiltration(code);
    if !exfil_findings.is_empty() {
        risk_score += exfil_findings.len() as u8 * 5; // 5 puntos por cada intento de exfiltración
        all_findings.extend(exfil_findings);
    }
    
    // 3. Detectar acceso a archivos sensibles
    let file_findings = detect_sensitive_file_access(code);
    if !file_findings.is_empty() {
        risk_score += file_findings.len() as u8 * 4; // 4 puntos por acceso a archivos
        all_findings.extend(file_findings);
    }
    
    // 4. Detectar acceso a variables de entorno
    let env_findings = detect_env_access(code);
    if !env_findings.is_empty() {
        risk_score += env_findings.len() as u8 * 2; // 2 puntos por acceso a env vars
        all_findings.extend(env_findings);
    }
    
    (risk_score.min(50), all_findings) // Máximo 50 puntos de riesgo
}