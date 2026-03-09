pub const POPULAR_CRATES: [&str; 15] = [ // REDUCIDO a los más importantes
    "anchor-lang", "solana-program", "spl-token",
    "serde", "tokio", "reqwest", "rand",
    "borsh", "bytemuck", "thiserror", "anyhow",
    "solana-sdk", "solana-client", "anchor-spl", "solana-validator"
];

// VERSIÓN OPTIMIZADA: Calcula distancia sin crear matriz completa para cadenas cortas
pub fn levenshtein_distance(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let len_a = a_chars.len();
    let len_b = b_chars.len();
    
    if len_a == 0 { return len_b; }
    if len_b == 0 { return len_a; }
    if len_a.abs_diff(len_b) > 3 { return 10; } // Si la diferencia de longitud es grande, no es typosquatting
    
    // Algoritmo optimizado para cadenas cortas
    let mut prev_row: Vec<usize> = (0..=len_b).collect();
    
    for i in 1..=len_a {
        let mut curr_row = vec![0; len_b + 1];
        curr_row[0] = i;
        
        for j in 1..=len_b {
            let cost = if a_chars[i-1] == b_chars[j-1] { 0 } else { 1 };
            
            curr_row[j] = *[
                prev_row[j] + 1,           // eliminación
                curr_row[j-1] + 1,          // inserción
                prev_row[j-1] + cost,       // sustitución
            ].iter().min().unwrap();
            
            // Early exit si ya pasamos el umbral
            if curr_row[j] > 3 && i < len_a && j < len_b {
                return 10;
            }
        }
        prev_row = curr_row;
    }
    
    prev_row[len_b]
}

pub fn analyze_typosquatting(crate_name: &str) -> Vec<(String, usize)> {
    let mut suspicious = Vec::new();
    
    // Primero, revisar typos obvios (más rápido)
    for &popular in POPULAR_CRATES.iter() {
        // Verificación rápida: si contiene el nombre exacto
        if crate_name.contains(popular) && crate_name != popular {
            if crate_name.len() > popular.len() + 1 {
                suspicious.push((popular.to_string(), 5));
                continue;
            }
        }
        
        // Solo calcular Levenshtein si la diferencia de longitud es pequeña
        if crate_name.len().abs_diff(popular.len()) <= 2 {
            let distance = levenshtein_distance(crate_name, popular);
            if distance > 0 && distance <= 2 {
                suspicious.push((popular.to_string(), distance));
            }
        }
    }
    
    suspicious
}

pub fn calculate_typosquatting_risk(crate_name: &str) -> (u8, Vec<String>) {
    let findings = analyze_typosquatting(crate_name);
    
    if findings.is_empty() {
        return (0, vec![]);
    }
    
    let mut risk_score = 0;
    let mut reports = Vec::new();
    
    for (popular, distance) in findings {
        reports.push(format!("⚠️ Posible typosquatting: '{}' similar a '{}' (distancia: {})", 
                           crate_name, popular, distance));
        
        risk_score += match distance {
            1 => 8,
            2 => 6,
            _ => 4,
        };
    }
    
    (risk_score.min(10), reports)
}