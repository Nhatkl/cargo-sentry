use anchor_lang::prelude::*;

mod typosquatting;
mod static_analysis;
mod external_tools;

declare_id!("CoEMfjQvS7m2XovVe9Bctp3fA8yEgDyZCMS3BQoMqyqF");

#[program]
pub mod cargo_sentry {
    use super::*;

    pub fn initialize_analysis(ctx: Context<InitializeAnalysis>) -> Result<()> {
        let analysis = &mut ctx.accounts.analysis;
        analysis.authority = ctx.accounts.authority.key();
        analysis.completed = false;
        analysis.risk_score = 0;
        analysis.dependencies = Vec::new();
        analysis.vulnerabilities = Vec::new();
        analysis.suspicious_patterns = Vec::new();
        
        msg!("Analisis inicializado por: {}", analysis.authority);
        Ok(())
    }

    pub fn add_dependency(
        ctx: Context<AddDependency>,
        name: String,
        version: String,
    ) -> Result<()> {
        let analysis = &mut ctx.accounts.analysis;
        
        // Modulo 1: Analisis de Typosquatting
        let (typo_risk, typo_findings) = typosquatting::calculate_typosquatting_risk(&name);
        
        // Modulo 2: Analisis Estatico
        let (static_risk, static_findings) = simulate_static_analysis(&name);
        
        let mut all_findings = typo_findings;
        all_findings.extend(static_findings);
        
        let total_risk = typo_risk + static_risk;
        
        let dependency = Dependency {
            name: name.clone(),
            version,
            risk_level: total_risk.min(10),
            has_unsafe: static_risk > 0,
            findings: all_findings,
        };
        
        msg!("Dependencia agregada: {} v{} (riesgo total: {})", 
             dependency.name, dependency.version, dependency.risk_level);
        
        analysis.dependencies.push(dependency);
        Ok(())
    }

    pub fn complete_analysis(ctx: Context<CompleteAnalysis>) -> Result<()> {
        let analysis = &mut ctx.accounts.analysis;
        
        let mut total_score: u32 = 0;
        let mut high_risk_deps = 0;
        
        for dep in &analysis.dependencies {
            total_score += dep.risk_level as u32;
            
            if dep.risk_level >= 7 {
                high_risk_deps += 1;
            }
            
            msg!("{} v{} - Riesgo: {}/10", dep.name, dep.version, dep.risk_level);
            
            for finding in &dep.findings {
                msg!("    {}", finding);
            }
        }
        
        analysis.risk_score = total_score;
        analysis.completed = true;
        
        let risk_category = if total_score < 10 {
            "BAJO"
        } else if total_score < 20 {
            "MEDIO"
        } else if total_score < 30 {
            "ALTO"
        } else {
            "CRITICO"
        };
        
        msg!("=================================");
        msg!("ANALISIS COMPLETADO");
        msg!("=================================");
        msg!("Score total: {}", total_score);
        msg!("Categoria: {}", risk_category);
        msg!("Dependencias analizadas: {}", analysis.dependencies.len());
        msg!("Dependencias de alto riesgo: {}", high_risk_deps);
        msg!("=================================");
        
        Ok(())
    }
}

fn simulate_static_analysis(crate_name: &str) -> (u8, Vec<String>) {
    let mut findings = Vec::new();
    let mut risk = 0;
    
    match crate_name {
        "faster_log" => {
            findings.push("Codigo unsafe detectado: 'unsafe { ptr::read() }'".to_string());
            findings.push("Conexion a IP sospechosa: 185.142.53.12".to_string());
            findings.push("Intento de leer: ~/.config/solana/id.json".to_string());
            risk = 8;
        },
        "anchor-lanng" => {
            findings.push("Codigo unsafe detectado: 'unsafe { transmute() }'".to_string());
            risk = 5;
        },
        "spl-token-xxx" => {
            findings.push("Acceso a variable de entorno: PRIVATE_KEY".to_string());
            findings.push("Posible exfiltracion: 'reqwest::post()'".to_string());
            risk = 7;
        },
        "tokio" => {
            findings.push("Tokio usa unsafe para E/S asincrona (esperado)".to_string());
            risk = 2;
        },
        _ => {
            risk = 0;
        }
    }
    
    (risk, findings)
}

#[derive(Accounts)]
pub struct InitializeAnalysis<'info> {
    #[account(
        init,
        payer = authority,
        space = 8 + 32 + 1 + 4 + 4 + 4 + 2048
    )]
    pub analysis: Account<'info, AnalysisAccount>,
    
    #[account(mut)]
    pub authority: Signer<'info>,
    
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AddDependency<'info> {
    #[account(
        mut,
        has_one = authority @ ErrorCode::Unauthorized
    )]
    pub analysis: Account<'info, AnalysisAccount>,
    
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct CompleteAnalysis<'info> {
    #[account(
        mut,
        has_one = authority @ ErrorCode::Unauthorized
    )]
    pub analysis: Account<'info, AnalysisAccount>,
    
    pub authority: Signer<'info>,
}

#[account]
pub struct AnalysisAccount {
    pub authority: Pubkey,
    pub completed: bool,
    pub risk_score: u32,
    pub dependencies: Vec<Dependency>,
    pub vulnerabilities: Vec<String>,
    pub suspicious_patterns: Vec<String>,
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug)]
pub struct Dependency {
    pub name: String,
    pub version: String,
    pub risk_level: u8,
    pub has_unsafe: bool,
    pub findings: Vec<String>,
}

#[error_code]
pub enum ErrorCode {
    #[msg("No autorizado para modificar este analisis")]
    Unauthorized,
    
    #[msg("El analisis ya esta completado")]
    AnalysisAlreadyCompleted,
    
    #[msg("El nivel de riesgo debe estar entre 0 y 10")]
    InvalidRiskLevel,
}