#  Cargo-Sentry - Framework de Análisis de Supply Chain para Solana

<div align="center">

[![Solana](https://img.shields.io/badge/Solana-363636?style=for-the-badge&logo=solana)](https://solana.com)
[![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Anchor](https://img.shields.io/badge/Anchor-512BD4?style=for-the-badge&logo=rust&logoColor=white)](https://www.anchor-lang.com)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](http://makeapullrequest.com)

**Protegiendo el ecosistema Rust/Solana contra ataques a la cadena de suministro**

</div>


##  Descripción del Proyecto

**Cargo-Sentry** es un framework de seguridad descentralizado construido en **Solana** con **Anchor y Rust** que analiza dependencias de proyectos Rust en busca de vulnerabilidades y comportamientos maliciosos en la cadena de suministro de software.

### ¿Por qué Cargo-Sentry?

Los ataques a la cadena de suministro (supply chain attacks) están en aumento:
- **2023**: Crate `faster_log` malicioso que imitaba a `fast_log`
- **2024**: `async_println` con código de exfiltración
- **2025**: Múltiples casos de typosquatting en crates populares

Cargo-Sentry permite **detectar estos ataques ANTES** de que afecten tu proyecto.

---

##  Características

### Módulo 1: Detector de Typosquatting
- **Algoritmo de Levenshtein** para calcular similitud entre nombres
- **Base de datos** de 30+ crates más populares del ecosistema Solana/Rust
- **Score de riesgo** automático (0-10 basado en distancia)
- **Alertas** para variaciones sospechosas (ej: "anchor-lanng" vs "anchor-lang")

###  Módulo 2: Análisis Estático de Código
- **Detección de bloques `unsafe`** - identifica código peligroso
- **Análisis de conexiones de red** - IPs y dominios sospechosos
- **Acceso a archivos sensibles** - claves privadas, .env, configuraciones
- **Variables de entorno** - detección de intentos de exfiltración
- **URLs hardcodeadas** - identificación de C2 servers

### Módulo 3: Integración con Herramientas (Próximamente)
- **cargo-audit** - vulnerabilidades conocidas
- **cargo-geiger** - estadísticas de código unsafe
- **API de crates.io** - metadata de paquetes

### Almacenamiento en Blockchain
- **Cuentas PDA** en Solana para persistencia
- **Inmutabilidad** de los análisis
- **Transparencia** - cualquier puede verificar resultados



## Requisitos Previos

### Para desarrollo local
- [Node.js](https://nodejs.org/) v16.0 o superior
- [Rust](https://www.rust-lang.org/) 1.70.0 o superior
- [Anchor](https://www.anchor-lang.com/) 0.29.0
- [Solana CLI](https://docs.solanalabs.com/cli/install) 1.18.0
- [Git](https://git-scm.com/)

### Para usar en Solana Playground
- Navegador web moderno
- [Phantom Wallet](https://phantom.app/) con SOL en Devnet
- Acceso a [Solana Playground](https://beta.solpg.io/)


##  Instalación

### Opción 1: Solana Playground (Recomendado para pruebas)

1. **Abre** [Solana Playground](https://beta.solpg.io/)
2. **Crea nuevo proyecto** → Selecciona "Anchor (Rust)"
3. **Nómbralo** `cargo-sentry`
4. **Conecta tu wallet** de Phantom (asegúrate de estar en Devnet)
5. **Copia los archivos** de este repositorio a tu proyecto:
   - `src/lib.rs`
   - `src/typosquatting.rs`  
   - `src/static_analysis.rs`
   - `src/external_tools.rs`
   - `client/client.ts`
6. **Compila** (icono 🔧)
7. **Despliega** (icono 🚀)
8. **Ejecuta** el cliente (Run en client.ts)

### Opción 2: Desarrollo Local

```bash
# Clonar el repositorio
git clone https://github.com/TU-USUARIO/cargo-sentry.git
cd cargo-sentry

# Instalar dependencias
npm install

# Construir el programa
anchor build

# Desplegar en Devnet
anchor deploy

# Ejecutar tests
anchor test

# Ejecutar cliente
npm run client


