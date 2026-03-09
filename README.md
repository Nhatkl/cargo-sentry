#  Cargo-Sentry - Framework de Análisis de Supply Chain para Solana

[![Solana](https://img.shields.io/badge/Solana-363636?style=for-the-badge&logo=solana)](https://solana.com)
[![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org)
[![Anchor](https://img.shields.io/badge/Anchor-512BD4?style=for-the-badge&logo=rust&logoColor=white)](https://www.anchor-lang.com)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

##  Descripción del Proyecto

**Cargo-Sentry** es un framework de seguridad descentralizado construido en Solana que analiza dependencias de proyectos Rust en busca de vulnerabilidades y comportamientos maliciosos en la cadena de suministro de software.

### ¿Qué problema resuelve?

Los ataques a la cadena de suministro (supply chain attacks) son cada vez más comunes en el ecosistema Rust, como los recientes casos de `faster_log` y `async_println`. Cargo-Sentry permite:

- Detectar **typosquatting** en nombres de dependencias
- Identificar **código inseguro** (bloques `unsafe`)
- Descubrir **intentos de exfiltración** de datos
- Detectar **conexiones a IPs sospechosas**
- Identificar **acceso a archivos sensibles** (claves privadas, .env)
- Almacenar análisis de seguridad **en la blockchain** de Solana


##  Características Principales

### Módulo 1: Detector de Typosquatting
- Algoritmo de **distancia de Levenshtein** para detectar nombres similares
- Base de datos de crates populares pre-cargada
- Score de riesgo basado en cercanía de nombres

###  Módulo 2: Análisis Estático de Código
- Detección de bloques `unsafe`
- Identificación de conexiones de red sospechosas
- Búsqueda de acceso a archivos sensibles
- Análisis de variables de entorno

###  Módulo 3: Integración con Herramientas (Próximamente)
- Integración con `cargo-audit`
- Consulta a `cargo-geiger`
- API de crates.io

## Cómo Usar

### Prerrequisitos
- [Node.js](https://nodejs.org/) v16+
- [Rust](https://www.rust-lang.org/) 1.70+
- [Anchor](https://www.anchor-lang.com/) 0.29+
- [Solana CLI](https://docs.solanalabs.com/cli/install)
- [Solana Playground](https://beta.solpg.io/) (opcional)

### Instalación

```bash
# Clonar el repositorio
git clone https://github.com/tuusuario/cargo-sentry.git
cd cargo-sentry

# Instalar dependencias
npm install

# Construir el programa
anchor build

# Desplegar en Devnet
anchor deploy

# Ejecutar el cliente de prueba
npm run client