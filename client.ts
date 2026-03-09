console.log("Cargo-Sentry - Modulo 2: Analisis Estatico de Codigo");

(async () => {
  try {
    const analysisAccount = web3.Keypair.generate();
    console.log("Cuenta de analisis:", analysisAccount.publicKey.toString());

    // Inicializar
    await pg.program.methods
      .initializeAnalysis()
      .accounts({
        analysis: analysisAccount.publicKey,
        authority: pg.wallet.publicKey,
        systemProgram: web3.SystemProgram.programId,
      })
      .signers([analysisAccount])
      .rpc();
    console.log("Analisis inicializado\n");

    // Lista de dependencias para probar
    const testDeps = [
      { name: "serde", version: "1.0.197" },
      { name: "faster_log", version: "1.0.0" },
      { name: "tokio", version: "1.38.0" },
      { name: "anchor-lanng", version: "0.29.0" },
      { name: "solana-sdk", version: "1.18.0" },
      { name: "spl-token-xxx", version: "4.0.0" },
    ];

    // Agregar cada dependencia
    for (const dep of testDeps) {
      console.log(`Analizando: ${dep.name} v${dep.version}`);
      
      const tx = await pg.program.methods
        .addDependency(dep.name, dep.version)
        .accounts({
          analysis: analysisAccount.publicKey,
          authority: pg.wallet.publicKey,
        })
        .rpc();
      
      console.log(`   Agregada (TX: ${tx.slice(0, 8)}...)\n`);
    }

    // Completar analisis
    const completeTx = await pg.program.methods
      .completeAnalysis()
      .accounts({
        analysis: analysisAccount.publicKey,
        authority: pg.wallet.publicKey,
      })
      .rpc();

    console.log("Analisis completado!");
    console.log("Ver en explorer:", `https://explorer.solana.com/tx/${completeTx}?cluster=devnet`);

  } catch (error) {
    console.error("Error:", error);
  }
})();