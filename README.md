# lwe-kem

KEM educativo basado en **LWE** (Learning With Errors) en Rust, sin dependencias.

Misma estructura que **ML-KEM / Kyber**, pero simplificada:

1. **Cifrado tipo Regev multibit**: clave pública `(A, B = A·S + E)`, ruido en `{-1, 0, 1}`, módulo `q = 3329`.
2. **Transformada Fujisaki-Okamoto** con rechazo implícito: `decaps` re-cifra el mensaje recuperado; si no coincide, devuelve una clave pseudoaleatoria en vez de un error.
3. **SHA-256 propio** (FIPS 180-4) como KDF, verificado con vectores de prueba.

## Uso

```bash
cargo run --release          # demo
cargo test
```

```rust
use lwe_kem::{keygen, encaps, decaps, XorShift};
let mut rng = XorShift::new(1);
let (pk, sk) = keygen(&mut rng);
let (ct, ss_bob) = encaps(&pk, &mut rng);
assert_eq!(ss_bob, decaps(&sk, &ct));
```

## Límites (léelos)

- **No es seguro.** Dimensión diminuta (`n = 64`), PRNG no criptográfico, comparación del texto cifrado sin tiempo constante, sin polinomios ni NTT.
- Para uso real: el crate [`ml-kem`](https://crates.io/crates/ml-kem) (RustCrypto) o [`oqs`](https://crates.io/crates/oqs) (liboqs).

## Hoja de ruta

- [ ] Aritmética sobre anillos polinómicos `Z_q[x]/(x^256+1)` con NTT
- [ ] Muestreo de ruido binomial centrado como en Kyber
- [ ] Comparación en tiempo constante
- [ ] Comparar tamaños y tiempos con `ml-kem`

Licencia: MIT
