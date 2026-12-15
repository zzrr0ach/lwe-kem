//! KEM educativo basado en LWE: cifrado tipo Regev multibit + transformada
//! Fujisaki-Okamoto con rechazo implícito (misma estructura que ML-KEM/Kyber).
//!
//! NO es seguro: parámetros diminutos, PRNG no criptográfico y comparación
//! de texto cifrado que no es de tiempo constante. Solo para aprender.

mod hash;
pub use hash::{hex, sha256};

pub const Q: i64 = 3329; // mismo módulo que ML-KEM
pub const N: usize = 64; // dimensión del secreto
pub const M: usize = 128; // número de muestras LWE (M <= 256)
pub const L: usize = 256; // bits del mensaje = 32 bytes

pub type SharedSecret = [u8; 32];

/// PRNG xorshift64* (no criptográfico).
#[derive(Clone, Debug)]
pub struct XorShift(u64);

impl XorShift {
    pub fn new(seed: u64) -> Self {
        XorShift(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

fn random_bytes(rng: &mut XorShift) -> [u8; 32] {
    let mut out = [0u8; 32];
    for chunk in out.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    out
}

#[derive(Clone, Debug)]
pub struct PublicKey {
    a: Vec<i64>, // M x N
    b: Vec<i64>, // M x L, b = A*S + E
}

#[derive(Clone, Debug)]
pub struct SecretKey {
    s: Vec<i64>, // L x N
    pk: PublicKey,
    z: [u8; 32], // semilla para el rechazo implícito
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    u: Vec<i64>, // N
    v: Vec<i64>, // L
}

impl Ciphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.u.iter().chain(self.v.iter()).flat_map(|x| (*x as u16).to_le_bytes()).collect()
    }
}

pub fn keygen(rng: &mut XorShift) -> (PublicKey, SecretKey) {
    let s: Vec<i64> = (0..L * N).map(|_| rng.below(Q as u64) as i64).collect();
    let a: Vec<i64> = (0..M * N).map(|_| rng.below(Q as u64) as i64).collect();
    let mut b = vec![0i64; M * L];
    for i in 0..M {
        for k in 0..L {
            let dot: i64 = (0..N).map(|j| a[i * N + j] * s[k * N + j]).sum();
            let e = rng.below(3) as i64 - 1; // ruido en {-1, 0, 1}
            b[i * L + k] = (dot + e).rem_euclid(Q);
        }
    }
    let z = random_bytes(rng);
    let pk = PublicKey { a, b };
    (pk.clone(), SecretKey { s, pk, z })
}

/// Cifrado determinista: los coeficientes `r` salen de H(m || "r").
fn encrypt_det(pk: &PublicKey, m: &[u8; 32]) -> Ciphertext {
    let rh = sha256(&[&m[..], &b"r"[..]].concat());
    let mut u = vec![0i64; N];
    let mut v = vec![0i64; L];
    for i in 0..M {
        if (rh[i / 8] >> (i % 8)) & 1 == 1 {
            for j in 0..N {
                u[j] += pk.a[i * N + j];
            }
            for k in 0..L {
                v[k] += pk.b[i * L + k];
            }
        }
    }
    for x in u.iter_mut() {
        *x %= Q;
    }
    for k in 0..L {
        let bit = ((m[k / 8] >> (k % 8)) & 1) as i64;
        v[k] = (v[k] + bit * (Q / 2)) % Q;
    }
    Ciphertext { u, v }
}

fn decrypt(sk: &SecretKey, ct: &Ciphertext) -> [u8; 32] {
    let mut m = [0u8; 32];
    for k in 0..L {
        let dot: i64 = (0..N).map(|j| sk.s[k * N + j] * ct.u[j]).sum();
        let d = (ct.v[k] - dot).rem_euclid(Q); // ruido (bit 0) o Q/2 + ruido (bit 1)
        if (d - Q / 2).abs() < Q / 4 {
            m[k / 8] |= 1 << (k % 8);
        }
    }
    m
}

fn kdf(x: &[u8; 32], ct: &Ciphertext) -> SharedSecret {
    let ch = sha256(&ct.to_bytes());
    sha256(&[&x[..], &ch[..]].concat())
}

/// Genera un texto cifrado y el secreto compartido para la clave pública.
pub fn encaps(pk: &PublicKey, rng: &mut XorShift) -> (Ciphertext, SharedSecret) {
    let m = random_bytes(rng);
    let ct = encrypt_det(pk, &m);
    let ss = kdf(&m, &ct);
    (ct, ss)
}

/// Recupera el secreto compartido. Si el texto cifrado fue alterado,
/// devuelve una clave pseudoaleatoria distinta (rechazo implícito).
pub fn decaps(sk: &SecretKey, ct: &Ciphertext) -> SharedSecret {
    let m = decrypt(sk, ct);
    if encrypt_det(&sk.pk, &m) == *ct {
        kdf(&m, ct)
    } else {
        kdf(&sk.z, ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encaps_y_decaps_coinciden() {
        let mut rng = XorShift::new(1);
        for _ in 0..5 {
            let (pk, sk) = keygen(&mut rng);
            let (ct, a) = encaps(&pk, &mut rng);
            assert_eq!(a, decaps(&sk, &ct));
        }
    }

    #[test]
    fn texto_cifrado_alterado_da_otra_clave() {
        let mut rng = XorShift::new(2);
        let (pk, sk) = keygen(&mut rng);
        let (ct, a) = encaps(&pk, &mut rng);
        let mut bad = ct.clone();
        bad.v[0] = (bad.v[0] + Q / 2) % Q;
        assert_ne!(a, decaps(&sk, &bad));
    }
}
