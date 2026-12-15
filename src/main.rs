use lwe_kem::{decaps, encaps, hex, keygen, XorShift, L, M, N, Q};

fn main() {
    let seed: u64 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(42);
    let mut rng = XorShift::new(seed);

    println!("LWE-KEM de juguete (q={Q}, n={N}, m={M}, {L} bits)  semilla={seed}");
    let (pk, sk) = keygen(&mut rng);
    let (ct, ss_bob) = encaps(&pk, &mut rng);
    let ss_alice = decaps(&sk, &ct);

    println!("Texto cifrado: {} bytes", ct.to_bytes().len());
    println!("Secreto Bob:   {}", hex(&ss_bob));
    println!("Secreto Alice: {}", hex(&ss_alice));
    println!("¿Coinciden?    {}", ss_bob == ss_alice);
}
