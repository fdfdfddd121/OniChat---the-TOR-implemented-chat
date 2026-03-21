use num_bigint::{BigInt, BigUint, ToBigInt};
use num_traits::{One, Zero};
use rand::rngs::OsRng;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::ops::Shr;

trait RSAkey {
	fn getK(&self) -> BigUint;
	fn getN(&self) -> BigUint;
}

#[derive(Debug, Clone)]
pub struct PublicKey
{
    pub n: BigUint,
    pub e: BigUint,
}

#[derive(Debug, Clone)]
pub struct PrivateKey
{
    pub n: BigUint,
    pub d: BigUint,
}

#[derive(Debug, Clone)]
pub struct KeyPair
{
    pub public: PublicKey,
    pub private: PrivateKey,
}

impl RSAkey for PrivateKey {
	fn getK(&self) -> BigUint {
		self.d.clone()
	}
	fn getN(&self) -> BigUint {
		self.n.clone()
	}
}
impl RSAkey for PublicKey {
	fn getK(&self) -> BigUint {
		self.e.clone()
	}
	fn getN(&self) -> BigUint {
		self.n.clone()
	}
}

fn gcd(a: &BigUint, b: &BigUint) -> BigUint
{
    if b.is_zero()
    {
        a.clone()
    } else {
        gcd(b, &(a % b))
    }
}

fn mod_inverse(e: &BigUint, phi: &BigUint) -> BigUint
{
    let mut t: BigInt = BigInt::zero();
    let mut new_t: BigInt = BigInt::one();
    let mut r: BigInt = phi.to_bigint().unwrap();
    let mut new_r: BigInt = e.to_bigint().unwrap();

    while !new_r.is_zero()
    {
        let quotient = &r / &new_r;

        let tmp_t = new_t.clone();
        new_t = &t - &quotient * &new_t;
        t = tmp_t;

        let tmp_r = new_r.clone();
        new_r = &r - &quotient * &new_r;
        r = tmp_r;
    }

    if t < BigInt::zero()
    {
        t = t + phi.to_bigint().unwrap();
    }

    t.to_biguint().unwrap()
}

fn mod_pow(mut base: BigUint, mut exp: BigUint, modu: &BigUint) -> BigUint
{
    let mut result = BigUint::one();
    base %= modu;

    while !exp.is_zero()
    {
        if &exp & BigUint::one() == BigUint::one()
        {
            result = (&result * &base) % modu;
        }
        exp = exp.shr(1u32);
        base = (&base * &base) % modu;
    }

    result
}

pub fn generate_keypair() -> KeyPair
{
    let p = generate_random_prime(1024);
    let q = generate_random_prime(1024);

    let n = &p * &q;
    let phi = (&p - BigUint::one()) * (&q - BigUint::one());

    let e = BigUint::from(65537u32);
    let d = mod_inverse(&e, &phi);

    KeyPair
    {
        public: PublicKey { n: n.clone(), e: e.clone() },
        private: PrivateKey { n, d },
    }
}


//can turn into one cause of symmetry
pub fn encrypt_decrypt_certificate<Key: RSAkey>(message: &BigUint, key: &Key) -> BigUint
{
    mod_pow(message.clone(), key.getK(), &key.getN())
}

pub fn verify_certificate(message: &Vec<u8>, key: PublicKey, certificate: &BigUint) -> bool
{
	let raw_cert = encrypt_decrypt_certificate(certificate, &key);
	let mut hasher = Sha256::new();
	Digest::update(&mut hasher, message);
	let digest = hasher.finalize().as_slice().to_vec();
	println!("VERIFY HASH: {:?}", digest);
	let num_digest = BigUint::from_bytes_be(&digest);
	println!("DIGEST NUM: {}", num_digest);
	println!("MODULUS: {}", key.n);
	println!("DIGEST >= MODULUS? {}", num_digest >= key.n);
	raw_cert == num_digest
}

fn random_biguint(bits: usize) -> BigUint
{
    let mut rng = OsRng;
    let bytes = (bits + 7) / 8;

    let mut v = vec![0u8; bytes];
    rng.fill(&mut v[..]);

    let mut n = BigUint::from_bytes_be(&v);
    n.set_bit((bits - 1) as u64, true);
    n.set_bit(0u64, true);

    n
}

fn is_probable_prime(n: &BigUint, k: u32) -> bool
{
    if *n <= BigUint::from(3u32)
    {
        return *n == BigUint::from(2u32) || *n == BigUint::from(3u32);
    }
    if n % 2u32 == BigUint::zero()
    {
        return false;
    }

    let mut d = n - 1u32;
    let mut s = 0u32;
    while &d % 2u32 == BigUint::zero()
    {
        d /= 2u32;
        s += 1;
    }
	
    'outer: for _ in 0..k
    {
        let mut a = random_biguint(n.bits() as usize);

        let range = n.clone() - BigUint::from(3u32);
        a %= &range;
        a += BigUint::from(2u32);

        let mut x = a.modpow(&d, n);

        let n_minus_one = n.clone() - BigUint::from(1u32);

        if x == BigUint::one() || x == n_minus_one
        {
            continue;
        }

        for _ in 0..(s - 1)
        {
            x = x.modpow(&BigUint::from(2u32), n);
            if x == n_minus_one
            {
                continue 'outer;
            }
        }

        return false;
    }

    true
}

 fn generate_random_prime(bits: usize) -> BigUint
{
    loop
    {
        let candidate = random_biguint(bits);
        if is_probable_prime(&candidate, 40)
        {
            return candidate;
        }
    }
}


