#[derive(Debug, Clone)]
pub struct PublicKey
{
    pub n: u64,
    pub e: u64,
}

#[derive(Debug, Clone)]
pub struct PrivateKey
{
    pub n: u64,
    pub d: u64,
}

#[derive(Debug, Clone)]
pub struct KeyPair
{
    pub public: PublicKey,
    pub private: PrivateKey,
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

fn mod_inverse(e: u64, phi: u64) -> u64
{
    let mut t: i64 = 0;
    let mut new_t: i64 = 1;
    let mut r: i64 = phi as i64;
    let mut new_r: i64 = e as i64;

    while new_r != 0
    {
        let quotient = r / new_r;
        (t, new_t) = (new_t, t - quotient * new_t);
        (r, new_r) = (new_r, r - quotient * new_r);
    }

    if t < 0
    {
        t += phi as i64;
    }

    t as u64
}

fn mod_pow(mut base: u64, mut exp: u64, modu: u64) -> u64
{
    let mut result = 1;
    base %= modu;

    while exp > 0 {
        if exp % 2 == 1
        {
            result = (result * base) % modu;
        }
        exp >>= 1;
        base = (base * base) % modu;
    }

    result
}

pub fn generate_keypair() -> KeyPair
{
    let p: u64 = 61;
    let q: u64 = 53;

    let n = p * q;
    let phi = (p - 1) * (q - 1);

    let mut e = 17;
    while gcd(e, phi) != 1 {
        e += 2;
    }

    let d = mod_inverse(e, phi);

    KeyPair
    {
        public: PublicKey { n, e },
        private: PrivateKey { n, d },
    }
}

pub fn encrypt(message: u64, public_key: &PublicKey) -> u64
{
    mod_pow(message, public_key.e, public_key.n)
}

pub fn decrypt(ciphertext: u64, private_key: &PrivateKey) -> u64
{
    mod_pow(ciphertext, private_key.d, private_key.n)
}
