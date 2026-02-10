use num_bigint::{BigUint, RandBigInt};
use num_traits::Num;
use rand::rngs::OsRng;
fn ffdhe2048_prime() -> BigUint {
	BigUint::from_str_radix(
		"FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1\
         D8B9C583CE2D3695A9E13641146433FBCC939DCE249B3EF97\
         D2FE363630C75D8F681B202AEC4617AD3DF1ED5D5FD656124\
         33F51F5F066ED0856365553DED1AF3B557135E7F57C93598\
         4F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530A\
         CCA4F483A797ABC0AB182B324FB61D108A94BB2C8E3FBB96\
         ADAB760D7F4681D4F42A3DE394DF4AE56EDE76372BB190B0\
         7A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61917\
         2FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB\
         5FCBC2EC22005C58EF1837D1683B2C6F34A26C1B2EFFA886\
         B423861285C97FFFFFFFFFFFFFFFF",
		16,
	).unwrap()
}

pub fn generate_private_secret() -> Vec<u8> {
	let prime:BigUint = ffdhe2048_prime();
	let generator = BigUint::from(2u8);
	let mut rng = OsRng;
	rng.gen_biguint_range(&generator, &prime).to_bytes_be()
}

pub fn compute_public_secret(private_secret:&BigUint) -> Vec<u8> {
	let generator = BigUint::from(2u8);
	let prime:BigUint = ffdhe2048_prime();
	generator.modpow(private_secret, &prime).to_bytes_be()
}

pub fn compute_shared_secret(peer_public: &BigUint,
	private_secret: &BigUint,
) -> Vec<u8> {
	let p = ffdhe2048_prime();
	peer_public.modpow(&private_secret, &p).to_bytes_be()
}



