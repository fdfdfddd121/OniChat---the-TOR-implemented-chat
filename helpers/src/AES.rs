use sha2::Digest;
const KEY_BITS: usize = 256; //how long the key is in bits. same as the AES version you want
pub const KEY_BYTES: usize = KEY_BITS / 8; //how long the key is in bytes. used for checking if the key input is the correct length
const KEY_WORDS: usize = KEY_BITS / 32; //the amount of four byte groups are in the key. used for expand_key
const AES192_WORD_NUM: usize = 6; //the number of four byte groups in a 196 bit key. used for special case in expand_key
const NUM_ROUNDS: usize = KEY_WORDS + 6; //the number of rounds the text goes through until it's fully encrypted
const S_BOX_SIZE: usize = 256; //the size of the s_box array
const BLOCK_BYTES: usize = 16; //number of bytes in an aes block of data. used for converting the input string to data blocks
const BLOCK_WORDS: usize = BLOCK_BYTES / 4; //number of four byte groups in a data block. mostly used for looping through a data block
const ROUND_CONST: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]; //as its names says. the values added for each round key, they are fixed according to AES
const S_BOX: [u8; S_BOX_SIZE] = [
	//a substitution box, again, something fixed according to AES invention
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
	0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
	0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
	0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
	0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
	0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
	0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
	0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
	0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
	0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
	0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_S_BOX: [u8; S_BOX_SIZE] = [
	//inverted substitution box
	0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
	0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
	0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
	0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
	0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
	0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
	0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
	0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
	0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
	0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
	0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
	0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
	0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
	0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
	0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
	0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

/// expands the key into the round keys
/// # Arguments
/// * `key` - key byte vector
/// # Returns
/// vector of round keys represented as 2d arrays of bytes
fn expand_key(key: Vec<u8>) -> Vec<Vec<u8>> {
    let mut expanded_key: Vec<Vec<u8>> = Vec::new();
    let key_bytes = key;
    for round in 0..=NUM_ROUNDS {
        let mut round_key:Vec<u8> = vec![0; BLOCK_BYTES];
        for i in 0..BLOCK_WORDS {
            match i + round * BLOCK_WORDS {
                word_idx if word_idx < KEY_WORDS => {
                    //is the word part of the original key? copy it
                    round_key[i] = key_bytes[BLOCK_WORDS * word_idx];
                    round_key[BLOCK_WORDS + i] = key_bytes[BLOCK_WORDS * word_idx + 1];
                    round_key[BLOCK_WORDS*2 + i] = key_bytes[BLOCK_WORDS * word_idx + 2];
                    round_key[BLOCK_WORDS*3 + i] = key_bytes[BLOCK_WORDS * word_idx + 3];
                }
                word_idx if word_idx >= KEY_WORDS && word_idx % (KEY_WORDS) == 0 => {
                    //is it the start of a new key
                    let old_word = [
                        expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][(word_idx - KEY_WORDS) % BLOCK_WORDS],
                        expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][BLOCK_WORDS +(word_idx - KEY_WORDS) % BLOCK_WORDS],
                        expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][2*BLOCK_WORDS + (word_idx - KEY_WORDS) % BLOCK_WORDS],
                        expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][3*BLOCK_WORDS + (word_idx - KEY_WORDS) % BLOCK_WORDS],
                    ];
                    let mut rot_prev_word = [
                        expanded_key.last().unwrap()[(word_idx - 1) % BLOCK_WORDS],
                        expanded_key.last().unwrap()[BLOCK_WORDS + (word_idx - 1) % BLOCK_WORDS],
                        expanded_key.last().unwrap()[2*BLOCK_WORDS + (word_idx - 1) % BLOCK_WORDS],
                        expanded_key.last().unwrap()[3*BLOCK_WORDS + (word_idx - 1) % BLOCK_WORDS],
                    ];
                    rot_prev_word.rotate_left(1);
                    round_key[i] = old_word[0]
                        ^ S_BOX[rot_prev_word[0] as usize]
                        ^ ROUND_CONST[word_idx / (KEY_WORDS) - 1];
                    round_key[BLOCK_WORDS + i] = old_word[1] ^ S_BOX[rot_prev_word[1] as usize];
                    round_key[2*BLOCK_WORDS + i] = old_word[2] ^ S_BOX[rot_prev_word[2] as usize];
                    round_key[3*BLOCK_WORDS + i] = old_word[3] ^ S_BOX[rot_prev_word[3] as usize];
                }
                word_idx
                    if word_idx >= KEY_WORDS
                        && KEY_WORDS > AES192_WORD_NUM
                        && word_idx % (KEY_WORDS) == 4 =>
                //in case the key is big. is it the start of the second part of the key
                {
	                let old_word = [
		                expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][(word_idx - KEY_WORDS) % BLOCK_WORDS],
		                expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][BLOCK_WORDS +(word_idx - KEY_WORDS) % BLOCK_WORDS],
		                expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][2*BLOCK_WORDS + (word_idx - KEY_WORDS) % BLOCK_WORDS],
		                expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][3*BLOCK_WORDS + (word_idx - KEY_WORDS) % BLOCK_WORDS],
	                ];
                    let mut prev_word = [
                        expanded_key.last().unwrap()[(word_idx - 1) % BLOCK_WORDS],
                        expanded_key.last().unwrap()[BLOCK_WORDS + (word_idx - 1) % BLOCK_WORDS],
                        expanded_key.last().unwrap()[2*BLOCK_WORDS + (word_idx - 1) % BLOCK_WORDS],
                        expanded_key.last().unwrap()[3*BLOCK_WORDS + (word_idx - 1) % BLOCK_WORDS],
                    ];
                    round_key[i] = old_word[0] ^ S_BOX[prev_word[0] as usize];
                    round_key[BLOCK_WORDS + i] = old_word[1] ^ S_BOX[prev_word[1] as usize];
                    round_key[2*BLOCK_WORDS + i] = old_word[2] ^ S_BOX[prev_word[2] as usize];
                    round_key[3*BLOCK_WORDS + i] = old_word[3] ^ S_BOX[prev_word[3] as usize];
                }
                word_idx => {
                    //for any other word that is inside the key
	                let old_word = [
		                expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][(word_idx - KEY_WORDS) % BLOCK_WORDS],
		                expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][BLOCK_WORDS +(word_idx - KEY_WORDS) % BLOCK_WORDS],
		                expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][2*BLOCK_WORDS + (word_idx - KEY_WORDS) % BLOCK_WORDS],
		                expanded_key[(word_idx - KEY_WORDS) / (BLOCK_WORDS)][3*BLOCK_WORDS + (word_idx - KEY_WORDS) % BLOCK_WORDS],
	                ];
                    let prev_word = [
                        round_key[i - 1],
                        round_key[BLOCK_WORDS + i - 1],
                        round_key[2*BLOCK_WORDS + i - 1],
                        round_key[3*BLOCK_WORDS + i - 1],
                    ];
                    round_key[i] = old_word[0] ^ prev_word[0];
                    round_key[BLOCK_WORDS + i] = old_word[1] ^ prev_word[1];
                    round_key[2*BLOCK_WORDS + i] = old_word[2] ^ prev_word[2];
                    round_key[3*BLOCK_WORDS + i] = old_word[3] ^ prev_word[3];
                }
            }
        }
        expanded_key.push(round_key);
    }
    expanded_key
}

/// substitutes the bytes in the blocks with different bytes according to S-BOX
/// # Arguments
/// * `blocks` - vector of 2d arrays of bytes
/// # Returns
/// vector of 2d arrays of bytes
fn sub_bytes(
    blocks: Vec<u8>,
) -> Vec<u8> {
    let mut sub_blocks: Vec<u8> = Vec::with_capacity(blocks.len());
    for block in 0..blocks.len()/BLOCK_BYTES {
        let mut sub_block: Vec<u8> = Vec::with_capacity(BLOCK_BYTES);
        for i in 0..BLOCK_BYTES {
	        sub_block.push(S_BOX[blocks[i+block*BLOCK_BYTES] as usize]);
        }
        sub_blocks.append(&mut sub_block);
    }

    sub_blocks
}

/// undoes the substitution of the bytes in the blocks with the original bytes according to inverted S-BOX
/// # Arguments
/// * `blocks` - vector of 2d arrays of bytes
/// # Returns
/// vector of 2d arrays of bytes
fn inv_sub_bytes(
    blocks: Vec<u8>,
) -> Vec<u8> {
    let mut unsub_blocks: Vec<u8> = Vec::with_capacity(blocks.len());
    for block in 0..blocks.len()/BLOCK_BYTES {
        let mut unsub_block: Vec<u8> = Vec::with_capacity(BLOCK_BYTES);
        for i in 0..BLOCK_BYTES {
	        unsub_block.push(INV_S_BOX[blocks[i+block*BLOCK_BYTES] as usize]);
        }
        unsub_blocks.append(&mut unsub_block);
    }
    unsub_blocks
}

/// shifts the rows of the blocks
/// # Arguments
/// * `blocks` - vector of 2d arrays(blocks) of bytes
/// # Returns
/// vector of 2d arrays of bytes
fn shift_rows(
    blocks: Vec<u8>,
) -> Vec<u8> {
    let mut shift_blocks: Vec<u8> = Vec::with_capacity(blocks.len());
    for block in 0..blocks.len()/BLOCK_BYTES {
        let mut shift_block: Vec<u8> = blocks[block*BLOCK_BYTES..(block+1)*BLOCK_BYTES].to_vec();
	    shift_block[4..8].rotate_left(1);
	    shift_block[8..12].rotate_left(2);
	    shift_block[12..16].rotate_left(3);
        shift_blocks.append(&mut shift_block);
    }

    shift_blocks
}

/// unshifts the rows of the blocks
/// # Arguments
/// * `blocks` - vector of 2d arrays(blocks) of bytes
/// # Returns
/// vector of 2d arrays of bytes
fn inv_shift_rows(
    blocks: Vec<u8>,
) -> Vec<u8> {
    let mut unshift_blocks: Vec<u8> = Vec::with_capacity(blocks.len());
    for block in 0..blocks.len()/BLOCK_BYTES {
	    let mut unshift_block: Vec<u8> = blocks[block*BLOCK_BYTES..(block+1)*BLOCK_BYTES].to_vec();
	    unshift_block[4..8].rotate_right(1);
	    unshift_block[8..12].rotate_right(2);
	    unshift_block[12..16].rotate_right(3);
	    unshift_blocks.append(&mut unshift_block);
    }

    unshift_blocks
}

/// implements the multiplication in the finite field GF(2⁸) for mix columns
/// # Arguments
/// * `num` - the number getting multiplied
/// * `multiplier` - the number that multiplies
/// # Returns
/// an unsigned byte which is the product of the two
fn gf256_mul(num: u8, multiplier: u8) -> u8 {
    let mut product: u8 = 0;
    let mut num = num;
    let mut multiplier = multiplier;
    for _ in 0..8 { //go over the eight bits of the numbers
        let carry: u8 = num & (1 << 7); //save the highest bit in a byte. makes sure we won't lose it in overflow
        if (multiplier & 1) == 1 { //is the multiplier odd
            product ^= num; //add the multiplied to the product
        }
        num <<= 1; //multiply the multiplied by 2
        if carry != 0 { //if there was overflow
            num ^= 0x1B; //add 27 to the multiplied
        }
        multiplier >>= 1; //divide the multiplier by 2
    }
    product
}

/// mixes the columns of a block using a mixing matrix
/// # Arguments
/// * `blocks` - vector of 2d arrays of bytes
/// # Returns
/// vector of 2d arrays of bytes
fn mix_columns(
    blocks: Vec<u8>,
) -> Vec<u8> {
    let mut mixed_blocks: Vec<u8> = Vec::with_capacity(blocks.len());
    for block in 0..blocks.len()/BLOCK_BYTES {
        let mut mixed_block: Vec<u8> = blocks[block*BLOCK_BYTES..(block+1)*BLOCK_BYTES].to_vec();
        for i in 0..BLOCK_WORDS { //multiplication of the matrices
            mixed_block[i] =
                gf256_mul(blocks[block*BLOCK_BYTES+i], 2) ^ gf256_mul(blocks[block*BLOCK_BYTES + BLOCK_WORDS + i], 3)
	                ^ blocks[block*BLOCK_BYTES + 2*BLOCK_WORDS + i] ^ blocks[block*BLOCK_BYTES + 3*BLOCK_WORDS + i];
            mixed_block[BLOCK_WORDS + i] =
                blocks[block*BLOCK_BYTES + i] ^ gf256_mul(blocks[block*BLOCK_BYTES + BLOCK_WORDS + i], 2)
	                ^ gf256_mul(blocks[block*BLOCK_BYTES + 2*BLOCK_WORDS + i], 3) ^ blocks[block*BLOCK_BYTES + 3*BLOCK_WORDS + i];
	        mixed_block[2*BLOCK_WORDS + i] =
		        blocks[block*BLOCK_BYTES + i] ^ blocks[block*BLOCK_BYTES + BLOCK_WORDS + i] ^ gf256_mul(blocks[block*BLOCK_BYTES + 2*BLOCK_WORDS + i], 2)
			        ^ gf256_mul(blocks[block*BLOCK_BYTES + 3*BLOCK_WORDS + i],3);
	        mixed_block[3*BLOCK_WORDS + i] =
		        gf256_mul(blocks[block*BLOCK_BYTES + i], 3) ^ blocks[block*BLOCK_BYTES + BLOCK_WORDS + i]
			        ^ blocks[block*BLOCK_BYTES + 2*BLOCK_WORDS + i] ^ gf256_mul(blocks[block*BLOCK_BYTES + 3*BLOCK_WORDS + i], 2);
        }
        mixed_blocks.append(&mut mixed_block);
    }

    mixed_blocks
}

/// unmixes the columns of a block using an unmixing matrix
/// # Arguments
/// * `blocks` - vector of 2d arrays of bytes
/// # Returns
/// vector of 2d arrays of bytes
fn inv_mix_columns(blocks: Vec<u8>) -> Vec<u8> {
	let mut unmixed_blocks: Vec<u8> = Vec::with_capacity(blocks.len());
	
	for block in 0..blocks.len()/BLOCK_BYTES {
		let mut unmixed_block: Vec<u8> = blocks[block*BLOCK_BYTES..(block+1)*BLOCK_BYTES].to_vec();
		for i in 0..BLOCK_WORDS { // i = column index
			unmixed_block[0*BLOCK_WORDS + i] =
				gf256_mul(blocks[block*BLOCK_BYTES + 0*BLOCK_WORDS + i], 14)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 1*BLOCK_WORDS + i], 11)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 2*BLOCK_WORDS + i], 13)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 3*BLOCK_WORDS + i], 9);
			
			unmixed_block[1*BLOCK_WORDS + i] =
				gf256_mul(blocks[block*BLOCK_BYTES + 0*BLOCK_WORDS + i], 9)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 1*BLOCK_WORDS + i], 14)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 2*BLOCK_WORDS + i], 11)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 3*BLOCK_WORDS + i], 13);
			
			unmixed_block[2*BLOCK_WORDS + i] =
				gf256_mul(blocks[block*BLOCK_BYTES + 0*BLOCK_WORDS + i], 13)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 1*BLOCK_WORDS + i], 9)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 2*BLOCK_WORDS + i], 14)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 3*BLOCK_WORDS + i], 11);
			
			unmixed_block[3*BLOCK_WORDS + i] =
				gf256_mul(blocks[block*BLOCK_BYTES + 0*BLOCK_WORDS + i], 11)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 1*BLOCK_WORDS + i], 13)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 2*BLOCK_WORDS + i], 9)
					^ gf256_mul(blocks[block*BLOCK_BYTES + 3*BLOCK_WORDS + i], 14);
		}
		
		unmixed_blocks.append(&mut unmixed_block);
	}
	
	unmixed_blocks
}


/// adds the key of this round to the blocks
/// # Arguments
/// * `blocks` - vector of bytes
/// * `key` - vector of bytes
/// # Returns
/// vector of bytes
fn add_key_round(
    blocks: Vec<u8>,
    key: Vec<u8>,
) -> Vec<u8> {
	let mut keyed_blocks = Vec::with_capacity(blocks.len());
    for block in 0..blocks.len()/BLOCK_BYTES {
        let mut keyed_block = blocks[block *BLOCK_BYTES..(block +1)*BLOCK_BYTES].to_vec();
        for i in 0..BLOCK_BYTES {
	        keyed_block[i] ^= key[i];
        }
        keyed_blocks.append(&mut keyed_block);
    }
    keyed_blocks
}

/// encrypts a text using a key
/// # Arguments
/// * `plaintext` - string we want to encrypt
/// * `key` - key for encryption
/// # Returns
/// vector of bytes since most are out of range to be textual
fn encrypt(plaintext: &Vec<u8>, key: &Vec<u8>) -> Vec<u8> {
    let keys = expand_key(key.clone());
    let mut cipher_text = add_key_round(plaintext.clone(), keys[0].clone());
    for round in 1..NUM_ROUNDS {
        cipher_text = add_key_round(mix_columns(shift_rows(sub_bytes(cipher_text))), keys[round].clone());
    }
    cipher_text = add_key_round(shift_rows(sub_bytes(cipher_text)), keys[NUM_ROUNDS].clone());
	
	cipher_text
}

/// implements the multiplication in the finite field GF(2¹²⁸) for GHASH
/// # Arguments
/// * `num` - the number getting multiplied
/// * `multiplier` - the number that multiplies
/// # Returns
/// an unsigned 128-bit number which is the product of the two
fn gf2pow128_mul(num: u128, multiplier: u128) -> u128 {
	let mut product: u128 = 0;
	let mut num = num;
	let mut multiplier = multiplier;
	for _ in 0..128 { //go over the 128 bits of the numbers
		let carry: u128 = num & (1 << 127); //save the highest bit in a byte. makes sure we won't lose it in overflow
		if (multiplier & 1) == 1 { //is the multiplier odd
			product ^= num; //add the multiplied to the product
		}
		num <<= 1; //multiply the multiplied by 2
		if carry != 0 { //if there was overflow
			num ^= 0xE1000000000000000000000000000000; //add 225 shift 119 to the multiplied ("modulo" of the field, we xor with the reduction polynome)
		}
		multiplier >>= 1; //divide the multiplier by 2
	}
	product
}

fn ghash(hashkey: &Vec<u8>, auth_data: &Vec<u8>, cipher_text: &Vec<u8>) -> u128
{
	let hash_num = u128::from_be_bytes(hashkey.as_slice().try_into().unwrap());
	let auth_block_num = (auth_data.len() + BLOCK_BYTES - 1)/BLOCK_BYTES;
	let rem = auth_data.len() % BLOCK_BYTES;
	let padding_auth = if rem == 0 { 0 } else { BLOCK_BYTES - rem };

	let cipher_block_num = (cipher_text.len() + BLOCK_BYTES - 1)/BLOCK_BYTES;
	let rem = cipher_text.len() % BLOCK_BYTES;
	let padding_cipher = if rem == 0 { 0 } else { BLOCK_BYTES - rem };
	let aad_bits = (auth_data.len() as u64) * 8;
	let ct_bits  = (cipher_text.len() as u64) * 8;
	
	let mut length_block = [0u8; 16];
	length_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
	length_block[8..].copy_from_slice(&ct_bits.to_be_bytes());

	let mut hash = vec![0;auth_block_num+cipher_block_num+2];
	for i in 0..hash.len()
	{
		if  i==0 {hash[i]=0}
		else if i>0 && i<auth_block_num {hash[i]=gf2pow128_mul((hash[i-1]^u128::from_be_bytes((&auth_data[(i-1)*BLOCK_BYTES..i*BLOCK_BYTES]).try_into().unwrap())),hash_num);}
		else if i==auth_block_num {
			let mut padded_auth = auth_data[(i-1)*BLOCK_BYTES..].to_vec();
			padded_auth.append(&mut vec![0; padding_auth]);
			hash[i]=gf2pow128_mul((hash[i-1]^u128::from_be_bytes((padded_auth.as_slice()).try_into().unwrap())),hash_num);
		}
		else if i>auth_block_num && i<auth_block_num+cipher_block_num {hash[i]=gf2pow128_mul((hash[i-1]^u128::from_be_bytes((&cipher_text[(i-auth_block_num-1)*BLOCK_BYTES..(i-auth_block_num)*BLOCK_BYTES]).try_into().unwrap())),hash_num);}
		else if i==auth_block_num+cipher_block_num {
			let mut padded_cipher = cipher_text[(i-auth_block_num-1)*BLOCK_BYTES..].to_vec();
			padded_cipher.append(&mut vec![0; padding_cipher]);
			hash[i]=gf2pow128_mul((hash[i-1]^u128::from_be_bytes((padded_cipher.as_slice()).try_into().unwrap())),hash_num);
		}
		else if i==auth_block_num+cipher_block_num+1 {hash[i]=gf2pow128_mul((hash[i-1]^u128::from_be_bytes((length_block))),hash_num);}
	}
	
	
	hash.last().unwrap().clone()
}

pub fn auth_encrypt(key:&Vec<u8>,nonce:&Vec<u8>,plaintext:&Vec<u8>,auth_data: &Vec<u8>) -> (Vec<u8>, Vec<u8>)
{
	let block_num = (plaintext.len() + BLOCK_BYTES - 1)/BLOCK_BYTES;
	let rem = plaintext.len() % BLOCK_BYTES;
	let block_bytes = if rem == 0 { 16 } else { rem };
	let mut ciphertext = vec![0; plaintext.len()];
	
	let hashkey = encrypt(&vec![b'\0'; BLOCK_BYTES], &key.to_vec());
	let init_counter = {
		if nonce.len()==BLOCK_WORDS*3{
		let mut counter = nonce.to_vec();
		counter.append(&mut 1u32.to_be_bytes().to_vec());
		counter
		}
		else {
			ghash(&hashkey, &Vec::new(), &nonce.to_vec()).to_be_bytes().to_vec()
		}
	};
	let mut counter = init_counter.clone();
	let key_bytes = key.to_vec();
	for i in 1..=block_num {
		let mut new_counter = u32::from_be_bytes(counter[BLOCK_WORDS*3..].try_into().unwrap());
		new_counter = new_counter.wrapping_add(1); //compact +1 mod 2^32 to be one line
		counter[BLOCK_WORDS*3..].copy_from_slice(new_counter.to_be_bytes().as_slice());
		if i!=block_num {
			let plain_bytes = plaintext[(i-1)*BLOCK_BYTES..i*BLOCK_BYTES].to_vec();
			ciphertext[(i-1)*BLOCK_BYTES..i*BLOCK_BYTES].copy_from_slice((u128::from_be_bytes(plain_bytes.try_into().unwrap()) ^ u128::from_be_bytes(encrypt(&counter, &key_bytes).try_into().unwrap())).to_be_bytes().as_slice());
		}
	}
	let mut plain_bytes = plaintext[(block_num-1)*BLOCK_BYTES..].to_vec();
	plain_bytes.resize(BLOCK_BYTES, 0);
	let mut fixed_last = encrypt(&counter, &key_bytes)[..block_bytes].to_vec();
	fixed_last.resize(BLOCK_BYTES, 0);
	
	ciphertext[(block_num-1)*BLOCK_BYTES..((block_num-1)*BLOCK_BYTES + block_bytes)].copy_from_slice(&(u128::from_be_bytes(plain_bytes.try_into().unwrap()) ^ u128::from_be_bytes(fixed_last.try_into().unwrap())).to_be_bytes()[..block_bytes]);
	
	let auth_tag = (ghash(&hashkey, &auth_data, &ciphertext) ^ u128::from_be_bytes(encrypt(&init_counter, &key_bytes).try_into().unwrap())).to_be_bytes().to_vec();
	
	(ciphertext, auth_tag)
}

pub fn auth_decrypt(key:&Vec<u8>, nonce:&Vec<u8>, ciphertext: &Vec<u8>, auth_data: &Vec<u8>, auth_tag: &Vec<u8>) -> Vec<u8>
{
	let block_num = (ciphertext.len() + BLOCK_BYTES - 1)/BLOCK_BYTES;
		let rem = ciphertext.len() % BLOCK_BYTES;
	let block_bytes = if rem == 0 { 16 } else { rem };
	let mut plaintext = vec![0; ciphertext.len()];
	
	let hashkey = encrypt(&vec![b'\0'; BLOCK_BYTES], &key.to_vec());
	let init_counter = {
		if nonce.len()==BLOCK_WORDS*3{
			let mut counter = nonce.to_vec();
			counter.append(&mut 1u32.to_be_bytes().to_vec());
			counter
		}
		else {
			ghash(&hashkey, &Vec::new(), &nonce.to_vec()).to_be_bytes().to_vec()
		}
	};
	let key_bytes = key.to_vec();
	let auth_check = (ghash(&hashkey, &auth_data, &ciphertext.to_vec()) ^ u128::from_be_bytes(encrypt(&init_counter, &key_bytes).try_into().unwrap())).to_be_bytes().to_vec();
	if(auth_check.eq(auth_tag)) {
		let mut counter = init_counter.clone();
		for i in 1..=block_num {
			let mut new_counter = u32::from_be_bytes(counter[BLOCK_WORDS * 3..].try_into().unwrap());
			new_counter = new_counter.wrapping_add(1); //compact +1 mod 2^32 to be one line
			counter[BLOCK_WORDS * 3..].copy_from_slice(new_counter.to_be_bytes().as_slice());
			if i != block_num {
				let cipher_bytes = ciphertext[(i - 1) * BLOCK_BYTES..i * BLOCK_BYTES].to_vec();
				plaintext[(i - 1) * BLOCK_BYTES..i * BLOCK_BYTES].copy_from_slice((u128::from_be_bytes(cipher_bytes.try_into().unwrap()) ^ u128::from_be_bytes(encrypt(&counter, &key_bytes).try_into().unwrap())).to_be_bytes().as_slice());
			}
		}
		let mut cipher_bytes = ciphertext[(block_num - 1) * BLOCK_BYTES..].to_vec();
		cipher_bytes.resize(BLOCK_BYTES, 0);
		let mut fixed_last = encrypt(&counter, &key_bytes)[..block_bytes].to_vec();
		fixed_last.resize(BLOCK_BYTES, 0);
		
		plaintext[(block_num - 1) * BLOCK_BYTES..((block_num-1)*BLOCK_BYTES + block_bytes)].copy_from_slice(&(u128::from_be_bytes(cipher_bytes.try_into().unwrap()) ^ u128::from_be_bytes(fixed_last.try_into().unwrap())).to_be_bytes()[..block_bytes]);
		
		
		return plaintext
	}
	vec![0u8; BLOCK_BYTES]
}

//hash for key deriving
//key is a hash key and text is the data to hash
fn HMAC(key:&Vec<u8>, text:&Vec<u8>) -> Vec<u8>
{
	const BLOCK_SIZE: usize = 64;
	let hkey = {
		if key.len() > BLOCK_SIZE{
		    let mut hasher = sha2::Sha256::new();
			hasher.update(key.clone());
			let mut hash =  hasher.finalize().as_slice().to_vec();
			hash.append(&mut vec![0u8; BLOCK_SIZE - hash.len()]);
			hash
		}
		else if key.len() < BLOCK_SIZE{
			let mut concated = key.clone();
			concated.append(&mut vec![0u8; BLOCK_SIZE - key.len()]);
			concated
		}
		else{
			key.clone()
		}
	};
	
	let opad_key = {
		let mut xored = Vec::new();
		for i in 0..BLOCK_SIZE {
		xored.push(hkey[i] ^ 0x5cu8);
		}
		xored
	};
	let ipad_key = {
		let mut xored = Vec::new();
		for i in 0..BLOCK_SIZE {
			xored.push(hkey[i] ^ 0x36u8);
		}
		xored.append(&mut text.clone());
		xored
	};
	let mut hasher = sha2::Sha256::new();
	hasher.update(ipad_key);
	let mut hash = hasher.finalize().as_slice().to_vec();
	let mut block = opad_key;
	block.append(&mut hash);
	hasher = sha2::Sha256::new();
	hasher.update(&block);
	hasher.finalize().as_slice().to_vec()
}

//expands the partly random key into a full aes key of length given
fn HKDF_expand(part_random_key:&Vec<u8>, info:&Vec<u8>, key_length:usize) -> Vec<u8>
{
	let mut out_key = Vec::with_capacity(key_length);
	let mut hmac = Vec::new();
	for i in 1..=key_length.div_ceil(sha2::Sha256::output_size()) {
		let mut data = hmac.clone();
		data.append(&mut info.clone());
		data.push(i as u8);
		
		hmac = HMAC(part_random_key, &data);
		out_key.append(&mut hmac.clone());
	}
	
	out_key.truncate(key_length);
	out_key
}

//turns a diffie-hellman key into a valid aes key
//salt is a random vector of bytes and info is the data of the node/user so on
pub fn HKDF(diffie_key:&Vec<u8>,salt:&Vec<u8>, info:&Vec<u8>, key_length:usize) -> Vec<u8>
{
	let part_random_key = HMAC(&salt, &diffie_key);
	HKDF_expand(&part_random_key, &info, key_length)
}

pub fn increment_nonce(nonce: &mut Vec<u8>) -> Result<(), ()> {
	for b in nonce.iter_mut().rev() {
		let (new, overflow) = b.overflowing_add(1);
		*b = new;
		if !overflow {
			return Ok(());
		}
	}
	Err(())
}

// /// decrypts a vector of 2d arrays of bytes using a key
// /// # Arguments
// /// * `ciphertext` - vector of 2d arrays of bytes we want to decrypt
// /// * `key` - key for decryption
// /// # Returns
// /// the decrypted string. OR crashes the program according to the blocks to string function
// pub fn decrypt(ciphertext: Vec<u8>, key: &str) -> String {
//     let keys = expand_key(&key);
//     let mut block_text = add_key_round(ciphertext, keys[keys.len() - 1].clone());
//     for round in (1..NUM_ROUNDS).rev() {
//         block_text = inv_mix_columns(add_key_round(
//             inv_sub_bytes(inv_shift_rows(block_text)),
//             keys[round].clone(),
//         ));
//     }
//     block_text = add_key_round(inv_sub_bytes(inv_shift_rows(block_text)), keys[0].clone());
//
//     String::from_utf8(block_text).unwrap()
// } deprecated in GCM
#[cfg(test)]
mod test {
	use super::*;
	
	#[test]
	fn auth_encrypt_decrypt_test() {
		let key = "hgOtsNE1dXDVLnOTbzlaBjGVnrnRESj9";
		let nonce = "0quKOPiVWq4qVRux";
		let plaintext = "hi test me aes";
		let auth_data = vec![];
		
		// Encrypt
		let (ciphertext, tag) = auth_encrypt(&key.as_bytes().to_vec(), &nonce.as_bytes().to_vec(), &plaintext.as_bytes().to_vec(), &auth_data.clone());
		println!("Ciphertext: {:X?}", ciphertext);
		println!("Auth tag: {:X?}", tag);
		
		// Decrypt
		let decrypted = auth_decrypt(&key.as_bytes().to_vec(), &nonce.as_bytes().to_vec(), &ciphertext, &auth_data, &tag);
		println!("Decrypted: {:?}", String::from_utf8_lossy(&decrypted));
		
		// Check equality
		assert_eq!(plaintext.as_bytes(), &decrypted[..]);
	}
}
