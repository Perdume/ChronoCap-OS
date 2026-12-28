#![no_std]
#![no_main]

use chronocap_userlib::*;

#[no_mangle]
pub extern "C" fn user_main() -> i64 {
    let t0 = time_now(CAP_CLOCK);
    let mut rnd = [0u8; 16];
    let rn = rng_fill(CAP_RNG, &mut rnd);
    if rn != 16 {
        println("[detbench] rng_fill failed");
        return 1;
    }

    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    for i in 0u64..2000 {
        let b = rnd[(i as usize) & 15] as u64;
        acc ^= i.wrapping_mul(0x9e37_79b9).wrapping_add(b);
        acc = acc.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let t1 = time_now(CAP_CLOCK);

    print("DETBENCH_OK start_tick=");
    print_i64(t0);
    print(" delta_ticks=");
    print_i64(t1 - t0);
    print(" rng=");
    print_hex_bytes(&rnd[..8]);
    print(" checksum=");
    print_hex_u64(acc);
    println("");
    0
}
