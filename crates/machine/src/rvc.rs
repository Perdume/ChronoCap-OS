//! Complete RV64IC 16-bit compressed instruction expander.
//! Converts any valid 16-bit compressed instruction into its exact 32-bit RV64I equivalent.

#[inline]
fn sign_ext(val: u32, bits: u32) -> u32 {
    let shift = 32 - bits;
    (((val << shift) as i32) >> shift) as u32
}

#[inline]
fn r_type(opcode: u32, rd: u32, funct3: u32, rs1: u32, rs2: u32, funct7: u32) -> u32 {
    (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

#[inline]
fn i_type(opcode: u32, rd: u32, funct3: u32, rs1: u32, imm: u32) -> u32 {
    ((imm & 0xfff) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

#[inline]
fn s_type(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: u32) -> u32 {
    let imm11_5 = (imm >> 5) & 0x7f;
    let imm4_0 = imm & 0x1f;
    (imm11_5 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (imm4_0 << 7) | opcode
}

#[inline]
fn b_type(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: u32) -> u32 {
    let b12 = (imm >> 12) & 1;
    let b11 = (imm >> 11) & 1;
    let b10_5 = (imm >> 5) & 0x3f;
    let b4_1 = (imm >> 1) & 0xf;
    (b12 << 31)
        | (b10_5 << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (funct3 << 12)
        | (b4_1 << 8)
        | (b11 << 7)
        | opcode
}

#[inline]
fn u_type(opcode: u32, rd: u32, imm: u32) -> u32 {
    (imm & 0xffff_f000) | (rd << 7) | opcode
}

#[inline]
fn j_type(opcode: u32, rd: u32, imm: u32) -> u32 {
    let b20 = (imm >> 20) & 1;
    let b19_12 = (imm >> 12) & 0xff;
    let b11 = (imm >> 11) & 1;
    let b10_1 = (imm >> 1) & 0x3ff;
    (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | (rd << 7) | opcode
}

/// Expand a 16-bit RV64C instruction to its 32-bit equivalent.
/// Returns `None` if the instruction is illegal.
pub fn expand_rvc(inst: u16) -> Option<u32> {
    let c = inst as u32;
    let op = c & 0b11;
    let funct3 = (c >> 13) & 0b111;

    match op {
        // Quadrant 0
        0b00 => match funct3 {
            // C.ADDI4SPN: addi rd', x2, nzuimm
            0b000 => {
                let nzuimm = (((c >> 6) & 1) << 2)
                    | (((c >> 5) & 1) << 3)
                    | (((c >> 11) & 0b11) << 4)
                    | (((c >> 7) & 0b1111) << 6);
                if nzuimm == 0 {
                    return None;
                }
                let rd = 8 + ((c >> 2) & 0b111);
                Some(i_type(0x13, rd, 0b000, 2, nzuimm))
            }
            // C.LW: lw rd', offset(rs1')
            0b010 => {
                let uimm = (((c >> 6) & 1) << 2)
                    | (((c >> 10) & 0b111) << 3)
                    | (((c >> 5) & 1) << 6);
                let rd = 8 + ((c >> 2) & 0b111);
                let rs1 = 8 + ((c >> 7) & 0b111);
                Some(i_type(0x03, rd, 0b010, rs1, uimm))
            }
            // C.LD (RV64): ld rd', offset(rs1')
            0b011 => {
                let uimm = (((c >> 10) & 0b111) << 3) | (((c >> 5) & 0b11) << 6);
                let rd = 8 + ((c >> 2) & 0b111);
                let rs1 = 8 + ((c >> 7) & 0b111);
                Some(i_type(0x03, rd, 0b011, rs1, uimm))
            }
            // C.SW: sw rs2', offset(rs1')
            0b110 => {
                let uimm = (((c >> 6) & 1) << 2)
                    | (((c >> 10) & 0b111) << 3)
                    | (((c >> 5) & 1) << 6);
                let rs2 = 8 + ((c >> 2) & 0b111);
                let rs1 = 8 + ((c >> 7) & 0b111);
                Some(s_type(0x23, 0b010, rs1, rs2, uimm))
            }
            // C.SD (RV64): sd rs2', offset(rs1')
            0b111 => {
                let uimm = (((c >> 10) & 0b111) << 3) | (((c >> 5) & 0b11) << 6);
                let rs2 = 8 + ((c >> 2) & 0b111);
                let rs1 = 8 + ((c >> 7) & 0b111);
                Some(s_type(0x23, 0b011, rs1, rs2, uimm))
            }
            _ => None,
        },
        // Quadrant 1
        0b01 => match funct3 {
            // C.NOP / C.ADDI
            0b000 => {
                let rd = (c >> 7) & 0x1f;
                let imm = sign_ext((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1f), 6);
                Some(i_type(0x13, rd, 0b000, rd, imm))
            }
            // C.ADDIW (RV64)
            0b001 => {
                let rd = (c >> 7) & 0x1f;
                if rd == 0 {
                    return None;
                }
                let imm = sign_ext((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1f), 6);
                Some(i_type(0x1b, rd, 0b000, rd, imm))
            }
            // C.LI: addi rd, x0, imm
            0b010 => {
                let rd = (c >> 7) & 0x1f;
                let imm = sign_ext((((c >> 12) & 1) << 5) | ((c >> 2) & 0x1f), 6);
                Some(i_type(0x13, rd, 0b000, 0, imm))
            }
            // C.ADDI16SP / C.LUI
            0b011 => {
                let rd = (c >> 7) & 0x1f;
                if rd == 2 {
                    let nzimm = sign_ext(
                        (((c >> 6) & 1) << 4)
                            | (((c >> 2) & 1) << 5)
                            | (((c >> 5) & 1) << 6)
                            | (((c >> 3) & 0b11) << 7)
                            | (((c >> 12) & 1) << 9),
                        10,
                    );
                    if nzimm == 0 {
                        return None;
                    }
                    Some(i_type(0x13, 2, 0b000, 2, nzimm))
                } else {
                    let nzimm = sign_ext((((c >> 12) & 1) << 17) | (((c >> 2) & 0x1f) << 12), 18);
                    if nzimm == 0 {
                        return None;
                    }
                    Some(u_type(0x37, rd, nzimm))
                }
            }
            // C.SRLI, C.SRAI, C.ANDI, C.SUB, C.XOR, C.OR, C.AND, C.SUBW, C.ADDW
            0b100 => {
                let sub = (c >> 10) & 0b11;
                let rd = 8 + ((c >> 7) & 0b111);
                let shamt = (((c >> 12) & 1) << 5) | ((c >> 2) & 0x1f);
                match sub {
                    0b00 => Some(i_type(0x13, rd, 0b101, rd, shamt)), // C.SRLI
                    0b01 => Some(i_type(0x13, rd, 0b101, rd, shamt | 0x400)), // C.SRAI
                    0b10 => {
                        let imm = sign_ext(shamt, 6);
                        Some(i_type(0x13, rd, 0b111, rd, imm)) // C.ANDI
                    }
                    0b11 => {
                        let rs2 = 8 + ((c >> 2) & 0b111);
                        let bit12 = (c >> 12) & 1;
                        let funct2 = (c >> 5) & 0b11;
                        match (bit12, funct2) {
                            (0, 0b00) => Some(r_type(0x33, rd, 0b000, rd, rs2, 0x20)), // C.SUB
                            (0, 0b01) => Some(r_type(0x33, rd, 0b100, rd, rs2, 0x00)), // C.XOR
                            (0, 0b10) => Some(r_type(0x33, rd, 0b110, rd, rs2, 0x00)), // C.OR
                            (0, 0b11) => Some(r_type(0x33, rd, 0b111, rd, rs2, 0x00)), // C.AND
                            (1, 0b00) => Some(r_type(0x3b, rd, 0b000, rd, rs2, 0x20)), // C.SUBW
                            (1, 0b01) => Some(r_type(0x3b, rd, 0b000, rd, rs2, 0x00)), // C.ADDW
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            // C.J: jal x0, offset
            0b101 => {
                let imm = sign_ext(
                    (((c >> 3) & 0b111) << 1)
                        | (((c >> 11) & 1) << 4)
                        | (((c >> 2) & 1) << 5)
                        | (((c >> 7) & 1) << 6)
                        | (((c >> 6) & 1) << 7)
                        | (((c >> 9) & 0b11) << 8)
                        | (((c >> 8) & 1) << 10)
                        | (((c >> 12) & 1) << 11),
                    12,
                );
                Some(j_type(0x6f, 0, imm))
            }
            // C.BEQZ: beq rs1', x0, offset
            0b110 => {
                let rs1 = 8 + ((c >> 7) & 0b111);
                let imm = sign_ext(
                    (((c >> 3) & 0b11) << 1)
                        | (((c >> 10) & 0b11) << 3)
                        | (((c >> 2) & 1) << 5)
                        | (((c >> 5) & 0b11) << 6)
                        | (((c >> 12) & 1) << 8),
                    9,
                );
                Some(b_type(0x63, 0b000, rs1, 0, imm))
            }
            // C.BNEZ: bne rs1', x0, offset
            0b111 => {
                let rs1 = 8 + ((c >> 7) & 0b111);
                let imm = sign_ext(
                    (((c >> 3) & 0b11) << 1)
                        | (((c >> 10) & 0b11) << 3)
                        | (((c >> 2) & 1) << 5)
                        | (((c >> 5) & 0b11) << 6)
                        | (((c >> 12) & 1) << 8),
                    9,
                );
                Some(b_type(0x63, 0b001, rs1, 0, imm))
            }
            _ => None,
        },
        // Quadrant 2
        0b10 => match funct3 {
            // C.SLLI
            0b000 => {
                let rd = (c >> 7) & 0x1f;
                let shamt = (((c >> 12) & 1) << 5) | ((c >> 2) & 0x1f);
                Some(i_type(0x13, rd, 0b001, rd, shamt))
            }
            // C.LWSP
            0b010 => {
                let rd = (c >> 7) & 0x1f;
                if rd == 0 {
                    return None;
                }
                let uimm = (((c >> 4) & 0b111) << 2)
                    | (((c >> 12) & 1) << 5)
                    | (((c >> 2) & 0b11) << 6);
                Some(i_type(0x03, rd, 0b010, 2, uimm))
            }
            // C.LDSP (RV64)
            0b011 => {
                let rd = (c >> 7) & 0x1f;
                if rd == 0 {
                    return None;
                }
                let uimm = (((c >> 5) & 0b11) << 3)
                    | (((c >> 12) & 1) << 5)
                    | (((c >> 2) & 0b111) << 6);
                Some(i_type(0x03, rd, 0b011, 2, uimm))
            }
            // C.JR, C.MV, C.EBREAK, C.JALR, C.ADD
            0b100 => {
                let bit12 = (c >> 12) & 1;
                let rs1 = (c >> 7) & 0x1f;
                let rs2 = (c >> 2) & 0x1f;
                match (bit12, rs1, rs2) {
                    (0, 0, 0) => None,
                    (0, _, 0) => Some(i_type(0x67, 0, 0b000, rs1, 0)), // C.JR
                    (0, _, _) => Some(r_type(0x33, rs1, 0b000, 0, rs2, 0x00)), // C.MV
                    (1, 0, 0) => Some(0x0010_0073), // C.EBREAK
                    (1, _, 0) => Some(i_type(0x67, 1, 0b000, rs1, 0)), // C.JALR
                    (1, _, _) => Some(r_type(0x33, rs1, 0b000, rs1, rs2, 0x00)), // C.ADD
                    _ => None,
                }
            }
            // C.SWSP
            0b110 => {
                let rs2 = (c >> 2) & 0x1f;
                let uimm = (((c >> 9) & 0b1111) << 2) | (((c >> 7) & 0b11) << 6);
                Some(s_type(0x23, 0b010, 2, rs2, uimm))
            }
            // C.SDSP (RV64)
            0b111 => {
                let rs2 = (c >> 2) & 0x1f;
                let uimm = (((c >> 10) & 0b111) << 3) | (((c >> 7) & 0b111) << 6);
                Some(s_type(0x23, 0b011, 2, rs2, uimm))
            }
            _ => None,
        },
        _ => None,
    }
}
