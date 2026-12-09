//! Demostración empírica de la ruptura clásica del Grupo de Heisenberg H_3(Z_p)
//! propuesto en `Ideario.txt` (Pasos 4-5).
//!
//! Un elemento de H_3(Z_p) es una matriz triangular superior 3x3:
//!   M(x, y, z) = [[1, x, z], [0, 1, y], [0, 0, 1]] mod p
//!
//! Ley de grupo:
//!   M(x1, y1, z1) * M(x2, y2, z2) = M(x1 + x2, y1 + y2, z1 + z2 + x1 * y2) mod p
//!
//! Como H_3(Z_p) es nilpotente de clase 2, la potencia k-ésima es:
//!   M(x, y, z)^k = M(k*x, k*y, k*z + k*(k-1)/2 * x*y) mod p
//!
//! Por tanto, el "logaritmo discreto en grupo no abeliano" se rompe en O(log p)
//! en un ordenador clásico con una única división modular: k = (k*x) * x^{-1} mod p.

/// Primo de 127 bits (2^127 - 1, primo de Mersenne M_127) para aritmética exacta con u128.
pub const HEISENBERG_PRIME: u128 = (1u128 << 127) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeisenbergElem {
    pub x: u128,
    pub y: u128,
    pub z: u128,
}

#[inline]
fn add_mod(a: u128, b: u128, p: u128) -> u128 {
    let a = a % p;
    let b = b % p;
    let (sum, carry) = a.overflowing_add(b);
    if carry || sum >= p {
        sum.wrapping_sub(p)
    } else {
        sum
    }
}

/// Multiplicación modular exacta (a * b) mod p sin overflow para p < 2^128.
fn mul_mod(mut a: u128, mut b: u128, p: u128) -> u128 {
    a %= p;
    b %= p;
    let mut res = 0u128;
    while b > 0 {
        if b & 1 == 1 {
            res = add_mod(res, a, p);
        }
        a = add_mod(a, a, p);
        b >>= 1;
    }
    res
}

/// Exponenciación modular a^e mod p.
fn pow_mod(mut base: u128, mut exp: u128, p: u128) -> u128 {
    base %= p;
    let mut res = 1u128;
    while exp > 0 {
        if exp & 1 == 1 {
            res = mul_mod(res, base, p);
        }
        base = mul_mod(base, base, p);
        exp >>= 1;
    }
    res
}

/// Inverso modular a^{-1} mod p (p primo, pequeño teorema de Fermat).
fn inv_mod(a: u128, p: u128) -> Option<u128> {
    let a = a % p;
    if a == 0 {
        return None;
    }
    Some(pow_mod(a, p - 2, p))
}

impl HeisenbergElem {
    pub fn identity() -> Self {
        Self { x: 0, y: 0, z: 0 }
    }

    pub fn new(x: u128, y: u128, z: u128, p: u128) -> Self {
        Self {
            x: x % p,
            y: y % p,
            z: z % p,
        }
    }

    /// Multiplicación no conmutativa en H_3(Z_p).
    pub fn mul(self, rhs: Self, p: u128) -> Self {
        Self {
            x: add_mod(self.x, rhs.x, p),
            y: add_mod(self.y, rhs.y, p),
            z: add_mod(add_mod(self.z, rhs.z, p), mul_mod(self.x, rhs.y, p), p),
        }
    }

    /// Exponenciación binaria g^k en H_3(Z_p).
    pub fn pow(self, mut k: u128, p: u128) -> Self {
        let mut res = Self::identity();
        let mut base = self;
        while k > 0 {
            if k & 1 == 1 {
                res = res.mul(base, p);
            }
            base = base.mul(base, p);
            k >>= 1;
        }
        res
    }
}

/// Ataque clásico en O(log p) al problema del logaritmo discreto en H_3(Z_p).
/// Dado g y h = g^k mod p, recupera k exactamente sin búsqueda exponencial ni ordenador cuántico.
pub fn break_heisenberg_dlog(g: HeisenbergElem, h: HeisenbergElem, p: u128) -> Option<u128> {
    if let Some(x_inv) = inv_mod(g.x, p) {
        let k = mul_mod(h.x, x_inv, p);
        if g.pow(k, p) == h {
            return Some(k);
        }
    }
    if let Some(y_inv) = inv_mod(g.y, p) {
        let k = mul_mod(h.y, y_inv, p);
        if g.pow(k, p) == h {
            return Some(k);
        }
    }
    // Si g.x == 0 y g.y == 0, g está en el centro Z(H_3) donde g^k = (0, 0, k*z)
    if g.x == 0 && g.y == 0 {
        if let Some(z_inv) = inv_mod(g.z, p) {
            let k = mul_mod(h.z, z_inv, p);
            if g.pow(k, p) == h {
                return Some(k);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_heisenberg_is_non_abelian_yet_trivially_broken() {
        let p = HEISENBERG_PRIME;
        let a = HeisenbergElem::new(1234567890123456789, 9876543210987654321, 42, p);
        let b = HeisenbergElem::new(3141592653589793238, 2718281828459045235, 99, p);

        // Efectivamente no es abeliano: A*B != B*A
        assert_ne!(a.mul(b, p), b.mul(a, p));

        // Pero su "logaritmo discreto" con un secreto de 126 bits se rompe instantáneamente
        let secret_k: u128 = 0x5A3C_91F0_DEAD_BEEF_CAFE_BABE_1234_5678 & ((1u128 << 126) - 1);
        let pub_h = a.pow(secret_k, p);

        let recovered = break_heisenberg_dlog(a, pub_h, p).expect("Debe romper el dlog");
        assert_eq!(recovered, secret_k);
    }
}
