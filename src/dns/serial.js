// RFC 1982 serial number arithmetic for unsigned 32-bit DNS SOA serials.
// Only the comparison primitives the IXFR engine needs are provided; full
// addition semantics (with the 2^31-1 wrap rules) live in serialAdd.

export const SERIAL_BITS = 32;
export const SERIAL_SPACE = 2 ** 32;
export const SERIAL_HALF = 2 ** 31;

function norm(s) {
  return (s >>> 0);
}

// RFC 1982 §3.2: s1 is "greater than" s2 inside the same serial space.
// Equality is NOT greater; values exactly 2^31 apart are an undefined pair
// and are treated as not-greater (the caller reports a mismatch instead).
export function serialGt(s1, s2) {
  const a = norm(s1);
  const b = norm(s2);
  if (a === b) return false;
  const diff = (a - b + SERIAL_SPACE) % SERIAL_SPACE;
  return diff > 0 && diff < SERIAL_HALF;
}

export function serialLt(s1, s2) {
  return serialGt(s2, s1);
}

export function serialEq(s1, s2) {
  return norm(s1) === norm(s2);
}

// Strictly forward step of exactly one (used for the default next serial when
// a publish flow needs one). Wraps 2^32-1 -> 0 per modular arithmetic.
export function serialNext(s) {
  return (norm(s) + 1) % SERIAL_SPACE;
}

// Difference s1 - s2 in the forward direction, or null when the pair is
// undefined under RFC 1982 (equal or >= half a serial-space apart the wrong
// way). Handy for diagnostics.
export function serialForwardDelta(s1, s2) {
  const a = norm(s1);
  const b = norm(s2);
  if (a === b) return 0;
  const diff = (a - b + SERIAL_SPACE) % SERIAL_SPACE;
  if (diff >= SERIAL_HALF) return null;
  return diff;
}
