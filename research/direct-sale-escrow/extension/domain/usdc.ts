// Canonical base units for the uint96 order field. Keep all six decimal places exact.
export function validUnits(units: unknown): units is string {
  return typeof units === 'string' && /^[1-9]\d{0,28}$/.test(units) && BigInt(units) < 2n ** 96n;
}
export function display(units: string | bigint) {
  const n = String(units).padStart(7, '0');
  return n.slice(0, -6) + '.' + n.slice(-6).replace(/0+$/, '').padEnd(2, '0');
}
