export function policyVersionText(value) {
  if (typeof value === 'string' && /^(0|[1-9][0-9]{0,19})$/.test(value)) {
    return value;
  }
  if (Number.isSafeInteger(value) && value >= 0) return String(value);
  return '';
}
