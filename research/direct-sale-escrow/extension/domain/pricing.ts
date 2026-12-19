export type ReferencePrice = Readonly<{
  cents: number;
  historical: boolean;
  timestamp: number | null;
}>;
export type PriceResult = {
  matches: (ReferencePrice | null)[];
  expires: number;
  total: number | null;
};

export function canPrice(name: string | null): name is string {
  return (
    !!name &&
    name === name.trim() &&
    !/\bDoppler\b|[\x00-\x1f\x7f\u202A-\u202E\u2066-\u2069]|\d{10,}|:\/\/|steamcommunity\.com|(?:access_token|token|sessionid|partner|steamLoginSecure)\s*=/i.test(
      name,
    )
  );
}

export function totalCents(prices: readonly (ReferencePrice | null | undefined)[]): number | null {
  let sum = 0;
  for (const price of prices) {
    if (!price || !Number.isSafeInteger(price.cents) || price.cents <= 0) return null;
    sum += price.cents;
  }
  return Number.isSafeInteger(sum) ? sum : null;
}
