import { inspect } from '../domain/observation.ts';
import { required, byId } from './dom.ts';
const field = required(document.querySelector('input'));
const button = required(document.querySelector('button'));
function render(headline: string, detail: string, rows: [string, string][] = []) {
  byId('headline').textContent = headline;
  byId('message').textContent = detail;
  const list = required(document.querySelector('dl'));
  list.replaceChildren(
    ...rows.map(([name, value]) => {
      const line = document.createElement('div');
      const term = document.createElement('dt'),
        data = document.createElement('dd');
      term.textContent = name;
      data.textContent = value;
      line.append(term, data);
      return line;
    }),
  );
}
const labels: Record<number, string> = {
  2: 'Offer pending',
  3: 'Offer accepted',
  5: 'Offer expired',
  6: 'Offer canceled',
  7: 'Offer declined',
  9: 'Awaiting mobile confirmation',
  10: 'Mobile confirmation canceled',
};
const outcomes = {
  elapsed: 'Steam protection ended.',
  protected: 'Steam protection is still active.',
  unknown: 'Final status or protection deadline missing.',
  reversed: 'Steam reversed this trade.',
};
function show({ offer: o, trade: t, startedAt }: ReturnType<typeof inspect>) {
  const rows: [string, string][] = [
    ['Steam offer', o.offerId],
    ['Viewing as', o.buyer === o.viewer ? 'Buyer' : 'Seller'],
    ['Sent by', o.buyerCreated ? 'Buyer' : 'Seller'],
    ['Original item IDs', o.assetIds.join(', ')],
  ];
  if (t && o.tradeId)
    rows.push(
      ['Trade ID', o.tradeId],
      [
        'Record match',
        'Other trader and ' + o.assetIds.length + (o.assetIds.length === 1 ? ' item' : ' items'),
      ],
    );
  if (t?.end)
    rows.push([
      'Protection ends',
      new Date(t.end * 1000).toLocaleString('en-GB', { timeZone: 'Asia/Shanghai', hour12: false }) +
        ' (UTC+8)',
    ]);
  rows.push([
    'Captured',
    new Date(startedAt * 1000).toLocaleString('en-GB', {
      timeZone: 'Asia/Shanghai',
      hour12: false,
    }) + ' (UTC+8)',
  ]);
  const state = t ? outcomes[t.kind] : 'Delivery unconfirmed.';
  render(
    t?.kind === 'reversed'
      ? 'Trade reversed'
      : t?.kind === 'elapsed'
        ? 'Steam trade complete'
        : labels[o.state] || 'Status unknown',
    state + ' Quote and escrow unverified.',
    rows,
  );
}
button.onclick = () => field.click();
field.onchange = async () => {
  const file = field.files?.[0];
  if (!file) return;
  button.disabled = true;
  try {
    if (file.size > 1024 * 1024) throw Error('Choose a file no larger than 1 MB.');
    const input: unknown = JSON.parse(await file.text());
    show(inspect(input));
  } catch (error) {
    render(
      'Check incomplete',
      error instanceof Error && error.constructor === Error
        ? error.message
        : 'Choose a valid JSON file with one complete trade record.',
    );
  } finally {
    button.disabled = false;
    field.value = '';
  }
};
