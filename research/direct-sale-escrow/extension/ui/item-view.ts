// Shared display helpers for Steam's isolated content script and discuss.html.
// Names and art are hints. They never enter the room key or the signed message.
const wearLabels = new Map([
  ['Factory New', 'FN'],
  ['Minimal Wear', 'MW'],
  ['Field-Tested', 'FT'],
  ['Well-Worn', 'WW'],
  ['Battle-Scarred', 'BS'],
]);
export const exteriorGrade = (name?: string | null) =>
  name ? wearLabels.get(/\(([^)]+)\)$/.exec(name)?.[1] ?? '') : undefined;
export const validMarketName = (name: unknown): name is string =>
  typeof name === 'string' &&
  name.length > 0 &&
  name.length <= 256 &&
  !/[\x00-\x1F\u202A-\u202E\u2066-\u2069]/.test(name);

export function classThumbnail(classId?: string) {
  if (!classId || !/^[1-9]\d{0,19}$/.test(classId)) return null;
  return 'https://community.akamai.steamstatic.com/economy/image/class/730/' + classId + '/96fx96f';
}

// Keep the text even if the CDN is blocked or an item's image is no longer available.
interface Preview {
  src?: string | null;
  name?: string | null;
  wear?: string | null;
  source?: string | null;
  fallback?: string;
}
export function itemPreview(
  container: HTMLElement,
  { src, name = '', wear, source, fallback = 'Unknown item' }: Preview,
) {
  if (src) {
    const image = document.createElement('img');
    image.alt = '';
    image.referrerPolicy = 'no-referrer';
    image.addEventListener('error', () => image.remove(), { once: true });
    image.src = src;
    container.append(image);
  }
  const label = document.createElement('span');
  const grade = exteriorGrade(name);
  const exterior = name && grade && name.slice(name.lastIndexOf('(') + 1, -1);
  const parts = (name && grade ? name.slice(0, name.lastIndexOf(' (')) : name)?.split(' | ');
  label.textContent = parts?.slice(0, 2).join(' | ') || fallback;
  const extra = parts?.slice(2).join(' · ');
  if (extra || exterior || wear || source) {
    const meta = document.createElement('small');
    if (extra) meta.append(extra);
    if (exterior) {
      const condition = document.createElement('span');
      condition.dataset.jjskinGrade = grade;
      condition.textContent = exterior;
      if (extra) meta.append(' · ');
      meta.append(condition);
    }
    for (const detail of [wear, source]) {
      if (detail) meta.append(meta.hasChildNodes() ? ' · ' : '', detail);
    }
    label.append(meta);
  }
  container.append(label);
}
