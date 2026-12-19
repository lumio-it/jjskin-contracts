import { element, required } from './dom.ts';
import type { Confirmation, Selection } from '../domain/receipt.ts';
export type Confirm = (command: Confirmation) => Promise<boolean | null>;
export type ReviewView = {
  title: string;
  reason: string;
  stage?: string;
  summaryAmount?: string;
  warning?: boolean;
  render: (content: HTMLElement) => void;
};
export type PresentReview = (selection: Selection) => ReviewView | undefined;

export function utc(time: number | undefined) {
  return time === undefined
    ? 'Unavailable'
    : new Date(time * 1000).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}
export function detail(label: string, value: string, name?: string) {
  const field = element('div');
  field.append(element('dt', label), element('dd', value, name));
  return field;
}

export function disclosure(label: string) {
  const node = element('details', '', 'disclosure');
  node.append(element('summary', label));
  return node;
}

export function qr(matrix: readonly string[], label: string, width: number) {
  const canvas = element('canvas');
  canvas.setAttribute('aria-label', label);
  canvas.setAttribute('role', 'img');
  const size = matrix.length;
  const scale = Math.max(1, Math.floor(width / size));
  canvas.width = canvas.height = size * scale;
  const ctx = required(canvas.getContext('2d'));
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = '#000';
  matrix.forEach((line, y) => {
    for (let x = 0; x < size; x++)
      if (line[x] === '1') ctx.fillRect(x * scale, y * scale, scale, scale);
  });
  return canvas;
}
