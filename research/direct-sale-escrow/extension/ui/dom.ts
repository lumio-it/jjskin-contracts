export function element<Tag extends keyof HTMLElementTagNameMap>(
  tag: Tag,
  text = '',
  name?: string,
) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (name) node.className = 'jjskin-' + name;
  return node;
}
export function required<T>(node: T | null | undefined): T {
  if (!node) throw Error('Missing extension element');
  return node;
}
export function byId(id: string) {
  return required(document.getElementById(id));
}
