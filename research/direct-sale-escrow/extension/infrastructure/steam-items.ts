import { isObject } from './objects.ts';
export function installItemBridge() {
  // Steam keeps rgItem in the page world. Only pass public display data across
  // the boundary. The page can spoof this event, so it cannot authorize payment.
  document.addEventListener(
    'jjskin:read-item',
    (event) => {
      const node = event.target;
      if (
        !(node instanceof Element) ||
        !node.matches(
          '#inventories .itemHolder .item, :is(#your_slots, #their_slots) .trade_slot .item',
        )
      )
        return;
      const item = 'rgItem' in node ? node.rgItem : undefined;
      if (
        !isObject(item) ||
        String(item.appid) !== '730' ||
        String(item.contextid) !== '2' ||
        String(item.amount) !== '1' ||
        node.id !== 'item730_2_' + item.id
      )
        return;
      const name = item.market_hash_name;
      if (typeof name !== 'string' || name.length > 256) return;
      const properties = item.asset_properties;
      const wear = Array.isArray(properties)
        ? properties.filter(isObject).find((p) => String(p.propertyid) === '2')?.float_value
        : undefined;
      const classId = String(item.classid);
      if (wear !== undefined && typeof wear !== 'string' && typeof wear !== 'number') return;
      node.dispatchEvent(new CustomEvent('jjskin:item', { detail: { name, wear, classId } }));
    },
    true,
  );
}
