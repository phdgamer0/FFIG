// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
export interface MenuItem {
  readonly name: string;
  readonly onClick?: () => void;
  readonly items?: MenuItem[];
}

// Menus open on hover with CSS alone, so there is no open/closed state here.
export function Menu({ item, top }: { item: MenuItem; top?: boolean }) {
  return (
    <div
      className={`menu-item ${top ? 'top' : 'sub'}`}
      onClick={(e) => {
        e.stopPropagation();
        item.onClick?.();
      }}
    >
      <span>{item.name}</span>
      {item.items && !top && <span className="menu-arrow">›</span>}
      {item.items && (
        <div className={`menu-list ${top ? 'drop' : 'side'}`}>
          {item.items.map((child) => <Menu key={child.name} item={child} />)}
        </div>
      )}
    </div>
  );
}
