import { lazy, type ComponentType, type LazyExoticComponent } from "react";

type Loader = () => Promise<unknown>;
const loaders = new Map<string, Loader>();

/** `React.lazy` for a named export, whose module can also be fetched ahead of navigation. */
export function lazyPage<K extends string, M extends Record<K, ComponentType>>(
  load: () => Promise<M>,
  name: K,
): LazyExoticComponent<ComponentType> {
  loaders.set(name, load);
  return lazy(() => load().then((m) => ({ default: m[name] })));
}

/** Start downloading the chunk(s) behind a page, e.g. when its menu entry is hovered. */
export function preloadPage(name: string): void {
  void loaders.get(name)?.().catch(() => undefined);
}
