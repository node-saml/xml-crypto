import type { NamespacePrefix } from "./types";

/**
 * The namespace that each prefix is bound to, at the current point of a walk through a document.
 * Looking up a prefix and entering a child take the same time however many prefixes are bound.
 */
export class NamespaceScope {
  private readonly bindings = new Map<string, string>();
  private readonly undo: (() => void)[] = [];

  constructor(namespaces: NamespacePrefix[] = []) {
    for (const { prefix, namespaceURI } of namespaces) {
      this.bind(prefix, namespaceURI);
    }
  }

  isBound(prefix: string, namespaceURI: string): boolean {
    return this.bindings.has(prefix) && this.bindings.get(prefix) === namespaceURI;
  }

  bind(prefix: string, namespaceURI: string): void {
    const shadowed = this.bindings.get(prefix);
    this.undo.push(
      shadowed === undefined
        ? () => this.bindings.delete(prefix)
        : () => this.bindings.set(prefix, shadowed),
    );
    this.bindings.set(prefix, namespaceURI);
  }

  /** Marks the current bindings, for {@link restore}. */
  mark(): number {
    return this.undo.length;
  }

  /** Drops every binding added since `mark`. */
  restore(mark: number): void {
    while (this.undo.length > mark) {
      this.undo.pop()?.();
    }
  }
}
