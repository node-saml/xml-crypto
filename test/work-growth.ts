import { expect } from "chai";
import type { NamespacePrefix } from "../src/index";

/**
 * Doubling the input doubles the work of an index or a sort, whatever they cost for each item. It
 * makes the work four times as large when every item is searched for every other one.
 */
export function expectNoProductGrowth(countWork: (size: number) => number): void {
  const work = countWork(200);

  expect(work).to.be.greaterThan(0);
  expect(countWork(400) / work).to.be.lessThan(3);
}

export type Counter = { reads: number };

/** Copies of `namespaces` that count how often something looks at them. */
export function countReads(namespaces: NamespacePrefix[], counter: Counter): NamespacePrefix[] {
  return namespaces.map(({ prefix, namespaceURI }) => ({
    get prefix() {
      counter.reads += 1;
      return prefix;
    },
    namespaceURI,
  }));
}
