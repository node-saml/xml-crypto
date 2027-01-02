import { readFileSync } from "fs";
import { DOMParser } from "@xmldom/xmldom";
import { expect } from "chai";
import {
  C14nCanonicalization,
  CanonicalizationOrTransformationAlgorithmProcessOptions,
  ExclusiveCanonicalization,
  NamespacePrefix,
  SignedXml,
  findAncestorNs,
} from "../src/index";

const inclusiveC14n = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const privateKey = readFileSync("./test/static/client.pem");
const publicCert = readFileSync("./test/static/client_public.pem");
const size = 200;

const inScope = (count: number): NamespacePrefix[] =>
  Array.from({ length: count }, (_, index) => ({
    prefix: `p${index}`,
    namespaceURI: `urn:p${index}`,
  }));
const declare = (count: number) =>
  inScope(count)
    .map(({ prefix, namespaceURI }) => `xmlns:${prefix}="${namespaceURI}"`)
    .join(" ");
const parse = (xml: string) => new DOMParser().parseFromString(xml);

// Namespaces that count how often canonicalization looks at them.
function countReads(namespaces: NamespacePrefix[]) {
  const counter = { reads: 0 };
  const counted = namespaces.map(({ prefix, namespaceURI }) => ({
    get prefix() {
      counter.reads += 1;
      return prefix;
    },
    namespaceURI,
  }));
  return { counter, counted };
}

function selectX(doc: Document): Element {
  return doc.getElementsByTagName("x")[0];
}

// Exclusive canonicalization has the same lookup, but builds its own list of namespaces, so a
// caller cannot observe the work there.
describe("Work for the namespaces in scope", function () {
  // Room to sort the namespaces in every canonicalization, but not to search them for each element.
  const linear = 50 * (size + size);

  const siblings = "<p0:y/>".repeat(size);
  const nested = "<p0:y>".repeat(size) + "</p0:y>".repeat(size);
  const attributes = '<y p0:a=""/>'.repeat(size);

  for (const [shape, content] of Object.entries({ siblings, nested, attributes })) {
    it(`grows with the elements plus the namespaces, not with their product: ${shape}`, function () {
      const { counter, counted } = countReads(inScope(size));
      const doc = parse(`<root ${declare(size)}><x>${content}</x></root>`);

      new C14nCanonicalization().process(selectX(doc), { ancestorNamespaces: counted });

      expect(counter.reads).to.be.at.most(linear);
    });
  }

  // A verifier that counts how often canonicalization looks at the namespaces in scope.
  function createCountingVerifier() {
    const counters: { reads: number }[] = [];
    const sig = new SignedXml({ publicCert });
    sig.CanonicalizationAlgorithms[inclusiveC14n] = class extends C14nCanonicalization {
      process(node: Node, options: CanonicalizationOrTransformationAlgorithmProcessOptions) {
        const { counter, counted } = countReads(options.ancestorNamespaces ?? []);
        counters.push(counter);
        return super.process(node, { ...options, ancestorNamespaces: counted });
      }
    };
    return { sig, reads: () => counters.reduce((total, counter) => total + counter.reads, 0) };
  }

  it("stays small for a forged signature with many elements in the SignedInfo", function () {
    const xml =
      `<root ${declare(size)}><x Id="a"/>` +
      '<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo>' +
      `<CanonicalizationMethod Algorithm="${inclusiveC14n}"/>` +
      '<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>' +
      `<Reference URI="#a"><Transforms><Transform Algorithm="${inclusiveC14n}"/></Transforms>` +
      '<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference>' +
      `${siblings}</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></root>`;
    const { sig, reads } = createCountingVerifier();
    sig.loadSignature(sig.findSignatures(parse(xml))[0]);

    expect(() => sig.checkSignature(xml)).to.throw(/invalid signature/);

    expect(reads()).to.be.at.most(linear);
  });

  it("stays small for a valid signature over many elements", function () {
    const signer = new SignedXml({
      privateKey,
      canonicalizationAlgorithm: inclusiveC14n,
      signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    });
    signer.addReference({
      xpath: "//*[local-name(.)='x']",
      transforms: [inclusiveC14n],
      digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
    });
    signer.computeSignature(`<root ${declare(size)}><x Id="a">${siblings}</x></root>`);
    const signed = signer.getSignedXml();
    const { sig, reads } = createCountingVerifier();
    sig.loadSignature(sig.findSignatures(parse(signed))[0]);

    expect(sig.checkSignature(signed)).to.equal(true);

    expect(reads()).to.be.at.most(linear);
  });
});

describe("Namespaces in scope", function () {
  const canonicalizers = {
    inclusive: new C14nCanonicalization(),
    exclusive: new ExclusiveCanonicalization(),
  };

  for (const [name, canonicalizer] of Object.entries(canonicalizers)) {
    const canonicalize = (xml: string) => canonicalizer.process(parse(xml).documentElement, {});

    it(`are declared again for a sibling, in ${name} canonicalization`, function () {
      const xml = '<r><p:a xmlns:p="urn:1"></p:a><p:b xmlns:p="urn:1"></p:b></r>';

      expect(canonicalize(xml)).to.equal(xml);
    });

    it(`are not declared again for a child, in ${name} canonicalization`, function () {
      expect(canonicalize('<p:a xmlns:p="urn:1"><p:b xmlns:p="urn:1"/></p:a>')).to.equal(
        '<p:a xmlns:p="urn:1"><p:b></p:b></p:a>',
      );
    });

    it(`come back after a child rebinds a prefix, in ${name} canonicalization`, function () {
      const xml =
        '<p:a xmlns:p="urn:1"><p:b xmlns:p="urn:2"><p:c xmlns:p="urn:1"></p:c></p:b><p:d></p:d></p:a>';

      expect(canonicalize(xml)).to.equal(xml);
    });
  }

  it("are still given to an override of renderNs()", function () {
    const seen: Record<string, unknown[]> = { inclusive: [], exclusive: [] };
    class Inclusive extends C14nCanonicalization {
      /* eslint-disable-next-line deprecation/deprecation */
      renderNs(...args: Parameters<C14nCanonicalization["renderNs"]>) {
        seen.inclusive.push([[...args[1]], args[5]?.map(({ prefix }) => prefix)]);
        /* eslint-disable-next-line deprecation/deprecation */
        return super.renderNs(...args);
      }
    }
    class Exclusive extends ExclusiveCanonicalization {
      /* eslint-disable-next-line deprecation/deprecation */
      renderNs(...args: Parameters<ExclusiveCanonicalization["renderNs"]>) {
        seen.exclusive.push(args[1].map(({ prefix }) => prefix));
        /* eslint-disable-next-line deprecation/deprecation */
        return super.renderNs(...args);
      }
    }
    const xml = '<p:a xmlns:p="urn:1"><q:b xmlns:q="urn:2"><p:c></p:c></q:b></p:a>';

    for (const canonicalizer of [new Inclusive(), new Exclusive()]) {
      canonicalizer.process(parse(xml).documentElement, { ancestorNamespaces: inScope(1) });
    }

    expect(seen).to.deep.equal({
      inclusive: [["p0"], ["p0", "p"], ["p0", "p", "q"]].map((prefixes) => [prefixes, prefixes]),
      exclusive: [[], ["p"], ["p", "q"]],
    });
  });

  it("keep the nearest binding when many ancestors declare them", function () {
    const doc = parse(`<root ${declare(size)}><middle xmlns:p1="urn:nearest"><x/></middle></root>`);

    const namespaces = findAncestorNs(doc, "//x");

    expect(namespaces).to.have.length(size);
    expect(namespaces.filter(({ prefix }) => prefix === "p1")).to.deep.equal([
      { prefix: "p1", namespaceURI: "urn:nearest" },
    ]);
  });
});
