import { readFileSync } from "fs";
import { DOMParser } from "@xmldom/xmldom";
import { expect } from "chai";
import {
  CanonicalizationOrTransformationAlgorithmProcessOptions,
  ExclusiveCanonicalization,
  NamespacePrefix,
  SignedXml,
} from "../src/index";

const exclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
const privateKey = readFileSync("./test/static/client.pem");
const publicCert = readFileSync("./test/static/client_public.pem");
const size = 200;

const prefixes = (count: number) => Array.from({ length: count }, (_, index) => `p${index}`);
const declare = (count: number) =>
  prefixes(count)
    .map((prefix) => `xmlns:${prefix}="urn:${prefix}"`)
    .join(" ");
const parseElement = (xml: string) => new DOMParser().parseFromString(xml).documentElement;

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

const inScope = (count: number): NamespacePrefix[] =>
  prefixes(count).map((prefix) => ({ prefix, namespaceURI: `urn:${prefix}` }));

// A verifier that counts how often canonicalization looks at the namespaces in scope.
function createCountingVerifier() {
  const counters: { reads: number }[] = [];
  const sig = new SignedXml({ publicCert });
  sig.CanonicalizationAlgorithms[exclusiveC14n] = class extends ExclusiveCanonicalization {
    process(
      node: Element | Document,
      options: CanonicalizationOrTransformationAlgorithmProcessOptions,
    ) {
      const { counter, counted } = countReads(options.ancestorNamespaces ?? []);
      counters.push(counter);
      return super.process(node, { ...options, ancestorNamespaces: counted });
    }
  };
  return { sig, reads: () => counters.reduce((total, counter) => total + counter.reads, 0) };
}

describe("Work for an InclusiveNamespaces PrefixList", function () {
  // A few looks at each prefix and each namespace, and never one namespace for each prefix.
  const linear = 10 * (size + size);

  it("grows with the prefixes plus the namespaces, not with their product", function () {
    const { counter, counted } = countReads(inScope(size));

    new ExclusiveCanonicalization().process(parseElement("<x/>"), {
      ancestorNamespaces: counted,
      inclusiveNamespacesPrefixList: prefixes(size),
    });

    expect(counter.reads).to.be.at.most(linear);
  });

  it("does not grow when one prefix is repeated", function () {
    const { counter, counted } = countReads(inScope(size));

    new ExclusiveCanonicalization().process(parseElement("<x/>"), {
      ancestorNamespaces: counted,
      inclusiveNamespacesPrefixList: Array(size).fill("p0"),
    });

    expect(counter.reads).to.be.at.most(linear);
  });

  it("does not search the PrefixList again for each element", function () {
    let reads = 0;
    const counted = new Proxy(prefixes(size), {
      get(list, key, receiver) {
        reads += 1;
        return Reflect.get(list, key, receiver);
      },
    });
    const element = parseElement(`<x>${'<y xmlns:unlisted="urn:y"/>'.repeat(size)}</x>`);

    new ExclusiveCanonicalization().process(element, { inclusiveNamespacesPrefixList: counted });

    expect(reads).to.be.at.most(linear);
  });

  it("stays small for a PrefixList in the SignedInfo of a forged signature", function () {
    const xml =
      `<root ${declare(size)}><x Id="a"/><Signature xmlns="http://www.w3.org/2000/09/xmldsig#">` +
      `<SignedInfo><CanonicalizationMethod Algorithm="${exclusiveC14n}">` +
      `<InclusiveNamespaces xmlns="${exclusiveC14n}" PrefixList="${prefixes(size).join(" ")}"/></CanonicalizationMethod>` +
      '<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>' +
      `<Reference URI="#a"><Transforms><Transform Algorithm="${exclusiveC14n}"/></Transforms>` +
      '<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference>' +
      "</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></root>";
    const { sig, reads } = createCountingVerifier();
    sig.loadSignature(sig.findSignatures(new DOMParser().parseFromString(xml))[0]);

    expect(() => sig.checkSignature(xml)).to.throw(/invalid signature/);

    expect(reads()).to.be.at.most(linear);
  });

  it("stays small for a PrefixList in a Transform of a valid signature", function () {
    const signer = new SignedXml({
      privateKey,
      canonicalizationAlgorithm: exclusiveC14n,
      signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    });
    signer.addReference({
      xpath: "//*[local-name(.)='x']",
      transforms: [exclusiveC14n],
      digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
      inclusiveNamespacesPrefixList: prefixes(size),
    });
    signer.computeSignature(`<root ${declare(size)}><x Id="a"/></root>`);
    const signed = signer.getSignedXml();
    const { sig, reads } = createCountingVerifier();
    sig.loadSignature(sig.findSignatures(new DOMParser().parseFromString(signed))[0]);

    expect(sig.checkSignature(signed)).to.equal(true);

    expect(reads()).to.be.at.most(linear);
  });
});

// https://www.w3.org/TR/xml-exc-c14n/#def-InclusiveNamespaces-PrefixList
describe("Output for an InclusiveNamespaces PrefixList", function () {
  const canonicalize = (xml: string, inclusiveNamespacesPrefixList?: string[]) =>
    new ExclusiveCanonicalization().process(parseElement(xml), {
      ancestorNamespaces: [{ prefix: "", namespaceURI: "urn:default" }, ...inScope(3)],
      inclusiveNamespacesPrefixList,
    });

  it("writes a repeated prefix once", function () {
    expect(canonicalize("<x/>", ["p1", "p1", "p0"])).to.equal(
      '<x xmlns:p0="urn:p0" xmlns:p1="urn:p1"></x>',
    );
  });

  it("does not read a PrefixList given as a string as a list of letters", function () {
    const options = JSON.parse(
      '{ "inclusiveNamespacesPrefixList": "ab", "ancestorNamespaces": [{ "prefix": "a", "namespaceURI": "urn:a" }] }',
    );

    expect(new ExclusiveCanonicalization().process(parseElement("<x/>"), options)).to.equal(
      "<x></x>",
    );
  });

  it("splits the PrefixList of a CanonicalizationMethod on any XML white space", function () {
    const xml =
      `<x><CanonicalizationMethod><InclusiveNamespaces xmlns="${exclusiveC14n}" PrefixList="p0&#9;p1&#13;&#10;p2"/>` +
      "</CanonicalizationMethod></x>";

    expect(canonicalize(xml)).to.match(
      /^<x xmlns:p0="urn:p0" xmlns:p1="urn:p1" xmlns:p2="urn:p2">/,
    );
  });

  it("ignores an empty entry", function () {
    expect(canonicalize("<x/>", ["p0", "", "p1"])).to.equal(
      '<x xmlns:p0="urn:p0" xmlns:p1="urn:p1"></x>',
    );
  });

  for (const prefixList of ["", "p0  p1"]) {
    it(`verifies a signature whose SignedInfo has the PrefixList "${prefixList}"`, function () {
      const signer = new SignedXml({
        privateKey,
        canonicalizationAlgorithm: exclusiveC14n,
        signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        inclusiveNamespacesPrefixList: prefixList,
      });
      signer.addReference({
        xpath: "//*[local-name(.)='x']",
        transforms: [exclusiveC14n],
        digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
      });
      signer.computeSignature(`<root xmlns="urn:default" ${declare(2)}><x Id="a"/></root>`, {
        prefix: "ds",
      });
      const signed = signer.getSignedXml();
      const sig = new SignedXml({ publicCert });
      sig.loadSignature(sig.findSignatures(new DOMParser().parseFromString(signed))[0]);

      expect(signed).to.include(`PrefixList="${prefixList}"`);
      expect(sig.checkSignature(signed)).to.equal(true);
    });
  }

  it("ignores a prefix that is not in scope", function () {
    expect(canonicalize("<x/>", ["unknown", "p2"])).to.equal('<x xmlns:p2="urn:p2"></x>');
  });
});
