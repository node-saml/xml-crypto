import { readFileSync } from "fs";
import { DOMParser } from "@xmldom/xmldom";
import { expect } from "chai";
import {
  CanonicalizationOrTransformationAlgorithmProcessOptions,
  ExclusiveCanonicalization,
  NamespacePrefix,
  SignedXml,
} from "../src/index";
import { Counter, countReads, expectNoProductGrowth } from "./work-growth";

const exclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
const privateKey = readFileSync("./test/static/client.pem");
const publicCert = readFileSync("./test/static/client_public.pem");

const prefixes = (count: number) => Array.from({ length: count }, (_, index) => `p${index}`);
const declare = (count: number) =>
  prefixes(count)
    .map((prefix) => `xmlns:${prefix}="urn:${prefix}"`)
    .join(" ");
const parseElement = (xml: string) => new DOMParser().parseFromString(xml).documentElement;

const inScope = (count: number): NamespacePrefix[] =>
  prefixes(count).map((prefix) => ({ prefix, namespaceURI: `urn:${prefix}` }));

function createCountingVerifier(counter: Counter) {
  const sig = new SignedXml({ publicCert });
  sig.CanonicalizationAlgorithms[exclusiveC14n] = class extends ExclusiveCanonicalization {
    process(
      node: Element | Document,
      options: CanonicalizationOrTransformationAlgorithmProcessOptions,
    ) {
      const ancestorNamespaces = countReads(options.ancestorNamespaces ?? [], counter);
      return super.process(node, { ...options, ancestorNamespaces });
    }
  };
  return sig;
}

describe("Work for an InclusiveNamespaces PrefixList", function () {
  const distinct = prefixes;
  const repeated = (size: number) => Array<string>(size).fill("p0");

  for (const [kind, prefixList] of Object.entries({ distinct, repeated })) {
    it(`grows with the prefixes plus the namespaces, not with their product: ${kind}`, function () {
      expectNoProductGrowth((size) => {
        const counter = { reads: 0 };

        new ExclusiveCanonicalization().process(parseElement("<x/>"), {
          ancestorNamespaces: countReads(inScope(size), counter),
          inclusiveNamespacesPrefixList: prefixList(size),
        });

        return counter.reads;
      });
    });
  }

  it("grows with the prefixes plus the elements, not with their product", function () {
    expectNoProductGrowth((size) => {
      let reads = 0;
      const counted = new Proxy(prefixes(size), {
        get(list, key, receiver) {
          reads += 1;
          return Reflect.get(list, key, receiver);
        },
      });
      const element = parseElement(`<x>${'<y xmlns:unlisted="urn:y"/>'.repeat(size)}</x>`);

      new ExclusiveCanonicalization().process(element, { inclusiveNamespacesPrefixList: counted });

      return reads;
    });
  });

  it("does not grow with the product for a PrefixList in the SignedInfo of a forged signature", function () {
    expectNoProductGrowth((size) => {
      const xml =
        `<root ${declare(size)}><x Id="a"/><Signature xmlns="http://www.w3.org/2000/09/xmldsig#">` +
        `<SignedInfo><CanonicalizationMethod Algorithm="${exclusiveC14n}">` +
        `<InclusiveNamespaces xmlns="${exclusiveC14n}" PrefixList="${prefixes(size).join(" ")}"/></CanonicalizationMethod>` +
        '<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>' +
        `<Reference URI="#a"><Transforms><Transform Algorithm="${exclusiveC14n}"/></Transforms>` +
        '<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AAAA</DigestValue></Reference>' +
        "</SignedInfo><SignatureValue>AAAA</SignatureValue></Signature></root>";
      const counter = { reads: 0 };
      const sig = createCountingVerifier(counter);
      sig.loadSignature(sig.findSignatures(new DOMParser().parseFromString(xml))[0]);

      expect(() => sig.checkSignature(xml)).to.throw(/invalid signature/);

      return counter.reads;
    });
  });

  it("does not grow with the product for a PrefixList in a Transform of a valid signature", function () {
    expectNoProductGrowth((size) => {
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
      const counter = { reads: 0 };
      const sig = createCountingVerifier(counter);
      sig.loadSignature(sig.findSignatures(new DOMParser().parseFromString(signed))[0]);

      expect(sig.checkSignature(signed)).to.equal(true);

      return counter.reads;
    });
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
