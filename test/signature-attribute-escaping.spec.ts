import { createHash } from "crypto";
import { readFileSync } from "fs";
import { DOMParser } from "@xmldom/xmldom";
import { expect } from "chai";
import { ComputeSignatureOptions, SignedXml, SignedXmlOptions } from "../src/index";

const dsig = "http://www.w3.org/2000/09/xmldsig#";
const exclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
const rsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
const document = '<root><x Id="real">real</x><y Id="evil">evil</y></root>';

function createSigner(options: SignedXmlOptions = {}): SignedXml {
  const sig = new SignedXml({
    privateKey: readFileSync("./test/static/client.pem"),
    canonicalizationAlgorithm: exclusiveC14n,
    signatureAlgorithm: rsaSha256,
    ...options,
  });
  sig.addReference({
    xpath: "//*[@Id='real']",
    transforms: [exclusiveC14n],
    digestAlgorithm: sha256,
  });
  return sig;
}

function sign(options: ComputeSignatureOptions, signerOptions?: SignedXmlOptions): string {
  const sig = createSigner(signerOptions);
  sig.computeSignature(document, options);
  return sig.getSignedXml();
}

const parse = (xml: string) => new DOMParser().parseFromString(xml);

function verify(xml: string): string[] {
  const sig = new SignedXml({ publicCert: readFileSync("./test/static/client_public.pem") });
  sig.loadSignature(sig.findSignatures(parse(xml))[0]);
  expect(sig.checkSignature(xml)).to.equal(true);
  return sig.getSignedReferences();
}

// A complete SignedInfo for the other element, as an attacker would write it.
const forgedSignedInfo =
  `<SignedInfo><CanonicalizationMethod Algorithm="${exclusiveC14n}"/>` +
  `<SignatureMethod Algorithm="${rsaSha256}"/><Reference URI="#evil"><Transforms>` +
  `<Transform Algorithm="${exclusiveC14n}"/></Transforms><DigestMethod Algorithm="${sha256}"/>` +
  `<DigestValue>${createHash("sha256").update('<y Id="evil">evil</y>').digest("base64")}</DigestValue>` +
  "</Reference></SignedInfo>";

const injections = {
  "a second SignedInfo": `a" xmlns="${dsig}">${forgedSignedInfo}<Object y="`,
  "a second Signature": `a" xmlns="${dsig}">${forgedSignedInfo}</Signature><Signature y="`,
};

describe("Attribute values that the caller gives for the signature", function () {
  for (const [name, id] of Object.entries(injections)) {
    it(`cannot add ${name}`, function () {
      const xml = sign({ attrs: { Id: id } });

      expect(verify(xml)).to.deep.equal(['<x Id="real">real</x>']);
      expect(parse(xml).getElementsByTagName("SignedInfo")).to.have.length(1);
    });

    it(`cannot add ${name} when signing with a promise`, async function () {
      const sig = createSigner();
      await sig.computeSignatureAsync(document, { attrs: { Id: id } });

      expect(verify(sig.getSignedXml())).to.deep.equal(['<x Id="real">real</x>']);
    });
  }

  for (const value of ['a"b', "a<b", 'a" other="b']) {
    it(`keep an attribute value that is ${value}`, function () {
      const xml = sign({ attrs: { Id: value } });
      const signature = parse(xml).getElementsByTagName("Signature")[0];

      expect(signature.getAttribute("Id")).to.equal(value);
      expect(signature.hasAttribute("other")).to.equal(false);
      expect(verify(xml)).to.have.length(1);
    });
  }

  it("keep an attribute value that the caller escaped", function () {
    const xml = sign({ attrs: { Id: "a&amp;b&quot;c&lt;d" } });

    expect(parse(xml).getElementsByTagName("Signature")[0].getAttribute("Id")).to.equal('a&b"c<d');
    expect(verify(xml)).to.have.length(1);
  });

  it("keep an ordinary attribute value", function () {
    const xml = sign({ attrs: { Id: "signature-1" } });

    expect(xml).to.include('Id="signature-1"');
    expect(verify(xml)).to.have.length(1);
  });

  it("cannot put another Signature in front through existingPrefixes", function () {
    const namespace = `urn:a"><Signature xmlns="${dsig}">${forgedSignedInfo}</Signature><Object y="`;
    const xml = sign({ existingPrefixes: { p: namespace } });

    expect(verify(xml)).to.deep.equal(['<x Id="real">real</x>']);
  });

  const injection = 'a"><injected y="';
  const places: Record<string, [ComputeSignatureOptions, SignedXmlOptions]> = {
    inclusiveNamespacesPrefixList: [{}, { inclusiveNamespacesPrefixList: [injection] }],
    keyInfoAttributes: [
      {},
      {
        publicCert: readFileSync("./test/static/client_public.pem"),
        keyInfoAttributes: { Id: injection },
      },
    ],
    "the attributes of objects": [
      {},
      { objects: [{ content: "<data/>", attributes: { Id: injection } }] },
    ],
  };

  for (const [place, [options, signerOptions]] of Object.entries(places)) {
    it(`cannot add an element through ${place}`, function () {
      const xml = sign(options, signerOptions);

      expect(parse(xml).getElementsByTagName("injected")).to.have.length(0);
      expect(verify(xml)).to.deep.equal(['<x Id="real">real</x>']);
    });
  }
});

describe("Names that the caller gives for the signature", function () {
  const name = `Id="a" xmlns="${dsig}">${forgedSignedInfo}</Signature><Signature y`;
  const publicCert = readFileSync("./test/static/client_public.pem");
  const places: Record<string, [ComputeSignatureOptions, SignedXmlOptions]> = {
    attrs: [{ attrs: { [name]: "a" } }, {}],
    existingPrefixes: [{ existingPrefixes: { [name]: "urn:a" } }, {}],
    prefix: [{ prefix: name }, {}],
    keyInfoAttributes: [{}, { publicCert, keyInfoAttributes: { [name]: "a" } }],
    "the attributes of objects": [{}, { objects: [{ content: "", attributes: { [name]: "a" } }] }],
  };

  for (const [place, [options, signerOptions]] of Object.entries(places)) {
    it(`are refused in ${place} when they are not XML names`, function () {
      expect(() => sign(options, signerOptions)).to.throw(
        /^Invalid XML name: (xmlns:)?Id="a" xmlns=/,
      );
    });
  }

  // The parser ends a name at a control character, and at U+0080 too.
  for (const invalid of ["a\u0080other", "a\u0001other", " Id", "", "1a", "a:b:c"]) {
    it(`are refused when an attribute is called "${encodeURI(invalid)}"`, function () {
      expect(() => sign({ attrs: { [invalid]: "b" } })).to.throw(/^Invalid XML name: /);
    });
  }

  it("are refused when they have a character that xmldom does not read", function () {
    const objects = [{ content: "<data/>", attributes: { "\u{10000}a": "b" } }];

    expect(() => sign({}, { objects })).to.throw(/^Invalid XML name: /);
  });

  it("are refused when a prefix has a colon", function () {
    expect(() => sign({ prefix: "a:b" })).to.throw(/^Invalid XML name: /);
    expect(() => sign({ existingPrefixes: { "a:b": "urn:a" } })).to.throw(/^Invalid XML name: /);
  });

  it("are refused when signing with a promise", async function () {
    const error = await createSigner()
      .computeSignatureAsync(document, { attrs: { [name]: "a" } })
      .then(
        () => null,
        (reason: Error) => reason,
      );

    expect(error?.message).to.match(/^Invalid XML name: /);
  });

  it("can have a prefix and characters outside ASCII", function () {
    const xml = sign({ prefix: "ds", attrs: { "xml:lang": "en", "données-1.a": "b" } });

    expect(xml).to.include('xml:lang="en" données-1.a="b"');
    expect(verify(xml)).to.have.length(1);
  });
});
