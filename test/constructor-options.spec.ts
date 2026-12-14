import * as fs from "fs";
import * as xmldom from "@xmldom/xmldom";
import { expect } from "chai";
import {
  C14nCanonicalization,
  ExclusiveCanonicalization,
  SignedXml,
  SignedXmlOptions,
} from "../src/index";

const exclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
const inclusiveC14n = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const envelopedSignature = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const rsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";

function sign(xml: string, transforms: string[], options: SignedXmlOptions = {}) {
  const signer = new SignedXml({
    canonicalizationAlgorithm: exclusiveC14n,
    signatureAlgorithm: rsaSha256,
    ...options,
    privateKey: fs.readFileSync("./test/static/client.pem"),
  });
  signer.addReference({
    xpath: "//*[local-name(.)='item']",
    transforms,
    digestAlgorithm: sha256,
  });
  signer.computeSignature(xml);
  return signer.getSignedXml();
}

function verify(signedXml: string, options: SignedXmlOptions = {}) {
  const verifier = new SignedXml({
    ...options,
    publicCert: fs.readFileSync("./test/static/client_public.pem"),
  });
  verifier.loadSignature(
    verifier.findSignatures(new xmldom.DOMParser().parseFromString(signedXml))[0],
  );
  const valid = verifier.checkSignature(signedXml);

  return { valid, signedReferences: verifier.getSignedReferences() };
}

describe("SignedXml constructor options", function () {
  it("reuses the ID in idAttribute when signing and finds it when verifying", function () {
    const options = { idAttribute: "AssertionID" };
    const signedXml = sign(
      '<root><item AssertionID="item-1">trusted</item></root>',
      [exclusiveC14n],
      options,
    );

    const result = verify(signedXml, options);

    expect(result.valid).to.be.true;
    expect(result.signedReferences).to.deep.equal(['<item AssertionID="item-1">trusted</item>']);
  });

  it("applies implicitTransforms when verifying", function () {
    const embedded = sign('<root><item Id="item">trusted</item></root>', [
      envelopedSignature,
    ]).replace("<root>", '<root xmlns:env="urn:envelope">');

    const withoutImplicit = verify(embedded);
    const withImplicit = verify(embedded, { implicitTransforms: [exclusiveC14n] });

    expect(withoutImplicit.valid).to.be.false;
    expect(withImplicit.valid).to.be.true;
    expect(withImplicit.signedReferences).to.deep.equal(['<item Id="item">trusted</item>']);
  });
});

describe("SignedXml algorithm allow-lists", function () {
  function without<T extends Record<string, unknown>>(algorithms: T, uri: string): T {
    const copy = { ...algorithms };
    delete copy[uri];
    return copy;
  }

  const signedXml = sign("<root><item>trusted</item></root>", [exclusiveC14n]);

  it("refuses a SignatureMethod that allowedSignatureAlgorithms leaves out", function () {
    const allowedSignatureAlgorithms = without(
      SignedXml.getDefaultAsymmetricSignatureAlgorithms(),
      rsaSha256,
    );

    expect(() => verify(signedXml, { allowedSignatureAlgorithms })).to.throw(
      `signature algorithm '${rsaSha256}' is not supported`,
    );
  });

  it("refuses a DigestMethod that allowedHashAlgorithms leaves out", function () {
    const allowedHashAlgorithms = without(SignedXml.getDefaultHashAlgorithms(), sha256);

    expect(() => verify(signedXml, { allowedHashAlgorithms })).to.throw(
      `hash algorithm '${sha256}' is not supported`,
    );
  });

  it("refuses a CanonicalizationMethod that allowedCanonicalizationAlgorithms leaves out", function () {
    const allowedCanonicalizationAlgorithms = { [inclusiveC14n]: C14nCanonicalization };

    expect(() => verify(signedXml, { allowedCanonicalizationAlgorithms })).to.throw(
      `canonicalization algorithm '${exclusiveC14n}' is not supported`,
    );
  });

  it("refuses a Transform that allowedTransformAlgorithms leaves out", function () {
    const allowedTransformAlgorithms = { [inclusiveC14n]: C14nCanonicalization };

    expect(() => verify(signedXml, { allowedTransformAlgorithms })).to.throw(
      `transform algorithm '${exclusiveC14n}' is not supported`,
    );
  });

  it("canonicalizes SignedInfo with allowedCanonicalizationAlgorithms, not allowedTransformAlgorithms", function () {
    const options = {
      allowedCanonicalizationAlgorithms: { [exclusiveC14n]: ExclusiveCanonicalization },
      allowedTransformAlgorithms: { [inclusiveC14n]: C14nCanonicalization },
    };
    const signedWithInclusiveTransform = sign(
      "<root><item>trusted</item></root>",
      [inclusiveC14n],
      options,
    );

    expect(verify(signedWithInclusiveTransform, options).valid).to.be.true;
  });

  it("verifies when only inclusive canonicalization is allowed", function () {
    const options = {
      canonicalizationAlgorithm: inclusiveC14n,
      allowedCanonicalizationAlgorithms: { [inclusiveC14n]: C14nCanonicalization },
    };
    const signedWithInclusive = sign("<root><item>trusted</item></root>", [inclusiveC14n], options);

    expect(verify(signedWithInclusive, options).valid).to.be.true;
  });

  it("signs and verifies with a canonicalization algorithm from allowedCanonicalizationAlgorithms", function () {
    const customC14n = "urn:example:custom-c14n";
    class CustomCanonicalization extends ExclusiveCanonicalization {
      getAlgorithmName() {
        return customC14n;
      }
    }
    const options = {
      canonicalizationAlgorithm: customC14n,
      allowedCanonicalizationAlgorithms: {
        ...SignedXml.getDefaultCanonicalizationAlgorithms(),
        [customC14n]: CustomCanonicalization,
      },
    };
    const signedWithCustom = sign("<root><item>trusted</item></root>", [customC14n], options);

    expect(signedWithCustom).to.contain(`<CanonicalizationMethod Algorithm="${customC14n}"/>`);
    expect(verify(signedWithCustom, options).valid).to.be.true;
  });

  it("allows enveloped-signature when only allowedCanonicalizationAlgorithms is set", function () {
    const options = {
      allowedCanonicalizationAlgorithms: SignedXml.getDefaultCanonicalizationAlgorithms(),
    };
    const signedEnveloped = sign(
      "<root><item>trusted</item></root>",
      [envelopedSignature, exclusiveC14n],
      options,
    );

    expect(verify(signedEnveloped, options).valid).to.be.true;
  });

  it("refuses a reference that ends in a node-set when inclusive canonicalization is not allowed", function () {
    const signedEnvelopedOnly = sign("<root><item>trusted</item></root>", [envelopedSignature]);
    const options = {
      allowedCanonicalizationAlgorithms: { [exclusiveC14n]: ExclusiveCanonicalization },
    };

    expect(() => verify(signedEnvelopedOnly, options)).to.throw(
      `transform algorithm '${inclusiveC14n}' is not supported`,
    );
    expect(() => sign("<root><item>trusted</item></root>", [envelopedSignature], options)).to.throw(
      `transform algorithm '${inclusiveC14n}' is not supported`,
    );
  });

  it("refuses allowedSignatureAlgorithms that enable HMAC alongside asymmetric algorithms", function () {
    expect(
      () =>
        new SignedXml({
          allowedSignatureAlgorithms: {
            ...SignedXml.getDefaultAsymmetricSignatureAlgorithms(),
            ...SignedXml.getDefaultSymmetricSignatureAlgorithms(),
          },
        }),
    ).to.throw("must not enable symmetric (HMAC) signature algorithms alongside others");
  });

  it("refuses allowedSignatureAlgorithms with several algorithms when one has no getKeyType()", function () {
    class UndeclaredKeyType {
      getSignature = () => "";
      verifySignature = () => false;
      getAlgorithmName = () => "urn:example:undeclared";
    }

    expect(
      () =>
        new SignedXml({
          allowedSignatureAlgorithms: {
            ...SignedXml.getDefaultAsymmetricSignatureAlgorithms(),
            "urn:example:undeclared": UndeclaredKeyType,
          },
        }),
    ).to.throw("getKeyType()");
    expect(
      () =>
        new SignedXml({
          allowedSignatureAlgorithms: { "urn:example:undeclared": UndeclaredKeyType },
        }),
    ).to.not.throw();
  });

  it("refuses a signature algorithm that allowedSignatureAlgorithms only inherits", function () {
    const hmacSha1 = "http://www.w3.org/2000/09/xmldsig#hmac-sha1";
    const forger = new SignedXml({
      privateKey: fs.readFileSync("./test/static/client_public.pem"),
      canonicalizationAlgorithm: exclusiveC14n,
      signatureAlgorithm: hmacSha1,
    });
    forger.enableHMAC();
    forger.addReference({
      xpath: "//*[local-name(.)='item']",
      transforms: [exclusiveC14n],
      digestAlgorithm: sha256,
    });
    forger.computeSignature("<root><item>forged</item></root>");
    const allowedSignatureAlgorithms = Object.assign(
      Object.create(SignedXml.getDefaultSymmetricSignatureAlgorithms()),
      SignedXml.getDefaultAsymmetricSignatureAlgorithms(),
    );

    expect(() => verify(forger.getSignedXml(), { allowedSignatureAlgorithms })).to.throw(
      `signature algorithm '${hmacSha1}' is not supported`,
    );
  });

  it("refuses a document that names an Object.prototype member as its algorithm", function () {
    const named = signedXml.replace(
      /<SignatureMethod Algorithm="[^"]*"/,
      '<SignatureMethod Algorithm="constructor"',
    );

    expect(() => verify(named)).to.throw("signature algorithm 'constructor' is not supported");
  });

  it("converts a SignedInfo canonicalization's Node output with C14N, not with itself", function () {
    const markingC14n = "urn:example:marking-c14n";
    class MarkingCanonicalization {
      process(node: Element): Element {
        if (node.hasAttribute("marked")) {
          throw new Error("applied to its own output");
        }
        const marked = node.cloneNode(true) as Element;
        marked.setAttribute("marked", "");
        return marked;
      }

      getAlgorithmName() {
        return markingC14n;
      }
    }
    const options = {
      canonicalizationAlgorithm: markingC14n,
      allowedCanonicalizationAlgorithms: {
        ...SignedXml.getDefaultCanonicalizationAlgorithms(),
        [markingC14n]: MarkingCanonicalization,
      },
    };
    const signedWithMarking = sign("<root><item>trusted</item></root>", [exclusiveC14n], options);

    expect(verify(signedWithMarking, options).valid).to.be.true;
  });
});
