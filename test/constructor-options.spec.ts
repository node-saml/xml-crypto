import * as fs from "fs";
import * as xmldom from "@xmldom/xmldom";
import { expect } from "chai";
import { SignedXml, SignedXmlOptions } from "../src/index";

const exclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
const inclusiveC14n = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const envelopedSignature = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

function sign(xml: string, transforms: string[], options: SignedXmlOptions = {}) {
  const signer = new SignedXml({
    ...options,
    privateKey: fs.readFileSync("./test/static/client.pem"),
    canonicalizationAlgorithm: exclusiveC14n,
    signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
  });
  signer.addReference({
    xpath: "//*[local-name(.)='item']",
    transforms,
    digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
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

describe("SignedXml idAttributes", function () {
  const withNamespacedId = '<root xmlns:ns="urn:test"><item ns:customId="v">trusted</item></root>';
  const withUnprefixedId = '<root><item customId="v">trusted</item></root>';

  it("adds Id, not idAttribute, to an element that has no ID", function () {
    const signedXml = sign("<root><item>trusted</item></root>", [exclusiveC14n], {
      idAttribute: "AssertionID",
    });

    expect(signedXml).to.contain('<item Id="_0">');
    expect(verify(signedXml).valid).to.be.true;
  });

  it("matches a string entry in any namespace", function () {
    const options = { idAttributes: ["customId"] };
    const signedXml = sign(withNamespacedId, [exclusiveC14n], options);

    expect(signedXml).to.contain('URI="#v"');
    expect(verify(signedXml, options).valid).to.be.true;
  });

  it("matches an entry with a namespaceUri only in that namespace", function () {
    const customId = { prefix: "ns", localName: "customId", namespaceUri: "urn:test" };
    const signedXml = sign(withNamespacedId, [exclusiveC14n], { idAttributes: [customId] });

    expect(signedXml).to.contain('URI="#v"');
    expect(verify(signedXml, { idAttributes: [customId] }).valid).to.be.true;
    expect(
      verify(signedXml, { idAttributes: [{ localName: "customId", namespaceUri: "urn:other" }] })
        .valid,
    ).to.be.false;
  });

  it("matches a namespaceUri that contains quote characters", function () {
    for (const namespaceUri of ["urn:o'brien", `urn:o'brien"quoted"`]) {
      const options = { idAttributes: [{ prefix: "ns", localName: "customId", namespaceUri }] };
      const declared = namespaceUri.replace(/"/g, "&quot;");
      const signedXml = sign(
        `<root xmlns:ns="${declared}"><item ns:customId="v">trusted</item></root>`,
        [exclusiveC14n],
        options,
      );

      expect(verify(signedXml, options).valid, namespaceUri).to.be.true;
      expect(
        verify(signedXml, {
          idAttributes: [{ localName: "customId", namespaceUri: `${namespaceUri}'` }],
        }).valid,
        namespaceUri,
      ).to.be.false;
    }
  });

  it("rejects a reference that different entries resolve to different elements", function () {
    const customId = { prefix: "ns", localName: "customId", namespaceUri: "urn:test" };
    const wrapped = sign(withNamespacedId, [exclusiveC14n], { idAttributes: [customId] }).replace(
      "</item>",
      '</item><item customId="v">forged</item>',
    );

    expect(() =>
      verify(wrapped, { idAttributes: [customId, { localName: "customId", namespaceUri: null }] }),
    ).to.throw("signature wrapping attack");
  });

  it("validates an element by the entry in its namespace in validateElementAgainstReferences()", function () {
    const customId = { prefix: "ns", localName: "customId", namespaceUri: "urn:test" };
    // Inclusive C14N renders xmlns:other only when the ID resolves the element's ancestors.
    const signedXml = sign(
      '<root xmlns:ns="urn:test" xmlns:other="urn:other"><item ns:customId="v">trusted</item></root>',
      [inclusiveC14n],
      { idAttributes: [customId] },
    );
    const doc = new xmldom.DOMParser().parseFromString(signedXml);
    const verifier = new SignedXml({
      idAttributes: [{ localName: "customId", namespaceUri: "urn:other" }, customId],
    });
    verifier.loadSignature(verifier.findSignatures(doc)[0]);

    /* eslint-disable-next-line deprecation/deprecation */
    const ref = verifier.validateElementAgainstReferences("//*[local-name(.)='item']", doc);

    expect(ref.uri).to.equal("#v");
  });

  it("validates an element by any attribute an entry matches in validateElementAgainstReferences()", function () {
    const signedXml = sign(
      '<root xmlns:a="urn:a" xmlns:b="urn:b" xmlns:other="urn:other"><item a:customId="x" b:customId="v">trusted</item></root>',
      [inclusiveC14n],
      { idAttributes: [{ prefix: "b", localName: "customId", namespaceUri: "urn:b" }] },
    );
    const doc = new xmldom.DOMParser().parseFromString(signedXml);
    const verifier = new SignedXml({ idAttributes: [{ localName: "customId" }] });
    verifier.loadSignature(verifier.findSignatures(doc)[0]);

    /* eslint-disable-next-line deprecation/deprecation */
    const ref = verifier.validateElementAgainstReferences("//*[local-name(.)='item']", doc);

    expect(ref.uri).to.equal("#v");
  });

  it("matches an entry with a null namespaceUri only in no namespace", function () {
    const options = { idAttributes: [{ localName: "customId", namespaceUri: null }] };
    const signedUnprefixed = sign(withUnprefixedId, [exclusiveC14n], options);
    const signedNamespaced = sign(withNamespacedId, [exclusiveC14n], options);
    const signedByAnyNamespace = sign(withNamespacedId, [exclusiveC14n], {
      idAttributes: ["customId"],
    });

    expect(signedUnprefixed).to.contain('URI="#v"');
    expect(verify(signedUnprefixed, options).valid).to.be.true;
    expect(signedNamespaced).to.contain('<item ns:customId="v" customId="_0">');
    expect(verify(signedNamespaced, options).valid).to.be.true;
    expect(verify(signedByAnyNamespace, options).valid).to.be.false;
  });

  it("adds the first entry, with its prefix, to an element that has no ID", function () {
    const wsu =
      "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
    const signedXml = sign("<root><item>trusted</item></root>", [exclusiveC14n], {
      idAttributes: [{ prefix: "wsu", localName: "Id", namespaceUri: wsu }],
    });

    expect(signedXml).to.match(/<item xmlns:wsu="[^"]+" wsu:Id="_0">/);
    expect(verify(signedXml, { idAttributes: [{ localName: "Id", namespaceUri: wsu }] }).valid).to
      .be.true;
  });

  it("refuses to add a first entry that has a namespaceUri but no prefix", function () {
    expect(() =>
      sign("<root><item>trusted</item></root>", [exclusiveC14n], {
        idAttributes: [{ localName: "customId", namespaceUri: "urn:test" }],
      }),
    ).to.throw("a prefix is required when namespaceUri is provided");
  });

  it("refuses to add a first entry whose prefix the element binds to another namespace", function () {
    const options = { idAttributes: [{ prefix: "p", localName: "Id", namespaceUri: "urn:id" }] };

    for (const xml of [
      '<root xmlns:p="urn:other"><item p:kept="k">trusted</item></root>',
      '<root><item xmlns:p="urn:other">trusted</item></root>',
    ]) {
      expect(() => sign(xml, [exclusiveC14n], options), xml).to.throw(
        "the prefix p is bound to urn:other there",
      );
    }
  });

  it("adds the first entry when its prefix is already bound to its namespace", function () {
    const signedXml = sign('<root xmlns:p="urn:id"><item>trusted</item></root>', [exclusiveC14n], {
      idAttributes: [{ prefix: "p", localName: "Id", namespaceUri: "urn:id" }],
    });

    expect(signedXml).to.contain('p:Id="_0"');
    expect(verify(signedXml, { idAttributes: [{ localName: "Id", namespaceUri: "urn:id" }] }).valid)
      .to.be.true;
  });

  it("refuses to add an ID when idAttributes is empty", function () {
    expect(() =>
      sign("<root><item>trusted</item></root>", [exclusiveC14n], { idAttributes: [] }),
    ).to.throw("`idAttributes` is empty");
  });

  it("does not change the array passed as idAttributes", function () {
    const idAttributes = ["customId"];

    new SignedXml({ idAttribute: "AssertionID", idAttributes });

    expect(idAttributes).to.deep.equal(["customId"]);
  });
});
