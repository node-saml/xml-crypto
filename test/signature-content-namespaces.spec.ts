import * as fs from "fs";
import * as isDomNode from "@xmldom/is-dom-node";
import * as xmldom from "@xmldom/xmldom";
import { expect } from "chai";
import * as xpath from "xpath";
import { ComputeSignatureOptions, SignedXml, SignedXmlOptions } from "../src/index";

const privateKey = fs.readFileSync("./test/static/client.pem");
const publicCert = fs.readFileSync("./test/static/client_public.pem");

const inclusiveC14n = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const exclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
const sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
const rsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const wsuNamespace =
  "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

const byName = (localName: string) => `//*[local-name(.)='${localName}']`;
const object = byName("Object");
const canonicalizations = { inclusive: inclusiveC14n, exclusive: exclusiveC14n };

type IdOptions = Pick<SignedXmlOptions, "idAttributes" | "idMode">;
type Signing = {
  references: string[];
  transform?: string;
  options?: SignedXmlOptions;
  computeOptions?: ComputeSignatureOptions;
};

function parse(xml: string): Document {
  return new xmldom.DOMParser().parseFromString(xml);
}

function sign(
  xml: string,
  { references, transform = exclusiveC14n, options = {}, computeOptions = {} }: Signing,
): string {
  const signer = new SignedXml({
    privateKey,
    canonicalizationAlgorithm: exclusiveC14n,
    signatureAlgorithm: rsaSha256,
    ...options,
  });
  for (const reference of references) {
    signer.addReference({ xpath: reference, transforms: [transform], digestAlgorithm: sha256 });
  }
  signer.computeSignature(xml, computeOptions);
  return signer.getSignedXml();
}

function verify(signedXml: string, idOptions: IdOptions = {}): boolean {
  const verifier = new SignedXml({ ...idOptions, publicCert });
  verifier.loadSignature(verifier.findSignatures(parse(signedXml))[0]);
  return verifier.checkSignature(signedXml);
}

function namespaceOf(signedXml: string, expression: string): string | null {
  const node = xpath.select1(expression, parse(signedXml));
  if (isDomNode.isElementNode(node) || isDomNode.isAttributeNode(node)) {
    return node.namespaceURI;
  }
  throw new Error(`${expression} selects no element or attribute`);
}

describe("namespaces in signature content", function () {
  describe("binding a prefix where the signature is inserted", function () {
    const envelope =
      '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" ' +
      `xmlns:wsu="${wsuNamespace}">` +
      '<soap:Header><Security/></soap:Header><soap:Body wsu:Id="body">text</soap:Body>' +
      "</soap:Envelope>";
    const intoSecurity: ComputeSignatureOptions = {
      location: { reference: byName("Security"), action: "append" },
    };
    const wsSecurity: IdOptions = { idMode: "wssecurity" };

    it("keeps the wsu:Id of an Object when an ancestor of the signature declares wsu", function () {
      const signedXml = sign(envelope, {
        references: [byName("Body"), object],
        options: {
          ...wsSecurity,
          objects: [{ content: "<data/>", attributes: { "wsu:Id": "obj" } }],
        },
        computeOptions: intoSecurity,
      });

      expect(signedXml).to.include('URI="#obj"');
      expect(namespaceOf(signedXml, `${object}/@*[local-name(.)='Id']`)).to.equal(wsuNamespace);
      expect(verify(signedXml, wsSecurity)).to.be.true;
    });

    it("refuses an Object ID that repeats a document ID through an inherited prefix", function () {
      const idAttributes = [{ localName: "id", namespace: { uri: "urn:x", prefix: "x" } }];

      expect(() =>
        sign('<root xmlns:x="urn:x"><item x:id="dup">text</item></root>', {
          references: [byName("item")],
          options: {
            idAttributes,
            objects: [{ content: "<data/>", attributes: { "x:id": "dup" } }],
          },
        }),
      ).to.throw(/more than one element has that ID/);
    });

    for (const [name, transform] of Object.entries(canonicalizations)) {
      it(`puts unprefixed content of a prefixed Object in the document's default namespace under ${name} canonicalization`, function () {
        const signedXml = sign('<root xmlns="urn:doc"><item>text</item></root>', {
          references: [object],
          transform,
          options: { objects: [{ content: "<data>text</data>", attributes: { Id: "obj" } }] },
          computeOptions: { prefix: "ds" },
        });

        expect(namespaceOf(signedXml, byName("data"))).to.equal("urn:doc");
        expect(verify(signedXml)).to.be.true;
      });
    }

    for (const [action, namespace] of [
      ["append", "urn:inner"],
      ["prepend", "urn:inner"],
      ["before", "urn:outer"],
      ["after", "urn:outer"],
    ] as const) {
      it(`binds the prefix as the reference node's ${action === "append" || action === "prepend" ? "own declaration" : "parent"} does for ${action}`, function () {
        const signedXml = sign(
          '<root xmlns:p="urn:outer"><item xmlns:p="urn:inner">text</item></root>',
          {
            references: [object],
            options: { objects: [{ content: "<p:data>text</p:data>", attributes: { Id: "obj" } }] },
            computeOptions: { location: { reference: byName("item"), action } },
          },
        );

        expect(namespaceOf(signedXml, byName("data"))).to.equal(namespace);
        expect(verify(signedXml)).to.be.true;
      });
    }

    it("binds a prefix whose namespace contains markup characters", function () {
      const signedXml = sign('<root xmlns:p="urn:a&amp;b&quot;c&lt;d"><item>text</item></root>', {
        references: [object],
        options: { objects: [{ content: "<p:data>text</p:data>", attributes: { Id: "obj" } }] },
      });

      expect(namespaceOf(signedXml, byName("data"))).to.equal('urn:a&b"c<d');
      expect(verify(signedXml)).to.be.true;
    });

    it("refuses existingPrefixes for the default namespace", function () {
      expect(() =>
        sign("<root><item>text</item></root>", {
          references: [byName("data")],
          transform: inclusiveC14n,
          options: {
            objects: [{ content: '<wrapper><p:data xmlns:p="urn:p" Id="d"/></wrapper>' }],
          },
          computeOptions: { prefix: "ds", existingPrefixes: { "": "urn:caller" } },
        }),
      ).to.throw(/`existingPrefixes` binds prefixes, and "" is none/);
    });

    describe("when existingPrefixes binds it", function () {
      for (const [description, xml] of [
        ["the document does not bind", "<root><item>text</item></root>"],
        ["the document binds otherwise", '<root xmlns:p="urn:doc"><item>text</item></root>'],
      ]) {
        it(`signs an element inside an Object whose ancestor uses a prefix ${description}, under inclusive canonicalization`, function () {
          const signedXml = sign(xml, {
            references: [byName("data")],
            transform: inclusiveC14n,
            options: { objects: [{ content: '<p:Wrapper><data Id="d">text</data></p:Wrapper>' }] },
            computeOptions: { existingPrefixes: { p: "urn:p" } },
          });

          expect(namespaceOf(signedXml, byName("Wrapper"))).to.equal("urn:p");
          expect(verify(signedXml)).to.be.true;
        });
      }

      it("signs SignedInfo under inclusive canonicalization when `attrs` uses it on the Signature", function () {
        const signedXml = sign("<root><item>text</item></root>", {
          references: [byName("item")],
          options: { canonicalizationAlgorithm: inclusiveC14n },
          computeOptions: { attrs: { "p:role": "signer" }, existingPrefixes: { p: "urn:p" } },
        });

        expect(namespaceOf(signedXml, `${byName("Signature")}/@*[local-name(.)='role']`)).to.equal(
          "urn:p",
        );
        expect(verify(signedXml)).to.be.true;
      });

      for (const [description, objectOptions, prefixed] of [
        [
          "on the Object",
          { content: "<data>text</data>", attributes: { Id: "obj", "p:role": "signer" } },
          `${object}/@*[local-name(.)='role']`,
        ],
        [
          "on a descendant",
          { content: "<p:data>text</p:data>", attributes: { Id: "obj" } },
          byName("data"),
        ],
      ] as const) {
        for (const [name, transform] of Object.entries(canonicalizations)) {
          it(`wins over the document's binding ${description} under ${name} canonicalization`, function () {
            const signedXml = sign('<root xmlns:p="urn:doc"><item>text</item></root>', {
              references: [object],
              transform,
              options: { objects: [objectOptions] },
              computeOptions: { existingPrefixes: { p: "urn:caller" } },
            });

            expect(namespaceOf(signedXml, prefixed)).to.equal("urn:caller");
            expect(verify(signedXml)).to.be.true;
          });
        }
      }

      const otherWsu = { ...intoSecurity, existingPrefixes: { wsu: "urn:other" } };
      for (const [description, objects, reference] of [
        [
          "an Object whose wsu:Id it puts in another namespace",
          [{ content: "<data/>", attributes: { "wsu:Id": "obj" } }],
          object,
        ],
        [
          "an Object with another wsu attribute",
          [{ content: "<data/>", attributes: { "wsu:tag": "orig" } }],
          object,
        ],
        [
          "an element in its wsu namespace",
          [{ content: "<wsu:Thing>text</wsu:Thing>" }],
          byName("Thing"),
        ],
      ] as const) {
        it(`refuses to add a wsu:Id to ${description}`, function () {
          expect(() =>
            sign(envelope, {
              references: [reference],
              options: { ...wsSecurity, objects: [...objects] },
              computeOptions: otherWsu,
            }),
          ).to.throw(/the prefix wsu is bound to urn:other there/);
        });
      }
    });
  });

  describe("a prefix bound to no namespace", function () {
    const xml = "<root><item>text</item></root>";

    it("is refused in a signed Object", function () {
      expect(() =>
        sign(xml, {
          references: [object],
          options: { objects: [{ content: "<q:data>text</q:data>", attributes: { Id: "obj" } }] },
        }),
      ).to.throw(/prefix "q" of q:data in the signature is bound to no namespace/);
    });

    it("is refused in KeyInfo that no reference signs", function () {
      expect(() =>
        sign(xml, {
          references: [byName("item")],
          options: { getKeyInfoContent: () => "<q:Token>text</q:Token>" },
        }),
      ).to.throw(/prefix "q" of q:Token in the signature is bound to no namespace/);
    });

    for (const [use, content] of [
      ["uses", '<data xmlns:p=""><p:x/></data>'],
      ["does not use", '<data xmlns:p=""/>'],
    ]) {
      it(`is refused as a declaration in the content, which ${use} the prefix`, function () {
        expect(() =>
          sign(xml, { references: [byName("item")], options: { objects: [{ content }] } }),
        ).to.throw(/declares xmlns:p="", which Namespaces in XML 1.0 forbids/);
      });
    }

    it("is refused in existingPrefixes, where it would hide the document's binding", function () {
      expect(() =>
        sign('<root xmlns:p="urn:doc"><item>text</item></root>', {
          references: [object],
          options: { objects: [{ content: "<p:data>text</p:data>", attributes: { Id: "obj" } }] },
          computeOptions: { existingPrefixes: { p: "" } },
        }),
      ).to.throw(/`existingPrefixes` binds the prefix "p" to an empty namespace/);
    });

    it("is refused when the reference node undeclares what its parent binds", function () {
      expect(() =>
        sign('<root xmlns:p="urn:p"><item xmlns:p="">text</item></root>', {
          references: [object],
          options: { objects: [{ content: "<p:data>text</p:data>", attributes: { Id: "obj" } }] },
          computeOptions: { location: { reference: byName("item"), action: "append" } },
        }),
      ).to.throw(/prefix "p" of p:data in the signature is bound to no namespace/);
    });
  });
});
