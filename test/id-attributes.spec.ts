import * as crypto from "crypto";
import * as fs from "fs";
import * as isDomNode from "@xmldom/is-dom-node";
import * as xmldom from "@xmldom/xmldom";
import { expect } from "chai";
import * as xpath from "xpath";
import {
  ComputeSignatureOptions,
  IdAttribute,
  SignedXml,
  SignedXmlOptions,
  WS_SECURITY_ID_ATTRIBUTES,
} from "../src/index";

const privateKey = fs.readFileSync("./test/static/client.pem");
const publicCert = fs.readFileSync("./test/static/client_public.pem");

const exclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
const envelopedSignature = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
const rsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const dsNamespace = "http://www.w3.org/2000/09/xmldsig#";
const wsuNamespace =
  "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
const xmlNamespace = "http://www.w3.org/XML/1998/namespace";
const xmlnsNamespace = "http://www.w3.org/2000/xmlns/";

const item = "//*[local-name(.)='item']";
const wholeDocument = {
  xpath: "/*",
  isEmptyUri: true,
  transforms: [envelopedSignature, exclusiveC14n],
};

type IdOptions = Pick<SignedXmlOptions, "idAttributes" | "idAttribute" | "idMode">;
type ReferenceInput = {
  xpath: string;
  uri?: string;
  id?: string;
  isEmptyUri?: boolean;
  transforms?: string[];
};

const unqualified = (localName: string): IdAttribute => ({ localName, namespace: "unqualified" });
const inAnyNamespace = (localName: string): IdAttribute => ({ localName, namespace: "any" });
const inNamespace = (localName: string, uri: string, prefix?: string): IdAttribute => ({
  localName,
  namespace: prefix === undefined ? { uri } : { uri, prefix },
});

function parse(xml: string): Document {
  return new xmldom.DOMParser().parseFromString(xml);
}

function element(xml: string, expression: string): Element {
  const node = xpath.select1(expression, parse(xml));
  isDomNode.assertIsElementNode(node);
  return node;
}

function createSigner(options: SignedXmlOptions = {}): SignedXml {
  return new SignedXml({
    ...options,
    privateKey,
    canonicalizationAlgorithm: exclusiveC14n,
    signatureAlgorithm: rsaSha256,
  });
}

function verify(signedXml: string, idOptions: IdOptions = {}) {
  const verifier = new SignedXml({ ...idOptions, publicCert });
  const signatures = verifier.findSignatures(parse(signedXml));
  verifier.loadSignature(signatures[signatures.length - 1]);
  const valid = verifier.checkSignature(signedXml);

  return { valid, signedReferences: verifier.getSignedReferences() };
}

function sign(
  xml: string,
  idOptions: IdOptions = {},
  references: ReferenceInput[] = [{ xpath: item }],
  {
    signer = createSigner(idOptions),
    computeOptions = {},
  }: { signer?: SignedXml; computeOptions?: ComputeSignatureOptions } = {},
): string {
  for (const reference of references) {
    signer.addReference({ transforms: [exclusiveC14n], digestAlgorithm: sha256, ...reference });
  }
  signer.computeSignature(xml, computeOptions);
  const signedXml = signer.getSignedXml();
  expect(verify(signedXml, idOptions).valid, "a verifier with the same list accepts it").to.be.true;

  return signedXml;
}

// The signer refuses to write some of the references below, so these are signed without it: the
// digest and the signature value are right, and only the Reference decides the outcome.
function signByHand(
  xml: string,
  uri: string | null,
  { target = item, transforms = [exclusiveC14n] } = {},
): string {
  const canonicalizer = new SignedXml();
  const digest = crypto
    .createHash("sha256")
    .update(canonicalizer.getCanonXml([exclusiveC14n], element(xml, target)))
    .digest("base64");
  const signedInfo =
    "<SignedInfo>" +
    `<CanonicalizationMethod Algorithm="${exclusiveC14n}"/>` +
    `<SignatureMethod Algorithm="${rsaSha256}"/>` +
    `<Reference${uri === null ? "" : ` URI="${uri}"`}>` +
    `<Transforms>${transforms.map((algorithm) => `<Transform Algorithm="${algorithm}"/>`).join("")}</Transforms>` +
    `<DigestMethod Algorithm="${sha256}"/>` +
    `<DigestValue>${digest}</DigestValue>` +
    "</Reference>" +
    "</SignedInfo>";
  const signedInfoNode = parse(`<Signature xmlns="${dsNamespace}">${signedInfo}</Signature>`)
    .documentElement.firstChild;
  isDomNode.assertIsElementNode(signedInfoNode);
  const signatureValue = crypto
    .createSign("RSA-SHA256")
    .update(canonicalizer.getCanonXml([exclusiveC14n], signedInfoNode))
    .sign(privateKey, "base64");

  return xml.replace(
    /<\/root>$/,
    `<Signature xmlns="${dsNamespace}">${signedInfo}<SignatureValue>${signatureValue}</SignatureValue></Signature></root>`,
  );
}

function signWholeDocumentByHand(xml: string, uri: string | null): string {
  return signByHand(xml, uri, {
    target: "/*",
    transforms: [envelopedSignature, exclusiveC14n],
  });
}

function verifiesFragmentForId(id: string, fragment = id): boolean {
  return verify(signByHand(`<root><item Id="${id}">text</item></root>`, `#${fragment}`)).valid;
}

function attributeNames(xml: string, expression = item): string[] {
  return Array.from(element(xml, expression).attributes).map((attribute) => attribute.name);
}

function referenceUris(signedXml: string): string[] {
  const uris = xpath.select("//*[local-name(.)='Reference']/@URI", parse(signedXml));
  isDomNode.assertIsArrayOfNodes(uris);
  return uris.map((uri) => {
    isDomNode.assertIsAttributeNode(uri);
    return uri.value;
  });
}

const schemeFragments = [
  "xpointer(id('x'))",
  "xpointer(/)",
  "element(/1)",
  "xmlns(a=urn:a)",
  "unknown(foo)xpointer(id('x'))",
  "xmlns(a=urn:a) xpointer(id('x'))",
  " xpointer(/)",
  "xpointer(/) ",
  "xpointer(/)%20",
  "xpointer%28/%29",
  "%78pointer%28id%28%27x%27%29%29",
  "%C3%A9cole(x)",
  "%c3%a9cole(x)",
  "xpointer%28%FF%29",
  "xpointer(100%)",
];

function construct(options: unknown): () => SignedXml {
  return () => new SignedXml(options as SignedXmlOptions);
}

describe("ID attributes", function () {
  describe("configuration", function () {
    it("recognizes Id, ID and id by default, and adds Id", function () {
      const signedXml = sign(
        '<root><item Id="a">1</item><item ID="b">2</item><item id="c">3</item><item>4</item></root>',
      );

      expect(referenceUris(signedXml)).to.deep.equal(["#a", "#b", "#c", "#_0"]);
      expect(attributeNames(signedXml, `${item}[4]`)).to.deep.equal(["Id"]);
    });

    for (const idAttributes of ["Id", {}, 123]) {
      it(`rejects idAttributes that is ${JSON.stringify(idAttributes)} instead of an array`, function () {
        expect(construct({ idAttributes })).to.throw(/`idAttributes` must be an array/);
      });
    }

    for (const entry of [undefined, null, 42, ["Id"]]) {
      it(`rejects ${JSON.stringify(entry)} as an entry`, function () {
        expect(construct({ idAttributes: [entry] })).to.throw(
          /idAttributes\[0\] must be an object/,
        );
      });
    }

    it("rejects a string entry and names both replacements", function () {
      expect(construct({ idAttributes: [unqualified("ID"), "Id"] })).to.throw(
        /idAttributes\[1\].*namespace: "unqualified".*namespace: "any"/s,
      );
    });

    it("rejects an entry without a namespace", function () {
      expect(construct({ idAttributes: [{ localName: "Id" }] })).to.throw(
        /idAttributes\[0\]\.namespace must be "unqualified", "any" or an object/,
      );
    });

    for (const namespace of [wsuNamespace, null, "", "*", 1]) {
      it(`rejects ${JSON.stringify(namespace)} as a namespace`, function () {
        expect(construct({ idAttributes: [{ localName: "Id", namespace }] })).to.throw(
          /idAttributes\[0\]\.namespace must be "unqualified", "any" or an object/,
        );
      });
    }

    for (const namespace of [{}, { prefix: "wsu" }, { uri: "" }, { uri: 1 }]) {
      it(`rejects ${JSON.stringify(namespace)} as a namespace`, function () {
        expect(construct({ idAttributes: [{ localName: "Id", namespace }] })).to.throw(
          /idAttributes\[0\]\.namespace\.uri must be a non-empty string/,
        );
      });
    }

    for (const localName of ["", "1d", "wsu:Id", "my id", 1, undefined]) {
      it(`rejects ${JSON.stringify(localName)} as a localName`, function () {
        expect(construct({ idAttributes: [{ localName, namespace: "unqualified" }] })).to.throw(
          /idAttributes\[0\]\.localName must be an NCName/,
        );
      });
    }

    for (const prefix of ["", "1wsu", "a:b", "w su", 1, null]) {
      it(`rejects ${JSON.stringify(prefix)} as a prefix, on an instance that only verifies`, function () {
        const idAttributes = [{ localName: "Id", namespace: { uri: wsuNamespace, prefix } }];

        expect(construct({ idAttributes, publicCert })).to.throw(
          /idAttributes\[0\]\.namespace\.prefix must be an NCName/,
        );
      });
    }

    for (const [option, entry] of [
      ["localName", unqualified("\u{10400}id")],
      ["namespace.prefix", inNamespace("Id", wsuNamespace, "\u{10400}wsu")],
    ] as Array<[string, IdAttribute]>) {
      it(`rejects a ${option} beyond U+FFFF, which the XML parser cannot read back`, function () {
        expect(construct({ idAttributes: [entry] })).to.throw(
          `idAttributes[0].${option} has a character beyond U+FFFF, which the XML parser cannot read`,
        );
      });
    }

    it("signs and verifies through a localName outside ASCII", function () {
      const signedXml = sign("<root><item>text</item></root>", {
        idAttribute: unqualified("\u8EAB\u4EFD"),
      });

      expect(attributeNames(signedXml)).to.deep.equal(["\u8EAB\u4EFD"]);
    });

    it("rejects an unknown property on an entry", function () {
      const entry = { localName: "Id", namespace: "unqualified", namespaceUri: wsuNamespace };

      expect(construct({ idAttributes: [entry] })).to.throw(
        /idAttributes\[0\] has an unknown property `namespaceUri`/,
      );
    });

    it("rejects an unknown property on a namespace", function () {
      const entry = { localName: "Id", namespace: { uri: wsuNamespace, prefx: "wsu" } };

      expect(construct({ idAttributes: [entry] })).to.throw(
        /idAttributes\[0\]\.namespace has an unknown property `prefx`/,
      );
    });

    for (const entry of [
      unqualified("xmlns"),
      inAnyNamespace("xmlns"),
      inNamespace("Id", wsuNamespace, "xmlns"),
      inNamespace("Id", xmlnsNamespace),
      inNamespace("Id", xmlnsNamespace, "ns"),
    ]) {
      it(`rejects ${JSON.stringify(entry)}, which names a namespace declaration`, function () {
        expect(construct({ idAttributes: [entry] })).to.throw(
          /reserved for namespace declarations/,
        );
      });
    }

    for (const entry of [
      inNamespace("id", wsuNamespace, "xml"),
      inNamespace("id", xmlNamespace, "x"),
    ]) {
      it(`rejects ${JSON.stringify(entry)}, which separates the xml prefix from its namespace`, function () {
        expect(construct({ idAttributes: [entry] })).to.throw(/the `xml` prefix/);
      });
    }

    it("accepts an empty list, which leaves only whole-document signatures", function () {
      const idOptions = { idAttributes: [] };

      const signedXml = sign('<root><item Id="a">text</item></root>', idOptions, [wholeDocument]);

      expect(referenceUris(signedXml)).to.deep.equal([""]);
    });

    it("replaces the default list with a custom one", function () {
      const idOptions = { idAttributes: [unqualified("AssertionID")] };

      const signedXml = sign('<root><item Id="a">text</item></root>', idOptions);

      expect(attributeNames(signedXml)).to.deep.equal(["Id", "AssertionID"]);
      expect(referenceUris(signedXml)).to.deep.equal(["#_0"]);
    });

    it("keeps its own copy of the list", function () {
      const idAttributes = [inNamespace("customId", "urn:custom", "c")];
      const signer = createSigner({ idAttributes });
      const copy = JSON.parse(JSON.stringify(idAttributes));

      idAttributes[0].localName = "Id";
      idAttributes[0].namespace = "unqualified";
      idAttributes.push(unqualified("ID"));
      const signedXml = sign(
        '<root><item ID="a">text</item></root>',
        { idAttributes: copy },
        [{ xpath: item }],
        { signer },
      );

      expect(signer.idAttributes).to.deep.equal(copy);
      expect(attributeNames(signedXml)).to.deep.equal(["ID", "xmlns:c", "c:customId"]);
    });

    it("does not let the list be replaced or changed on the instance", function () {
      const signer = createSigner();

      expect(() => Object.assign(signer, { idAttributes: [] })).to.throw(TypeError);
      expect(signer.idAttributes).to.be.frozen;
      expect(signer.idAttributes[0]).to.be.frozen;
    });

    it("exports the WS-Security preset frozen", function () {
      expect(WS_SECURITY_ID_ATTRIBUTES).to.deep.equal([
        inNamespace("Id", wsuNamespace, "wsu"),
        unqualified("Id"),
      ]);
      expect(WS_SECURITY_ID_ATTRIBUTES).to.be.frozen;
      for (const entry of WS_SECURITY_ID_ATTRIBUTES) {
        expect(entry).to.be.frozen;
        expect(entry.namespace).to.be.frozen;
      }
    });

    it("writes the prefix of the first of two entries for the same attribute", function () {
      const idOptions = {
        idAttributes: [inNamespace("Id", wsuNamespace, "a"), inNamespace("Id", wsuNamespace, "b")],
      };

      const signedXml = sign("<root><item>text</item></root>", idOptions);

      expect(attributeNames(signedXml)).to.deep.equal(["xmlns:a", "a:Id"]);
    });

    describe("shorthands", function () {
      const entry = unqualified("customId");

      for (const options of [
        { idAttribute: entry, idAttributes: [entry] },
        { idMode: "wssecurity", idAttribute: entry },
        { idMode: "wssecurity", idAttributes: [entry] },
      ]) {
        it(`rejects ${Object.keys(options).join(" together with ")}`, function () {
          expect(construct(options)).to.throw(
            /Only one of `idAttributes`, `idAttribute` and `idMode`/,
          );
        });
      }

      it("treats undefined and null as not given", function () {
        const idOptions = { idAttributes: [entry], idAttribute: undefined, idMode: null };

        expect(construct(idOptions)().idAttributes).to.deep.equal([entry]);
      });

      it("rejects an idMode other than wssecurity", function () {
        expect(construct({ idMode: "other" })).to.throw(/`idMode` must be "wssecurity"/);
      });

      it("rejects a string as idAttribute and names both replacements", function () {
        expect(construct({ idAttribute: "customId" })).to.throw(
          /idAttribute .*namespace: "unqualified".*namespace: "any"/s,
        );
      });

      it("makes idAttribute the only ID attribute when signing", function () {
        const signedXml = sign('<root><item Id="a">text</item></root>', { idAttribute: entry });

        expect(attributeNames(signedXml)).to.deep.equal(["Id", "customId"]);
        expect(referenceUris(signedXml)).to.deep.equal(["#_0"]);
      });

      it("makes idAttribute the only ID attribute when verifying", function () {
        const signedXml = sign('<root><item Id="a">text</item></root>');

        expect(verify(signedXml, { idAttribute: entry }).valid).to.be.false;
      });

      it("reuses the ID in idAttribute when signing and finds it when verifying", function () {
        const idOptions = { idAttribute: unqualified("AssertionID") };

        const signedXml = sign('<root><item AssertionID="item-1">trusted</item></root>', idOptions);

        expect(referenceUris(signedXml)).to.deep.equal(["#item-1"]);
        expect(verify(signedXml, idOptions).signedReferences).to.deep.equal([
          '<item AssertionID="item-1">trusted</item>',
        ]);
      });

      it("accepts a namespaced entry as idAttribute", function () {
        const idOptions = { idAttribute: inNamespace("Id", "urn:custom", "c") };

        const signedXml = sign("<root><item>text</item></root>", idOptions);

        expect(attributeNames(signedXml)).to.deep.equal(["xmlns:c", "c:Id"]);
      });

      it("reads idMode wssecurity as the WS-Security preset", function () {
        const xml = '<root><item Id="a">1</item><item>2</item></root>';

        expect(sign(xml, { idMode: "wssecurity" })).to.equal(
          sign(xml, { idAttributes: WS_SECURITY_ID_ATTRIBUTES }),
        );
      });
    });
  });

  describe("signing", function () {
    describe("choosing the ID", function () {
      it("uses the ID an element already has and adds nothing", function () {
        const signedXml = sign('<root><item Id="a">text</item></root>');

        expect(referenceUris(signedXml)).to.deep.equal(["#a"]);
        expect(attributeNames(signedXml)).to.deep.equal(["Id"]);
      });

      for (const id of ["caf\u00E9", "\u{10400}"]) {
        it(`uses the ID ${id} as it is`, function () {
          const signedXml = sign(`<root><item Id="${id}">text</item></root>`);

          expect(referenceUris(signedXml)).to.deep.equal([`#${id}`]);
        });
      }

      it("uses the second listed attribute without adding the first", function () {
        const signedXml = sign('<root><item ID="a">text</item></root>');

        expect(referenceUris(signedXml)).to.deep.equal(["#a"]);
        expect(attributeNames(signedXml)).to.deep.equal(["ID"]);
      });

      it("prefers the attribute earliest in the list, whatever their order in the document", function () {
        const signedXml = sign('<root><item id="c" ID="b" Id="a">text</item></root>');

        expect(referenceUris(signedXml)).to.deep.equal(["#a"]);
      });

      it("adds increasing IDs to elements that have none", function () {
        const signedXml = sign(
          '<root><x xmlns="ns"></x><y attr="value"></y><z><w></w></z></root>',
          {},
          ["x", "y", "w"].map((name) => ({ xpath: `//*[local-name(.)='${name}']` })),
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#_0", "#_1", "#_2"]);
        for (const [index, name] of ["x", "y", "w"].entries()) {
          const signed = element(signedXml, `//*[local-name(.)='${name}']`);
          expect(signed.getAttributeNS(null, "Id")).to.equal(`_${index}`);
        }
      });

      it("skips a generated value that a listed attribute already holds", function () {
        const signedXml = sign(
          `<root xmlns:wsu="${wsuNamespace}"><other wsu:Id="_0"/><item>text</item></root>`,
          { idMode: "wssecurity" },
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#_1"]);
      });

      it("uses a generated value that only an unlisted attribute holds", function () {
        const signedXml = sign(
          '<root xmlns:foo="urn:foo"><other foo:Id="_0" name="_0"/><item>text</item></root>',
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#_0"]);
      });

      it("skips a generated value that an Id with an undeclared prefix holds", function () {
        const signedXml = sign('<root><other undeclared:Id="_0"/><item>text</item></root>');

        expect(referenceUris(signedXml)).to.deep.equal(["#_1"]);
      });

      it("ignores an unlisted look-alike and adds the first listed attribute", function () {
        const signedXml = sign(
          '<root xmlns:foo="urn:foo"><item foo:Id="a" customId="b">text</item></root>',
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#_0"]);
        expect(attributeNames(signedXml)).to.deep.equal(["foo:Id", "customId", "Id"]);
      });

      it("gives each element a reference selects its own Reference", function () {
        const signedXml = sign("<root><item>1</item><item>2</item></root>");

        expect(referenceUris(signedXml)).to.deep.equal(["#_0", "#_1"]);
      });

      it("reuses the ID that an earlier reference to the same element added", function () {
        const signedXml = sign("<root><item>text</item></root>", {}, [
          { xpath: item },
          { xpath: item },
        ]);

        expect(referenceUris(signedXml)).to.deep.equal(["#_0", "#_0"]);
        expect(attributeNames(signedXml)).to.deep.equal(["Id"]);
      });
    });

    describe("with an entry in any namespace", function () {
      const idOptions = { idAttributes: [inAnyNamespace("Id")] };

      it("uses a namespaced attribute with that local name", function () {
        const signedXml = sign(
          '<root xmlns:foo="urn:foo"><item foo:Id="a">text</item></root>',
          idOptions,
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#a"]);
        expect(attributeNames(signedXml)).to.deep.equal(["foo:Id"]);
      });

      it("uses the first of several attributes it matches on one element", function () {
        const signedXml = sign(
          '<root xmlns:foo="urn:foo"><item foo:Id="a" Id="b">text</item></root>',
          idOptions,
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#a"]);
      });

      it("does not take a namespace declaration for an ID", function () {
        const signedXml = sign('<root><item xmlns:Id="urn:x">text</item></root>', idOptions);

        expect(referenceUris(signedXml)).to.deep.equal(["#_0"]);
        expect(attributeNames(signedXml)).to.deep.equal(["xmlns:Id", "Id"]);
      });

      it("adds the attribute unprefixed", function () {
        const signedXml = sign("<root><item>text</item></root>", idOptions);

        expect(attributeNames(signedXml)).to.deep.equal(["Id"]);
        expect(element(signedXml, item).getAttributeNS(null, "Id")).to.equal("_0");
      });
    });

    describe("writing a namespaced attribute", function () {
      const withPrefix = { idAttributes: [inNamespace("Id", wsuNamespace, "wsu")] };
      const withoutPrefix = { idAttributes: [inNamespace("Id", wsuNamespace)] };

      it("writes xml:id without a declaration", function () {
        const idOptions = { idAttributes: [inNamespace("id", xmlNamespace)] };

        const signedXml = sign("<root><item>text</item></root>", idOptions);

        expect(attributeNames(signedXml)).to.deep.equal(["xml:id"]);
        expect(signedXml).to.not.include("xmlns:xml");
      });

      it("reuses the configured prefix where an ancestor binds it to the namespace", function () {
        const signedXml = sign(
          `<root xmlns:wsu="${wsuNamespace}"><item>text</item></root>`,
          withPrefix,
        );

        expect(attributeNames(signedXml)).to.deep.equal(["wsu:Id"]);
        expect(element(signedXml, item).getAttributeNS(wsuNamespace, "Id")).to.equal("_0");
      });

      it("declares the configured prefix on the element where only a sibling binds it", function () {
        const signedXml = sign(
          `<root><sibling xmlns:wsu="${wsuNamespace}"/><item>text</item></root>`,
          withPrefix,
        );

        expect(attributeNames(signedXml)).to.deep.equal(["xmlns:wsu", "wsu:Id"]);
        expect(element(signedXml, item).getAttribute("xmlns:wsu")).to.equal(wsuNamespace);
      });

      it("refuses a configured prefix that is bound to another namespace", function () {
        expect(() =>
          sign('<root xmlns:wsu="urn:other"><item>text</item></root>', withPrefix),
        ).to.throw(/the prefix wsu is bound to urn:other/);
      });

      it("finds a prefix in scope when none is configured", function () {
        const signedXml = sign(
          `<root xmlns:sec="${wsuNamespace}"><parent><item>text</item></parent></root>`,
          withoutPrefix,
        );

        expect(attributeNames(signedXml)).to.deep.equal(["sec:Id"]);
      });

      it("takes the first of two prefixes that one element binds to the namespace", function () {
        const signedXml = sign(
          `<root xmlns:b="${wsuNamespace}" xmlns:a="${wsuNamespace}"><item>text</item></root>`,
          withoutPrefix,
        );

        expect(attributeNames(signedXml)).to.deep.equal(["b:Id"]);
      });

      it("passes over a prefix that the element rebinds to another namespace", function () {
        const signedXml = sign(
          `<root xmlns:a="${wsuNamespace}" xmlns:b="${wsuNamespace}"><item xmlns:a="urn:other">text</item></root>`,
          withoutPrefix,
        );

        expect(attributeNames(signedXml)).to.deep.equal(["xmlns:a", "b:Id"]);
      });

      for (const [binding, xml] of [
        ["only as the default namespace", `<root xmlns="${wsuNamespace}"><item>text</item></root>`],
        ["nowhere", "<root><item>text</item></root>"],
      ]) {
        it(`refuses to invent a prefix where the namespace is bound ${binding}`, function () {
          expect(() => sign(xml, withoutPrefix)).to.throw(/no prefix is bound to/);
        });
      }
    });

    describe("refusals", function () {
      it("refuses to add an ID attribute when the list is empty", function () {
        expect(() => sign("<root><item>text</item></root>", { idAttributes: [] })).to.throw(
          /`idAttributes` is empty/,
        );
      });

      for (const other of ['<other Id="a"/>', '<other ID="a"/>']) {
        it(`refuses an ID that ${other} shares`, function () {
          expect(() => sign(`<root><item Id="a">text</item>${other}</root>`)).to.throw(
            /more than one element has that ID/,
          );
        });
      }

      it("signs when only another ID of the element is shared", function () {
        const signedXml = sign('<root><item Id="a" ID="b">text</item><other ID="b"/></root>');

        expect(referenceUris(signedXml)).to.deep.equal(["#a"]);
      });

      it("counts an ID inside the signature", function () {
        const signer = createSigner({
          objects: [{ content: "<data/>", attributes: { Id: "a" } }],
        });

        expect(() =>
          sign('<root><item Id="a">text</item></root>', {}, [{ xpath: item }], { signer }),
        ).to.throw(/more than one element has that ID/);
      });

      for (const [position, references] of [
        ["the same", [{ xpath: item, id: "a" }]],
        ["an earlier", [{ xpath: item }, { xpath: "//*[local-name(.)='other']", id: "a" }]],
        ["a later", [{ xpath: "//*[local-name(.)='other']", id: "a" }, { xpath: item }]],
      ] as Array<[string, ReferenceInput[]]>) {
        it(`refuses a Reference whose Id repeats the ID that ${position} reference uses`, function () {
          const xml = '<root><item Id="a">1</item><other Id="b">2</other></root>';

          expect(() => sign(xml, {}, references)).to.throw(/more than one element has that ID/);
        });
      }

      it("accepts a Reference whose Id repeats an ID that no reference uses", function () {
        const xml = '<root><item Id="a">1</item><other Id="b">2</other></root>';

        const signedXml = sign(xml, {}, [{ xpath: item, id: "b" }]);

        expect(referenceUris(signedXml)).to.deep.equal(["#a"]);
      });

      for (const id of schemeFragments) {
        const xml = `<root><item Id="${id}">text</item></root>`;

        it(`refuses the existing ID ${JSON.stringify(id)}, which reads as an XPointer scheme`, function () {
          expect(() => sign(xml)).to.throw(/XPointer/);
        });

        it(`refuses the explicit uri ${JSON.stringify(`#${id}`)}`, function () {
          expect(() => sign(xml, {}, [{ xpath: item, uri: `#${id}` }])).to.throw(/XPointer/);
        });
      }

      for (const id of ["caf%C3%A9", "a%20b", "a b"]) {
        const xml = `<root><item Id="${id}">text</item></root>`;

        it(`refuses the existing ID ${JSON.stringify(id)}, which another verifier may read otherwise`, function () {
          expect(() => sign(xml)).to.throw(
            /may percent-decode the fragment or collapse its whitespace/,
          );
        });

        it(`refuses the explicit uri ${JSON.stringify(`#${id}`)}`, function () {
          expect(() => sign(xml, {}, [{ xpath: item, uri: `#${id}` }])).to.throw(
            /may percent-decode the fragment or collapse its whitespace/,
          );
        });
      }

      it("refuses an empty ID attribute, even when a later listed one has a value", function () {
        expect(() => sign('<root><item Id="" ID="a">text</item></root>')).to.throw(
          /Id attribute is empty/,
        );
      });
    });

    describe("addReference() options", function () {
      it("writes an empty URI for the document element and consults no ID attribute", function () {
        const signedXml = sign('<root id="a"><item>text</item></root>', {}, [wholeDocument]);

        expect(referenceUris(signedXml)).to.deep.equal([""]);
        expect(attributeNames(signedXml, "/*")).to.deep.equal(["id"]);
      });

      it("refuses isEmptyUri for an element other than the document element", function () {
        expect(() =>
          sign("<root><item>text</item></root>", {}, [{ xpath: item, isEmptyUri: true }]),
        ).to.throw(/`xpath` must select the document element/);
      });

      it("refuses isEmptyUri together with a uri", function () {
        expect(() =>
          sign('<root Id="a"><item>text</item></root>', {}, [{ ...wholeDocument, uri: "#a" }]),
        ).to.throw(/`isEmptyUri: true` cannot be combined with a `uri`/);
      });

      it("writes an explicit uri as given when it resolves to the selected element", function () {
        const signedXml = sign('<root><item Id="a" ID="b">text</item></root>', {}, [
          { xpath: item, uri: "#b" },
        ]);

        expect(referenceUris(signedXml)).to.deep.equal(["#b"]);
        expect(attributeNames(signedXml)).to.deep.equal(["Id", "ID"]);
      });

      for (const [problem, xml, error] of [
        ["no element has", "<root><item>text</item></root>", /no element has that ID/],
        [
          "another element has",
          '<root><item>text</item><other Id="a"/></root>',
          /belongs to another element/,
        ],
        [
          "two elements have",
          '<root><item Id="a">text</item><other Id="a"/></root>',
          /more than one element has that ID/,
        ],
      ] as const) {
        it(`refuses an explicit uri whose ID ${problem}`, function () {
          expect(() => sign(xml, {}, [{ xpath: item, uri: "#a" }])).to.throw(error);
        });
      }

      for (const [target, selector, options] of [
        ["an element", item, {}],
        ["an Object", "//*[local-name(.)='Object']", { objects: [{ content: "<data/>" }] }],
      ] as Array<[string, string, SignedXmlOptions]>) {
        for (const [order, references] of [
          ["before", [{ xpath: selector, uri: "#_0" }, { xpath: selector }]],
          ["after", [{ xpath: selector }, { xpath: selector, uri: "#_0" }]],
        ] as Array<[string, ReferenceInput[]]>) {
          it(`refuses an explicit uri ${order} another reference to ${target} generates that ID`, function () {
            const signer = createSigner(options);

            expect(() =>
              sign("<root><item>text</item></root>", {}, references, { signer }),
            ).to.throw(/no element has that ID/);
          });
        }
      }

      it("refuses an explicit uri on a reference that selects several elements", function () {
        const xml = '<root><item Id="a">1</item><item Id="b">2</item></root>';

        expect(() => sign(xml, {}, [{ xpath: item, uri: "#a" }])).to.throw(
          /must select exactly one element/,
        );
      });

      for (const uri of ["a", "#", "http://example.com/doc.xml#a"]) {
        it(`refuses the uri ${uri}`, function () {
          const xml = '<root><item Id="a">text</item></root>';

          expect(() => sign(xml, {}, [{ xpath: item, uri }])).to.throw(
            /`uri` must be empty or "#" followed by an ID/,
          );
        });
      }
    });

    describe("with the WS-Security preset", function () {
      const idOptions = { idAttributes: WS_SECURITY_ID_ATTRIBUTES };

      it("adds increasing wsu:Id attributes to elements that have none", function () {
        const signedXml = sign(
          `<root><ds:Signature xmlns:ds="${dsNamespace}"><ds:placeholder/></ds:Signature><item>text</item></root>`,
          idOptions,
          [{ xpath: "//*[local-name(.)='Signature']" }, { xpath: item }],
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#_0", "#_1"]);
        expect(
          element(signedXml, "/*/*[local-name(.)='Signature'][1]").getAttributeNS(
            wsuNamespace,
            "Id",
          ),
        ).to.equal("_0");
        expect(element(signedXml, item).getAttributeNS(wsuNamespace, "Id")).to.equal("_1");
      });

      it("uses a wsu:Id an element already has and adds nothing", function () {
        const signedXml = sign(
          `<root xmlns:wsu="${wsuNamespace}"><item wsu:Id="_1">text</item></root>`,
          idOptions,
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#_1"]);
        expect(attributeNames(signedXml)).to.deep.equal(["wsu:Id"]);
      });

      it("references every element that an XPath with a wsu prefix selects", function () {
        const signedXml = sign(
          `<root xmlns:wsu="${wsuNamespace}"><name wsu:Id="_1">xml-crypto</name><repository wsu:Id="_2">github</repository></root>`,
          idOptions,
          [{ xpath: "//*[@wsu:Id]" }],
          { computeOptions: { existingPrefixes: { wsu: wsuNamespace } } },
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#_1", "#_2"]);
      });

      it("uses the bare Id of an XML Encryption element without adding a wsu:Id", function () {
        const signedXml = sign(
          '<root xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"><xenc:EncryptedData Id="enc">data</xenc:EncryptedData></root>',
          idOptions,
          [{ xpath: "//*[local-name(.)='EncryptedData']" }],
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#enc"]);
        expect(attributeNames(signedXml, "//*[local-name(.)='EncryptedData']")).to.deep.equal([
          "Id",
        ]);
      });

      it("prefers the wsu:Id of an element that also has a bare Id", function () {
        const signedXml = sign(
          `<root xmlns:wsu="${wsuNamespace}"><item Id="bare" wsu:Id="qualified">text</item></root>`,
          idOptions,
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#qualified"]);
      });

      it("recognizes an entry listed after it without ever adding it", function () {
        const extended = { idAttributes: [...WS_SECURITY_ID_ATTRIBUTES, unqualified("ID")] };

        const signedXml = sign(
          '<root><item ID="assertion">1</item><item>2</item></root>',
          extended,
        );

        expect(referenceUris(signedXml)).to.deep.equal(["#assertion", "#_0"]);
        expect(attributeNames(signedXml, `${item}[1]`)).to.deep.equal(["ID"]);
        expect(attributeNames(signedXml, `${item}[2]`)).to.deep.equal(["xmlns:wsu", "wsu:Id"]);
      });
    });
  });

  describe("verification", function () {
    const xml = '<root><item Id="x">text</item></root>';

    it("resolves a reference to the one element that has the ID", function () {
      const result = verify(signByHand(xml, "#x"));

      expect(result.valid).to.be.true;
      expect(result.signedReferences).to.deep.equal(['<item Id="x">text</item>']);
    });

    it("resolves once an element that has the value in two listed attributes", function () {
      const signedXml = signByHand('<root><item Id="x" ID="x">text</item></root>', "#x");

      expect(verify(signedXml).valid).to.be.true;
    });

    for (const id of ["x", "y"]) {
      it(`resolves ${id}, one of two IDs of the same element`, function () {
        const signedXml = signByHand('<root><item Id="x" ID="y">text</item></root>', `#${id}`);

        expect(verify(signedXml).valid).to.be.true;
      });
    }

    it("fails when no element has the ID", function () {
      const result = verify(signByHand(xml, "#missing"));

      expect(result.valid).to.be.false;
      expect(result.signedReferences).to.be.empty;
    });

    for (const other of ['<other Id="x"/>', '<other ID="x"/>']) {
      it(`throws when ${other} shares the ID`, function () {
        const signedXml = signByHand(`<root><item Id="x">text</item>${other}</root>`, "#x");

        expect(() => verify(signedXml)).to.throw(/in order to prevent signature wrapping attack/);
      });
    }

    it("throws when an element added after signing repeats the ID in another listed attribute", function () {
      const idOptions = { idAttributes: [unqualified("AssertionID"), unqualified("Id")] };
      const signedXml = sign(
        '<root><item AssertionID="b1">Harry Potter</item></root>',
        idOptions,
      ).replace("</root>", '<item Id="b1">Forged</item></root>');

      expect(() => verify(signedXml, idOptions)).to.throw(
        /in order to prevent signature wrapping attack/,
      );
    });

    it("ignores duplicate values that no reference uses", function () {
      const signedXml = signByHand(
        '<root><item Id="x">text</item><a id="dup"/><b id="dup"/></root>',
        "#x",
      );

      expect(verify(signedXml).valid).to.be.true;
    });

    for (const attribute of [
      'xmlns:foo="urn:foo" foo:Id="x"',
      `xmlns:wsu="${wsuNamespace}" wsu:Id="x"`,
      'xml:id="x"',
      'customId="x"',
    ]) {
      it(`fails under the default list when only ${attribute.split(" ").pop()} has the value`, function () {
        const signedXml = signByHand(`<root><item ${attribute}>text</item></root>`, "#x");

        expect(verify(signedXml).valid).to.be.false;
      });
    }

    it("ignores a look-alike in another namespace that shares the value", function () {
      const signedXml = signByHand(
        '<root xmlns:evil="urn:evil"><item ID="x">text</item><other evil:ID="x"/></root>',
        "#x",
      );

      expect(verify(signedXml).valid).to.be.true;
    });

    for (const attribute of ['undeclared:Id="x"', 'xmlns:empty="" empty:Id="x"']) {
      it(`throws when ${attribute}, whose prefix has no namespace, repeats the referenced Id`, function () {
        const signedXml = signByHand(
          `<root><item Id="x">text</item><other ${attribute}/></root>`,
          "#x",
        );

        expect(() => verify(signedXml)).to.throw(/in order to prevent signature wrapping attack/);
      });
    }

    it("fails every element reference when the list is empty", function () {
      expect(verify(signByHand(xml, "#x"), { idAttributes: [] }).valid).to.be.false;
    });

    it("verifies a whole-document reference when the list is empty", function () {
      const signedXml = signWholeDocumentByHand(xml, "");

      expect(verify(signedXml, { idAttributes: [] }).valid).to.be.true;
    });

    const signObject = () =>
      sign("<root></root>", {}, [{ xpath: "//*[local-name(.)='Object']" }], {
        signer: createSigner({
          objects: [{ content: "<data>text</data>", attributes: { Id: "object" } }],
        }),
      });

    it("resolves a reference to an Object inside the signature", function () {
      expect(referenceUris(signObject())).to.deep.equal(["#object"]);
    });

    it("throws when an element outside the signature repeats the ID of an Object inside it", function () {
      const signedXml = signObject().replace("<root>", '<root><other Id="object"/>');

      expect(() => verify(signedXml)).to.throw(/in order to prevent signature wrapping attack/);
    });

    it("resolves with the verifier's list alone", function () {
      const signedXml = sign('<root><item Id="a" customId="a">text</item></root>');

      expect(verify(signedXml, { idAttributes: [unqualified("customId")] }).valid).to.be.true;
      expect(verify(signedXml, { idAttributes: [unqualified("otherId")] }).valid).to.be.false;
    });

    describe("with an entry in any namespace", function () {
      const idOptions = { idAttributes: [inAnyNamespace("ID")] };

      it("resolves through a namespaced attribute with that local name", function () {
        const signedXml = signByHand(
          '<root xmlns:foo="urn:foo"><item foo:ID="x">text</item></root>',
          "#x",
        );

        expect(verify(signedXml, idOptions).valid).to.be.true;
      });

      it("throws when a look-alike in another namespace shares the value", function () {
        const signedXml = signByHand(
          '<root xmlns:evil="urn:evil"><item ID="x">text</item><other evil:ID="x"/></root>',
          "#x",
        );

        expect(() => verify(signedXml, idOptions)).to.throw(
          /in order to prevent signature wrapping attack/,
        );
      });

      it("does not take a namespace declaration for an ID", function () {
        const signedXml = signByHand(
          '<root><item ID="x">text</item><other xmlns:ID="x"/></root>',
          "#x",
        );

        expect(verify(signedXml, idOptions).valid).to.be.true;
      });
    });

    describe("with the WS-Security preset", function () {
      const idOptions = { idMode: "wssecurity" } as const;

      it("resolves the attribute under another prefix than the configured one", function () {
        const signedXml = signByHand(
          `<root xmlns:sec="${wsuNamespace}"><item sec:Id="x">text</item></root>`,
          "#x",
        );

        expect(verify(signedXml, idOptions).valid).to.be.true;
      });

      it("resolves a bare Id on a Signature element", function () {
        const signedXml = signByHand(
          `<root><ds:Signature xmlns:ds="${dsNamespace}" Id="x"><ds:placeholder/></ds:Signature></root>`,
          "#x",
          { target: "//*[local-name(.)='Signature']" },
        );

        expect(verify(signedXml, idOptions).valid).to.be.true;
      });

      it("does not resolve a SAML ID", function () {
        const signedXml = signByHand('<root><item ID="x">text</item></root>', "#x");

        expect(verify(signedXml, idOptions).valid).to.be.false;
      });
    });

    describe("with xml:id listed", function () {
      const idOptions = { idAttributes: [inNamespace("id", xmlNamespace)] };

      it("resolves a plain value", function () {
        const signedXml = signByHand('<root><item xml:id="x">text</item></root>', "#x");

        expect(verify(signedXml, idOptions).valid).to.be.true;
      });

      it("does not normalize the value", function () {
        const signedXml = signByHand('<root><item xml:id=" x ">text</item></root>', "#x");

        expect(verify(signedXml, idOptions).valid).to.be.false;
      });
    });

    describe("comparing the fragment with the ID", function () {
      for (const id of ["it's", "&quot;hi&quot;", "a&lt;b", "caf\u00E9"]) {
        it(`matches the ID ${id} literally`, function () {
          expect(verifiesFragmentForId(id)).to.be.true;
        });
      }

      for (const [description, id, fragment] of [
        ["ignore case", "x", "X"],
        ["trim the ID", " x ", "x"],
        ["trim the fragment", "x", " x"],
      ]) {
        it(`does not ${description}`, function () {
          expect(verifiesFragmentForId(id, fragment)).to.be.false;
        });
      }
    });

    // Another verifier may reverse the percent-encoding of the fragment or collapse its whitespace
    // first, and then reads another ID: https://www.w3.org/TR/xptr-framework/#escapingModel
    describe("a fragment with % or whitespace", function () {
      for (const [id, fragment] of [
        ...["a%20b", "100%", "a b", " x ", "a&#9;b", "a&#13;b", "a&#10;b"].map((id) => [id, id]),
        ["caf\u00E9", "caf%C3%A9"],
        ["x", "%78"],
        ["a b", "a%20b"],
      ]) {
        it(`does not resolve #${fragment} to the ID ${id}`, function () {
          expect(verifiesFragmentForId(id, fragment)).to.be.false;
        });
      }
    });

    describe("reference forms other than an ID", function () {
      it("verifies an empty URI as the whole document", function () {
        expect(verify(signWholeDocumentByHand(xml, "")).valid).to.be.true;
      });

      const notTheWholeDocument: Array<[string, string | null]> = [
        ["a URI that is only #", "#"],
        ["a Reference without a URI attribute", null],
        ["the scheme fragment #xpointer(/)", "#xpointer(/)"],
        ["the scheme fragment #element(/1)", "#element(/1)"],
      ];
      for (const [description, uri] of notTheWholeDocument) {
        it(`does not take ${description} for the whole document`, function () {
          expect(verify(signWholeDocumentByHand(xml, uri)).valid).to.be.false;
        });
      }

      it("does not match # with an empty ID attribute", function () {
        const signedXml = signByHand('<root><item Id="">text</item></root>', "#");

        expect(verify(signedXml).valid).to.be.false;
      });

      for (const uri of ["x", "http://example.com/doc.xml#x", "doc.xml"]) {
        it(`fails the URI ${uri}, which is not a same-document reference`, function () {
          expect(verify(signByHand(xml, uri)).valid).to.be.false;
        });
      }

      for (const id of schemeFragments) {
        it(`fails the scheme fragment ${JSON.stringify(`#${id}`)}, even when an ID reads exactly that`, function () {
          expect(verifiesFragmentForId(id)).to.be.false;
        });
      }
    });
  });
});
