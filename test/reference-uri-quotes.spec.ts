/* eslint-disable deprecation/deprecation -- validateElementAgainstReferences() works until 7.0 */
import { readFileSync } from "fs";
import { DOMParser } from "@xmldom/xmldom";
import { expect } from "chai";
import { SignedXml } from "../src/index";

const quoteError = "Cannot validate a uri with quotes inside it";
const signedElement = "//*[local-name(.)='x']";

// Signed with the trusted key, so that only the quote is wrong.
function sign(xml: string): string {
  const signer = new SignedXml({
    privateKey: readFileSync("./test/static/client.pem"),
    canonicalizationAlgorithm: "http://www.w3.org/2001/10/xml-exc-c14n#",
    signatureAlgorithm: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
  });
  signer.addReference({
    xpath: signedElement,
    transforms: ["http://www.w3.org/TR/2001/REC-xml-c14n-20010315"],
    digestAlgorithm: "http://www.w3.org/2001/04/xmlenc#sha256",
  });
  signer.computeSignature(xml);
  return signer.getSignedXml();
}

function load(xml: string) {
  const doc = new DOMParser().parseFromString(xml);
  const sig = new SignedXml({ publicCert: readFileSync("./test/static/client_public.pem") });
  sig.loadSignature(sig.findSignatures(doc)[0]);
  return { sig, doc };
}

describe("A Reference URI with a quote", function () {
  const injection = "a'] | //*[@Id='other";

  it("is refused by checkSignature()", function () {
    const xml = sign(`<root><x Id="${injection}">signed</x></root>`);
    const { sig } = load(xml);

    expect(() => sig.checkSignature(xml)).to.throw(quoteError);
    expect(sig.getSignedReferences()).to.deep.equal([]);
  });

  it("is refused by validateElementAgainstReferences()", function () {
    const { sig, doc } = load(sign(`<root><x Id="${injection}">signed</x></root>`));

    expect(() => sig.validateElementAgainstReferences(signedElement, doc)).to.throw(quoteError);
  });
});
