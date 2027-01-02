import { createHash, createVerify } from "crypto";
import { readFileSync } from "fs";
import { DOMParser } from "@xmldom/xmldom";
import { expect } from "chai";
import { type Reference, SignedXml } from "../src/index";

const exclusiveC14n = "http://www.w3.org/2001/10/xml-exc-c14n#";
const envelopedSignature = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const rsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const sha256 = "http://www.w3.org/2001/04/xmlenc#sha256";
const countedTransform = "urn:test:counted-transform";
const privateKey = readFileSync("./test/static/client.pem");
const publicCert = readFileSync("./test/static/client_public.pem");

function sign(xml: string, xpaths: string[], transforms = [exclusiveC14n]): string {
  const sig = new SignedXml({
    privateKey,
    canonicalizationAlgorithm: exclusiveC14n,
    signatureAlgorithm: rsaSha256,
  });
  for (const xpath of xpaths) {
    sig.addReference({
      xpath,
      transforms,
      digestAlgorithm: sha256,
    });
  }
  sig.computeSignature(xml);
  return sig.getSignedXml();
}

// A verifier whose digest and transform algorithms record that they were asked to work.
function createVerifier(xml: string) {
  const work = { digests: 0, transforms: 0 };
  const sig = new SignedXml({ publicCert });
  sig.HashAlgorithms[sha256] = class {
    getAlgorithmName() {
      return sha256;
    }
    getHash(content: string) {
      work.digests += 1;
      return createHash("sha256").update(content, "utf8").digest("base64");
    }
  };
  sig.CanonicalizationAlgorithms[countedTransform] = class {
    getAlgorithmName() {
      return countedTransform;
    }
    process(node: Node) {
      work.transforms += 1;
      return node;
    }
  };
  sig.loadSignature(sig.findSignatures(new DOMParser().parseFromString(xml))[0]);
  return { sig, work };
}

// A signature algorithm that verifies correctly, but never before the caller continues.
function answerLater(sig: SignedXml) {
  const isValid = (content: string, value: string) =>
    createVerify("RSA-SHA256").update(content).verify(publicCert, value, "base64");
  sig.SignatureAlgorithms[rsaSha256] = class {
    getAlgorithmName() {
      return rsaSha256;
    }
    getSignature(): string {
      throw new Error("not used to verify");
    }
    verifySignature(
      content: string,
      key: unknown,
      value: string,
      callback?: (error: Error | null, valid?: boolean) => void,
    ): boolean {
      setImmediate(() => callback?.(null, isValid(content, value)));
      return undefined as unknown as boolean;
    }
    async verifySignatureAsync(content: string, key: unknown, value: string) {
      await new Promise((resolve) => setImmediate(resolve));
      return isValid(content, value);
    }
  };
}

const repeatReference = (xml: string, times: number) =>
  xml.replace(/<Reference [\s\S]*?<\/Reference>/, (reference) => reference.repeat(times));

const forgeSignatureValue = (xml: string) =>
  xml.replace(/<SignatureValue>[^<]*/, "<SignatureValue>AAAA");

// https://www.w3.org/TR/xmldsig-bestpractices/#denial-of-service
describe("Verification order", function () {
  let signed: string;

  beforeEach(function () {
    signed = sign('<root><x Id="a">one</x><x Id="b">two</x></root>', [
      "//*[@Id='a']",
      "//*[@Id='b']",
    ]);
  });

  describe("when the signature value is wrong", function () {
    it("digests no reference that was added to the signature", function () {
      const xml = repeatReference(signed, 20);
      const { sig, work } = createVerifier(xml);

      expect(() => sig.checkSignature(xml)).to.throw(/^invalid signature/);
      expect(work.digests).to.equal(0);
    });

    it("runs no transform that was added to a reference", function () {
      const xml = signed.replace(
        "<Transforms>",
        `<Transforms>${`<Transform Algorithm="${countedTransform}"/>`.repeat(20)}`,
      );
      const { sig, work } = createVerifier(xml);

      expect(() => sig.checkSignature(xml)).to.throw(/^invalid signature/);
      expect(work.transforms).to.equal(0);
    });

    it("reports the signature value when a reference is wrong too", function () {
      const xml = forgeSignatureValue(signed).replace("one", "changed");
      const { sig } = createVerifier(xml);

      expect(() => sig.checkSignature(xml)).to.throw(/^invalid signature/);
      expect(sig.getSignedReferences()).to.deep.equal([]);
    });

    it("reports the signature value when a digest algorithm is unknown too", function () {
      const xml = forgeSignatureValue(signed).replace(sha256, "urn:test:unknown-digest");
      const { sig } = createVerifier(xml);

      expect(() => sig.checkSignature(xml)).to.throw(/^invalid signature/);
    });

    it("digests no reference for a promise", async function () {
      const xml = repeatReference(signed, 20);
      const { sig, work } = createVerifier(xml);

      const error = await sig.checkSignatureAsync(xml).then(
        () => null,
        (reason: Error) => reason,
      );

      expect(error?.message).to.match(/^invalid signature/);
      expect(work.digests).to.equal(0);
    });

    it("digests no reference while an asynchronous algorithm has not answered", async function () {
      const { sig, work } = createVerifier(signed);
      const digestsBeforeAnswer: number[] = [];
      sig.SignatureAlgorithms[rsaSha256] = class {
        getAlgorithmName() {
          return rsaSha256;
        }
        getSignature(): string {
          throw new Error("not used to verify");
        }
        verifySignature(): boolean {
          throw new Error("not used by checkSignatureAsync");
        }
        async verifySignatureAsync() {
          digestsBeforeAnswer.push(work.digests);
          return false;
        }
      };

      const error = await sig.checkSignatureAsync(signed).then(
        () => null,
        (reason: Error) => reason,
      );

      expect(error?.message).to.match(/^invalid signature/);
      expect(digestsBeforeAnswer).to.deep.equal([0]);
    });

    it("digests no reference for a callback", function (done) {
      const xml = repeatReference(signed, 20);
      const { sig, work } = createVerifier(xml);

      /* eslint-disable-next-line deprecation/deprecation */
      sig.checkSignature(xml, (error) => {
        try {
          expect(error?.message).to.match(/^invalid signature/);
          expect(work.digests).to.equal(0);
          done();
        } catch (failure) {
          done(failure);
        }
      });
    });
  });

  it("gives the callback one error when the loaded signature has lost its references", function () {
    const sig = new SignedXml({ publicCert });
    const signature = sig.findSignatures(new DOMParser().parseFromString(signed))[0] as Element;
    sig.loadSignature(signature);
    for (const reference of Array.from(signature.getElementsByTagName("Reference"))) {
      reference.parentNode?.removeChild(reference);
    }

    const answers: unknown[][] = [];
    /* eslint-disable-next-line deprecation/deprecation */
    sig.checkSignature(signed, (error, isValid) => answers.push([error?.message, isValid]));

    expect(answers).to.deep.equal([["could not find any Reference elements", false]]);
    expect(sig.getSignedReferences()).to.deep.equal([]);
  });

  describe("when the signature value is right", function () {
    it("accepts the document and returns every signed reference", function () {
      const { sig, work } = createVerifier(signed);

      expect(sig.checkSignature(signed)).to.equal(true);
      expect(sig.getSignedReferences()).to.deep.equal(['<x Id="a">one</x>', '<x Id="b">two</x>']);
      expect(work.digests).to.equal(2);
    });

    it("returns false and no reference when one reference is wrong", function () {
      const xml = signed.replace("two", "changed");
      const { sig } = createVerifier(xml);

      expect(sig.checkSignature(xml)).to.equal(false);
      expect(sig.getSignedReferences()).to.deep.equal([]);
    });

    it("gives the callback the result and every signed reference", function (done) {
      const { sig } = createVerifier(signed);
      answerLater(sig);

      /* eslint-disable-next-line deprecation/deprecation */
      sig.checkSignature(signed, (error, isValid) => {
        try {
          expect(error).to.equal(null);
          expect(isValid).to.equal(true);
          expect(sig.getSignedReferences()).to.deep.equal([
            '<x Id="a">one</x>',
            '<x Id="b">two</x>',
          ]);
          done();
        } catch (failure) {
          done(failure);
        }
      });
    });

    it("gives the callback an error when one reference is wrong", function (done) {
      const xml = signed.replace("two", "changed");
      const { sig } = createVerifier(xml);

      /* eslint-disable-next-line deprecation/deprecation */
      sig.checkSignature(xml, (error, isValid) => {
        try {
          expect(error?.message).to.equal("Could not validate all references");
          expect(isValid).to.equal(false);
          expect(sig.getSignedReferences()).to.deep.equal([]);
          done();
        } catch (failure) {
          done(failure);
        }
      });
    });

    it("gives the callback an error when a reference cannot be processed", function (done) {
      const { sig } = createVerifier(signed);
      sig.HashAlgorithms = {};
      answerLater(sig);

      /* eslint-disable-next-line deprecation/deprecation */
      sig.checkSignature(signed, (error, isValid) => {
        try {
          expect(error?.message).to.match(/^hash algorithm '.*' is not supported$/);
          expect(isValid).to.equal(false);
          expect(sig.getSignedReferences()).to.deep.equal([]);
          done();
        } catch (failure) {
          done(failure);
        }
      });
    });

    it("gives the callback an error when an algorithm throws something that is not an error", function (done) {
      const { sig } = createVerifier(signed);
      sig.HashAlgorithms[sha256] = class {
        getAlgorithmName() {
          return sha256;
        }
        getHash(): string {
          throw Object.create(null);
        }
      };

      /* eslint-disable-next-line deprecation/deprecation */
      sig.checkSignature(signed, (error, isValid) => {
        try {
          expect(error).to.be.an("error");
          expect(isValid).to.equal(false);
          done();
        } catch (failure) {
          done(failure);
        }
      });
    });

    it("returns false when a signed element is missing", function () {
      const xml = signed.replace('<x Id="b">two</x>', "");
      const { sig } = createVerifier(xml);

      expect(sig.checkSignature(xml)).to.equal(false);
      expect(sig.getSignedReferences()).to.deep.equal([]);
    });

    const changes: Record<string, (references: Reference[]) => unknown> = {
      removed: (references) => references.pop(),
      "pointed at another element": (references) =>
        Object.assign(references[1], { uri: "#a", digestValue: references[0].digestValue }),
    };
    for (const [change, apply] of Object.entries(changes)) {
      it(`still checks a reference that is ${change} before the answer`, async function () {
        const xml = signed.replace("two", "changed");
        const { sig } = createVerifier(xml);
        answerLater(sig);

        const result = sig.checkSignatureAsync(xml);
        /* eslint-disable-next-line deprecation/deprecation */
        apply(sig.getReferences());

        expect(await result).to.equal(false);
        expect(sig.getSignedReferences()).to.deep.equal([]);
      });
    }

    it("still checks a reference that is removed while the key is looked up", function () {
      const xml = signed.replace("two", "changed");
      const { sig } = createVerifier(xml);
      sig.getCertFromKeyInfo = () => {
        /* eslint-disable-next-line deprecation/deprecation */
        sig.getReferences().pop();
        return null;
      };

      expect(sig.checkSignature(xml)).to.equal(false);
      expect(sig.getSignedReferences()).to.deep.equal([]);
    });

    it("removes its own signature when another one is loaded before the answer", async function () {
      const xml = sign('<root Id="a">one</root>', ["/*"], [envelopedSignature, exclusiveC14n]);
      const { sig } = createVerifier(xml);
      answerLater(sig);

      const result = sig.checkSignatureAsync(xml);
      sig.loadSignature(sig.findSignatures(new DOMParser().parseFromString(signed))[0]);

      expect(await result).to.equal(true);
      expect(sig.getSignedReferences()).to.deep.equal(['<root Id="a">one</root>']);
    });

    it("resolves with false when one reference is wrong", async function () {
      const xml = signed.replace("two", "changed");
      const { sig } = createVerifier(xml);

      expect(await sig.checkSignatureAsync(xml)).to.equal(false);
      expect(sig.getSignedReferences()).to.deep.equal([]);
    });
  });
});
