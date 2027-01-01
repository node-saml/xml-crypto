import type {
  CanonicalizationAlgorithmType,
  CanonicalizationOrTransformAlgorithmType,
  CanonicalizationOrTransformationAlgorithm,
  CanonicalizationOrTransformationAlgorithmProcessOptions,
  ComputeSignatureOptions,
  ErrorFirstCallback,
  GetKeyInfoContentArgs,
  HashAlgorithm,
  HashAlgorithmType,
  ObjectAttributes,
  Reference,
  AttachmentReference,
  SignatureAlgorithm,
  SignatureAlgorithmType,
  SignedXmlOptions,
} from "./types";

import * as isDomNode from "@xmldom/is-dom-node";
import * as xmldom from "@xmldom/xmldom";
import * as crypto from "crypto";
import { deprecate } from "util";
import * as xpath from "xpath";
import * as c14n from "./c14n-canonicalization";
import * as envelopedSignatures from "./enveloped-signature";
import * as execC14n from "./exclusive-canonicalization";
import * as hashAlgorithms from "./hash-algorithms";
import * as signatureAlgorithms from "./signature-algorithms";
import * as utils from "./utils";

type SigningReferenceTarget = { node: Element; digestValue?: string };
type UnsignedSignature = { doc: Document; insertSignatureValue: () => void };
type C14nOptionsWithXmlAttributes = CanonicalizationOrTransformationAlgorithmProcessOptions & {
  ancestorXmlAttributes?: utils.InheritedXmlAttribute[];
};

function findSignatureElements(node: Node): Element[] {
  const signatures = xpath.select(
    ".//*[local-name(.)='Signature' and namespace-uri(.)='http://www.w3.org/2000/09/xmldsig#']",
    node,
  );
  isDomNode.assertIsArrayOfNodes(signatures);
  return signatures.filter(isDomNode.isElementNode);
}

// SignatureValue is base64Binary, so whitespace in it carries no value:
// https://www.w3.org/TR/xmldsig-core1/#sec-SignatureValue
function findSignatureValue(signature: Node): string | undefined {
  return utils.findChildren(signature, "SignatureValue")[0]?.textContent?.replace(/[\t\n\r ]/g, "");
}

// A Transform carries only its own algorithm's parameters, and InclusiveNamespaces belongs to
// exclusive canonicalization, in this namespace for both identifiers:
// https://www.w3.org/TR/xmldsig-core1/#sec-Transforms
// https://www.w3.org/TR/xml-exc-c14n/#sec-Use
const exclusiveC14nNamespace = "http://www.w3.org/2001/10/xml-exc-c14n#";

function isExclusiveC14n(algorithm: string | undefined): boolean {
  return (
    algorithm === exclusiveC14nNamespace ||
    algorithm === "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
  );
}

function decodeSignatureValue(signature: Node): Buffer {
  return Buffer.from(findSignatureValue(signature) ?? "", "base64");
}

const warnReferenceUriWithoutFragment = deprecate(
  () => {},
  'Resolving a `Reference` whose `URI` is neither empty nor starts with "#" as a same-document ID is deprecated, and such a signature will not verify in version 7.0. A same-document `URI` is empty, or "#" followed by an ID.',
  "XML_CRYPTO_REFERENCE_URI_WITHOUT_FRAGMENT",
);

const warnTransformWithoutAlgorithm = deprecate(
  () => {},
  "Skipping a `Transform` that has no `Algorithm` attribute is deprecated, and a signature that has one will not verify in version 7.0.",
  "XML_CRYPTO_TRANSFORM_WITHOUT_ALGORITHM",
);

const warnLocationReferenceNotElement = deprecate(
  () => {},
  "A `location.reference` that selects a node other than an element is deprecated and will throw in version 7.0. Select the element to place the signature in or next to.",
  "XML_CRYPTO_LOCATION_REFERENCE_NOT_ELEMENT",
);

const warnEmptyUriNotDocumentElement = deprecate(
  () => {},
  '`isEmptyUri: true` on a reference whose `xpath` selects anything but the document element is deprecated and will throw in version 7.0. `URI=""` identifies the whole document, so the signature this produces does not verify.',
  "XML_CRYPTO_EMPTY_URI_NOT_DOCUMENT_ELEMENT",
);

function certificatesToPublish(publicCert: string): string[] {
  const certificates = utils.pemCertificates(publicCert);
  if (certificates.length > 0) {
    return certificates;
  }

  try {
    return [utils.bareCertificate(publicCert)];
  } catch {
    // Not a certificate in either form, so there is none to publish, and KeyInfo is optional.
    return [];
  }
}

const warnCallbackForm = deprecate(
  () => {},
  "The callback form of `computeSignature()` and `checkSignature()` is deprecated and will be removed in version 7.0. Call them without a callback. For a signature algorithm that works asynchronously, implement `getSignatureAsync()` and `verifySignatureAsync()` on it and call `computeSignatureAsync()` and `checkSignatureAsync()`, which return a promise.",
  "XML_CRYPTO_CALLBACK_FORM",
);

const warnOriginalXmlWithIds = deprecate(
  () => {},
  "`getOriginalXmlWithIds()` is deprecated and will be removed in a future version. Use the `location` option of `computeSignature()` to place the signature, then `getSignedXml()`. For a detached signature, put an ID attribute the signer recognizes on each referenced element (`wsu:Id` for WS-Security), sign that document, and send it alongside `getSignatureXml()`.",
  "XML_CRYPTO_GET_ORIGINAL_XML_WITH_IDS",
);

const warnDocumentTypeDeclaration = deprecate(
  () => {},
  "Signing or verifying a document that has a document type declaration (`<!DOCTYPE>`) is deprecated and will throw in version 7.0. The declaration is not processed, so an entity it declares is not expanded and a default attribute it declares is not added to what is signed or verified.",
  "XML_CRYPTO_DOCUMENT_TYPE_DECLARATION",
);

const warnValidateElementAgainstReferences = deprecate(
  () => {},
  "`validateElementAgainstReferences()` is deprecated and will be removed in a future version. After `checkSignature()` succeeds, use the XML that `getSignedReferences()` returns instead of nodes from the original document.",
  "XML_CRYPTO_VALIDATE_ELEMENT_AGAINST_REFERENCES",
);

const warnEnvelopedSignatureAfterCanonicalization = deprecate(
  () => {},
  "Applying `enveloped-signature` after a transform that returns a string, such as a canonicalization, is deprecated and will throw in a future version. List `enveloped-signature` before any canonicalization in the `Reference`.",
  "XML_CRYPTO_ENVELOPED_SIGNATURE_AFTER_CANONICALIZATION",
);

export class SignedXml {
  idMode?: "wssecurity";
  idAttributes: string[];
  /**
   * A {@link Buffer} or pem encoded {@link String} containing your private key
   */
  privateKey?: crypto.KeyLike;
  publicCert?: crypto.KeyLike;
  /**
   * One of the supported signature algorithms.
   * @see {@link SignatureAlgorithmType}
   */
  signatureAlgorithm?: SignatureAlgorithmType = undefined;
  /**
   * Rules used to convert an XML document into its canonical form.
   */
  canonicalizationAlgorithm?: CanonicalizationAlgorithmType = undefined;
  /**
   * It specifies a list of namespace prefixes that should be considered "inclusive" during the canonicalization process.
   */
  inclusiveNamespacesPrefixList: string[] = [];
  namespaceResolver: XPathNSResolver = {
    lookupNamespaceURI: function (/* prefix */) {
      throw new Error("Not implemented");
    },
  };
  implicitTransforms: ReadonlyArray<CanonicalizationOrTransformAlgorithmType> = [];
  keyInfoAttributes: { [attrName: string]: string } = {};
  getKeyInfoContent = SignedXml.getKeyInfoContent;
  getCertFromKeyInfo = SignedXml.getCertFromKeyInfo;
  objects?: Array<{ content: string; attributes?: ObjectAttributes }>;

  // Internal state
  private id = 0;
  private signedXml = "";
  private signatureXml = "";
  private signatureNode: Node | null = null;
  private signatureValue = "";
  private originalXmlWithIds = "";
  private keyInfo: Node | null = null;

  /**
   * Contains the references that were signed.
   * @see {@link Reference}
   */
  private references: Reference[] = [];
  /**
   * Contains the attachment references that were signed.
   * @see {@link Reference}
   */
  private attachmentReferences: AttachmentReference[] = [];

  private loadedPrefixLists = new WeakMap<Reference, string[][]>();

  /**
   * Contains the canonicalized XML of the references that were validly signed.
   *
   * This populates with the canonical XML of the reference only after
   * verifying the signature is cryptographically authentic.
   */
  private signedReferences: string[] = [];

  /**
   *  To add a new transformation algorithm create a new class that implements the {@link TransformationAlgorithm} interface, and register it here. More info: {@link https://github.com/node-saml/xml-crypto#customizing-algorithms|Customizing Algorithms}
   */
  CanonicalizationAlgorithms: Record<
    CanonicalizationOrTransformAlgorithmType,
    new () => CanonicalizationOrTransformationAlgorithm
  > = {
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315": c14n.C14nCanonicalization,
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments":
      c14n.C14nCanonicalizationWithComments,
    "http://www.w3.org/2001/10/xml-exc-c14n#": execC14n.ExclusiveCanonicalization,
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments":
      execC14n.ExclusiveCanonicalizationWithComments,
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature": envelopedSignatures.EnvelopedSignature,
  };

  // TODO: In v7.x we may consider deprecating sha1

  /**
   * To add a new hash algorithm create a new class that implements the {@link HashAlgorithm} interface, and register it here. More info: {@link https://github.com/node-saml/xml-crypto#customizing-algorithms|Customizing Algorithms}
   */
  HashAlgorithms: Record<HashAlgorithmType, new () => HashAlgorithm> = {
    "http://www.w3.org/2000/09/xmldsig#sha1": hashAlgorithms.Sha1,
    "http://www.w3.org/2001/04/xmlenc#sha256": hashAlgorithms.Sha256,
    "http://www.w3.org/2001/04/xmlenc#sha512": hashAlgorithms.Sha512,
  };

  // TODO: In v7.x we may consider deprecating sha1

  /**
   * To add a new signature algorithm create a new class that implements the {@link SignatureAlgorithm} interface, and register it here. More info: {@link https://github.com/node-saml/xml-crypto#customizing-algorithms|Customizing Algorithms}
   */
  SignatureAlgorithms: Record<SignatureAlgorithmType, new () => SignatureAlgorithm> = {
    "http://www.w3.org/2000/09/xmldsig#rsa-sha1": signatureAlgorithms.RsaSha1,
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256": signatureAlgorithms.RsaSha256,
    "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1": signatureAlgorithms.RsaSha256Mgf1,
    "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512": signatureAlgorithms.RsaSha512,
    // Disabled by default due to key confusion concerns.
    // 'http://www.w3.org/2000/09/xmldsig#hmac-sha1': SignatureAlgorithms.HmacSha1
  };

  static defaultNsForPrefix = {
    ds: "http://www.w3.org/2000/09/xmldsig#",
  };

  static noop = () => null;

  /**
   * The SignedXml constructor provides an abstraction for sign and verify xml documents. The object is constructed using
   * @param options {@link SignedXmlOptions}
   */
  constructor(options: SignedXmlOptions = {}) {
    const {
      idMode,
      idAttribute,
      privateKey,
      publicCert,
      signatureAlgorithm,
      canonicalizationAlgorithm,
      inclusiveNamespacesPrefixList,
      implicitTransforms,
      keyInfoAttributes,
      getKeyInfoContent,
      getCertFromKeyInfo,
      objects,
    } = options;

    // Options
    this.idMode = idMode;
    this.idAttributes = ["Id", "ID", "id"];
    if (idAttribute) {
      this.idAttributes.unshift(idAttribute);
    }
    this.privateKey = privateKey;
    this.publicCert = publicCert;
    this.signatureAlgorithm = signatureAlgorithm ?? this.signatureAlgorithm;
    this.canonicalizationAlgorithm = canonicalizationAlgorithm;
    if (typeof inclusiveNamespacesPrefixList === "string") {
      this.inclusiveNamespacesPrefixList = inclusiveNamespacesPrefixList.split(" ");
    } else if (utils.isArrayHasLength(inclusiveNamespacesPrefixList)) {
      this.inclusiveNamespacesPrefixList = inclusiveNamespacesPrefixList;
    }
    this.implicitTransforms = implicitTransforms ?? this.implicitTransforms;
    this.keyInfoAttributes = keyInfoAttributes ?? this.keyInfoAttributes;
    this.getKeyInfoContent = getKeyInfoContent ?? this.getKeyInfoContent;
    this.getCertFromKeyInfo = getCertFromKeyInfo ?? SignedXml.noop;
    this.objects = objects;
    this.CanonicalizationAlgorithms;
    this.HashAlgorithms;
    this.SignatureAlgorithms;
  }

  /**
   * Due to key-confusion issues, it's risky to have both hmac
   * and digital signature algorithms enabled at the same time.
   * This enables HMAC and disables other signing algorithms.
   */
  enableHMAC(): void {
    this.SignatureAlgorithms = {
      "http://www.w3.org/2000/09/xmldsig#hmac-sha1": signatureAlgorithms.HmacSha1,
    };
    this.getKeyInfoContent = SignedXml.noop;
  }

  /**
   * Builds the contents of a KeyInfo element as an XML string.
   *
   * For example, if the value of the prefix argument is 'foo', then
   * the resultant XML string will be "<foo:X509Data><foo:X509Certificate>...</foo:X509Certificate></foo:X509Data>"
   *
   * @return an XML string representation of the contents of a KeyInfo element, or `null` if no `KeyInfo` element should be included
   */
  static getKeyInfoContent({ publicCert, prefix }: GetKeyInfoContentArgs): string | null {
    if (publicCert == null) {
      return null;
    }

    prefix = prefix ? `${prefix}:` : "";

    if (Buffer.isBuffer(publicCert)) {
      publicCert = publicCert.toString("latin1");
    }

    // A KeyObject holds a key and never a certificate, so there is no X509Data to build from it.
    const certificates = typeof publicCert === "string" ? certificatesToPublish(publicCert) : [];

    // X509Data requires at least one child: https://www.w3.org/TR/xmldsig-core1/#sec-X509Data
    if (certificates.length === 0) {
      return null;
    }

    const x509Certs = certificates
      .map((cert) => `<${prefix}X509Certificate>${cert}</${prefix}X509Certificate>`)
      .join("");

    return `<${prefix}X509Data>${x509Certs}</${prefix}X509Data>`;
  }

  /**
   * Returns the value of the signing certificate based on the contents of the
   * specified KeyInfo.
   *
   * @param keyInfo KeyInfo element (@see https://www.w3.org/TR/2008/REC-xmldsig-core-20080610/#sec-X509Data)
   * @return the signing certificate as a string in PEM format
   */
  static getCertFromKeyInfo(keyInfo?: Node | null): string | null {
    if (keyInfo != null) {
      const cert = xpath.select1(".//*[local-name(.)='X509Certificate']", keyInfo);
      if (isDomNode.isElementNode(cert)) {
        return utils.toPem(cert.textContent, "CERTIFICATE");
      }
    }

    return null;
  }

  /**
   * Validates the signature of the provided XML document synchronously using the configured key info provider.
   *
   * @param xml The XML document containing the signature to be validated.
   * @returns `true` if the signature is valid
   * @throws Error if no key info resolver is provided.
   */
  checkSignature(xml: string): boolean;
  /**
   * Validates the signature of the provided XML document using the configured key info provider.
   * The signature algorithm is given a callback to answer through.
   *
   * @param xml The XML document containing the signature to be validated.
   * @param callback Called with the validation result.
   * @throws Error if the last parameter is provided and is not a function, or if no key info resolver is provided.
   * @deprecated Will be removed in 7.0. Call `checkSignature(xml)`, or `checkSignatureAsync(xml)`
   *   for a signature algorithm that verifies asynchronously.
   */
  checkSignature(xml: string, callback: (error: Error | null, isValid?: boolean) => void): void;
  checkSignature(
    xml: string,
    callback?: (error: Error | null, isValid?: boolean) => void,
  ): unknown {
    if (callback != null && typeof callback !== "function") {
      throw new Error("Last parameter must be a callback function");
    }
    if (callback) {
      warnCallbackForm();
    }

    const pending = this.validateReferences(xml, callback);
    if (!pending) {
      return pending;
    }
    const { signer, key, unverifiedSignedInfoCanon, accept } = pending;

    if (!callback) {
      if (signer.verifySignature(unverifiedSignedInfoCanon, key, this.signatureValue) !== true) {
        throw this.invalidSignature();
      }
      accept();
      return true;
    }

    let answered = false;
    const answer = (error: Error | null, isValid?: boolean) => {
      if (answered) {
        return;
      }
      answered = true;
      if (error) {
        callback(error);
      } else if (isValid !== true) {
        callback(this.invalidSignature());
      } else {
        accept();
        callback(null, true);
      }
    };
    /* eslint-disable-next-line deprecation/deprecation */
    const returned: unknown = signer.verifySignature(
      unverifiedSignedInfoCanon,
      key,
      this.signatureValue,
      answer,
    );
    // An algorithm that verifies synchronously can ignore the callback and return its verdict.
    if (typeof returned === "boolean") {
      answer(null, returned);
    }
  }

  /**
   * Validates the signature of the provided XML document using the configured key info provider,
   * waiting for a signature algorithm that implements `verifySignatureAsync()`. An algorithm
   * without it is called as `checkSignature(xml)` calls it.
   *
   * @param xml The XML document containing the signature to be validated.
   * @returns a promise for `true` if the signature is valid, and for `false` if a reference does
   *   not validate
   * @throws Error rejects with it if the signature value is incorrect, or if no key info resolver
   *   is provided.
   */
  async checkSignatureAsync(xml: string): Promise<boolean> {
    const pending = this.validateReferences(xml);
    if (!pending) {
      return false;
    }
    const { signer, key, unverifiedSignedInfoCanon, accept } = pending;

    const isValid =
      typeof signer.verifySignatureAsync === "function"
        ? await signer.verifySignatureAsync(unverifiedSignedInfoCanon, key, this.signatureValue)
        : signer.verifySignature(unverifiedSignedInfoCanon, key, this.signatureValue);
    if (isValid !== true) {
      throw this.invalidSignature();
    }
    accept();
    return true;
  }

  private invalidSignature(): Error {
    // TODO: add this breaking change here later on for even more security: `this.references = [];`
    return new Error(`invalid signature: the signature value ${this.signatureValue} is incorrect`);
  }

  // Core validation up to the signature over `SignedInfo`, which is left to the caller because the
  // signature algorithm may answer later. Returns `false`, or nothing once the callback has the
  // reason, when a reference does not validate.
  private validateReferences(
    xml: string,
    callback?: (error: Error | null, isValid?: boolean) => void,
  ) {
    // Nothing this check has not authenticated may be visible, even if it throws partway. Success
    // adds to what earlier successful checks on this instance published.
    const earlierSignedReferences = this.signedReferences;
    this.signedReferences = [];

    this.signedXml = xml;

    const doc = new xmldom.DOMParser().parseFromString(xml);
    if (doc.doctype != null) {
      warnDocumentTypeDeclaration();
    }

    // Reset the references as only references from our re-parsed signedInfo node can be trusted
    this.references = [];

    const unverifiedSignedInfoCanon = this.getCanonSignedInfoXml(doc);
    if (!unverifiedSignedInfoCanon) {
      if (callback) {
        callback(new Error("Canonical signed info cannot be empty"), false);
        return;
      }

      throw new Error("Canonical signed info cannot be empty");
    }

    // unsigned, verify later to keep with consistent callback behavior
    const parsedUnverifiedSignedInfo = new xmldom.DOMParser().parseFromString(
      unverifiedSignedInfoCanon,
      "text/xml",
    );

    const unverifiedSignedInfoDoc = parsedUnverifiedSignedInfo.documentElement;
    if (!unverifiedSignedInfoDoc) {
      if (callback) {
        callback(new Error("Could not parse unverifiedSignedInfoCanon into a document"), false);
        return;
      }

      throw new Error("Could not parse unverifiedSignedInfoCanon into a document");
    }

    const references = utils.findChildren(unverifiedSignedInfoDoc, "Reference");
    if (!utils.isArrayHasLength(references)) {
      if (callback) {
        callback(new Error("could not find any Reference elements"), false);
        return;
      }

      throw new Error("could not find any Reference elements");
    }

    // TODO: In a future release we'd like to load the Signature and its References at the same time,
    // however, in the `.loadSignature()` method we don't have the entire document,
    // which we need to to keep the inclusive namespaces
    for (const reference of references) {
      this.loadReference(reference);
    }

    const canonReferences: string[] = [];
    for (const ref of this.references) {
      const canonXml = this.validateReference(ref, doc);
      if (canonXml === undefined) {
        // TODO: add this breaking change here later on for even more security: `this.references = [];`

        if (callback) {
          callback(new Error("Could not validate all references"), false);
          return;
        }

        // We return false because some references validated, but not all
        // We should actually be throwing an error here, but that would be a breaking change
        // See https://www.w3.org/TR/xmldsig-core/#sec-CoreValidation
        return false;
      }
      canonReferences.push(canonXml);
    }

    // (Stage B authentication step, show that the `signedInfoCanon` is signed)

    // First find the key & signature algorithm, these should match
    // Stage B: Take the signature algorithm and key and verify the `SignatureValue` against the canonicalized `SignedInfo`
    const signer = this.findSignatureAlgorithm(this.signatureAlgorithm);
    const key = this.getCertFromKeyInfo(this.keyInfo) || this.publicCert || this.privateKey;
    if (key == null) {
      throw new Error("KeyInfo or publicCert or privateKey is required to validate signature");
    }

    // An asynchronous algorithm may answer after another check has replaced `this.references`.
    const loadedReferences = this.references;
    const accept = () => {
      this.signedReferences = [...earlierSignedReferences, ...canonReferences];
      loadedReferences.forEach((ref, index) => {
        ref.signedReference = canonReferences[index];
      });
    };

    return { signer, key, unverifiedSignedInfoCanon, accept };
  }

  private getCanonSignedInfoXml(doc: Document) {
    if (this.signatureNode == null) {
      throw new Error("No signature found.");
    }
    if (typeof this.canonicalizationAlgorithm !== "string") {
      throw new Error("Missing canonicalizationAlgorithm when trying to get signed info for XML");
    }

    const signedInfo = utils.findChildren(this.signatureNode, "SignedInfo");
    if (signedInfo.length === 0) {
      throw new Error("could not find SignedInfo element in the message");
    }
    if (signedInfo.length > 1) {
      throw new Error(
        "could not get canonicalized signed info for a signature that contains multiple SignedInfo nodes",
      );
    }

    if (
      this.canonicalizationAlgorithm === "http://www.w3.org/TR/2001/REC-xml-c14n-20010315" ||
      this.canonicalizationAlgorithm ===
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
    ) {
      if (!doc || typeof doc !== "object") {
        throw new Error(
          "When canonicalization method is non-exclusive, whole xml dom must be provided as an argument",
        );
      }
    }

    const c14nOptions = this.findSignedInfoAncestorContext(doc);

    return this.getCanonXml([this.canonicalizationAlgorithm], signedInfo[0], c14nOptions);
  }

  // The checked document gives SignedInfo its inherited context, not wherever a loaded copy
  // came from: https://www.w3.org/TR/xml-c14n#ProcessingModel
  private findSignedInfoAncestorContext(doc: Document): C14nOptionsWithXmlAttributes {
    const signatureInDoc = this.findLoadedSignature(doc);
    if (signatureInDoc == null) {
      return { ancestorNamespaces: [], ancestorXmlAttributes: [] };
    }

    const signedInfoInDoc = utils.findChildren(signatureInDoc, "SignedInfo")[0];
    if (signedInfoInDoc == null) {
      throw new Error("could not find SignedInfo element in the message");
    }
    return {
      ancestorNamespaces: utils.findAncestorNsForElement(signedInfoInDoc),
      ancestorXmlAttributes: utils.findAncestorXmlAttributes(signedInfoInDoc),
    };
  }

  private getCanonReferenceXml(doc: Document, ref: Reference, node: Node) {
    /**
     * Search for ancestor namespaces before canonicalization.
     */
    if (Array.isArray(ref.transforms)) {
      ref.ancestorNamespaces = utils.findAncestorNs(doc, ref.xpath, this.namespaceResolver);
    }

    const c14nOptions = {
      ancestorNamespaces: ref.ancestorNamespaces,
      ancestorXmlAttributes: utils.findAncestorXmlAttributes(node),
    };

    // Only a same-document URI dereferences without comments; validateReference resolves no
    // XPointer: https://www.w3.org/TR/xmldsig-core1/#sec-Same-Document
    const discardComments = ref.uri === "" || ref.uri.startsWith("#");
    return this.canonicalize(ref.transforms, node, c14nOptions, {
      discardComments,
      prefixLists: this.loadedPrefixLists.get(ref) ?? this.getSigningPrefixLists(ref),
    });
  }

  // Signing gives the reference's current list to the exclusive canonicalization transforms, the
  // ones createReferences writes it under, so the digest matches the Transforms it serializes.
  private getSigningPrefixLists(ref: Reference): string[][] {
    return ref.transforms.map((transform) =>
      isExclusiveC14n(this.findCanonicalizationAlgorithm(transform).getAlgorithmName())
        ? ref.inclusiveNamespacesPrefixList
        : [],
    );
  }

  private signingInput(doc: Document) {
    const signedInfoCanon = this.getCanonSignedInfoXml(doc);
    const signer = this.findSignatureAlgorithm(this.signatureAlgorithm);
    if (this.privateKey == null) {
      throw new Error("Private key is required to compute signature");
    }
    return { signedInfoCanon, signer, privateKey: this.privateKey };
  }

  private calculateSignatureValue(doc: Document, callback?: ErrorFirstCallback<string>) {
    const { signedInfoCanon, signer, privateKey } = this.signingInput(doc);
    if (typeof callback === "function") {
      /* eslint-disable-next-line deprecation/deprecation */
      signer.getSignature(signedInfoCanon, privateKey, callback);
    } else {
      this.signatureValue = signer.getSignature(signedInfoCanon, privateKey);
    }
  }

  private async calculateSignatureValueAsync(doc: Document) {
    const { signedInfoCanon, signer, privateKey } = this.signingInput(doc);
    const signatureValue: unknown =
      typeof signer.getSignatureAsync === "function"
        ? await signer.getSignatureAsync(signedInfoCanon, privateKey)
        : signer.getSignature(signedInfoCanon, privateKey);
    // An algorithm written for the callback form returns nothing when it is called without one.
    if (typeof signatureValue !== "string") {
      throw new Error(
        "the signature algorithm returned no signature; an algorithm that signs asynchronously implements getSignatureAsync()",
      );
    }
    this.signatureValue = signatureValue;
  }

  private findSignatureAlgorithm(name?: SignatureAlgorithmType) {
    if (name == null) {
      throw new Error("signatureAlgorithm is required");
    }
    const algo = this.SignatureAlgorithms[name];
    if (algo) {
      return new algo();
    } else {
      throw new Error(`signature algorithm '${name}' is not supported`);
    }
  }

  private findCanonicalizationAlgorithm(name: CanonicalizationOrTransformAlgorithmType) {
    if (name != null) {
      const algo = this.CanonicalizationAlgorithms[name];
      if (algo) {
        return new algo();
      }
    }

    throw new Error(`canonicalization algorithm '${name}' is not supported`);
  }

  private findHashAlgorithm(name: HashAlgorithmType) {
    const algo = this.HashAlgorithms[name];
    if (algo) {
      return new algo();
    } else {
      throw new Error(`hash algorithm '${name}' is not supported`);
    }
  }

  /**
   * @deprecated Will be removed in a future version. After {@link checkSignature} succeeds, use
   * the XML that {@link getSignedReferences} returns instead of nodes from the original document.
   */
  validateElementAgainstReferences(elemOrXpath: Element | string, doc: Document): Reference {
    warnValidateElementAgainstReferences();
    let elem: Element;
    if (typeof elemOrXpath === "string") {
      const firstElem = xpath.select1(elemOrXpath, doc);
      isDomNode.assertIsElementNode(firstElem);
      elem = firstElem;
    } else {
      elem = elemOrXpath;
    }

    /* eslint-disable-next-line deprecation/deprecation */
    for (const ref of this.getReferences()) {
      const uri = ref.uri?.[0] === "#" ? ref.uri.substring(1) : ref.uri;

      for (const attr of this.idAttributes) {
        const elemId = elem.getAttribute(attr);
        if (uri === elemId) {
          ref.xpath = `//*[@*[local-name(.)='${attr}']='${uri}']`;
          break; // found the correct element, no need to check further
        }
      }

      const canonXml = this.getCanonReferenceXml(doc, ref, elem);
      const hash = this.findHashAlgorithm(ref.digestAlgorithm);
      const digest = hash.getHash(canonXml);

      if (utils.validateDigestValue(digest, ref.digestValue)) {
        return ref;
      }
    }

    throw new Error("No references passed validation");
  }

  private validateReference(ref: Reference, doc: Document): string | undefined {
    const uri = ref.uri?.[0] === "#" ? ref.uri.substring(1) : ref.uri;
    let elem: xpath.SelectSingleReturnType = null;

    // Only an empty URI and a fragment are same-document references:
    // https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel
    if (uri !== "" && uri === ref.uri) {
      warnReferenceUriWithoutFragment();
    }

    if (uri === "") {
      elem = utils.hasDocumentLevelProcessingInstruction(doc) ? doc : xpath.select1("//*", doc);
    } else if (uri?.indexOf("'") !== -1) {
      // xpath injection
      throw new Error("Cannot validate a uri with quotes inside it");
    } else {
      let num_elements_for_id = 0;
      for (const attr of this.idAttributes) {
        const tmp_elemXpath = `//*[@*[local-name(.)='${attr}']='${uri}']`;
        const tmp_elem = xpath.select(tmp_elemXpath, doc);
        if (utils.isArrayHasLength(tmp_elem)) {
          num_elements_for_id += tmp_elem.length;

          if (num_elements_for_id > 1) {
            throw new Error(
              "Cannot validate a document which contains multiple elements with the " +
                "same value for the ID / Id / Id attributes, in order to prevent " +
                "signature wrapping attack.",
            );
          }

          elem = tmp_elem[0];
          ref.xpath = tmp_elemXpath;
        }
      }
    }

    ref.getValidatedNode = deprecate((xpathSelector?: string) => {
      xpathSelector = xpathSelector || ref.xpath;
      if (typeof xpathSelector !== "string" || ref.validationError != null) {
        return null;
      }
      const selectedValue = xpath.select1(xpathSelector, doc);
      return isDomNode.isNodeLike(selectedValue) ? selectedValue : null;
    }, "`ref.getValidatedNode()` is deprecated and insecure. Use `ref.signedReference` or `this.getSignedReferences()` instead.");

    if (!isDomNode.isNodeLike(elem)) {
      const validationError = new Error(
        `invalid signature: the signature references an element with uri ${ref.uri} but could not find such element in the xml`,
      );
      ref.validationError = validationError;
      return undefined;
    }

    const canonXml = this.getCanonReferenceXml(doc, ref, elem);
    const hash = this.findHashAlgorithm(ref.digestAlgorithm);
    const digest = hash.getHash(canonXml);

    if (!utils.validateDigestValue(digest, ref.digestValue)) {
      const validationError = new Error(
        `invalid signature: for uri ${ref.uri} calculated digest is ${digest} but the xml to validate supplies digest ${ref.digestValue}`,
      );
      ref.validationError = validationError;

      return undefined;
    }

    return canonXml;
  }

  findSignatures(doc: Node): Node[] {
    const nodes = xpath.select(
      "//*[local-name(.)='Signature' and namespace-uri(.)='http://www.w3.org/2000/09/xmldsig#']",
      doc,
    );

    return isDomNode.isArrayOfNodes(nodes) ? nodes : [];
  }

  /**
   * Loads the signature information from the provided XML node or string.
   *
   * @param signatureNode The XML node or string representing the signature.
   */
  loadSignature(signatureNode: Node | string): void {
    if (typeof signatureNode === "string") {
      this.signatureNode = signatureNode = new xmldom.DOMParser().parseFromString(signatureNode);
    } else {
      this.signatureNode = signatureNode;
    }

    this.signatureXml = signatureNode.toString();

    const node = xpath.select1(
      ".//*[local-name(.)='CanonicalizationMethod']/@Algorithm",
      signatureNode,
    );
    if (!isDomNode.isNodeLike(node)) {
      throw new Error("could not find CanonicalizationMethod/@Algorithm element");
    }

    if (isDomNode.isAttributeNode(node)) {
      this.canonicalizationAlgorithm = node.value as CanonicalizationAlgorithmType;
    }

    const signatureAlgorithm = xpath.select1(
      ".//*[local-name(.)='SignatureMethod']/@Algorithm",
      signatureNode,
    );

    if (isDomNode.isAttributeNode(signatureAlgorithm)) {
      this.signatureAlgorithm = signatureAlgorithm.value as SignatureAlgorithmType;
    }

    const signedInfoNodes = utils.findChildren(this.signatureNode, "SignedInfo");
    if (!utils.isArrayHasLength(signedInfoNodes)) {
      throw new Error("no signed info node found");
    }
    if (signedInfoNodes.length > 1) {
      throw new Error("could not load signature that contains multiple SignedInfo nodes");
    }

    // Try to operate on the c14n version of `signedInfo`. This forces the initial `getReferences()`
    // API call to always return references that are loaded under the canonical `SignedInfo`
    // in the case that the client access the `.references` **before** signature verification.

    // Ensure canonicalization algorithm is exclusive, otherwise we'd need the entire document
    let canonicalizationAlgorithmForSignedInfo = this.canonicalizationAlgorithm;
    if (
      !canonicalizationAlgorithmForSignedInfo ||
      canonicalizationAlgorithmForSignedInfo ===
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315" ||
      canonicalizationAlgorithmForSignedInfo ===
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
    ) {
      canonicalizationAlgorithmForSignedInfo = "http://www.w3.org/2001/10/xml-exc-c14n#";
    }

    const temporaryCanonSignedInfo = this.getCanonXml(
      [canonicalizationAlgorithmForSignedInfo],
      signedInfoNodes[0],
    );
    const temporaryCanonSignedInfoXml = new xmldom.DOMParser().parseFromString(
      temporaryCanonSignedInfo,
      "text/xml",
    );
    const signedInfoDoc = temporaryCanonSignedInfoXml.documentElement;

    this.references = [];
    const references = utils.findChildren(signedInfoDoc, "Reference");

    if (!utils.isArrayHasLength(references)) {
      throw new Error("could not find any Reference elements");
    }

    for (const reference of references) {
      this.loadReference(reference);
    }

    this.signatureValue = findSignatureValue(signatureNode) ?? "";
    this.keyInfo = utils.findChildren(signatureNode, "KeyInfo")[0] ?? null;
  }

  /**
   * Load the reference xml node to a model
   *
   */
  private loadReference(refNode: Node) {
    let nodes = utils.findChildren(refNode, "DigestMethod");
    if (nodes.length === 0) {
      throw new Error(`could not find DigestMethod in reference ${refNode.toString()}`);
    }
    const digestAlgoNode = nodes[0];

    const attr = utils.findAttr(digestAlgoNode, "Algorithm");
    if (!attr) {
      throw new Error(`could not find Algorithm attribute in node ${digestAlgoNode.toString()}`);
    }
    const digestAlgo = attr.value;

    nodes = utils.findChildren(refNode, "DigestValue");
    if (nodes.length === 0) {
      throw new Error(`could not find DigestValue node in reference ${refNode.toString()}`);
    }

    if (nodes.length > 1) {
      throw new Error(
        `could not load reference for a node that contains multiple DigestValue nodes: ${refNode.toString()}`,
      );
    }
    const digestValue = nodes[0].textContent;
    if (!digestValue) {
      throw new Error(`could not find the value of DigestValue in ${refNode.toString()}`);
    }

    const transforms: string[] = [];
    // A Transform's content governs only that transform, so each one keeps the PrefixList it
    // carries: https://www.w3.org/TR/xmldsig-core1/#sec-Transforms
    const prefixLists: string[][] = [];
    nodes = utils.findChildren(refNode, "Transforms");
    if (nodes.length !== 0) {
      const transformsNode = nodes[0];
      const transformsAll = utils.findChildren(transformsNode, "Transform");
      for (const transform of transformsAll) {
        const transformAttr = utils.findAttr(transform, "Algorithm");

        if (transformAttr) {
          transforms.push(transformAttr.value);
          const inclusiveNamespaces = utils.findChildren(transform, "InclusiveNamespaces");
          inclusiveNamespaces.forEach(execC14n.warnUnlessExclusiveC14nNamespace);
          // PrefixList is NMTOKENS, delimited by XML white space:
          // https://www.w3.org/TR/xml-exc-c14n/#sec-Use
          prefixLists.push(
            inclusiveNamespaces
              .flatMap((namespace) =>
                (namespace.getAttribute("PrefixList") ?? "").split(/[ \t\r\n]+/),
              )
              .filter((value) => value.length > 0),
          );
        } else {
          warnTransformWithoutAlgorithm();
        }
      }
    }

    // A Reference exposes one list, so it reports the last exclusive transform's. An implicit
    // transform has no Transform to carry parameters, so it takes that list.
    const inclusiveNamespacesPrefixList =
      prefixLists.filter((_, index) => isExclusiveC14n(transforms[index])).pop() ?? [];

    if (utils.isArrayHasLength(this.implicitTransforms)) {
      this.implicitTransforms.forEach(function (t) {
        transforms.push(t);
        prefixLists.push(inclusiveNamespacesPrefixList);
      });
    }

    /**
     * DigestMethods take an octet stream rather than a node set. If the output of the last transform is a node set, we
     * need to canonicalize the node set to an octet stream using non-exclusive canonicalization. If there are no
     * transforms, we need to canonicalize because URI dereferencing for a same-document reference will return a node-set.
     * @see:
     * https://www.w3.org/TR/xmldsig-core1/#sec-DigestMethod
     * https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel
     * https://www.w3.org/TR/xmldsig-core1/#sec-Same-Document
     */
    if (
      transforms.length === 0 ||
      transforms[transforms.length - 1] === "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
    ) {
      transforms.push("http://www.w3.org/TR/2001/REC-xml-c14n-20010315");
    }
    const refUri = isDomNode.isElementNode(refNode)
      ? refNode.getAttribute("URI") || undefined
      : undefined;

    this.addReference({
      transforms,
      digestAlgorithm: digestAlgo,
      uri: refUri,
      digestValue,
      inclusiveNamespacesPrefixList,
      isEmptyUri: false,
    });
    this.loadedPrefixLists.set(this.references[this.references.length - 1], prefixLists);
  }

  /**
   * Adds a reference to the signature.
   *
   * @param xpath The XPath expression to select the XML nodes to be referenced.
   * @param transforms An array of transform algorithms to be applied to the selected nodes.
   * @param digestAlgorithm The digest algorithm to use for computing the digest value.
   * @param uri The URI identifier for the reference. If empty, an empty URI will be used.
   * @param digestValue The expected digest value for the reference.
   * @param inclusiveNamespacesPrefixList The prefix list for inclusive namespace canonicalization.
   * @param isEmptyUri Indicates whether the URI is empty. Defaults to `false`.
   * @param id An optional `Id` attribute for the reference.
   * @param type An optional `Type` attribute for the reference.
   */
  addReference({
    xpath,
    transforms,
    digestAlgorithm,
    uri = "",
    digestValue,
    inclusiveNamespacesPrefixList = [],
    isEmptyUri = false,
    id = undefined,
    type = undefined,
  }: Partial<Reference> & Pick<Reference, "xpath">): void {
    if (digestAlgorithm == null) {
      throw new Error("digestAlgorithm is required");
    }

    if (!utils.isArrayHasLength(transforms)) {
      throw new Error("transforms must contain at least one transform algorithm");
    }

    this.references.push({
      xpath,
      transforms,
      digestAlgorithm,
      uri,
      digestValue,
      inclusiveNamespacesPrefixList,
      isEmptyUri,
      id,
      type,
      getValidatedNode: () => {
        throw new Error(
          "Reference has not been validated yet; Did you call `sig.checkSignature()`?",
        );
      },
    });
  }

  /**
   * Adds an attachment reference to the signature.
   *
   * @param attachment The attachment to be referenced.
   * @param transforms An array of transform algorithms to be applied to the selected nodes.
   * @param digestAlgorithm The digest algorithm to use for computing the digest value.
   * @param uri The URI identifier for the reference. If empty, an empty URI will be used.
   * @param digestValue The expected digest value for the reference.
   * @param inclusiveNamespacesPrefixList The prefix list for inclusive namespace canonicalization.
   * @param isEmptyUri Indicates whether the URI is empty. Defaults to `false`.
   * @param id An optional `Id` attribute for the reference.
   * @param type An optional `Type` attribute for the reference.
   */
  addAttachmentReference({
    attachment,
    transforms,
    digestAlgorithm,
    uri = "",
    digestValue,
    inclusiveNamespacesPrefixList = [],
    isEmptyUri = false,
    id = undefined,
    type = undefined,
  }: Partial<Reference> & Pick<AttachmentReference, "attachment">): void {
    if (digestAlgorithm == null) {
      throw new Error("digestAlgorithm is required");
    }

    if (!utils.isArrayHasLength(transforms)) {
      throw new Error("transforms must contain at least one transform algorithm");
    }

    this.attachmentReferences.push({
      attachment,
      transforms,
      digestAlgorithm,
      uri,
      digestValue,
      inclusiveNamespacesPrefixList,
      isEmptyUri,
      id,
      type,
      getValidatedNode: () => {
        throw new Error(
          "Reference has not been validated yet; Did you call `sig.checkSignature()`?",
        );
      },
    });
  }

  /**
   * Returns the list of references.
   */
  getReferences() {
    // TODO: Refactor once `getValidatedNode` is removed
    /* Once we completely remove the deprecated `getValidatedNode()` method,
    we can change this to return a clone to prevent accidental mutations,
    e.g.:
    return [...this.references];
    */

    return this.references;
  }

  /**
   * Returns the list of attachment references.
   */
  getAttachmentReferences() {
    // TODO: Refactor once `getValidatedNode` is removed
    /* Once we completely remove the deprecated `getValidatedNode()` method,
    we can change this to return a clone to prevent accidental mutations,
    e.g.:
    return [...this.attachmentReferences];
    */

    return this.attachmentReferences;
  }

  getSignedReferences() {
    return [...this.signedReferences];
  }

  /**
   * Compute the signature of the given XML (using the already defined settings).
   *
   * @param xml The XML to compute the signature for.
   * @param callback A callback function to handle the signature computation asynchronously.
   * @returns void
   * @throws TypeError If the xml can not be parsed.
   */
  computeSignature(xml: string): void;

  /**
   * Compute the signature of the given XML (using the already defined settings).
   *
   * @param xml The XML to compute the signature for.
   * @param callback A callback function to handle the signature computation asynchronously.
   * @returns void
   * @throws TypeError If the xml can not be parsed.
   * @deprecated Will be removed in 7.0. Call `computeSignature(xml)`, or `computeSignatureAsync(xml)`
   *   for a signature algorithm that signs asynchronously.
   */
  computeSignature(xml: string, callback: ErrorFirstCallback<SignedXml>): void;

  /**
   * Compute the signature of the given XML (using the already defined settings).
   *
   * @param xml The XML to compute the signature for.
   * @param opts An object containing options for the signature computation.
   * @returns If no callback is provided, returns `this` (the instance of SignedXml).
   * @throws TypeError If the xml can not be parsed, or Error if there were invalid options passed.
   */
  computeSignature(xml: string, options: ComputeSignatureOptions): void;

  /**
   * Compute the signature of the given XML (using the already defined settings).
   *
   * @param xml The XML to compute the signature for.
   * @param opts An object containing options for the signature computation.
   * @param callback A callback function to handle the signature computation asynchronously.
   * @returns void
   * @throws TypeError If the xml can not be parsed, or Error if there were invalid options passed.
   * @deprecated Will be removed in 7.0. Call `computeSignature(xml, options)`, or
   *   `computeSignatureAsync(xml, options)` for a signature algorithm that signs asynchronously.
   */
  computeSignature(
    xml: string,
    options: ComputeSignatureOptions,
    callback: ErrorFirstCallback<SignedXml>,
  ): void;

  computeSignature(
    xml: string,
    options?: ComputeSignatureOptions | ErrorFirstCallback<SignedXml>,
    callbackParam?: ErrorFirstCallback<SignedXml>,
  ): void {
    let callback: ErrorFirstCallback<SignedXml>;
    if (typeof options === "function" && callbackParam == null) {
      callback = options as ErrorFirstCallback<SignedXml>;
      options = {} as ComputeSignatureOptions;
    } else {
      callback = callbackParam as ErrorFirstCallback<SignedXml>;
      options = (options ?? {}) as ComputeSignatureOptions;
    }
    if (typeof callback === "function") {
      warnCallbackForm();
    }

    const unsigned = this.prepareSignature(xml, options, callback);
    if (!unsigned) {
      return;
    }

    if (typeof callback === "function") {
      // Asynchronous flow
      this.calculateSignatureValue(unsigned.doc, (err, signature) => {
        if (err) {
          callback(err);
        } else {
          this.signatureValue = signature || "";
          unsigned.insertSignatureValue();
          callback(null, this);
        }
      });
    } else {
      // Synchronous flow
      this.calculateSignatureValue(unsigned.doc);
      unsigned.insertSignatureValue();
    }
  }

  /**
   * Compute the signature of the given XML (using the already defined settings), waiting for a
   * signature algorithm that implements `getSignatureAsync()`. An algorithm without it is called
   * as `computeSignature(xml)` calls it.
   *
   * @param xml The XML to compute the signature for.
   * @param options An object containing options for the signature computation.
   * @returns a promise for this instance
   * @throws TypeError rejects with it if the xml can not be parsed, or with an Error if there were
   *   invalid options passed.
   */
  async computeSignatureAsync(
    xml: string,
    options: ComputeSignatureOptions = {},
  ): Promise<SignedXml> {
    const unsigned = this.prepareSignature(xml, options);
    await this.calculateSignatureValueAsync(unsigned.doc);
    unsigned.insertSignatureValue();
    return this;
  }

  // Everything but the signature value. Returns nothing once the callback has the reason it stopped.
  private prepareSignature(xml: string, options: ComputeSignatureOptions): UnsignedSignature;
  private prepareSignature(
    xml: string,
    options: ComputeSignatureOptions,
    callback: ErrorFirstCallback<SignedXml>,
  ): UnsignedSignature | undefined;
  private prepareSignature(
    xml: string,
    options: ComputeSignatureOptions,
    callback?: ErrorFirstCallback<SignedXml>,
  ) {
    const doc = new xmldom.DOMParser().parseFromString(xml);
    if (doc.doctype != null) {
      warnDocumentTypeDeclaration();
    }
    let xmlNsAttr = "xmlns";
    const signatureAttrs: string[] = [];
    let currentPrefix: string;

    const validActions = ["append", "prepend", "before", "after"];

    const prefix = options.prefix;
    const attrs = options.attrs || {};
    const location = options.location || {};
    const existingPrefixes = options.existingPrefixes || {};

    this.namespaceResolver = {
      lookupNamespaceURI: function (prefix) {
        return prefix ? existingPrefixes[prefix] : null;
      },
    };

    // defaults to the root node
    location.reference = location.reference || "/*";
    // defaults to append action
    location.action = location.action || "append";

    if (validActions.indexOf(location.action) === -1) {
      const err = new Error(
        `location.action option has an invalid action: ${
          location.action
        }, must be any of the following values: ${validActions.join(", ")}`,
      );
      if (!callback) {
        throw err;
      } else {
        callback(err);
        return;
      }
    }

    const referenceTargets = new Map<Reference, SigningReferenceTarget[]>();
    for (const ref of this.getReferences()) {
      const nodes = xpath.selectWithResolver(ref.xpath ?? "", doc, this.namespaceResolver);
      isDomNode.assertIsArrayOfNodes(nodes);
      const targets = nodes.map((node) => {
        isDomNode.assertIsElementNode(node);
        return { node };
      });
      referenceTargets.set(ref, targets);
    }
    this.ensureTargetsHaveIds(referenceTargets);

    // Capture original with IDs (no sig yet)
    this.originalXmlWithIds = this.serialize(doc);

    // automatic insertion of `:`
    if (prefix) {
      xmlNsAttr += `:${prefix}`;
      currentPrefix = `${prefix}:`;
    } else {
      currentPrefix = "";
    }

    Object.keys(attrs).forEach(function (name) {
      if (name !== "xmlns" && name !== xmlNsAttr) {
        signatureAttrs.push(`${name}="${attrs[name]}"`);
      }
    });

    // add the xml namespace attribute
    signatureAttrs.push(`${xmlNsAttr}="http://www.w3.org/2000/09/xmldsig#"`);

    let signatureXml = `<${currentPrefix}Signature ${signatureAttrs.join(" ")}>`;

    signatureXml += this.createSignedInfo(doc, prefix);
    signatureXml += this.getKeyInfo(prefix);
    signatureXml += this.getObjects(prefix);
    signatureXml += `</${currentPrefix}Signature>`;

    let existingPrefixesString = "";
    Object.keys(existingPrefixes).forEach(function (key) {
      existingPrefixesString += `xmlns:${key}="${existingPrefixes[key]}" `;
    });

    // A trick to remove the namespaces that already exist in the xml
    // This only works if the prefix and namespace match with those in the xml
    const dummySignatureWrapper = `<Dummy ${existingPrefixesString}>${signatureXml}</Dummy>`;
    const nodeXml = new xmldom.DOMParser().parseFromString(dummySignatureWrapper);

    // Because we are using a dummy wrapper hack described above, we know there will be a `firstChild`
    // and that it will be an `Element` node.
    // eslint-disable-next-line @typescript-eslint/no-non-null-assertion
    const signatureElem = nodeXml.documentElement.firstChild! as Element;

    const referenceNode = xpath.select1(location.reference, doc);

    if (!isDomNode.isNodeLike(referenceNode)) {
      const err2 = new Error(
        `the following xpath cannot be used because it was not found: ${location.reference}`,
      );
      if (!callback) {
        throw err2;
      } else {
        callback(err2);
        return;
      }
    }

    if (!isDomNode.isElementNode(referenceNode)) {
      warnLocationReferenceNotElement();
    }

    const previousSignatureNode = this.signatureNode;
    this.signatureNode = signatureElem;
    try {
      for (const [ref, targets] of referenceTargets) {
        for (const target of targets) {
          target.digestValue = this.calculateReferenceDigest(ref, target.node);
        }
      }

      if (location.action === "append") {
        referenceNode.appendChild(signatureElem);
      } else if (location.action === "prepend") {
        referenceNode.insertBefore(signatureElem, referenceNode.firstChild);
      } else {
        const parentNode = referenceNode.parentNode;
        if (parentNode == null) {
          throw new Error(
            `\`location.reference\` selects a node without a parent, so we can't insert \`${location.action}\``,
          );
        }
        parentNode.insertBefore(
          signatureElem,
          location.action === "before" ? referenceNode : referenceNode.nextSibling,
        );
      }

      this.addAllReferences(doc, signatureElem, referenceTargets, prefix);
    } catch (error) {
      this.signatureNode = previousSignatureNode;
      throw error;
    }

    const signedInfoNodes = utils.findChildren(this.signatureNode, "SignedInfo");
    if (signedInfoNodes.length === 0) {
      const err3 = new Error("could not find SignedInfo element in the message");
      if (!callback) {
        throw err3;
      } else {
        callback(err3);
        return;
      }
    }
    const signedInfoNode = signedInfoNodes[0];

    const insertSignatureValue = () => {
      signatureElem.insertBefore(this.createSignature(prefix), signedInfoNode.nextSibling);
      this.signatureXml = this.serialize(signatureElem);
      this.signedXml = this.serialize(doc);
    };

    return { doc, insertSignatureValue };
  }

  // The signer parses its input, so a carriage return reaches the DOM only through a character
  // reference in text or an attribute value, and xmldom escapes only the attribute. Written raw, it
  // would parse back as a line feed: https://www.w3.org/TR/xml/#sec-line-ends
  private serialize(node: Node): string {
    return node.toString().replace(/\r/g, "&#xD;");
  }

  private ensureTargetsHaveIds(referenceTargets: Map<Reference, SigningReferenceTarget[]>): void {
    for (const [ref, targets] of referenceTargets) {
      if (!ref.isEmptyUri) {
        for (const { node } of targets) {
          this.ensureHasId(node);
        }
      }
    }
  }

  private calculateReferenceDigest(ref: Reference, node: Element): string {
    const referenceNode =
      ref.isEmptyUri &&
      node === node.ownerDocument.documentElement &&
      utils.hasDocumentLevelProcessingInstruction(node.ownerDocument)
        ? node.ownerDocument
        : node;
    ref.ancestorNamespaces = utils.findAncestorNsForElement(node);
    const canonXml = this.canonicalize(
      ref.transforms,
      referenceNode,
      {
        ancestorNamespaces: ref.ancestorNamespaces,
        ancestorXmlAttributes: utils.findAncestorXmlAttributes(node),
      },
      { discardComments: true, prefixLists: this.getSigningPrefixLists(ref) },
    );
    return this.findHashAlgorithm(ref.digestAlgorithm).getHash(canonXml);
  }

  private findSignatureContentTargets(
    ref: Reference,
    doc: Document,
    signatureElem: Element,
  ): SigningReferenceTarget[] {
    const nodes = xpath.selectWithResolver(ref.xpath ?? "", doc, this.namespaceResolver);
    isDomNode.assertIsArrayOfNodes(nodes);
    return nodes
      .filter((node) => node === signatureElem || utils.isDescendantOf(node, signatureElem))
      .map((node) => {
        isDomNode.assertIsElementNode(node);
        return { node };
      });
  }

  private addAllReferences(
    doc: Document,
    signatureElem: Element,
    referenceTargets: Map<Reference, SigningReferenceTarget[]>,
    prefix?: string,
  ): void {
    if (!utils.isArrayHasLength(this.references)) {
      return;
    }

    const currentPrefix = prefix ? `${prefix}:` : "";
    const signatureNamespace = "http://www.w3.org/2000/09/xmldsig#";

    // Find the SignedInfo element to append to
    const signedInfoNode = xpath.select1(`./*[local-name(.)='SignedInfo']`, signatureElem);
    isDomNode.assertIsElementNode(signedInfoNode); // Type-safe assertion

    // Signature document is technically the same document as the one we are signing,
    // but we will extract it here for clarity (and also make it support detached signatures in the future)
    const signatureDoc = signatureElem.ownerDocument;

    const signatureContentTargets = new Map<Reference, SigningReferenceTarget[]>();
    for (const [ref, inputTargets] of referenceTargets) {
      if (inputTargets.length === 0) {
        signatureContentTargets.set(ref, this.findSignatureContentTargets(ref, doc, signatureElem));
      }
    }
    this.ensureTargetsHaveIds(signatureContentTargets);

    for (const [ref, inputTargets] of referenceTargets) {
      const targets = signatureContentTargets.get(ref) ?? inputTargets;

      if (!utils.isArrayHasLength(targets)) {
        throw new Error(
          `the following xpath cannot be signed because it was not found: ${ref.xpath}`,
        );
      }

      for (const { node, digestValue } of targets) {
        // Must not be a reference to Signature, SignedInfo, or a child of SignedInfo
        if (
          node === signatureElem ||
          node === signedInfoNode ||
          utils.isDescendantOf(node, signedInfoNode)
        ) {
          throw new Error(
            `Cannot sign a reference to the Signature or SignedInfo element itself: ${ref.xpath}`,
          );
        }

        // Compute the target URI (ID already ensured earlier, extract it)
        let targetUri: string;
        if (ref.isEmptyUri) {
          targetUri = "";
          if (node !== node.ownerDocument.documentElement) {
            warnEmptyUriNotDocumentElement();
          }
        } else {
          const id = this.ensureHasId(node);
          ref.uri = id;
          targetUri = `#${id}`;
        }

        // Create the reference element directly using DOM methods to avoid namespace issues
        const referenceElem = signatureDoc.createElementNS(
          signatureNamespace,
          `${currentPrefix}Reference`,
        );
        referenceElem.setAttribute("URI", targetUri);

        if (ref.id) {
          referenceElem.setAttribute("Id", ref.id);
        }

        if (ref.type) {
          referenceElem.setAttribute("Type", ref.type);
        }

        const transformsElem = signatureDoc.createElementNS(
          signatureNamespace,
          `${currentPrefix}Transforms`,
        );

        for (const trans of ref.transforms || []) {
          const transform = this.findCanonicalizationAlgorithm(trans);
          const transformElem = signatureDoc.createElementNS(
            signatureNamespace,
            `${currentPrefix}Transform`,
          );
          transformElem.setAttribute("Algorithm", transform.getAlgorithmName());

          if (
            utils.isArrayHasLength(ref.inclusiveNamespacesPrefixList) &&
            isExclusiveC14n(transform.getAlgorithmName())
          ) {
            const inclusiveNamespacesElem = signatureDoc.createElementNS(
              exclusiveC14nNamespace,
              "InclusiveNamespaces",
            );
            inclusiveNamespacesElem.setAttribute(
              "PrefixList",
              ref.inclusiveNamespacesPrefixList.join(" "),
            );
            transformElem.appendChild(inclusiveNamespacesElem);
          }

          transformsElem.appendChild(transformElem);
        }

        const digestAlgorithm = this.findHashAlgorithm(ref.digestAlgorithm);

        const digestMethodElem = signatureDoc.createElementNS(
          signatureNamespace,
          `${currentPrefix}DigestMethod`,
        );
        digestMethodElem.setAttribute("Algorithm", digestAlgorithm.getAlgorithmName());

        const digestValueElem = signatureDoc.createElementNS(
          signatureNamespace,
          `${currentPrefix}DigestValue`,
        );
        digestValueElem.textContent = digestValue ?? this.calculateReferenceDigest(ref, node);

        referenceElem.appendChild(transformsElem);
        referenceElem.appendChild(digestMethodElem);
        referenceElem.appendChild(digestValueElem);

        // Append the reference element to SignedInfo
        signedInfoNode.appendChild(referenceElem);
      }
    }

    // Process each attachment reference
    for (const ref of this.getAttachmentReferences()) {
      // Compute the target URI
      let targetUri: string;
      if (ref.isEmptyUri) {
        targetUri = "";
      } else {
        targetUri = `${ref.uri}`;
      }

      // Create the reference element directly using DOM methods to avoid namespace issues
      const referenceElem = signatureDoc.createElementNS(
        signatureNamespace,
        `${currentPrefix}Reference`,
      );
      referenceElem.setAttribute("URI", targetUri);

      if (ref.id) {
        referenceElem.setAttribute("Id", ref.id);
      }

      if (ref.type) {
        referenceElem.setAttribute("Type", ref.type);
      }

      const transformsElem = signatureDoc.createElementNS(
        signatureNamespace,
        `${currentPrefix}Transforms`,
      );

      for (const trans of ref.transforms || []) {
        const transform = this.findCanonicalizationAlgorithm(trans);
        const transformElem = signatureDoc.createElementNS(
          signatureNamespace,
          `${currentPrefix}Transform`,
        );
        transformElem.setAttribute("Algorithm", transform.getAlgorithmName());

        if (utils.isArrayHasLength(ref.inclusiveNamespacesPrefixList)) {
          const inclusiveNamespacesElem = signatureDoc.createElementNS(
            transform.getAlgorithmName(),
            "InclusiveNamespaces",
          );
          inclusiveNamespacesElem.setAttribute(
            "PrefixList",
            ref.inclusiveNamespacesPrefixList.join(" "),
          );
          transformElem.appendChild(inclusiveNamespacesElem);
        }

        transformsElem.appendChild(transformElem);
      }

      // Get the digest algorithm and compute the digest value
      const digestAlgorithm = this.findHashAlgorithm(ref.digestAlgorithm);

      const digestMethodElem = signatureDoc.createElementNS(
        signatureNamespace,
        `${currentPrefix}DigestMethod`,
      );
      digestMethodElem.setAttribute("Algorithm", digestAlgorithm.getAlgorithmName());

      const digestValueElem = signatureDoc.createElementNS(
        signatureNamespace,
        `${currentPrefix}DigestValue`,
      );
      digestValueElem.textContent = digestAlgorithm.getHash(ref.attachment);

      referenceElem.appendChild(transformsElem);
      referenceElem.appendChild(digestMethodElem);
      referenceElem.appendChild(digestValueElem);

      // Append the reference element to SignedInfo
      signedInfoNode.appendChild(referenceElem);
    }
  }

  private getKeyInfo(prefix) {
    const keyInfoContent = this.getKeyInfoContent({ publicCert: this.publicCert, prefix });
    // KeyInfo requires at least one child: https://www.w3.org/TR/xmldsig-core1/#sec-KeyInfo
    if (!keyInfoContent) {
      return "";
    }

    const currentPrefix = prefix ? `${prefix}:` : "";

    let keyInfoAttrs = "";
    if (this.keyInfoAttributes) {
      Object.keys(this.keyInfoAttributes).forEach((name) => {
        keyInfoAttrs += ` ${name}="${this.keyInfoAttributes[name]}"`;
      });
    }

    return `<${currentPrefix}KeyInfo${keyInfoAttrs}>${keyInfoContent}</${currentPrefix}KeyInfo>`;
  }

  /**
   * Creates XML for Object elements to be included in the signature
   *
   * @param prefix Optional namespace prefix
   * @returns XML string with Object elements or empty string if none
   */
  private getObjects(prefix?: string) {
    const currentPrefix = prefix ? `${prefix}:` : "";

    if (!this.objects || this.objects.length === 0) {
      return "";
    }

    let result = "";

    for (const obj of this.objects) {
      let objectAttrs = "";
      if (obj.attributes) {
        Object.keys(obj.attributes).forEach((name) => {
          const value = obj.attributes?.[name];
          if (value !== undefined) {
            objectAttrs += ` ${name}="${value}"`;
          }
        });
      }

      result += `<${currentPrefix}Object${objectAttrs}>${obj.content}</${currentPrefix}Object>`;
    }

    return result;
  }

  getCanonXml(
    transforms: Reference["transforms"],
    node: Node,
    options: CanonicalizationOrTransformationAlgorithmProcessOptions = {},
  ) {
    return this.canonicalize(transforms, node, options, { discardComments: false });
  }

  private canonicalize(
    transforms: Reference["transforms"],
    node: Node,
    options: C14nOptionsWithXmlAttributes,
    {
      discardComments,
      prefixLists,
    }: { discardComments: boolean; prefixLists?: ReadonlyArray<string[]> },
  ) {
    options.defaultNsForPrefix = options.defaultNsForPrefix ?? SignedXml.defaultNsForPrefix;
    options.ancestorXmlAttributes =
      options.ancestorXmlAttributes ?? utils.findAncestorXmlAttributes(node);
    options.signatureNode = this.signatureNode;

    const canonXml = node.cloneNode(true); // Deep clone
    const preserveDocument = isDomNode.isDocumentNode(node);
    if (transforms.includes("http://www.w3.org/2000/09/xmldsig#enveloped-signature")) {
      const signaturePath: number[] = [];
      let signatureAncestor = this.findLoadedSignature(node);
      while (signatureAncestor?.parentNode && signatureAncestor !== node) {
        signaturePath.push(
          Array.from<Node>(signatureAncestor.parentNode.childNodes).indexOf(signatureAncestor),
        );
        signatureAncestor = signatureAncestor.parentNode;
      }
      if (signatureAncestor === node) {
        options.signatureNode = signaturePath
          .reverse()
          .reduce((clonedNode, index) => clonedNode.childNodes[index], canonXml);
      }
    }
    if (discardComments) {
      const comments = xpath.select(".//comment()", canonXml);
      isDomNode.assertIsArrayOfNodes(comments);
      comments.forEach((comment) => comment.parentNode?.removeChild(comment));
    }
    let transformedXml: Node | string = canonXml;
    let transformOptions = options;
    let parsedFromOctets = false;

    // Octets are parsed into a node-set for the next transform, and a node-set left at the end is
    // converted to octets with C14N: https://www.w3.org/TR/xmldsig-core1/#sec-ReferenceProcessingModel
    for (const [index, transformName] of transforms.entries()) {
      if (!isDomNode.isNodeLike(transformedXml)) {
        transformedXml = this.parseTransformInput(transformedXml, transformName, preserveDocument);
        // The parsed octets are a new document, so the referenced node's ancestors are gone.
        transformOptions = {
          ...options,
          ancestorNamespaces: [],
          ancestorXmlAttributes: [],
          defaultNs: "",
          signatureNode: this.findLoadedSignature(transformedXml) ?? options.signatureNode,
        };
        parsedFromOctets = true;
      }
      // enveloped-signature takes only a node-set from its parent document:
      // https://www.w3.org/TR/xmldsig-core1/#sec-EnvelopedSignature
      if (
        parsedFromOctets &&
        transformName === "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
      ) {
        warnEnvelopedSignatureAfterCanonicalization();
      }
      // Each transform takes only the parameters of its own Transform:
      // https://www.w3.org/TR/xmldsig-core1/#sec-Transforms
      transformedXml = this.findCanonicalizationAlgorithm(transformName).process(
        transformedXml,
        prefixLists
          ? { ...transformOptions, inclusiveNamespacesPrefixList: prefixLists[index] ?? [] }
          : transformOptions,
      );
    }

    if (isDomNode.isNodeLike(transformedXml)) {
      transformedXml = this.findCanonicalizationAlgorithm(
        "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
      ).process(transformedXml, transformOptions);
    }

    return transformedXml.toString();
  }

  // checkSignature() parses its own copy of the document, and octets a transform returns are parsed
  // again, so the loaded signature is found by the SignatureValue bytes verification decodes. A copy
  // carrying the same value could stand in for it, so refuse to guess.
  private findLoadedSignature(node: Node): Node | null {
    const doc = node.ownerDocument ?? node;
    if (this.signatureNode == null || this.signatureNode.ownerDocument === doc) {
      return this.signatureNode;
    }

    const signatureValue = decodeSignatureValue(this.signatureNode);
    if (signatureValue.length === 0) {
      return null;
    }

    const matches = findSignatureElements(doc).filter((signature) =>
      decodeSignatureValue(signature).equals(signatureValue),
    );
    if (matches.length > 1) {
      throw new Error(
        "Cannot validate a document which contains multiple Signature elements with the same SignatureValue, in order to prevent signature wrapping attack.",
      );
    }
    return matches[0] ?? null;
  }

  private parseTransformInput(
    octets: string,
    transformName: string,
    preserveDocument: boolean,
  ): Element | Document {
    const parseErrors: string[] = [];
    const doc = new xmldom.DOMParser({
      errorHandler: (_level, message) => parseErrors.push(String(message)),
    }).parseFromString(octets);

    if (parseErrors.length > 0 || doc.documentElement == null) {
      throw new Error(
        `Cannot apply transform ${transformName}: the output of the previous transform is not well-formed XML`,
      );
    }

    return preserveDocument ? doc : doc.documentElement;
  }

  /**
   * Ensure an element has Id attribute. If not create it with unique value.
   * Work with both normal and wssecurity Id flavour
   */
  private ensureHasId(node) {
    let attr;

    if (this.idMode === "wssecurity") {
      attr = utils.findAttr(
        node,
        "Id",
        "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
      );
    } else {
      this.idAttributes.some((idAttribute) => {
        attr = utils.findAttr(node, idAttribute);
        return !!attr; // This will break the loop as soon as a truthy attr is found.
      });
    }

    if (attr) {
      return attr.value;
    }

    //add the attribute
    const id = `_${this.id++}`;

    if (this.idMode === "wssecurity") {
      node.setAttributeNS(
        "http://www.w3.org/2000/xmlns/",
        "xmlns:wsu",
        "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
      );
      node.setAttributeNS(
        "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd",
        "wsu:Id",
        id,
      );
    } else {
      node.setAttribute("Id", id);
    }

    return id;
  }

  /**
   * Create the SignedInfo element
   *
   */
  private createSignedInfo(doc, prefix) {
    if (typeof this.canonicalizationAlgorithm !== "string") {
      throw new Error(
        "Missing canonicalizationAlgorithm when trying to create signed info for XML",
      );
    }
    const transform = this.findCanonicalizationAlgorithm(this.canonicalizationAlgorithm);
    const algo = this.findSignatureAlgorithm(this.signatureAlgorithm);
    const currentPrefix = prefix ? `${prefix}:` : "";

    let res = `<${currentPrefix}SignedInfo>`;
    res += `<${currentPrefix}CanonicalizationMethod Algorithm="${transform.getAlgorithmName()}"`;
    if (utils.isArrayHasLength(this.inclusiveNamespacesPrefixList)) {
      res += ">";
      res += `<InclusiveNamespaces PrefixList="${this.inclusiveNamespacesPrefixList.join(
        " ",
      )}" xmlns="${transform.getAlgorithmName()}"/>`;
      res += `</${currentPrefix}CanonicalizationMethod>`;
    } else {
      res += " />";
    }
    res += `<${currentPrefix}SignatureMethod Algorithm="${algo.getAlgorithmName()}" />`;

    // No references here - added later
    res += `</${currentPrefix}SignedInfo>`;
    return res;
  }

  /**
   * Create the Signature element
   *
   */
  private createSignature(prefix?: string) {
    let xmlNsAttr = "xmlns";

    if (prefix) {
      xmlNsAttr += `:${prefix}`;
      prefix += ":";
    } else {
      prefix = "";
    }

    const signatureValueXml = `<${prefix}SignatureValue>${this.signatureValue}</${prefix}SignatureValue>`;
    //the canonicalization requires to get a valid xml node.
    //we need to wrap the info in a dummy signature since it contains the default namespace.
    const dummySignatureWrapper = `<${prefix}Signature ${xmlNsAttr}="http://www.w3.org/2000/09/xmldsig#">${signatureValueXml}</${prefix}Signature>`;

    const doc = new xmldom.DOMParser().parseFromString(dummySignatureWrapper);

    // Because we are using a dummy wrapper hack described above, we know there will be a `firstChild`
    // eslint-disable-next-line @typescript-eslint/no-non-null-assertion
    return doc.documentElement.firstChild!;
  }

  /**
   * Returns just the signature part, must be called only after {@link computeSignature}
   *
   * @returns The signature XML.
   */
  getSignatureXml(): string {
    return this.signatureXml;
  }

  /**
   * Returns the original xml with Id attributes added on relevant elements, must be called only after {@link computeSignature}
   *
   * @returns The original XML with IDs.
   * @deprecated Will be removed in a future version. Use the `location` option of
   * {@link computeSignature} to place the signature, then {@link getSignedXml}. For a detached
   * signature, put an ID attribute the signer recognizes on each referenced element (`wsu:Id` for
   * WS-Security), sign that document, and send it alongside {@link getSignatureXml}.
   */
  getOriginalXmlWithIds(): string {
    warnOriginalXmlWithIds();
    return this.originalXmlWithIds;
  }

  /**
   * Returns the original xml document with the signature in it, must be called only after {@link computeSignature}
   *
   * @returns The signed XML.
   */
  getSignedXml(): string {
    return this.signedXml;
  }
}
