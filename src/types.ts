/* eslint-disable no-unused-vars */
// Type definitions for @node-saml/xml-crypto
// Project: https://github.com/node-saml/xml-crypto#readme
// Original definitions by: Eric Heikes <https://github.com/eheikes>
//                          Max Chehab <https://github.com/maxchehab>

/// <reference types="node" />

import * as crypto from "crypto";

export type ErrorFirstCallback<T> = (err: Error | null, result?: T) => void;

export type CanonicalizationAlgorithmType =
  | "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
  | "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
  | "http://www.w3.org/2001/10/xml-exc-c14n#"
  | "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
  | string;

export type CanonicalizationOrTransformAlgorithmType =
  CanonicalizationAlgorithmType | "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

export type HashAlgorithmType =
  | "http://www.w3.org/2000/09/xmldsig#sha1"
  | "http://www.w3.org/2001/04/xmlenc#sha256"
  | "http://www.w3.org/2001/04/xmlenc#sha512"
  | string;

/**
 * The label carried by both boundaries of a PEM message. The values listed are the ones RFC 7468
 * defines; any other label its grammar allows is accepted too, when it is not empty and not over
 * 48 characters, because OpenSSL and the wider ecosystem use others, such as `RSA PRIVATE KEY`.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7468
 */
export type PemLabel =
  | "CERTIFICATE"
  | "X509 CRL"
  | "CERTIFICATE REQUEST"
  | "PKCS7"
  | "CMS"
  | "PRIVATE KEY"
  | "ENCRYPTED PRIVATE KEY"
  | "ATTRIBUTE CERTIFICATE"
  | "PUBLIC KEY"
  | string;

export type SignatureAlgorithmType =
  | "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
  | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
  | "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
  | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
  | "http://www.w3.org/2000/09/xmldsig#hmac-sha1"
  | string;

/**
 * @param cert the certificate as a string or array of strings (@see https://www.w3.org/TR/2008/REC-xmldsig-core-20080610/#sec-X509Data)
 * @param prefix an optional namespace alias to be used for the generated XML
 */
export interface GetKeyInfoContentArgs {
  publicCert?: crypto.KeyLike;
  prefix?: string | null;
}

/**
 * Object attributes as defined in XMLDSig spec and are emitted verbatim
 * @see https://www.w3.org/TR/xmldsig-core/#sec-Object
 */
export interface ObjectAttributes {
  /** Optional ID attribute */
  Id?: string;
  /** Optional MIME type attribute */
  MimeType?: string;
  /** Optional encoding attribute */
  Encoding?: string;
  /** Any additional custom attributes */
  [key: string]: string | undefined;
}

export interface NamespacePrefix {
  prefix: string;
  namespaceURI: string;
}

export interface RenderedNamespace {
  rendered: string;
  newDefaultNs: string;
}

export interface CanonicalizationOrTransformationAlgorithmProcessOptions {
  defaultNs?: string;
  defaultNsForPrefix?: Record<string, string>;
  ancestorNamespaces?: NamespacePrefix[];
  signatureNode?: Node | null;
  inclusiveNamespacesPrefixList?: string[];
}

export interface ComputeSignatureOptionsLocation {
  reference?: string;
  action?: "append" | "prepend" | "before" | "after";
}

/**
 * Options for the computeSignature method.
 *
 * - `prefix` {String} Adds a prefix for the generated signature tags
 * - `attrs` {Object} A hash of attributes and values `attrName: value` to add to the signature root node
 * - `location` {{ reference: String, action: String }}
 * - `existingPrefixes` {Object} A hash of prefixes and namespaces `prefix: namespace` already in the xml
 *   An object with a `reference` key which should
 *   contain a XPath expression, an `action` key which
 *   should contain one of the following values:
 *   `append`, `prepend`, `before`, `after`
 */
export interface ComputeSignatureOptions {
  prefix?: string;
  attrs?: Record<string, string>;
  location?: ComputeSignatureOptionsLocation;
  existingPrefixes?: Record<string, string>;
}

/**
 * Represents a reference node for XML digital signature.
 */
export interface Reference {
  // The XPath expression that selects the data to be signed.
  xpath?: string;

  // An array of transforms to be applied to the data before signing.
  transforms: ReadonlyArray<CanonicalizationOrTransformAlgorithmType>;

  // The algorithm used to calculate the digest value of the data.
  digestAlgorithm: HashAlgorithmType;

  // The URI that identifies the data to be signed.
  uri: string;

  // Optional. The digest value of the referenced data.
  digestValue?: unknown;

  // A list of namespace prefixes to be treated as "inclusive" during canonicalization.
  inclusiveNamespacesPrefixList: string[];

  // Optional. Indicates whether the URI is empty.
  isEmptyUri: boolean;

  // Optional. The `Id` attribute of the reference node.
  id?: string;

  // Optional. The `Type` attribute of the reference node.
  type?: string;

  // Optional. The type of the reference node.
  ancestorNamespaces?: NamespacePrefix[];

  validationError?: Error;

  getValidatedNode(xpathSelector?: string): Node | null;

  signedReference?: string;
}

/** Implement this to create a new CanonicalizationOrTransformationAlgorithm */
export interface CanonicalizationOrTransformationAlgorithm {
  process(
    node: Node,
    options: CanonicalizationOrTransformationAlgorithmProcessOptions,
  ): Node | string;

  getAlgorithmName(): CanonicalizationOrTransformAlgorithmType;
}

/** Implement this to create a new HashAlgorithm */
export interface HashAlgorithm {
  getAlgorithmName(): HashAlgorithmType;

  getHash(xml: string): string;
}

/**
 * The kind of key a {@link SignatureAlgorithm} consumes.
 *
 * - `SYMMETRIC`: a MAC such as HMAC. The same shared secret both produces and verifies
 *   the signature, so it must never be verified against public key material.
 * - `ASYMMETRIC`: a public-key signature such as RSA. A private key signs and the
 *   matching public key or certificate verifies.
 */
export const KeyType = {
  SYMMETRIC: "symmetric",
  ASYMMETRIC: "asymmetric",
} as const;
export type KeyType = (typeof KeyType)[keyof typeof KeyType];

/** Extend this to create a new SignatureAlgorithm */
export interface SignatureAlgorithm {
  /**
   * Sign the given string using the given key
   */
  getSignature(signedInfo: crypto.BinaryLike, privateKey: crypto.KeyLike): string;
  /** @deprecated Will be removed in 7.0. Implement `getSignatureAsync()` instead. */
  getSignature(
    signedInfo: crypto.BinaryLike,
    privateKey: crypto.KeyLike,
    callback?: ErrorFirstCallback<string>,
  ): void;
  /**
   * Sign the given string using the given key, for an algorithm that has to wait for the
   * signature. `SignedXml.computeSignatureAsync` calls it in place of `getSignature`.
   */
  getSignatureAsync?(signedInfo: crypto.BinaryLike, privateKey: crypto.KeyLike): Promise<string>;
  /**
   * Verify the given signature of the given string using key
   *
   * @param key a public cert, public key, or private key can be passed here
   */
  verifySignature(material: string, key: crypto.KeyLike, signatureValue: string): boolean;
  /** @deprecated Will be removed in 7.0. Implement `verifySignatureAsync()` instead. */
  verifySignature(
    material: string,
    key: crypto.KeyLike,
    signatureValue: string,
    callback?: ErrorFirstCallback<boolean>,
  ): void;
  /**
   * Verify the given signature of the given string using key, for an algorithm that has to wait
   * for the verdict. `SignedXml.checkSignatureAsync` calls it in place of `verifySignature`.
   *
   * @param key a public cert, public key, or private key can be passed here
   */
  verifySignatureAsync?(
    material: string,
    key: crypto.KeyLike,
    signatureValue: string,
  ): Promise<boolean>;

  getAlgorithmName(): SignatureAlgorithmType;

  /**
   * Whether this algorithm is keyed with a shared secret ({@link KeyType.SYMMETRIC}) or a
   * public/private key pair ({@link KeyType.ASYMMETRIC}). `SignedXml` refuses
   * `allowedSignatureAlgorithms` that enable a symmetric algorithm alongside others, and
   * requires this method of every algorithm in `allowedSignatureAlgorithms` that holds more
   * than one.
   */
  getKeyType?(): KeyType;
}

export type SignatureAlgorithmMap = Record<SignatureAlgorithmType, new () => SignatureAlgorithm>;
export type HashAlgorithmMap = Record<HashAlgorithmType, new () => HashAlgorithm>;
export type CanonicalizationAlgorithmMap = Record<
  CanonicalizationAlgorithmType,
  new () => CanonicalizationOrTransformationAlgorithm
>;
export type TransformAlgorithmMap = Record<
  CanonicalizationOrTransformAlgorithmType,
  new () => CanonicalizationOrTransformationAlgorithm
>;

/**
 * Options for the SignedXml constructor.
 */
export interface SignedXmlOptions {
  idMode?: "wssecurity";
  idAttribute?: string;
  privateKey?: crypto.KeyLike;
  publicCert?: crypto.KeyLike;
  signatureAlgorithm?: SignatureAlgorithmType;
  canonicalizationAlgorithm?: CanonicalizationAlgorithmType;
  inclusiveNamespacesPrefixList?: string | string[];
  implicitTransforms?: ReadonlyArray<CanonicalizationOrTransformAlgorithmType>;
  keyInfoAttributes?: Record<string, string>;
  getKeyInfoContent?(args?: GetKeyInfoContentArgs): string | null;
  getCertFromKeyInfo?(keyInfo?: Node | null): string | null;
  objects?: Array<{ content: string; attributes?: ObjectAttributes }>;
  /**
   * The signature algorithms to accept, keyed by URI. Throws if it enables a symmetric
   * algorithm (HMAC) alongside others, or holds more than one algorithm and one of them does
   * not implement {@link SignatureAlgorithm.getKeyType}.
   * @default {@link SignedXml.getDefaultAsymmetricSignatureAlgorithms}
   */
  allowedSignatureAlgorithms?: SignatureAlgorithmMap;
  /**
   * The digest algorithms to accept, keyed by URI.
   * @default {@link SignedXml.getDefaultHashAlgorithms}
   */
  allowedHashAlgorithms?: HashAlgorithmMap;
  /**
   * The algorithms to accept for canonicalizing `SignedInfo`, keyed by URI.
   * @default {@link SignedXml.getDefaultTransformAlgorithms}
   */
  allowedCanonicalizationAlgorithms?: CanonicalizationAlgorithmMap;
  /**
   * The algorithms to accept as a Reference's transforms, keyed by URI.
   * @default `allowedCanonicalizationAlgorithms` and enveloped-signature, or, when neither
   *   option is given, {@link SignedXml.getDefaultTransformAlgorithms}
   */
  allowedTransformAlgorithms?: TransformAlgorithmMap;
}

/** Implement this to create a new TransformAlgorithm */
export interface TransformAlgorithm {
  getAlgorithmName(): CanonicalizationOrTransformAlgorithmType;

  process(node: Node): string;
}

/**
 * ### Sign
 * #### Properties
 * - {@link SignedXml#privateKey} [required]
 * - {@link SignedXml#publicCert} [optional]
 * - {@link SignedXml#signatureAlgorithm} [optional]
 * - {@link SignedXml#canonicalizationAlgorithm} [optional]
 * #### Api
 *  - {@link SignedXml#addReference}
 *  - {@link SignedXml#computeSignature}
 *  - {@link SignedXml#getSignedXml}
 *  - {@link SignedXml#getSignatureXml}
 *  - {@link SignedXml#getOriginalXmlWithIds}
 *
 * ### Verify
 * #### Properties
 * -  {@link SignedXml#publicCert} [optional]
 * #### Api
 *  - {@link SignedXml#loadSignature}
 *  - {@link SignedXml#checkSignature}
 */

function isErrorFirstCallback<T>(
  possibleCallback: unknown,
): possibleCallback is ErrorFirstCallback<T> {
  return typeof possibleCallback === "function";
}

/**
 * This function will add a callback version of a sync function.
 *
 * This follows the factory pattern.
 * Just call this function, passing the function that you'd like to add a callback version of.
 */
export function createOptionalCallbackFunction<T, A extends unknown[]>(
  syncVersion: (...args: A) => T,
): {
  (...args: A): T;
  (...args: [...A, ErrorFirstCallback<T>]): void;
} {
  return ((...args: A | [...A, ErrorFirstCallback<T>]) => {
    const possibleCallback = args[args.length - 1];
    if (isErrorFirstCallback(possibleCallback)) {
      let result: T;
      try {
        result = syncVersion(...(args.slice(0, -1) as A));
      } catch (err) {
        possibleCallback(err instanceof Error ? err : new Error("Unknown error"));
        return;
      }
      possibleCallback(null, result);
    } else {
      return syncVersion(...(args as A));
    }
  }) as {
    (...args: A): T;
    (...args: [...A, ErrorFirstCallback<T>]): void;
  };
}
