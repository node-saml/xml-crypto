import { expect } from "chai";
import {
  C14nCanonicalization,
  C14nCanonicalizationWithComments,
  EnvelopedSignature,
  ExclusiveCanonicalization,
  ExclusiveCanonicalizationWithComments,
  HmacSha1,
  RsaSha1,
  RsaSha256,
  RsaSha256Mgf1,
  RsaSha512,
  Sha1,
  Sha256,
  Sha512,
  XMLDSIG_URIS,
} from "../src";

const { CANONICALIZATION_ALGORITHMS, TRANSFORM_ALGORITHMS, HASH_ALGORITHMS, SIGNATURE_ALGORITHMS } =
  XMLDSIG_URIS;

describe("XMLDSIG_URIS", function () {
  it("lists the URI that each exported algorithm reports", function () {
    const algorithms: Array<[new () => { getAlgorithmName(): string }, string]> = [
      [C14nCanonicalization, CANONICALIZATION_ALGORITHMS.C14N],
      [C14nCanonicalizationWithComments, CANONICALIZATION_ALGORITHMS.C14N_WITH_COMMENTS],
      [ExclusiveCanonicalization, CANONICALIZATION_ALGORITHMS.EXCLUSIVE_C14N],
      [
        ExclusiveCanonicalizationWithComments,
        CANONICALIZATION_ALGORITHMS.EXCLUSIVE_C14N_WITH_COMMENTS,
      ],
      [EnvelopedSignature, TRANSFORM_ALGORITHMS.ENVELOPED_SIGNATURE],
      [Sha1, HASH_ALGORITHMS.SHA1],
      [Sha256, HASH_ALGORITHMS.SHA256],
      [Sha512, HASH_ALGORITHMS.SHA512],
      [RsaSha1, SIGNATURE_ALGORITHMS.RSA_SHA1],
      [RsaSha256, SIGNATURE_ALGORITHMS.RSA_SHA256],
      [RsaSha256Mgf1, SIGNATURE_ALGORITHMS.RSA_SHA256_MGF1],
      [RsaSha512, SIGNATURE_ALGORITHMS.RSA_SHA512],
      [HmacSha1, SIGNATURE_ALGORITHMS.HMAC_SHA1],
    ];

    for (const [Algorithm, uri] of algorithms) {
      expect(new Algorithm().getAlgorithmName()).to.equal(uri);
    }
  });

  it("lets a subclass of a hash or signature algorithm report another URI", function () {
    const uri = "urn:example:custom";
    const subclasses = [
      class extends Sha1 {
        getAlgorithmName = () => uri;
      },
      class extends Sha256 {
        getAlgorithmName = () => uri;
      },
      class extends Sha512 {
        getAlgorithmName = () => uri;
      },
      class extends RsaSha1 {
        getAlgorithmName = () => uri;
      },
      class extends RsaSha256 {
        getAlgorithmName = () => uri;
      },
      class extends RsaSha256Mgf1 {
        getAlgorithmName = () => uri;
      },
      class extends RsaSha512 {
        getAlgorithmName = () => uri;
      },
      class extends HmacSha1 {
        getAlgorithmName = () => uri;
      },
    ];

    for (const Subclass of subclasses) {
      expect(new Subclass().getAlgorithmName()).to.equal(uri);
    }
  });

  it("lists every canonicalization algorithm as a transform algorithm too", function () {
    expect(TRANSFORM_ALGORITHMS).to.include(CANONICALIZATION_ALGORITHMS);
  });
});
